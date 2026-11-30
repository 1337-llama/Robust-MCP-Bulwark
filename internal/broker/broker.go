// Package broker mints and checks the approval tokens of the approval broker
// (DESIGN.md §5.13, spec 011). A token is Bulwark's own MRTR requestState: it
// binds one approval to a server, a tool, the exact arguments and the policies
// that asked, expires, and can be used once.
package broker

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/canon"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Prefix marks a requestState as Bulwark's own (AC-8).
const Prefix = "bwk1."

// Answer is the user's reply to the bulwark.approve input request.
type Answer struct {
	Action  string // accept, decline or cancel
	Approve bool   // content.approve
}

// Broker holds the process's key and its used nonces. One Broker serves every
// server of a process (AC-7).
type Broker struct {
	key [32]byte // made in memory at start, never written anywhere
	ttl time.Duration
	now func() time.Time

	mu   sync.Mutex
	used map[string]int64 // nonce -> exp (Unix ms), kept until exp (AC-10)
}

type payload struct { // fields in RFC 8785 order
	Args     string   `json:"args"`
	Exp      int64    `json:"exp"`
	Nonce    string   `json:"nonce"`
	Policies []string `json:"policies"`
	Server   string   `json:"server"`
	Tool     string   `json:"tool"`
	V        int      `json:"v"`
}

// New makes a Broker with a fresh random key.
func New(ttl time.Duration, now func() time.Time) *Broker {
	b := &Broker{ttl: ttl, now: now, used: map[string]int64{}}
	rand.Read(b.key[:]) // never fails (crypto/rand, Go 1.24+)
	return b
}

// Digest is the args field: sha256 of the RFC 8785 form of the arguments.
func Digest(args []byte) string {
	sum := sha256.Sum256(args)
	return hex.EncodeToString(sum[:])
}

// Mint returns a token and its expiry for one prompt. args is the RFC 8785
// form of the call's arguments.
func (b *Broker) Mint(server, tool string, args []byte, policies []string) (string, time.Time) {
	exp := b.now().Add(b.ttl)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	p := payload{Args: Digest(args), Exp: exp.UnixMilli(), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Policies: slices.Sorted(slices.Values(policies)), Server: server, Tool: tool, V: 1}
	if p.Policies == nil {
		p.Policies = []string{}
	}
	raw, _ := json.Marshal(p)
	v, _ := jsonrpc.ParseValue(raw, 8)
	body := canon.Bytes(v)
	return Prefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(b.mac(body)), time.UnixMilli(p.Exp)
}

// Check returns the signed policies, or the broker:* control of the first
// failed check, in the order of AC-9.
func (b *Broker) Check(token, server, tool string, args []byte, a Answer) ([]string, string) {
	now := b.now().UnixMilli()
	b.mu.Lock()
	for n, exp := range b.used { // forget nonces whose token has expired (AC-10)
		if exp <= now {
			delete(b.used, n)
		}
	}
	b.mu.Unlock()
	p, ok := b.open(token)
	if !ok || p.Server != server || p.Tool != tool {
		return nil, "broker:invalid_state"
	}
	if p.Exp <= now {
		return nil, "broker:expired"
	}
	b.mu.Lock()
	_, replay := b.used[p.Nonce]
	b.used[p.Nonce] = p.Exp // used from here on, whatever the answer (AC-10)
	b.mu.Unlock()
	switch {
	case replay:
		return nil, "broker:replay"
	case p.Args != Digest(args):
		return nil, "broker:args_changed"
	case a.Action != "accept" || !a.Approve:
		return nil, "broker:declined"
	}
	return p.Policies, ""
}

// open verifies the signature in constant time and parses the payload.
func (b *Broker) open(token string) (payload, bool) {
	var p payload
	body64, mac64, ok := strings.Cut(strings.TrimPrefix(token, Prefix), ".")
	if !ok || !strings.HasPrefix(token, Prefix) {
		return p, false
	}
	body, err1 := base64.RawURLEncoding.DecodeString(body64)
	mac, err2 := base64.RawURLEncoding.DecodeString(mac64)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, b.mac(body)) {
		return p, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.V != 1 {
		return p, false
	}
	return p, true
}

func (b *Broker) mac(body []byte) []byte {
	h := hmac.New(sha256.New, b.key[:])
	h.Write(body)
	return h.Sum(nil)
}

func (b *Broker) usedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.used)
}
