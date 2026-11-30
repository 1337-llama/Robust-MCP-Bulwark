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

	mu     sync.Mutex
	issued map[string]time.Time // nonce -> deadline, for tokens not yet used
	used   map[string]time.Time // nonce -> deadline, kept until the deadline (AC-10)
	sent   map[string]*Cover    // server, request id -> the cover of a forwarded call (AC-13)
	held   map[string]*held     // server, tool, upstream requestState -> the cover waiting for its retry
}

// Cover is what one approval allows: one call to Tool with these arguments,
// for these policies, until the token's deadline. It follows the call through
// each upstream input request, one retry per round (AC-13).
type Cover struct {
	Tool     string
	Args     string // Digest of the arguments
	Policies []string
	deadline time.Time
}

type held struct {
	c    *Cover
	used bool // kept until the deadline, so a replayed retry is told apart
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
	b := &Broker{ttl: ttl, now: now, issued: map[string]time.Time{}, used: map[string]time.Time{}, sent: map[string]*Cover{}, held: map[string]*held{}}
	rand.Read(b.key[:]) // never fails (crypto/rand, Go 1.24+)
	return b
}

// Digest is the args field: sha256 of the RFC 8785 form of the arguments.
func Digest(args *jsonrpc.Value) string {
	sum := sha256.Sum256(canon.Bytes(args))
	return hex.EncodeToString(sum[:])
}

// Mint returns a token and its expiry for one prompt.
func (b *Broker) Mint(server, tool string, args *jsonrpc.Value, policies []string) (string, time.Time) {
	exp := b.now().Add(b.ttl) // keeps the monotonic reading: deadlines don't move with the wall clock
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
	b.mu.Lock()
	b.prune()
	b.issued[p.Nonce] = exp
	b.mu.Unlock()
	return Prefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(b.mac(body)), time.UnixMilli(p.Exp)
}

// Check returns the approval's cover, or the broker:* control of the first
// failed check, in the order of AC-9. Expiry uses the deadline kept since Mint
// (monotonic), so a wall-clock step can't revive a token; the payload's exp
// says the same in Unix ms.
func (b *Broker) Check(token, server, tool string, args *jsonrpc.Value, a Answer) (*Cover, string) {
	p, ok := b.open(token)
	if !ok || p.Server != server || p.Tool != tool {
		return nil, "broker:invalid_state"
	}
	b.mu.Lock()
	b.prune()
	deadline, fresh := b.issued[p.Nonce]
	_, replay := b.used[p.Nonce]
	if fresh { // used from here on, whatever the answer (AC-10)
		delete(b.issued, p.Nonce)
		b.used[p.Nonce] = deadline
	}
	b.mu.Unlock()
	switch {
	case !fresh && !replay: // pruned at its deadline
		return nil, "broker:expired"
	case replay:
		return nil, "broker:replay"
	case p.Args != Digest(args):
		return nil, "broker:args_changed"
	case a.Action != "accept" || !a.Approve:
		return nil, "broker:declined"
	}
	return &Cover{Tool: tool, Args: p.Args, Policies: p.Policies, deadline: deadline}, ""
}

func key(parts ...string) string { return strings.Join(parts, "\x00") }

// Forwarded remembers the cover of a call forwarded upstream as request id.
func (b *Broker) Forwarded(server, id string, c *Cover) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune()
	b.sent[key(server, id)] = c
}

// Answered ends a forwarded call. If the upstream answered with its own
// input_required, the cover waits for the client's retry of that result,
// keyed by its requestState ("" when it has none). A new round with the
// same state replaces a used entry on purpose: spec 006 matches retries by
// state too, so that retry belongs to the new round, and one call per round
// still holds. Keeping the used marker would block a legitimate next round.
func (b *Broker) Answered(server, id string, inputRequired bool, state string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.sent[key(server, id)]
	delete(b.sent, key(server, id))
	if c != nil && inputRequired {
		b.held[key(server, c.Tool, state)] = &held{c: c}
	}
}

// Take returns the cover for a retry of an upstream input request, and uses
// it up: only the first retry of each upstream round is covered. A later
// retry gets broker:replay, and the first one broker:args_changed when its
// arguments differ from the approved ones. "" with no cover: nothing approved it.
func (b *Broker) Take(server, tool, state string, args *jsonrpc.Value) (*Cover, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune()
	h := b.held[key(server, tool, state)]
	switch {
	case h == nil:
		return nil, ""
	case h.used:
		return nil, "broker:replay"
	}
	h.used = true
	if h.c.Args != Digest(args) {
		return nil, "broker:args_changed"
	}
	return h.c, ""
}

// prune forgets every nonce and cover whose deadline has passed. The caller holds mu.
func (b *Broker) prune() {
	now := b.now()
	for _, m := range []map[string]time.Time{b.issued, b.used} {
		for n, d := range m {
			if !now.Before(d) {
				delete(m, n)
			}
		}
	}
	for k, c := range b.sent {
		if !now.Before(c.deadline) {
			delete(b.sent, k)
		}
	}
	for k, h := range b.held {
		if !now.Before(h.c.deadline) {
			delete(b.held, k)
		}
	}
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
	// The decoder skips \r and \n, so only the canonical encoding is one token.
	if err1 != nil || err2 != nil || base64.RawURLEncoding.EncodeToString(body) != body64 || base64.RawURLEncoding.EncodeToString(mac) != mac64 || !hmac.Equal(mac, b.mac(body)) {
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

func (b *Broker) kept() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.issued) + len(b.used) + len(b.sent) + len(b.held)
}
