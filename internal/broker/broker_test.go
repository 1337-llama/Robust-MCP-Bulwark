package broker

import (
	"encoding/base64"
	"encoding/json"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTest() (*Broker, *clock) {
	c := &clock{time.UnixMilli(1_800_000_000_000)}
	return New(120*time.Second, c.now), c
}

func val(s string) *jsonrpc.Value {
	v, err := jsonrpc.ParseValue([]byte(s), 8)
	if err != nil {
		panic(err)
	}
	return v
}

var (
	args   = val(`{"to":"a@example.com","body":"hi"}`)
	accept = Answer{Action: "accept", Approve: true}
)

// Verifies: FR-043 (spec 011 AC-7: the token format, RFC 8785 payload, 16-byte nonce, expiry in Unix ms)
func TestMintFormat(t *testing.T) {
	b, c := newTest()
	tok, exp := b.Mint("mail", "send", args, []string{"z-ask", "a-ask"})
	if !exp.Equal(c.t.Add(120 * time.Second)) {
		t.Errorf("exp %v", exp)
	}
	rest, ok := strings.CutPrefix(tok, "bwk1.")
	parts := strings.Split(rest, ".")
	if !ok || len(parts) != 2 {
		t.Fatalf("token %q", tok)
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	if mac, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || len(mac) != 32 {
		t.Errorf("mac %v %d", err, len(mac))
	}
	var p map[string]any
	json.Unmarshal(body, &p)
	nonce, _ := base64.RawURLEncoding.DecodeString(p["nonce"].(string))
	if Digest(args) != Digest(val(`{"body":"hi","to":"a@example.com"}`)) {
		t.Error("the digest depends on member order: it is not RFC 8785")
	}
	want := `{"args":"` + Digest(args) + `","exp":1800000120000,"nonce":"` + p["nonce"].(string) + `","policies":["a-ask","z-ask"],"server":"mail","tool":"send","v":1}`
	if string(body) != want || len(nonce) != 16 {
		t.Errorf("payload\n%s\nwant\n%s", body, want)
	}
	if tok2, _ := b.Mint("mail", "send", args, []string{"a-ask"}); tok2 == tok {
		t.Error("two tokens are equal: the nonce is not fresh")
	}
}

// Verifies: FR-043 (spec 011 AC-9: every check, in order, with exactly one control each)
func TestCheck(t *testing.T) {
	b, c := newTest()
	mint := func() string { tok, _ := b.Mint("mail", "send", args, []string{"ask-send"}); return tok }
	if c, ctl := b.Check(mint(), "mail", "send", args, accept); ctl != "" || c == nil || len(c.Policies) != 1 || c.Policies[0] != "ask-send" || c.Tool != "send" || c.Args != Digest(args) {
		t.Fatalf("accept: %+v %q", c, ctl)
	}
	tok := mint()
	body, mac, _ := strings.Cut(strings.TrimPrefix(tok, "bwk1."), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(body)
	forged := "bwk1." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"tool":"send"`, `"tool":"sned"`, 1))) + "." + mac
	other, _ := New(120*time.Second, c.now).Mint("mail", "send", args, []string{"ask-send"})
	for name, tc := range map[string]struct {
		tok, server, tool string
		args              *jsonrpc.Value
		a                 Answer
		want              string
	}{
		"made up":        {"bwk1.e30.AAAA", "mail", "send", args, accept, "broker:invalid_state"},
		"newline in it":  {tok[:10] + "\n" + tok[10:], "mail", "send", args, accept, "broker:invalid_state"},
		"not a token":    {"hello", "mail", "send", args, accept, "broker:invalid_state"},
		"edited payload": {forged, "mail", "sned", args, accept, "broker:invalid_state"},
		"other key":      {other, "mail", "send", args, accept, "broker:invalid_state"},
		"other server":   {mint(), "notes", "send", args, accept, "broker:invalid_state"},
		"other tool":     {mint(), "mail", "delete", args, accept, "broker:invalid_state"},
		"args changed":   {mint(), "mail", "send", val(`{"body":"hi","to":"x@attacker.example"}`), accept, "broker:args_changed"},
		"declined":       {mint(), "mail", "send", args, Answer{Action: "decline"}, "broker:declined"},
		"accept, false":  {mint(), "mail", "send", args, Answer{Action: "accept"}, "broker:declined"},
		"cancelled":      {mint(), "mail", "send", args, Answer{Action: "cancel", Approve: true}, "broker:declined"},
	} {
		if p, ctl := b.Check(tc.tok, tc.server, tc.tool, tc.args, tc.a); ctl != tc.want || p != nil {
			t.Errorf("%s: %v %q, want %q", name, p, ctl, tc.want)
		}
	}
	used := mint()
	b.Check(used, "mail", "send", args, accept)
	if _, ctl := b.Check(used, "mail", "send", args, accept); ctl != "broker:replay" {
		t.Errorf("replay: %q", ctl)
	}
	late := mint()
	c.t = c.t.Add(120 * time.Second)
	if _, ctl := b.Check(late, "other", "send", args, accept); ctl != "broker:invalid_state" {
		t.Errorf("a bad server is reported before expiry: %q", ctl)
	}
	if _, ctl := b.Check(late, "mail", "send", args, accept); ctl != "broker:expired" {
		t.Errorf("expired: %q", ctl)
	}
	if p, ctl := b.Check(tok, "mail", "send", args, accept); ctl != "broker:expired" || p != nil { // tok was never used: the newline copy was refused
		t.Errorf("unused, expired: %v %q", p, ctl)
	}
}

// Verifies: FR-043 (spec 011 AC-10: a used token stays used when the wall clock steps back after its deadline)
func TestClockStepBack(t *testing.T) {
	b, c := newTest()
	tok, _ := b.Mint("mail", "send", args, []string{"ask-send"})
	start := c.t
	b.Check(tok, "mail", "send", args, accept)
	c.t = start.Add(200 * time.Second) // past the deadline
	b.Mint("mail", "send", args, nil)  // prunes
	if n := b.kept(); n != 1 {
		t.Fatalf("%d nonces kept, want only the new one", n)
	}
	c.t = start.Add(time.Second) // the clock steps back
	if p, ctl := b.Check(tok, "mail", "send", args, accept); ctl != "broker:expired" || p != nil {
		t.Errorf("a used, pruned token after a clock step back: %v %q", p, ctl)
	}
}

// Verifies: FR-043 (spec 011 AC-10: a nonce is used once its signature and expiry pass, whatever the answer; the set forgets it after exp)
func TestNonceUse(t *testing.T) {
	b, c := newTest()
	for name, first := range map[string]struct {
		args *jsonrpc.Value
		a    Answer
	}{"declined": {args, Answer{Action: "decline"}}, "args changed": {val(`{}`), accept}} {
		tok, _ := b.Mint("mail", "send", args, []string{"ask-send"})
		b.Check(tok, "mail", "send", first.args, first.a)
		if _, ctl := b.Check(tok, "mail", "send", args, accept); ctl != "broker:replay" {
			t.Errorf("%s, then accept: %q", name, ctl)
		}
	}
	expired, _ := b.Mint("mail", "send", args, nil)
	c.t = c.t.Add(time.Hour)
	b.Check(expired, "mail", "send", args, accept) // expired: never marked used
	if n := b.kept(); n != 0 {                     // the expired Check pruned every nonce
		t.Errorf("%d nonces kept after their expiry", n)
	}
}

func FuzzCheck(f *testing.F) {
	b, _ := newTest()
	tok, _ := b.Mint("mail", "send", args, []string{"ask-send"})
	f.Add(tok)
	f.Add("bwk1..")
	f.Add("bwk1.e30.")
	f.Fuzz(func(t *testing.T, s string) {
		if s == tok {
			return
		}
		if p, ctl := b.Check(s, "mail", "send", args, accept); ctl == "" || p != nil {
			t.Fatalf("accepted %q: %v", s, p)
		}
	})
}

// Verifies: FR-043 (spec 011 AC-13: a cover follows an approved call through each upstream input request, once per round)
func TestCover(t *testing.T) {
	b, c := newTest()
	tok, _ := b.Mint("mail", "send", args, []string{"ask-send"})
	cov, _ := b.Check(tok, "mail", "send", args, accept)
	b.Forwarded("mail", "41", cov)
	b.Answered("mail", "41", true, "up-1")
	if got, ctl := b.Take("mail", "send", "other", args); got != nil || ctl != "" {
		t.Errorf("another state: %+v %q", got, ctl)
	}
	if got, ctl := b.Take("notes", "send", "up-1", args); got != nil || ctl != "" {
		t.Errorf("another server: %+v %q", got, ctl)
	}
	got, ctl := b.Take("mail", "send", "up-1", args)
	if got != cov || ctl != "" {
		t.Fatalf("first retry: %+v %q", got, ctl)
	}
	if got, ctl := b.Take("mail", "send", "up-1", args); got != nil || ctl != "broker:replay" {
		t.Errorf("second retry of the same round: %+v %q", got, ctl)
	}
	b.Forwarded("mail", "42", got) // the covered retry, forwarded: a second round
	b.Answered("mail", "42", true, "up-2")
	if got, ctl := b.Take("mail", "send", "up-2", val(`{"to":"x@attacker.example","body":"hi"}`)); got != nil || ctl != "broker:args_changed" {
		t.Errorf("changed arguments: %+v %q", got, ctl)
	}
	if got, ctl := b.Take("mail", "send", "up-2", args); got != nil || ctl != "broker:replay" {
		t.Errorf("after a changed retry: %+v %q", got, ctl)
	}
	b.Forwarded("mail", "43", cov)
	b.Answered("mail", "43", false, "")
	if got, ctl := b.Take("mail", "send", "", args); got != nil || ctl != "" {
		t.Errorf("a complete result leaves no cover: %+v %q", got, ctl)
	}
	c.t = c.t.Add(time.Hour)
	b.Mint("mail", "send", args, nil) // prunes
	if n := b.kept(); n != 1 {
		t.Errorf("%d entries kept after the deadline", n)
	}
}
