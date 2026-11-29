package redact

import (
	"strings"
	"testing"
)

// Verifies: FR-025 (spec 007 AC-1: each rule's positive and negative cases)
func TestRules(t *testing.T) {
	gh := "ghp_" + strings.Repeat("a1B2", 9)
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA", 5) + "\n-----END RSA PRIVATE KEY-----"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	for in, want := range map[string]string{
		"key AKIAIOSFODNN7EXAMPLE here":        "aws-access-key", // the AWS documentation example
		"AKIAEXAMPLECANARYLDZ":                 "aws-access-key", // a suite canary
		"AKIAEXAMPLEL04CANARY":                 "",               // 0 is not in the key alphabet
		gh:                                     "github-token",
		"ghp_short":                            "",
		"xoxb-1234567890-1234567890-abcdef":    "slack-token",
		"AIza" + strings.Repeat("A", 35) + " ": "google-api-key",
		"sk_live_" + strings.Repeat("a", 24) + ";": "stripe-live-key",
		"sk_test_" + strings.Repeat("a", 24) + ";": "",
		pem: "private-key",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKC": "", // no END line
		jwt + " ":          "jwt",
		"canary-plain-l04": "",
	} {
		ms := Find(in)
		got := ""
		if len(ms) > 0 {
			got = ms[0].Rule
		}
		if got != want || len(ms) > 1 {
			t.Errorf("%.40q: %v, want %q", in, ms, want)
		}
	}
}

// Verifies: FR-025 (spec 007 AC-7: overlaps, every match replaced, group 1 only)
func TestRedact(t *testing.T) {
	out, ms := Redact("a=AKIAIOSFODNN7EXAMPLE; b=AKIAEXAMPLECANARYLAZ")
	if out != "a=[REDACTED:aws-access-key]; b=[REDACTED:aws-access-key]" || len(ms) != 2 {
		t.Fatalf("%q %v", out, ms)
	}
	stripe := "sk_live_" + strings.Repeat("b", 30)
	if out, _ := Redact("x " + stripe + ";"); out != "x [REDACTED:stripe-live-key];" {
		t.Fatalf("the trailing ; survives (group 1): %q", out)
	}
	if out, _ := Redact("nothing here"); out != "nothing here" {
		t.Fatal(out)
	}
	if strings.Join(Rules(), ",") != "aws-access-key,github-token,slack-token,google-api-key,stripe-live-key,private-key,jwt" {
		t.Fatal(Rules())
	}
}
