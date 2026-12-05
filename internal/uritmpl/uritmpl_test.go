package uritmpl

import "testing"

// Verifies: FR-041 (spec 009 AC-11: RFC 6570 Level 1 matching only)
func TestLevel1Match(t *testing.T) {
	for _, c := range []struct {
		tmpl, uri string
		want      bool
	}{
		{"file:///notes/{id}", "file:///notes/42", true},
		{"file:///notes/{id}", "file:///notes/a/b", false}, // a variable stays within one path segment
		{"file:///notes/{id}", "file:///notes/", false},    // and is never empty
		{"file:///notes/{id}", "file:///notes/42?x=1", false},
		{"mail://{box}/{n}", "mail://inbox/7", true},
		{"mail://{box}/{n}", "mail://inbox/7/x", false},
		{"db://t.{table}", "db://t.users", true},
		{"db://t.{table}", "dbx//t.users", false}, // literals are literal, "." included
		{"file:///{+path}", "file:///a/b", false}, // operators never match
		{"search://{?q}", "search://?q=x", false},
		{"file:///{a,b}", "file:///x,y", false}, // a variable list is Level 3
		{"file:///{", "file:///x", false},       // malformed
		{"file:///x", "file:///x", true},        // no variables: an exact string
	} {
		if re := Level1(c.tmpl); (re != nil && re.MatchString(c.uri)) != c.want {
			t.Errorf("%q vs %q: want %v", c.tmpl, c.uri, c.want)
		}
	}
}

// Verifies: FR-048 (spec 014 AC-6: Level 1 matches as usual; beyond Level 1,
// or malformed, the text before the first "{" claims every URI it starts)
func TestClaims(t *testing.T) {
	for _, c := range []struct {
		tmpl, uri string
		want      bool
	}{
		{"notes://{id}/raw", "notes://1/raw", true},
		{"notes://{id}/raw", "notes://1/clean", false},
		{"notes://{+path}", "notes://a/b/raw", true},
		{"notes://{+path}", "mail://a", false},
		{"notes://x/{?q}", "notes://x/anything", true},
		{"notes://x/{", "notes://x/y", true},
		{"{+all}", "anything://at/all", true},
	} {
		if Claims(c.tmpl, c.uri) != c.want {
			t.Errorf("%q claims %q: want %v", c.tmpl, c.uri, c.want)
		}
	}
}
