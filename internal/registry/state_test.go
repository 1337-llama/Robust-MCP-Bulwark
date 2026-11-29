package registry

import "testing"

// Verifies: FR-021 (spec 005 AC-4: the ordered state table, exhaustively)
func TestItemState(t *testing.T) {
	pins := map[string]*Pin{"none": nil, "pending": {Status: "pending", Fingerprint: "a"}, "approved-same": {Status: "approved", Fingerprint: "a"},
		"approved-other": {Status: "approved", Fingerprint: "b"}, "rejected": {Status: "rejected", Fingerprint: "a"}}
	obs := map[string]*ObservedItem{"absent": nil, "present": {Fingerprint: "a"}}
	want := func(pin, ob string, dup, cmd bool) string {
		switch {
		case dup:
			return "duplicate"
		case pin == "rejected":
			return "rejected"
		case ob == "absent":
			return "not-seen"
		case (pin == "approved-same" || pin == "approved-other") && cmd:
			return "changed/command"
		case pin == "approved-other":
			return "changed/fingerprint"
		case pin == "none" || pin == "pending":
			return "pending"
		}
		return "approved"
	}
	n := 0
	for pn, p := range pins {
		for on, o := range obs {
			for _, dup := range []bool{false, true} {
				for _, cmd := range []bool{false, true} {
					s, r := ItemState(p, o, dup, cmd)
					if r != "" {
						s += "/" + r
					}
					if w := want(pn, on, dup, cmd); s != w {
						t.Errorf("%s/%s dup=%v cmd=%v: %s, want %s", pn, on, dup, cmd, s, w)
					}
					n++
				}
			}
		}
	}
	if n != 40 {
		t.Fatal(n)
	}
	f, o := &File{}, &Observed{Command: &Command{Digest: "x"}}
	if CommandState(f, o) != "pending" || CommandMismatch(f, o) {
		t.Error("no command approval yet")
	}
	f.CommandDigest = "x"
	if CommandState(f, o) != "approved" {
		t.Error("same digest")
	}
	f.CommandDigest = "y"
	if CommandState(f, o) != "changed" || !CommandMismatch(f, o) {
		t.Error("other digest")
	}
}
