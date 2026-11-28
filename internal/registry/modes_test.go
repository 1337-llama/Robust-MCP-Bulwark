package registry

import (
	"slices"
	"testing"
)

// Verifies: FR-021, FR-033 (AC-9 to AC-14: the decision table is total and matches plan.md)
func TestDecideTotal(t *testing.T) {
	approved := &Pin{Fingerprint: "a", Status: "approved"}
	accepted := &Pin{Fingerprint: "a", Status: "approved", FindingsAtApproval: []Finding{{"text.imperative", "r", "/description"}}}
	high := []Finding{{"text.imperative", "r", "/description"}}
	states := map[string]Item{
		"missing":          {Fingerprint: "a"},
		"pending":          {Pin: &Pin{Fingerprint: "a", Status: "pending"}, Fingerprint: "a"},
		"approved":         {Pin: approved, Fingerprint: "a"},
		"changed":          {Pin: approved, Fingerprint: "b"},
		"command changed":  {Pin: approved, Fingerprint: "a", CommandChanged: true},
		"rejected":         {Pin: &Pin{Fingerprint: "a", Status: "rejected"}, Fingerprint: "a"},
		"rejected+changed": {Pin: &Pin{Fingerprint: "a", Status: "rejected"}, Fingerprint: "b"},
		"duplicate":        {Pin: approved, Fingerprint: "a", Duplicate: true},
		"high finding":     {Pin: approved, Fingerprint: "a", High: high},
		"accepted finding": {Pin: accepted, Fingerprint: "a", High: high},
	}
	want := map[string]map[string]string{ // mode -> state -> "visible pin finding controls"
		"learn": {"missing": "v P pin.unapproved -", "pending": "v P pin.unapproved -", "approved": "v - - -", "changed": "v P pin.changed -",
			"command changed": "v P pin.changed -", "rejected": "v - pin.rejected -", "rejected+changed": "v - pin.rejected -",
			"duplicate": "v - pin.duplicate_name -", "high finding": "v - - -", "accepted finding": "v - - -"},
		"warn": {"missing": "v - pin.unapproved pin:unapproved", "pending": "v - pin.unapproved pin:unapproved", "approved": "v - - -",
			"changed": "v - pin.changed pin:changed", "command changed": "v - pin.changed pin:changed", "rejected": "v - pin.rejected pin:unapproved",
			"rejected+changed": "v - pin.rejected pin:unapproved", "duplicate": "v - pin.duplicate_name pin:duplicate_name",
			"high finding": "v - - analyzer:text.imperative/r", "accepted finding": "v - - -"},
		"enforce": {"missing": "h - pin.unapproved pin:unapproved", "pending": "h - pin.unapproved pin:unapproved", "approved": "v - - -",
			"changed": "h - pin.changed pin:changed", "command changed": "h - pin.changed pin:changed", "rejected": "h - pin.rejected pin:unapproved",
			"rejected+changed": "h - pin.rejected pin:unapproved", "duplicate": "h - pin.duplicate_name pin:duplicate_name",
			"high finding": "h - - analyzer:text.imperative/r", "accepted finding": "v - - -"},
	}
	for mode, rows := range want {
		if len(rows) != len(states) {
			t.Fatalf("%s: table covers %d of %d states", mode, len(rows), len(states))
		}
		for name, it := range states {
			d := Decide(mode, it)
			got := map[bool]string{true: "v", false: "h"}[d.Visible] + " " + map[bool]string{true: "P", false: "-"}[d.Pin] + " " + orDash(d.Findings) + " " + orDash(d.Controls)
			if got != rows[name] {
				t.Errorf("%s/%s: got %q want %q", mode, name, got, rows[name])
			}
		}
	}
	if Decide("bogus", states["missing"]).Visible {
		t.Error("an unknown mode must fail closed")
	}
}

func orDash(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return slices.Concat(s)[0] + map[bool]string{true: "", false: "+"}[len(s) == 1]
}

// Verifies: FR-021 (AC-1a: duplicate names within and across pages)
func TestDuplicates(t *testing.T) {
	d := Duplicates([]string{"a", "b", "a", "c", "b"})
	if !d["a"] || !d["b"] || d["c"] || len(d) != 2 {
		t.Errorf("got %v", d)
	}
}
