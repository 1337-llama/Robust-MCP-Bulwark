package registry

import (
	"slices"
	"strings"
	"testing"
)

// Verifies: FR-021, FR-033 (AC-9 to AC-14: the decision table is total and matches plan.md)
func TestDecideTotal(t *testing.T) {
	f := Finding{"text.imperative", "r", "/description"}
	pins := map[string]Item{ // pin state -> item; expected cells per plan.md's table
		"missing":          {Fingerprint: "a"},
		"pending":          {Pin: &Pin{Fingerprint: "a", Status: "pending"}, Fingerprint: "a"},
		"approved":         {Pin: &Pin{Fingerprint: "a", Status: "approved"}, Fingerprint: "a"},
		"changed":          {Pin: &Pin{Fingerprint: "a", Status: "approved"}, Fingerprint: "b"},
		"command changed":  {Pin: &Pin{Fingerprint: "a", Status: "approved"}, Fingerprint: "a", CommandChanged: true},
		"rejected":         {Pin: &Pin{Fingerprint: "a", Status: "rejected"}, Fingerprint: "a"},
		"rejected+changed": {Pin: &Pin{Fingerprint: "a", Status: "rejected"}, Fingerprint: "b"},
		"duplicate":        {Pin: &Pin{Fingerprint: "a", Status: "approved"}, Fingerprint: "a", Duplicate: true},
	}
	base := map[string]map[string]string{ // mode -> pin state -> "visible pin finding control"
		"learn": {"missing": "v P - -", "pending": "v P - -", "approved": "v - - -", "changed": "v P - -", "command changed": "v P - -",
			"rejected": "v - pin.rejected -", "rejected+changed": "v - pin.rejected -", "duplicate": "v - pin.duplicate_name -"},
		"warn": {"missing": "v - pin.unapproved pin:unapproved", "pending": "v - pin.unapproved pin:unapproved", "approved": "v - - -",
			"changed": "v - pin.changed pin:changed", "command changed": "v - pin.changed pin:changed", "rejected": "v - pin.rejected pin:unapproved",
			"rejected+changed": "v - pin.rejected pin:unapproved", "duplicate": "v - pin.duplicate_name pin:duplicate_name"},
		"enforce": {"missing": "h - pin.unapproved pin:unapproved", "pending": "h - pin.unapproved pin:unapproved", "approved": "v - - -",
			"changed": "h - pin.changed pin:changed", "command changed": "h - pin.changed pin:changed", "rejected": "h - pin.rejected pin:unapproved",
			"rejected+changed": "h - pin.rejected pin:unapproved", "duplicate": "h - pin.duplicate_name pin:duplicate_name"},
	}
	cells := 0
	for mode, rows := range base {
		if len(rows) != len(pins) {
			t.Fatalf("%s: table covers %d of %d pin states", mode, len(rows), len(pins))
		}
		for state, it := range pins {
			for _, high := range []string{"none", "accepted", "unaccepted"} {
				it := it
				if it.Pin != nil {
					p := *it.Pin
					it.Pin = &p
				}
				if high != "none" {
					it.High = []Finding{f}
					if high == "accepted" && it.Pin != nil {
						it.Pin.FindingsAtApproval = []Finding{f}
					}
				}
				want := strings.Fields(rows[state])
				if high == "unaccepted" || (high == "accepted" && it.Pin == nil) { // nothing accepted on a missing pin
					switch mode {
					case "warn":
						want[3] = strings.TrimPrefix(want[3]+",analyzer:text.imperative/r", "-,")
					case "enforce":
						want[0], want[3] = "h", strings.TrimPrefix(want[3]+",analyzer:text.imperative/r", "-,")
					}
				}
				d := Decide(mode, it)
				got := []string{map[bool]string{true: "v", false: "h"}[d.Visible], map[bool]string{true: "P", false: "-"}[d.Pin], list(d.Findings), list(d.Controls)}
				if !slices.Equal(got, want) {
					t.Errorf("%s/%s/high=%s: got %v want %v", mode, state, high, got, want)
				}
				cells++
			}
		}
	}
	if cells != 3*8*3 {
		t.Fatalf("%d cells", cells)
	}
	if Decide("bogus", pins["missing"]).Visible {
		t.Error("an unknown mode must fail closed")
	}
}

func list(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, ",")
}

// Verifies: FR-021 (AC-1a: duplicate names within and across pages)
func TestDuplicates(t *testing.T) {
	d := Duplicates([]string{"a", "b", "a", "c", "b"})
	if !d["a"] || !d["b"] || d["c"] || len(d) != 2 {
		t.Errorf("got %v", d)
	}
}
