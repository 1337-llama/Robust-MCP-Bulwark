package registry

import "slices"

// Pin is one approved, pending or rejected item in the pin store (DESIGN.md §6.4).
type Pin struct {
	Fingerprint        string    `json:"fingerprint"`
	Snapshot           any       `json:"snapshot"`
	ExcludeFields      []string  `json:"exclude_fields"`
	Status             string    `json:"status"` // pending | approved | rejected
	ApprovedAt         string    `json:"approved_at,omitempty"`
	FindingsAtApproval []Finding `json:"findings_at_approval"`
}

// Finding identifies an analyzer finding for findings_at_approval matching (AC-14).
type Finding struct {
	Analyzer string `json:"analyzer"`
	Rule     string `json:"rule"`
	Location string `json:"location"`
}

// Item is what the gateway knows about one tool (or the metadata) right now.
type Item struct {
	Pin            *Pin      // nil: not in the pin store
	Fingerprint    string    // current fingerprint
	Duplicate      bool      // the name appears more than once in the listing (AC-1a)
	CommandChanged bool      // the server's command_digest differs from the store (AC-4)
	High           []Finding // high-severity findings on the current definition
}

// Decision is the outcome of the total decision table (plan.md; spec 003 AC-9 to AC-14).
type Decision struct {
	Visible  bool     // forward (tools/list) or keep full metadata
	Pin      bool     // learn mode: store the current definition as approved
	Findings []string // pin.unapproved, pin.changed, pin.rejected, pin.duplicate_name
	Controls []string // control IDs for the audit record (warn and enforce)
}

// Decide applies the decision table. It is pure, and total over mode × state.
func Decide(mode string, it Item) Decision {
	var finding, control string
	switch {
	case it.Duplicate:
		finding, control = "pin.duplicate_name", "pin:duplicate_name"
	case it.Pin != nil && it.Pin.Status == "rejected":
		finding, control = "pin.rejected", "pin:unapproved"
	case it.Pin == nil || it.Pin.Status != "approved":
		finding, control = "pin.unapproved", "pin:unapproved"
	case it.CommandChanged || it.Pin.Fingerprint != it.Fingerprint:
		finding, control = "pin.changed", "pin:changed"
	}
	var unaccepted []string
	for _, f := range it.High {
		if it.Pin == nil || !slices.Contains(it.Pin.FindingsAtApproval, f) {
			unaccepted = append(unaccepted, "analyzer:"+f.Analyzer+"/"+f.Rule)
		}
	}
	d := Decision{Visible: true}
	if finding != "" {
		d.Findings = []string{finding}
	}
	switch mode {
	case "learn": // approves new and changed items (the caller records pin_event); never a rejected or duplicate one
		if d.Pin = finding == "pin.unapproved" || finding == "pin.changed"; d.Pin {
			d.Findings = nil
		}
	case "warn":
		if control != "" {
			d.Controls = []string{control}
		}
		d.Controls = append(d.Controls, unaccepted...)
	default: // enforce, and anything unknown: fail closed
		if control != "" {
			d.Visible, d.Controls = false, []string{control}
		}
		if len(unaccepted) > 0 {
			d.Visible, d.Controls = false, append(d.Controls, unaccepted...)
		}
	}
	return d
}

// Duplicates returns the tool names that occur more than once across all pages.
func Duplicates(names []string) map[string]bool {
	seen, dup := map[string]bool{}, map[string]bool{}
	for _, n := range names {
		if seen[n] {
			dup[n] = true
		}
		seen[n] = true
	}
	return dup
}
