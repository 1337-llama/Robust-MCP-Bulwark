package registry

// ItemState is the review state of one tool or the metadata (spec 005 AC-4).
// The first matching row of plan.md's table wins, so the precedence is
// duplicate > rejected > not-seen > changed > pending > approved.
// commandMismatch is true when the store has a command_digest and the
// observed command's digest differs (the gateway's spec 003 AC-4 rule).
func ItemState(pin *Pin, obs *ObservedItem, duplicate, commandMismatch bool) (state, reason string) {
	switch {
	case duplicate:
		return "duplicate", ""
	case pin != nil && pin.Status == "rejected":
		return "rejected", ""
	case obs == nil:
		return "not-seen", ""
	case pin != nil && pin.Status == "approved" && commandMismatch:
		return "changed", "command"
	case pin != nil && pin.Status == "approved" && pin.Fingerprint != obs.Fingerprint:
		return "changed", "fingerprint"
	case pin == nil || pin.Status != "approved":
		return "pending", ""
	}
	return "approved", ""
}

// CommandState is the command row: approved when the digests match, changed
// when they differ, pending before any command approval.
func CommandState(f *File, o *Observed) string {
	switch {
	case o.Command == nil:
		return "not-seen"
	case f.CommandDigest == "":
		return "pending"
	case f.CommandDigest == o.Command.Digest:
		return "approved"
	}
	return "changed"
}

// CommandMismatch is the gateway's command rule applied to the files.
func CommandMismatch(f *File, o *Observed) bool {
	return f.CommandDigest != "" && o.Command != nil && o.Command.Digest != f.CommandDigest
}
