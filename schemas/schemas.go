// Package schemas embeds the published JSON Schemas so code uses the same bytes.
package schemas

import _ "embed"

// PolicyInput is policy-input.v1.json (spec 006 AC-3, AC-9).
//
//go:embed policy-input.v1.json
var PolicyInput []byte
