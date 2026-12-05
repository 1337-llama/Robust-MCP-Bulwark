package audit

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/1337-llama/robust-mcp-bulwark/internal/canon"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Anchor is one line of `audit checkpoint` output (spec 013 AC-1): an audit
// file's record count and the hash of its last record, kept by the operator
// somewhere the agent can't write.
type Anchor struct {
	At      string `json:"at"`      // RFC 3339 UTC
	Head    string `json:"head"`    // the hash of record Records
	Records int    `json:"records"` // complete records anchored
	Stream  string `json:"stream"`  // "<server_id>/<file name>"
}

// Line is the anchor as one line of RFC 8785 JSON, without the newline.
func (a Anchor) Line() []byte {
	b, _ := json.Marshal(a)
	v, err := jsonrpc.ParseValue(b, 4)
	if err != nil {
		panic(err) // a marshalled struct always parses
	}
	return canon.Bytes(v)
}

// Head returns the number of complete records in an audit file and the hash
// of the last one, as Verify counts them: a final line without a newline is
// not a record yet (spec 013 AC-2). err is an *ErrBroken for a broken chain.
func Head(r io.Reader) (int, string, error) {
	n, head, err := walk(r, 0)
	if err != nil {
		return n, "", err
	}
	if n == 0 {
		return 0, "", ErrEmpty
	}
	return n, head, nil
}

// ErrEmpty: the file holds no complete record.
var ErrEmpty = errors.New("empty audit file")
