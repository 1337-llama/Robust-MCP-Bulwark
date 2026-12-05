package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/canon"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/state"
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

var (
	anchorHead    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	anchorRecords = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	// Only names Bulwark writes: no separators, "..", alternate streams or
	// device names can get through (spec 013 AC-4).
	anchorFile = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}Z-[0-9]+|cli)\.jsonl$`)
)

// ParseAnchors strictly reads an anchor file: JSON lines with exactly the four
// fields of Anchor, blank lines allowed (spec 013 AC-4). An error names the
// line.
func ParseAnchors(r io.Reader) ([]Anchor, error) {
	var as []Anchor
	sc := bufio.NewScanner(r) // a line over 64 KiB is an error: an anchor is ~200 bytes
	i := 0
	for sc.Scan() {
		i++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		a, err := parseAnchor(sc.Bytes())
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", i, err)
		}
		as = append(as, a)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %v", i+1, err)
	}
	return as, nil
}

func parseAnchor(line []byte) (Anchor, error) {
	v, err := jsonrpc.ParseValue(line, 2) // rejects duplicate names
	if err != nil {
		return Anchor{}, fmt.Errorf("not JSON: %v", err)
	}
	if v.Kind != jsonrpc.Object || len(v.Members) != 4 {
		return Anchor{}, errors.New(`want an object with exactly "at", "head", "records" and "stream"`)
	}
	str := func(name string) (string, bool) {
		m := v.Get(name)
		if m == nil || m.Kind != jsonrpc.String {
			return "", false
		}
		return m.Str, true
	}
	var a Anchor
	var ok bool
	if a.At, ok = str("at"); !ok {
		return a, errors.New(`"at" must be a string`)
	}
	if _, err := time.Parse(time.RFC3339, a.At); err != nil {
		return a, errors.New(`"at" must be an RFC 3339 time`)
	}
	if a.Head, ok = str("head"); !ok || !anchorHead.MatchString(a.Head) {
		return a, errors.New(`"head" must be "sha256:" and 64 lowercase hex digits`)
	}
	rec := v.Get("records")
	if rec == nil || rec.Kind != jsonrpc.Number || !anchorRecords.MatchString(rec.Num) {
		return a, errors.New(`"records" must be a whole number from 1`)
	}
	a.Records, _ = strconv.Atoi(rec.Num) // at most 18 digits: fits
	a.Stream, ok = str("stream")
	id, file, _ := strings.Cut(a.Stream, "/")
	if !ok || !state.ValidServerID(id) || !anchorFile.MatchString(file) {
		return a, errors.New(`"stream" must be <server_id>/<audit file name>`)
	}
	return a, nil
}

// Check reads an audit file up to anchor a (spec 013 AC-5). n is the number of
// complete, chain-valid records found, at most a.Records; ok means record
// a.Records exists and its hash is a.Head. A chain broken before the anchor
// gives n < a.Records. err is a read error only.
func Check(r io.Reader, a Anchor) (n int, ok bool, err error) {
	n, head, err := walk(r, a.Records)
	var broken *ErrBroken
	if errors.As(err, &broken) {
		err = nil
	}
	return n, err == nil && n == a.Records && head == a.Head, err
}
