package httpup

import (
	"bufio"
	"bytes"
	"errors"
)

// errLimit is a line or an event over max_message_bytes, and errTotal a
// whole response over it (spec 012 AC-9).
var errLimit, errTotal = errors.New("limit"), errors.New("response size")

// sseReader reads a text/event-stream (spec 012 AC-8): CR, LF and CRLF line
// endings, comments, multi-line data joined with LF; event, id, retry and
// unknown fields are ignored. An event not ended by a blank line before EOF
// is discarded, as the SSE specification says.
type sseReader struct {
	r        *bufio.Reader
	max      int
	maxTotal int // the whole-response limit; 0 for none (the listen stream)
	total    int
	begun    bool
	afterCR  bool // the last line ended in CR: a following LF belongs to it
}

// line returns the next line without its ending.
func (s *sseReader) line() ([]byte, error) {
	var b []byte
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return nil, err // a line without its ending is part of no event
		}
		if s.total++; s.maxTotal > 0 && s.total > s.maxTotal {
			return nil, errTotal
		}
		afterCR := s.afterCR
		s.afterCR = c == '\r'
		if c == '\n' && afterCR { // the LF of a CRLF, read now rather than waited for after the CR
			continue
		}
		switch c {
		case '\r', '\n':
			if !s.begun {
				s.begun, b = true, bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
			}
			return b, nil
		}
		if b = append(b, c); len(b) > s.max {
			return nil, errLimit
		}
	}
}

// next returns the data of the next event. onActivity runs for each event
// and each comment, which reset the idle timeout (AC-11).
func (s *sseReader) next(onActivity func()) ([]byte, error) {
	var data []byte
	has := false
	for {
		l, err := s.line()
		if err != nil {
			return nil, err
		}
		switch {
		case len(l) == 0:
			if has {
				onActivity()
				return bytes.TrimSuffix(data, []byte("\n")), nil
			}
		case l[0] == ':':
			onActivity()
		default:
			field, value, _ := bytes.Cut(l, []byte(":"))
			if string(field) == "data" {
				value = bytes.TrimPrefix(value, []byte(" "))
				if data = append(append(data, value...), '\n'); len(data) > s.max+1 {
					return nil, errLimit
				}
				has = true
			}
		}
	}
}
