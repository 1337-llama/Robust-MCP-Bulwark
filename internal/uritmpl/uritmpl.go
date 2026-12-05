// Package uritmpl matches URIs against RFC 6570 URI templates: Level 1 only
// (spec 009 AC-11), with a conservative prefix rule for refusing (spec 014 AC-6).
package uritmpl

import (
	"regexp"
	"strings"
)

var varName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// Level1 compiles an RFC 6570 Level 1 template: each {var} matches one or
// more characters other than "/", "?" and "#". A template with an operator,
// a variable list or a modifier (Level 2 to 4) or a malformed one gives nil
// and never matches, so routing fails closed (spec 009 AC-11).
func Level1(tmpl string) *regexp.Regexp {
	var re strings.Builder
	re.WriteString("^")
	for rest := tmpl; rest != ""; {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			if strings.ContainsRune(rest, '}') {
				return nil
			}
			re.WriteString(regexp.QuoteMeta(rest))
			break
		}
		if strings.ContainsRune(rest[:open], '}') {
			return nil
		}
		re.WriteString(regexp.QuoteMeta(rest[:open]))
		end := strings.IndexByte(rest[open:], '}')
		if end < 0 || !varName.MatchString(rest[open+1:open+end]) {
			return nil
		}
		re.WriteString(`[^/?#]+`)
		rest = rest[open+end+1:]
	}
	re.WriteString("$")
	return regexp.MustCompile(re.String())
}

// Claims reports whether a template must be taken to cover uri when the
// question is whether to refuse it (spec 014 AC-6): a Level 1 match, or, for
// a template beyond Level 1 (or malformed), any URI that starts with its text
// before the first "{". That errs toward refusing.
func Claims(tmpl, uri string) bool {
	if re := Level1(tmpl); re != nil {
		return re.MatchString(uri)
	}
	prefix, _, _ := strings.Cut(tmpl, "{")
	return strings.HasPrefix(uri, prefix)
}
