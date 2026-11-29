// Package diff compares two JSON documents structurally (spec 005 AC-6).
package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Change is one difference, located by a JSON Pointer.
type Change struct {
	Path string
	Op   string // added | removed | changed
	Old  any    // nil for added
	New  any    // nil for removed
}

// JSON diffs two encoded documents; an empty or null side counts as absent.
func JSON(oldDoc, newDoc []byte) ([]Change, error) {
	var a, b any
	if err := decode(oldDoc, &a); err != nil {
		return nil, err
	}
	if err := decode(newDoc, &b); err != nil {
		return nil, err
	}
	var out []Change
	walk("", a, b, &out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func decode(b []byte, v *any) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

func escape(k string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(k) }

func walk(path string, a, b any, out *[]Change) {
	switch {
	case a == nil && b == nil:
		return
	case a == nil:
		*out = append(*out, Change{Path: path, Op: "added", New: b})
		return
	case b == nil:
		*out = append(*out, Change{Path: path, Op: "removed", Old: a})
		return
	}
	switch x := a.(type) {
	case map[string]any:
		if y, ok := b.(map[string]any); ok {
			keys := map[string]bool{}
			for k := range x {
				keys[k] = true
			}
			for k := range y {
				keys[k] = true
			}
			for k := range keys {
				walk(path+"/"+escape(k), x[k], y[k], out)
			}
			return
		}
	case []any:
		if y, ok := b.([]any); ok {
			for i := 0; i < max(len(x), len(y)); i++ {
				var ai, bi any
				if i < len(x) {
					ai = x[i]
				}
				if i < len(y) {
					bi = y[i]
				}
				walk(fmt.Sprintf("%s/%d", path, i), ai, bi, out)
			}
			return
		}
	}
	if !equal(a, b) {
		*out = append(*out, Change{Path: path, Op: "changed", Old: a, New: b})
	}
}

func equal(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// Lines is a line diff for long strings: common leading and trailing lines
// are kept as context, the rest shown removed and added.
func Lines(oldS, newS string) []string {
	a, b := strings.Split(oldS, "\n"), strings.Split(newS, "\n")
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	var out []string
	for _, l := range a[:pre] {
		out = append(out, "  "+l)
	}
	for _, l := range a[pre : len(a)-suf] {
		out = append(out, "- "+l)
	}
	for _, l := range b[pre : len(b)-suf] {
		out = append(out, "+ "+l)
	}
	for _, l := range a[len(a)-suf:] {
		out = append(out, "  "+l)
	}
	return out
}
