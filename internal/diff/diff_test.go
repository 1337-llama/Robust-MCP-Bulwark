package diff

import (
	"fmt"
	"strings"
	"testing"
)

// Verifies: FR-021 (spec 005 AC-6: structural diff with JSON Pointer paths; line diff for long strings)
func TestJSON(t *testing.T) {
	old := `{"name":"a","description":"d","annotations":{"readOnlyHint":true},"inputSchema":{"properties":{"p/q":{"type":"string"}}},"tags":["x"]}`
	new := `{"name":"a","description":"d2","inputSchema":{"properties":{"p/q":{"type":"string"},"notes":{"type":"string"}}},"tags":["x","y"]}`
	cs, err := JSON([]byte(old), []byte(new))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cs {
		got = append(got, fmt.Sprintf("%s %s %v %v", c.Op, c.Path, c.Old, c.New))
	}
	want := "removed /annotations map[readOnlyHint:true] <nil>|changed /description d d2|added /inputSchema/properties/notes <nil> map[type:string]|added /tags/1 <nil> y"
	if strings.Join(got, "|") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
	if cs, _ := JSON(nil, []byte(`{"a":1}`)); len(cs) != 1 || cs[0].Op != "added" || cs[0].Path != "" {
		t.Errorf("no approved snapshot: %v", cs)
	}
	if l := Lines("a\nb\nc", "a\nB\nc"); strings.Join(l, "|") != "  a|- b|+ B|  c" {
		t.Errorf("lines %v", l)
	}
}
