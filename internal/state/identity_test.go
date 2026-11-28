package state

import (
	"strings"
	"testing"
)

// Verifies: FR-021 (spec 003 AC-5: unpinned-package detection table)
func TestUnpinnedPackages(t *testing.T) {
	d := "@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for argv, unpinned := range map[string]bool{
		"npx -y pkg": true, "npx pkg@latest": true, "npx pkg@next": true, "npx pkg@^1": true, "npx pkg@1.x": true,
		"npx pkg@1.2.3": false, "npx -y @scope/pkg@1.2.3-rc.1": false, "npx -y @scope/pkg": true,
		"uvx pkg": true, "uvx pkg==1.2.3": false,
		"docker run -i --rm img:tag": true, "docker run -i --rm --network none img" + d: false, "docker run -e A=b img:1": true,
		"node server.js": false,
	} {
		if got := len(UnpinnedPackages(fields(argv))) > 0; got != unpinned {
			t.Errorf("%q: unpinned=%v, want %v", argv, got, unpinned)
		}
	}
}

func fields(s string) []string { return strings.Fields(s) }
