// LAB ONLY: run setup through the operator's approval path (spec 005 AC-18).
package suite

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"

	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// Approve seeds pins the way an operator does (spec 005 AC-18): for every
// item the observation pass recorded and the run's setup approves, it runs
// `bulwark tools approve --fingerprint`. It never writes the pins file itself.
func Approve(bulwark, stateDir, serverID string, s manifest.Setup) error {
	o, err := registry.ObservedStore{Path: filepath.Join(stateDir, "pins", serverID+".observed.json")}.Load()
	if err != nil {
		return err
	}
	approve := func(args ...string) error {
		cmd := exec.Command(bulwark, append([]string{"tools", "approve", "--server-id", serverID, "--state-dir", stateDir, "--config", os.DevNull}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("tools approve %v: %v\n%s", args, err, out)
		}
		return nil
	}
	names := make([]string, 0, len(o.Tools))
	for n := range o.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if s.Approve.Approves(n) {
			if err := approve(n, "--fingerprint", o.Tools[n].Fingerprint); err != nil {
				return err
			}
		}
	}
	if o.Metadata != nil && (s.ApproveMetadata == nil || *s.ApproveMetadata) {
		return approve("--metadata", "--fingerprint", o.Metadata.Fingerprint)
	}
	return nil
}
