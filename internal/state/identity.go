package state

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	exactSemver = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)
	uvxPinned   = regexp.MustCompile(`==\d+(\.\d+)*([a-z0-9.+-]*)$`)
	digest      = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// UnpinnedPackages returns identity.unpinned_package warnings for a wrapped
// command (spec 003 AC-5): an npx package without an exact version, a uvx
// package without ==x.y.z, or a docker run image without an @sha256 digest.
func UnpinnedPackages(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	var out []string
	switch tool := filepath.Base(argv[0]); tool {
	case "npx", "uvx":
		if pkg := firstPositional(argv[1:]); pkg != "" && !pinned(tool, pkg) {
			out = append(out, tool+" package "+pkg+" is not pinned to an exact version")
		}
	case "docker", "podman":
		if len(argv) > 1 && argv[1] == "run" {
			if img := imageArg(argv[2:]); img != "" && !digest.MatchString(img) {
				out = append(out, "image "+img+" has no @sha256 digest")
			}
		}
	}
	return out
}

func pinned(tool, pkg string) bool {
	if tool == "uvx" {
		return uvxPinned.MatchString(pkg)
	}
	at := strings.LastIndex(pkg, "@") // scoped packages start with @
	return at > 0 && exactSemver.MatchString(pkg[at+1:])
}

// firstPositional skips flags such as -y or --yes.
func firstPositional(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// imageArg finds the image in `docker run [flags] IMAGE [cmd]`. Flags that take
// a value are approximated: shortcut: assumes --flag=value or boolean flags
// plus common value flags; upgrade to a full parser if images are missed.
func imageArg(args []string) string {
	valued := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--name": true, "--network": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--mount": true, "-p": true, "--entrypoint": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case valued[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}
