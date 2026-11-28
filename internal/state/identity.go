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
		if pkg := positional(argv[1:], valued); pkg != "" && !pinned(tool, pkg) {
			out = append(out, tool+" package "+pkg+" is not pinned to an exact version")
		}
	case "docker", "podman":
		args := argv[1:]
		for len(args) > 1 && (args[0] == "--context" || args[0] == "-c" || args[0] == "-H" || args[0] == "--host") {
			args = args[2:] // global flags before the subcommand
		}
		if len(args) > 1 && args[0] == "container" {
			args = args[1:]
		}
		if len(args) > 0 && args[0] == "run" {
			if img := positional(args[1:], valued); img != "" && !digest.MatchString(img) {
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

// valued lists the common flags of npx, uvx and docker/podman run that take a
// separate value. shortcut: an approximation, not a full flag parser; it only
// decides which word gets an identity warning, and never blocks.
var valued = map[string]bool{
	"-p": true, "--package": true, "-c": true, "--call": true, // npx
	"--python": true, "--from": true, "--with": true, "--index-url": true, // uvx
	"-e": true, "--env": true, "-v": true, "--volume": true, "--name": true, "--network": true, "-w": true, "--workdir": true,
	"-u": true, "--user": true, "--mount": true, "--entrypoint": true, "--pull": true, "-m": true, "--memory": true,
	"--cpus": true, "--platform": true, "-l": true, "--label": true, "--env-file": true, "--add-host": true,
}

// positional returns the first argument that is neither a flag nor a flag's value.
func positional(args []string, valued map[string]bool) string {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case valued[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}
