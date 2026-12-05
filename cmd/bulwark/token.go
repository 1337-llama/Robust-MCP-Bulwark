package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
)

// loadToken returns a url server's bearer token, or "" when it has none
// (spec 012 AC-2). Errors name the server and never hold the token.
func loadToken(id string, s config.Server, getenv func(string) string) (string, error) {
	var tok string
	switch {
	case s.TokenEnv != "":
		if tok = getenv(s.TokenEnv); tok == "" {
			return "", fmt.Errorf("servers.%s.token_env: %s is unset or empty", id, s.TokenEnv)
		}
	case s.TokenFile != "":
		path := s.TokenFile
		if rest, ok := strings.CutPrefix(path, "~/"); ok {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("servers.%s.token_file: %v", id, err)
			}
			path = filepath.Join(home, rest)
		}
		f, err := os.Open(path) // one open, so the file checked is the file read
		if err != nil {
			return "", fmt.Errorf("servers.%s.token_file: %v", id, err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("servers.%s.token_file: %v", id, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o044 != 0 {
			return "", fmt.Errorf("servers.%s.token_file: %s is readable by group or others (chmod 600 it)", id, path)
		}
		b, err := io.ReadAll(io.LimitReader(f, 64<<10))
		if err != nil {
			return "", fmt.Errorf("servers.%s.token_file: %v", id, err)
		}
		if tok = strings.TrimSpace(string(b)); tok == "" {
			return "", fmt.Errorf("servers.%s.token_file: %s is empty", id, path)
		}
	default:
		return "", nil
	}
	if len(tok) < 16 { // it is masked as a byte pattern everywhere: a short one would match ordinary text
		return "", fmt.Errorf("servers.%s: the token is shorter than 16 characters", id)
	}
	for _, r := range tok { // it goes into an Authorization header as is
		if r <= ' ' || r > '~' {
			return "", fmt.Errorf("servers.%s: the token must be printable ASCII with no spaces", id)
		}
	}
	return tok, nil
}
