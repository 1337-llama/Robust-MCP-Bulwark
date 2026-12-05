package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
)

// Verifies: FR-040 (spec 012 AC-2: a token source that is unset, empty, missing or too open is an error naming the server)
func TestLoadToken(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		return p
	}
	env := map[string]string{"SET": "tok-env-example-1", "EMPTY": ""}
	getenv := func(k string) string { return env[k] }
	good := file("good", "tok-file-example\n", 0o600)
	for name, c := range map[string]struct {
		s    config.Server
		want string
	}{
		"none":     {config.Server{URL: "https://mcp.example.com/mcp"}, ""},
		"env":      {config.Server{TokenEnv: "SET"}, "tok-env-example-1"},
		"file":     {config.Server{TokenFile: good}, "tok-file-example"},
		"no token": {config.Server{Command: []string{"x"}}, ""},
	} {
		got, err := loadToken("docs", c.s, getenv)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	bad := map[string]config.Server{
		"unset env":   {TokenEnv: "UNSET"},
		"empty env":   {TokenEnv: "EMPTY"},
		"missing":     {TokenFile: filepath.Join(dir, "nope")},
		"empty file":  {TokenFile: file("empty", "\n", 0o600)},
		"space":       {TokenFile: file("space", "two words\n", 0o600)},
		"line breaks": {TokenFile: file("lines", "a\nb\n", 0o600)},
		"short":       {TokenFile: file("short", "tok-15-chars-xx\n", 0o600)},
	}
	if runtime.GOOS != "windows" { // Unix permissions
		bad["group-readable"] = config.Server{TokenFile: file("group", "tok-file-example", 0o640)}
		bad["world-readable"] = config.Server{TokenFile: file("world", "tok-file-example", 0o604)}
	}
	for name, s := range bad {
		if _, err := loadToken("docs", s, getenv); err == nil || !strings.Contains(err.Error(), "servers.docs") {
			t.Errorf("%s: %v", name, err)
		}
	}
	home, _ := os.UserHomeDir()
	if _, err := loadToken("docs", config.Server{TokenFile: "~/" + strings.Repeat("x", 12) + "-no-such-token"}, getenv); err == nil || !strings.Contains(err.Error(), home) {
		t.Errorf("~/ is not the home directory: %v", err)
	}
}
