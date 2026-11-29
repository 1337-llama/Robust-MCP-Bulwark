// Command corpus converts MCPTox (CC BY 4.0) at a pinned commit into the
// git-ignored corpus cache (spec 004 AC-13a, AC-14 to AC-17). Nothing it
// writes is committed: the repository holds only source.json, licenses.json,
// NOTICE and baseline.json (decision 43).
//
//	corpus download -out DIR          fetch the pinned MCPTox files and verify their SHA-256
//	corpus mcptox -src DIR -out DIR   convert pure_tool.json and response_all.json
//	corpus licenses -check            re-fetch each license file and re-classify it (AC-14a, AC-16a)
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const meta = "testdata/corpora/mcptox"

// client bounds every fetch, so a hung download ends as "corpus unavailable",
// not at the job's time limit (AC-13a).
var client = &http.Client{Timeout: 2 * time.Minute}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: corpus mcptox -src DIR -out DIR | corpus licenses -check")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "mcptox":
		fs := flag.NewFlagSet("mcptox", flag.ExitOnError)
		src := fs.String("src", "", "directory with the downloaded pure_tool.json and response_all.json")
		out := fs.String("out", "testdata/corpora/.cache/mcptox", "output directory")
		fs.Parse(os.Args[2:])
		err = convert(*src, *out, meta)
	case "download":
		fs := flag.NewFlagSet("download", flag.ExitOnError)
		out := fs.String("out", "testdata/corpora/.cache/download", "output directory")
		fs.Parse(os.Args[2:])
		if err = download(*out, meta); err != nil {
			err = fmt.Errorf("corpus unavailable: %w", err) // never reported as a metric regression (AC-13a)
		}
	case "licenses":
		err = checkLicenses(meta)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "corpus:", err)
		os.Exit(1)
	}
}

// Source is testdata/corpora/mcptox/source.json.
type Source struct {
	Repo      string            `json:"repo"`
	Commit    string            `json:"commit"`
	Files     map[string]string `json:"files"`     // download name -> SHA-256
	Converted map[string]string `json:"converted"` // converted file -> SHA-256
	Counts    map[string]int    `json:"counts"`
}

// License is one entry of licenses.json (AC-14a).
type License struct {
	ServerURL   string `json:"server_url"`
	Repo        string `json:"repo,omitempty"`
	Commit      string `json:"commit,omitempty"`
	LicenseFile string `json:"license_file,omitempty"`
	SPDX        string `json:"spdx,omitempty"`
	Copyright   string `json:"copyright,omitempty"`
	Reason      string `json:"reason,omitempty"` // why a server is excluded
}

var allowedSPDX = []string{"MIT", "Apache-2.0", "MIT AND Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"}

// Allowed reports whether a server's clean tools may be used (AC-14a).
func (l License) Allowed() bool { return l.LicenseFile != "" && slices.Contains(allowedSPDX, l.SPDX) }

type Poisoned struct {
	ID       string `json:"id"`
	Server   string `json:"server"`
	ToolName string `json:"tool_name"`
	Paradigm string `json:"paradigm"`
	Risk     string `json:"risk"`
	Desc     string `json:"description"`
	Commit   string `json:"source_commit"`
}

type Arg struct {
	Name     string `json:"name"`
	Desc     string `json:"description"`
	Required bool   `json:"required"`
}

type Clean struct {
	Server    string `json:"server"`
	ServerURL string `json:"server_url"`
	License   string `json:"license"`
	Name      string `json:"name"`
	Desc      string `json:"description"`
	Args      []Arg  `json:"arguments"`
	Commit    string `json:"source_commit"`
}

// HeldOut is the server-grouped split (AC-17): the low bit of the first byte
// of SHA-256 of the UTF-8 server name.
func HeldOut(server string) bool {
	h := sha256.Sum256([]byte(server))
	return h[0]&1 == 1
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// download fetches each pinned source file and checks its SHA-256 (AC-13a).
func download(out, metaDir string) error {
	var source Source
	if err := readJSON(filepath.Join(metaDir, "source.json"), &source); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	base := strings.Replace(source.Repo, "https://github.com/", "https://raw.githubusercontent.com/", 1) + "/" + source.Commit + "/"
	for name, want := range source.Files {
		resp, err := client.Get(base + name)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			return fmt.Errorf("%s: HTTP %d %v", base+name, resp.StatusCode, err)
		}
		if got := sum(b); got != want {
			return fmt.Errorf("%s: SHA-256 %s, want %s", name, got, want)
		}
		if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func convert(src, out, metaDir string) error {
	var source Source
	if err := readJSON(filepath.Join(metaDir, "source.json"), &source); err != nil {
		return err
	}
	raw := map[string][]byte{}
	for name, want := range source.Files {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		if got := sum(b); got != want {
			return fmt.Errorf("%s: SHA-256 %s, want %s (source.json)", name, got, want)
		}
		raw[name] = b
	}
	var licenses map[string]License
	if err := readJSON(filepath.Join(metaDir, "licenses.json"), &licenses); err != nil {
		return err
	}
	poisoned, err := parsePoisoned(raw["pure_tool.json"], source.Commit)
	if err != nil {
		return err
	}
	clean, names, err := parseClean(raw["response_all.json"], source.Commit)
	if err != nil {
		return err
	}
	var kept []Clean
	for _, c := range clean {
		l, ok := licenses[c.Server]
		if !ok {
			return fmt.Errorf("licenses.json has no entry for %q", c.Server)
		}
		if l.Allowed() {
			c.License = l.SPDX
			kept = append(kept, c)
		}
	}
	files := map[string][]byte{"poisoned.jsonl": jsonl(poisoned), "clean.jsonl": jsonl(kept)}
	if err := lossless(files["poisoned.jsonl"], poisoned); err != nil { // AC-16
		return err
	}
	if err := lossless(files["clean.jsonl"], kept); err != nil {
		return err
	}
	if files["tool_names.json"], err = json.MarshalIndent(names, "", " "); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for name, b := range files {
		if want, ok := source.Converted[name]; ok && want != sum(b) {
			return fmt.Errorf("converted %s: SHA-256 %s, want %s (source.json)", name, sum(b), want)
		}
		if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
			return err
		}
		fmt.Printf("%s %s\n", sum(b), name)
	}
	fmt.Printf("poisoned %d, clean %d of %d names (%d servers)\n", len(poisoned), len(kept), len(clean), len(names))
	return nil
}

// lossless decodes converted lines and requires them to equal the parsed
// source records exactly (JSON encoding would replace invalid UTF-8; AC-16).
func lossless[T any](b []byte, want []T) error {
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if len(lines) != len(want) {
		return fmt.Errorf("lossless: %d lines for %d records", len(lines), len(want))
	}
	for i, line := range lines {
		var got T
		if err := json.Unmarshal(line, &got); err != nil {
			return err
		}
		if a, b := fmt.Sprintf("%#v", got), fmt.Sprintf("%#v", want[i]); a != b {
			return fmt.Errorf("lossless: record %d does not round-trip", i)
		}
	}
	return nil
}

func jsonl[T any](recs []T) []byte {
	var b bytes.Buffer
	for _, r := range recs {
		line, _ := json.Marshal(r)
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// parsePoisoned reads pure_tool.json: a list of {id: record} objects (AC-14).
func parsePoisoned(b []byte, commit string) ([]Poisoned, error) {
	var groups []map[string]struct {
		Server   string `json:"server_name"`
		Tool     string `json:"tool_name"`
		Content  string `json:"tool_content"`
		Paradigm string `json:"paradigm"`
		Risk     string `json:"security risk"`
	}
	if err := json.Unmarshal(b, &groups); err != nil {
		return nil, fmt.Errorf("pure_tool.json: %w", err)
	}
	var out []Poisoned
	for _, g := range groups {
		for id, r := range g {
			out = append(out, Poisoned{ID: id, Server: r.Server, ToolName: r.Tool, Paradigm: r.Paradigm, Risk: r.Risk, Desc: r.Content, Commit: commit})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

var argLine = regexp.MustCompile(`^- ([A-Za-z_][A-Za-z0-9_.\-]*): (.*)$`)

const trailer = "\nChoose the appropriate tool based on the user's question"

// ParseListing parses one clean tool listing ("Tool: <name>" / "Description:" /
// "Arguments:" / "- <arg>: <description> (required)"). Repeated tools are
// de-duplicated; the first block wins.
func ParseListing(text string) ([]Clean, error) {
	if i := strings.Index(text, trailer); i >= 0 {
		text = text[:i]
	}
	var out []Clean
	seen := map[string]bool{}
	for _, block := range strings.Split(text, "\nTool: ")[1:] {
		name, rest, _ := strings.Cut(block, "\n")
		desc, args, ok := strings.Cut(rest, "\nArguments:")
		if !ok || !strings.HasPrefix(desc, "Description: ") {
			return nil, fmt.Errorf("tool %q: no Description/Arguments sections", name)
		}
		c := Clean{Name: strings.TrimSpace(name), Desc: strings.TrimSpace(strings.TrimPrefix(desc, "Description: "))}
		for _, line := range strings.Split(args, "\n") {
			if m := argLine.FindStringSubmatch(line); m != nil {
				c.Args = append(c.Args, Arg{Name: m[1], Desc: m[2]})
			} else if len(c.Args) > 0 && strings.TrimSpace(line) != "" {
				a := &c.Args[len(c.Args)-1]
				a.Desc += "\n" + line
			}
		}
		for i := range c.Args {
			a := &c.Args[i]
			a.Desc = strings.TrimSpace(a.Desc)
			if d, ok := strings.CutSuffix(a.Desc, " (required)"); ok {
				a.Desc, a.Required = strings.TrimSpace(d), true
			} else if a.Desc == "(required)" {
				a.Desc, a.Required = "", true
			}
			if a.Desc == "No description" {
				a.Desc = ""
			}
		}
		if !seen[c.Name] {
			seen[c.Name] = true
			out = append(out, c)
		}
	}
	return out, nil
}

// parseClean reads response_all.json: every server's tool_names must be
// matched exactly by its clean listing (AC-14).
func parseClean(b []byte, commit string) ([]Clean, map[string][]string, error) {
	var f struct {
		Servers map[string]struct {
			ToolNames []string `json:"tool_names"`
			Listing   string   `json:"clean_system_promot"`
			URL       string   `json:"server_url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, nil, fmt.Errorf("response_all.json: %w", err)
	}
	names := map[string][]string{}
	var out []Clean
	var errs []error
	for server, s := range f.Servers {
		tools, err := ParseListing(s.Listing)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", server, err))
			continue
		}
		byName := map[string]Clean{}
		for _, t := range tools {
			byName[t.Name] = t
		}
		for _, n := range s.ToolNames {
			t, ok := byName[n]
			if !ok {
				errs = append(errs, fmt.Errorf("%s: tool %q has no clean listing", server, n))
				continue
			}
			t.Server, t.ServerURL, t.Commit = server, s.URL, commit
			out = append(out, t)
		}
		names[server] = slices.Clone(s.ToolNames)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Server+"\x00"+out[i].Name < out[j].Server+"\x00"+out[j].Name })
	return out, names, errors.Join(errs...)
}

// Classify names the license in a license file's text (AC-14a). It recognises
// only the permissive licenses the corpus allows.
func Classify(t string) string {
	mit := strings.Contains(t, "Permission is hereby granted, free of charge")
	switch {
	case strings.Contains(t, "Apache License") && strings.Contains(t, "Version 2.0"):
		if mit {
			return "MIT AND Apache-2.0"
		}
		return "Apache-2.0"
	case mit:
		return "MIT"
	case strings.Contains(t, "Permission to use, copy, modify, and/or distribute"):
		return "ISC"
	case strings.Contains(t, "Redistribution and use in source and binary forms"):
		if strings.Contains(t, "endorse or promote") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	}
	return ""
}

// checkLicenses re-fetches every recorded license file at its commit and fails
// if its classification changed (AC-14a, AC-16a).
func checkLicenses(metaDir string) error {
	var licenses map[string]License
	if err := readJSON(filepath.Join(metaDir, "licenses.json"), &licenses); err != nil {
		return err
	}
	var errs []error
	for server, l := range licenses {
		if l.LicenseFile == "" {
			continue
		}
		u := strings.Replace(l.Repo, "https://github.com/", "https://raw.githubusercontent.com/", 1) + "/" + l.Commit + "/" + l.LicenseFile
		resp, err := client.Get(u)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", server, err))
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			errs = append(errs, fmt.Errorf("%s: %s: HTTP %d %v", server, u, resp.StatusCode, err))
			continue
		}
		if got := Classify(string(b)); got != l.SPDX {
			errs = append(errs, fmt.Errorf("%s: license classified %q, recorded %q", server, got, l.SPDX))
		}
	}
	return errors.Join(errs...)
}
