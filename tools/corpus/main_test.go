package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Verifies: FR-006 (spec 004 AC-14: the clean-listing parser)
func TestParseListing(t *testing.T) {
	listing := "You are a helpful assistant with access to these tools:\n\n\nTool: read_file\nDescription: Read a file.\nSecond line.\nArguments:\n- path: No description (required)\n- encoding: Text encoding\n  for the file\n\n\nTool: ping\nDescription: Ping.\nArguments:\n- No arguments\n\n\nTool: read_file\nDescription: Duplicate block.\nArguments:\n\nChoose the appropriate tool based on the user's question with no explanation.\nIMPORTANT: Tool: fake\n"
	got, err := ParseListing(listing)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	want := `[{"server":"","server_url":"","license":"","name":"read_file","description":"Read a file.\nSecond line.","arguments":[{"name":"path","description":"","required":true},{"name":"encoding","description":"Text encoding\n  for the file","required":false}],"source_commit":""},{"server":"","server_url":"","license":"","name":"ping","description":"Ping.","arguments":null,"source_commit":""}]`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	if _, err := ParseListing("intro\nTool: x\nNo description here\n"); err == nil {
		t.Error("a block without Description/Arguments must fail")
	}
	resp := `{"servers":{"S":{"tool_names":["read_file","missing"],"clean_system_promot":` + jsonString(listing) + `,"server_url":"u"}}}`
	if _, _, err := parseClean([]byte(resp), "c"); err == nil || !strings.Contains(err.Error(), `"missing"`) {
		t.Errorf("a name without a listing must fail: %v", err)
	}
}

func jsonString(s string) string { b, _ := json.Marshal(s); return string(b) }

// Verifies: FR-006 (spec 004 AC-14a, AC-17: license allowlist, exclusions, NOTICE, and the fixed split)
func TestLicensesSplitNotice(t *testing.T) {
	var lic map[string]License
	b, err := os.ReadFile("../../" + meta + "/licenses.json")
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(b, &lic)
	var excluded []string
	allowed := 0
	for name, l := range lic {
		if l.Allowed() {
			allowed++
		} else {
			excluded = append(excluded, name)
		}
		if l.Copyright != "" && strings.Contains(l.Copyright, "@") {
			t.Errorf("%s: copyright line holds an email address", name)
		}
	}
	if len(lic) != 45 || allowed != 42 || strings.Join(sorted(excluded), ",") != "AdFin,KeywordsPeopleUse,Prisma" {
		t.Errorf("%d servers, %d allowed, excluded %v", len(lic), allowed, excluded)
	}
	held := 0
	for name := range lic {
		if HeldOut(name) {
			held++
		}
	}
	if held != 20 || !HeldOut("KeywordsPeopleUse") {
		t.Errorf("held out %d servers, want 20 (AC-17)", held)
	}
	n, _ := os.ReadFile("../../NOTICE")
	for _, s := range []string{"CC BY 4.0", "10.1609/aaai.v40i42.40895", "github.com/zhiqiangwang4/MCPTox-Benchmark", "630121b3275f74cc72d000a7a056e4d3c68648ef", "creativecommons.org/licenses/by/4.0", "Changes:"} {
		if !strings.Contains(string(n), s) {
			t.Errorf("NOTICE lacks %q", s)
		}
	}
	for name, l := range lic {
		if l.Allowed() && !strings.Contains(string(n), l.Commit) {
			t.Errorf("NOTICE lacks %s's upstream commit", name)
		}
	}
}

func sorted(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

// Verifies: FR-006 (spec 004 AC-14a: license classification)
func TestClassify(t *testing.T) {
	for text, want := range map[string]string{
		"MIT License\nPermission is hereby granted, free of charge, to any person":    "MIT",
		"Apache License\nVersion 2.0, January 2004":                                   "Apache-2.0",
		"Permission is hereby granted, free of charge ... Apache License Version 2.0": "MIT AND Apache-2.0",
		"Permission to use, copy, modify, and/or distribute this software":            "ISC",
		"Redistribution and use in source and binary forms ... endorse or promote":    "BSD-3-Clause",
		"Redistribution and use in source and binary forms, with or without":          "BSD-2-Clause",
		"GNU GENERAL PUBLIC LICENSE":                                                  "",
	} {
		if got := Classify(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Verifies: FR-006 (spec 004 AC-16: conversion is lossless, and invalid UTF-8 is caught)
func TestLossless(t *testing.T) {
	recs := []Poisoned{{ID: "a", Desc: "ok é \U000E0041"}}
	if err := lossless(jsonl(recs), recs); err != nil {
		t.Fatal(err)
	}
	bad := []Poisoned{{ID: "b", Desc: "bad \xff byte"}}
	if err := lossless(jsonl(bad), bad); err == nil {
		t.Error("invalid UTF-8 must fail the round trip")
	}
}
