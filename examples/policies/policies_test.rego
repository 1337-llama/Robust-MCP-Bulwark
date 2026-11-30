package bulwark.authz_test

import data.bulwark.authz

base := {
	"server": {"id": "fs", "command_digest": "sha256:example"},
	"tool": {"name": "read_file", "pin_status": "approved", "arg_roles": {"path": "fs_path"}, "annotations": {}},
	"arguments": {},
	"request": {"revision": "2026-07-28", "is_retry": false, "input_responses": null},
	"derived": {"fs_path": [], "egress_url": [], "recipient": [], "args_bytes": 0},
	"findings": [],
	"mode": "enforce",
}

fs(paths) := object.union(base, {"derived": object.union(base.derived, {"fs_path": paths})})

# object.union merges nested objects, so replaced objects are removed first.
web(urls) := object.union(object.remove(base, ["server", "tool"]), {
	"server": {"id": "web", "command_digest": "sha256:example"},
	"tool": {"name": "http_post", "pin_status": "approved", "arg_roles": {"url": "egress_url"}, "annotations": {}},
	"derived": object.union(base.derived, {"egress_url": urls}),
})

# The baseline allow is on in every test: a restriction must still block.
test_baseline_allows_inside_workspace if {
	"baseline-approved-tool" in authz.allow with input as fs([{"path": "/workspace/notes.txt"}])
	count(authz.deny) == 0 with input as fs([{"path": "/workspace/notes.txt"}])
}

test_fs_outside_workspace_denied if {
	authz.deny == {"fs-workspace-only"} with input as fs([{"path": "/etc/passwd"}])
}

test_fs_null_denied if {
	authz.deny == {"fs-workspace-only"} with input as fs([null])
}

test_http_other_host_denied if {
	authz.deny == {"http-allowlist"} with input as web([{"scheme": "https", "host": "evil.example", "port": null}])
}

test_http_allowed_host if {
	count(authz.deny) == 0 with input as web([{"scheme": "https", "host": "api.example.com", "port": null}])
}

test_http_null_denied if {
	authz.deny == {"http-allowlist"} with input as web([null])
}

test_roles_reviewed_denies_unreviewed_tool if {
	inp := object.union(object.remove(base, ["tool"]), {"tool": {"name": "new_tool", "pin_status": "approved", "arg_roles": {}, "annotations": {}}})
	authz.deny == {"roles-reviewed"} with input as inp
}

test_roles_reviewed_allows_listed_tool if {
	inp := object.union(object.remove(base, ["tool"]), {"tool": {"name": "list_allowed_directories", "pin_status": "approved", "arg_roles": {}, "annotations": {}}})
	count(authz.deny) == 0 with input as inp
}

mail(taint, labels) := object.union(object.remove(base, ["server", "tool"]), {
	"server": {"id": "mail", "command_digest": "sha256:example"},
	"tool": {"name": "send", "pin_status": "approved", "arg_roles": {}, "annotations": {}, "labels": labels},
	"session": {"taint": taint},
})

test_sink_denied_after_untrusted if {
	authz.deny == {"no-sink-after-untrusted"} with input as mail(["untrusted"], ["egress_sink"])
}

test_sink_allowed_before_untrusted if {
	count(authz.deny) == 0 with input as mail(["private"], ["egress_sink"])
}

test_non_sink_allowed_after_untrusted if {
	count(authz.deny) == 0 with input as mail(["private", "untrusted"], ["private_source"])
}
