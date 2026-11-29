package bulwark.authz

# The three example restrictions from DESIGN.md §5.6 (spec 006 AC-19).
# Restrictions are deny rules keyed on the server and the declared argument
# role. Each check is a named helper used as `not helper(x)`: for a null element
# (an unparseable or missing value) the helper is undefined, so the call is
# denied. The inline form `not u.host in {...}` does NOT fail closed.

# Arguments declared as fs_path on the "fs" server must stay inside the workspace.
deny contains "fs-workspace-only" if {
	input.server.id == "fs"
	some p in input.derived.fs_path
	not path_ok(p)
}

path_ok(p) if startswith(p.path, "/workspace/")

# Arguments declared as egress_url on the "web" server must target an approved host.
deny contains "http-allowlist" if {
	input.server.id == "web"
	some u in input.derived.egress_url
	not host_ok(u)
}

host_ok(u) if u.host in {"api.example.com"}

# On these servers, a tool runs only after its arguments were reviewed: it
# declares roles, or it is listed as having no sensitive arguments.
deny contains "roles-reviewed" if {
	input.server.id in {"fs", "web"}
	count(input.tool.arg_roles) == 0
	not input.tool.name in {"list_allowed_directories", "fetch_note"}
}
