package aggregate

import (
	"regexp"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

var varName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// matchLevel1 reports whether uri matches an RFC 6570 Level 1 template: each
// {var} matches one or more characters other than "/", "?" and "#". A
// template with an operator, a variable list or a modifier (Level 2 to 4) or
// a malformed one never matches, so it fails closed (AC-11).
func matchLevel1(tmpl, uri string) bool {
	var re strings.Builder
	re.WriteString("^")
	for rest := tmpl; rest != ""; {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			if strings.ContainsRune(rest, '}') {
				return false
			}
			re.WriteString(regexp.QuoteMeta(rest))
			break
		}
		if strings.ContainsRune(rest[:open], '}') {
			return false
		}
		re.WriteString(regexp.QuoteMeta(rest[:open]))
		end := strings.IndexByte(rest[open:], '}')
		if end < 0 || !varName.MatchString(rest[open+1:open+end]) {
			return false
		}
		re.WriteString(`[^/?#]+`)
		rest = rest[open+end+1:]
	}
	re.WriteString("$")
	ok, _ := regexp.MatchString(re.String(), uri)
	return ok
}

type tmplOwner struct{ server, tmpl string }

// ensureIndex builds the resource and template snapshots if no listing has
// built them yet, so a read before any listing is routed the same way.
func (r *router) ensureIndex() {
	r.snapMu.Lock()
	missingRes, missingTmpl := r.resIndex == nil, r.tmplIndex == nil
	r.snapMu.Unlock()
	if missingRes {
		r.snapshot("resources/list", "resources")
	}
	if missingTmpl {
		r.snapshot("resources/templates/list", "resourceTemplates")
	}
}

// resolveURI applies AC-11's rule: the one live server that listed the exact
// URI; else (for a completion ref) the one that declared that exact template
// string; else the one live server with exactly one matching template.
func (r *router) resolveURI(uri string, templateString bool) (*conn, string) {
	r.ensureIndex()
	r.snapMu.Lock()
	owners := r.resIndex[uri]
	tmpls := r.tmplIndex
	r.snapMu.Unlock()
	pick := func(ids []string) (*conn, string) {
		var live []*conn
		for _, id := range ids {
			if c := r.byID(id); c != nil && c.isAlive() {
				live = append(live, c)
			}
		}
		switch len(live) {
		case 0:
			return nil, ""
		case 1:
			return live[0], ""
		}
		return nil, "aggregate:uri_conflict"
	}
	if c, why := pick(owners); c != nil || why != "" {
		return c, why
	}
	if templateString {
		var ids []string
		for _, t := range tmpls {
			if t.tmpl == uri {
				ids = append(ids, t.server)
			}
		}
		if c, why := pick(ids); c != nil || why != "" {
			return c, why
		}
	}
	var ids []string
	for _, t := range tmpls {
		if matchLevel1(t.tmpl, uri) {
			ids = append(ids, t.server)
		}
	}
	if c, why := pick(ids); c != nil || why != "" {
		return c, why
	}
	return nil, "aggregate:unknown_uri"
}

func (r *router) refuseURI(m *jsonrpc.Message, uri, why string) {
	r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, JSONRPCID: jsonrpc.Serialize(m.ID), Reason: why, Detail: map[string]any{"uri": uri}})
	r.toClient(jsonrpc.ErrorResponse(m.ID, codeInvalidParams, "Resource not routable: "+why, nil))
}

// routeURI routes resources/read by its URI (AC-11).
func (r *router) routeURI(m *jsonrpc.Message) {
	params := m.Root.Get("params")
	u := params.Get("uri")
	if u == nil || u.Kind != jsonrpc.String {
		r.refuse(m, codeInvalidParams, "Invalid params: uri")
		return
	}
	c, why := r.resolveURI(u.Str, false)
	if c == nil {
		r.refuseURI(m, u.Str, why)
		return
	}
	r.forward(c, m, params)
}

// routeRef routes completion/complete by its ref (AC-12).
func (r *router) routeRef(m *jsonrpc.Message) {
	params := m.Root.Get("params")
	ref := params.Get("ref")
	typ, name, uri := "", ref.Get("name"), ref.Get("uri")
	if t := ref.Get("type"); t != nil && t.Kind == jsonrpc.String {
		typ = t.Str
	}
	switch {
	case typ == "ref/prompt" && name != nil && name.Kind == jsonrpc.String:
		sid, rest, ok := strings.Cut(name.Str, "__")
		c := r.byID(sid)
		if !ok || rest == "" || c == nil {
			r.refuse(m, codeInvalidParams, "Unknown prompt: "+name.Str)
			return
		}
		if !c.isAlive() {
			r.refuse(m, jsonrpc.CodeInternal, "server "+c.id+" unavailable")
			return
		}
		r.forward(c, m, with(params, map[string]*jsonrpc.Value{"ref": with(ref, map[string]*jsonrpc.Value{"name": str(rest)})}))
	case typ == "ref/resource" && uri != nil && uri.Kind == jsonrpc.String:
		c, why := r.resolveURI(uri.Str, true)
		if c == nil {
			r.refuseURI(m, uri.Str, why)
			return
		}
		r.forward(c, m, params)
	default:
		r.refuse(m, codeInvalidParams, "Invalid params: ref")
	}
}
