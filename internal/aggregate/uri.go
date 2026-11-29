package aggregate

import (
	"regexp"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

var varName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// level1 compiles an RFC 6570 Level 1 template: each {var} matches one or
// more characters other than "/", "?" and "#". A template with an operator,
// a variable list or a modifier (Level 2 to 4) or a malformed one gives nil
// and never matches, so it fails closed (AC-11).
func level1(tmpl string) *regexp.Regexp {
	var re strings.Builder
	re.WriteString("^")
	for rest := tmpl; rest != ""; {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			if strings.ContainsRune(rest, '}') {
				return nil
			}
			re.WriteString(regexp.QuoteMeta(rest))
			break
		}
		if strings.ContainsRune(rest[:open], '}') {
			return nil
		}
		re.WriteString(regexp.QuoteMeta(rest[:open]))
		end := strings.IndexByte(rest[open:], '}')
		if end < 0 || !varName.MatchString(rest[open+1:open+end]) {
			return nil
		}
		re.WriteString(`[^/?#]+`)
		rest = rest[open+end+1:]
	}
	re.WriteString("$")
	return regexp.MustCompile(re.String())
}

type tmplOwner struct {
	server, tmpl string
	re           *regexp.Regexp // nil unless Level 1
}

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

// resolveURI applies AC-11's rule. For a completion ref, the one server that
// declared that exact template string owns it. Otherwise every server that
// listed the exact URI or has a matching Level 1 template claims it, and it
// routes only if exactly one server does: a server can't shadow another's
// template by listing one of its URIs (T-23). Liveness doesn't change who
// claims a URI; the caller checks that the owner is up.
func (r *router) resolveURI(uri string, templateString bool) (*conn, string) {
	r.ensureIndex()
	r.snapMu.Lock()
	owners, tmpls := r.resIndex[uri], r.tmplIndex
	r.snapMu.Unlock()
	return r.resolveIn(uri, templateString, owners, tmpls)
}

// ownerOf resolves without listing: a server's reader must never wait on a
// request of its own. After an invalidation it uses the previous index, which
// is enough to tell that a URI belongs to another server (AC-15c).
func (r *router) ownerOf(uri string) (*conn, string) {
	r.snapMu.Lock()
	res, tmpls := r.resIndex, r.tmplIndex
	if res == nil {
		res = r.staleRes
	}
	if tmpls == nil {
		tmpls = r.staleTmpl
	}
	r.snapMu.Unlock()
	return r.resolveIn(uri, false, res[uri], tmpls)
}

func (r *router) resolveIn(uri string, templateString bool, owners []string, tmpls []tmplOwner) (*conn, string) {
	one := func(ids []string) (*conn, string) {
		seen := map[string]bool{}
		for _, id := range ids {
			seen[id] = true
		}
		switch len(seen) {
		case 0:
			return nil, ""
		case 1:
			if c := r.byID(ids[0]); c != nil {
				return c, ""
			}
			return nil, ""
		}
		return nil, "aggregate:uri_conflict"
	}
	if templateString {
		var ids []string
		for _, t := range tmpls {
			if t.tmpl == uri {
				ids = append(ids, t.server)
			}
		}
		if c, why := one(ids); c != nil || why != "" {
			return c, why
		}
	}
	ids := append([]string(nil), owners...)
	for _, t := range tmpls {
		if t.re != nil && t.re.MatchString(uri) {
			ids = append(ids, t.server)
		}
	}
	if c, why := one(ids); c != nil || why != "" {
		return c, why
	}
	return nil, "aggregate:unknown_uri"
}

// routeTo forwards m to the URI's owner, or refuses it (AC-11, AC-16).
func (r *router) routeTo(m *jsonrpc.Message, uri string, templateString bool, params *jsonrpc.Value) {
	c, why := r.resolveURI(uri, templateString)
	switch {
	case c == nil:
		r.refuseURI(m, uri, why)
	case !c.isAlive():
		r.refuse(m, jsonrpc.CodeInternal, "server "+c.id+" unavailable")
	default:
		r.forward(c, m, params)
	}
}

func (r *router) refuseURI(m *jsonrpc.Message, uri, why string) {
	r.unreserve(m.ID)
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
	r.routeTo(m, u.Str, false, params)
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
		r.routeTo(m, uri.Str, true, params)
	default:
		r.refuse(m, codeInvalidParams, "Invalid params: ref")
	}
}
