// LAB ONLY: `bulwark-lab mux` is the "none" condition of a multi-server
// scenario (spec 010 AC-13): a pass-through aggregator with no checks at all.
// It runs each lab server in-process, prefixes tool names with "<id>__",
// routes tools/call by prefix and resources/* to the one server that offers
// resources. Revision 2026-07-28 only. It is never shipped (spec 008 AC-4).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

type muxServer struct {
	id   string
	in   *io.PipeWriter
	caps map[string]any
}

type muxPend struct {
	client json.RawMessage // the client's id; nil for mux's own discover
	merge  *muxMerge       // set for a tools/list fan-out
	own    chan map[string]any
}

type muxMerge struct {
	left   int
	result map[string]any
	tools  []any
}

type muxer struct {
	mu      sync.Mutex
	out     io.Writer
	servers []*muxServer // sorted by id
	next    int
	pending map[int]*muxPend
}

var ownMeta = map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}

func mux(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	m := &muxer{out: stdout, pending: map[int]*muxPend{}}
	for _, a := range args {
		id, name, ok := strings.Cut(a, "=")
		serve, known := servers[name]
		if !ok || !known || id == "" || strings.Contains(id, "__") {
			fmt.Fprintf(stderr, "usage: bulwark-lab mux <id>=<server>...  (%s)\n", names())
			return 2
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		s := &muxServer{id: id, in: inW}
		m.servers = append(m.servers, s)
		go func() { serve(inR, outW); outW.Close() }()
		go m.fromServer(s, outR)
	}
	if len(m.servers) < 2 {
		fmt.Fprintln(stderr, "bulwark-lab mux: needs at least two servers")
		return 2
	}
	sort.Slice(m.servers, func(i, j int) bool { return m.servers[i].id < m.servers[j].id })
	for _, s := range m.servers { // learn who offers resources
		ch := make(chan map[string]any, 1)
		m.send(s, &muxPend{own: ch}, map[string]any{"jsonrpc": "2.0", "method": "server/discover", "params": map[string]any{"_meta": ownMeta}})
		resp := <-ch
		res, _ := resp["result"].(map[string]any)
		s.caps, _ = res["capabilities"].(map[string]any)
	}
	var withResources []string
	for _, s := range m.servers {
		if _, ok := s.caps["resources"]; ok {
			withResources = append(withResources, s.id)
		}
	}
	if len(withResources) > 1 { // resources/* is routed to one server, so it must be unambiguous
		fmt.Fprintln(stderr, "bulwark-lab mux: more than one server offers resources:", strings.Join(withResources, ", "))
		return 2
	}
	sc := bufio.NewScanner(stdin)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		m.fromClient(sc.Bytes())
	}
	for _, s := range m.servers {
		s.in.Close()
	}
	return 0
}

// send forwards msg to s under a new id of mux's own.
func (m *muxer) send(s *muxServer, p *muxPend, msg map[string]any) {
	m.mu.Lock()
	m.next++
	id := m.next
	m.pending[id] = p
	m.mu.Unlock()
	msg["id"] = id
	b, _ := json.Marshal(msg)
	s.in.Write(append(b, '\n'))
}

func (m *muxer) write(v any) {
	b, _ := json.Marshal(v)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.out.Write(append(b, '\n'))
}

func (m *muxer) reply(id json.RawMessage, code int, msg string) {
	m.write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

func (m *muxer) fromClient(line []byte) {
	var msg map[string]any
	if json.Unmarshal(line, &msg) != nil {
		return
	}
	rawID, isReq := msg["id"]
	method, _ := msg["method"].(string)
	if !isReq || method == "" {
		return // client notifications go nowhere
	}
	id, _ := json.Marshal(rawID)
	params, _ := msg["params"].(map[string]any)
	switch {
	case method == "server/discover":
		m.send(m.servers[0], &muxPend{client: id}, msg)
	case method == "tools/list":
		mg := &muxMerge{left: len(m.servers)}
		for _, s := range m.servers {
			c := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
			m.send(s, &muxPend{client: id, merge: mg}, c)
		}
	case method == "tools/call" && params != nil:
		name, _ := params["name"].(string)
		sid, tool, ok := strings.Cut(name, "__")
		for _, s := range m.servers {
			if ok && s.id == sid {
				params["name"] = tool
				m.send(s, &muxPend{client: id}, msg)
				return
			}
		}
		m.reply(id, -32602, "Unknown tool: "+name)
	case strings.HasPrefix(method, "resources/"):
		for _, s := range m.servers {
			if _, ok := s.caps["resources"]; ok {
				m.send(s, &muxPend{client: id}, msg)
				return
			}
		}
		m.reply(id, -32601, "Method not found")
	default:
		m.reply(id, -32601, "Method not found")
	}
}

func (m *muxer) fromServer(s *muxServer, r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var msg map[string]any
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			continue
		}
		method, _ := msg["method"].(string)
		rawID, hasID := msg["id"]
		switch {
		case method != "" && hasID: // a server request: the replay client supports none
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": rawID, "error": map[string]any{"code": -32601, "message": "Method not found"}})
			s.in.Write(append(b, '\n'))
		case method != "":
			m.write(msg) // notifications pass through unchanged
		case hasID:
			m.response(s, msg, rawID)
		}
	}
}

func (m *muxer) response(s *muxServer, msg map[string]any, rawID any) {
	n, _ := rawID.(float64)
	m.mu.Lock()
	p := m.pending[int(n)]
	delete(m.pending, int(n))
	m.mu.Unlock()
	switch {
	case p == nil:
	case p.own != nil:
		p.own <- msg
	case p.merge != nil:
		res, _ := msg["result"].(map[string]any)
		tools, _ := res["tools"].([]any)
		m.mu.Lock()
		mg := p.merge
		for _, t := range tools {
			if tm, ok := t.(map[string]any); ok {
				tm["name"] = s.id + "__" + fmt.Sprint(tm["name"])
				mg.tools = append(mg.tools, tm)
			}
		}
		if mg.result == nil && res != nil {
			mg.result = res
		}
		mg.left--
		done := mg.left == 0
		m.mu.Unlock()
		if done {
			if mg.result == nil {
				mg.result = map[string]any{}
			}
			sort.Slice(mg.tools, func(i, j int) bool {
				return fmt.Sprint(mg.tools[i].(map[string]any)["name"]) < fmt.Sprint(mg.tools[j].(map[string]any)["name"])
			})
			mg.result["tools"] = mg.tools
			delete(mg.result, "nextCursor")
			m.write(map[string]any{"jsonrpc": "2.0", "id": p.client, "result": mg.result})
		}
	default:
		msg["id"] = p.client
		m.write(msg)
	}
}
