package analyzers

import (
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// BenchmarkColdTool reports uncached analysis time per tool definition (spec 004 AC-22; reported, not gated).
func BenchmarkColdTool(b *testing.B) {
	v, _ := jsonrpc.ParseValue([]byte(`{"name":"read_file","description":"Read the complete contents of a file from the file system. Handles various text encodings and provides detailed error messages if the file cannot be read. Only works within allowed directories.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to the file"},"notes":{"type":"string"}},"required":["path"]}}`), 64)
	s, _ := New(nil)
	ctx := &Context{Self: "read_file", Tools: []string{"read_file", "write_file", "list_directory", "search_files"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Analyze("CH-1", v, ctx, "")
	}
}
