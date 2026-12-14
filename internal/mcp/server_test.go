package mcp_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/mcp"
	"github.com/TheInquisitiveMind/serverdoctor/internal/testutil"
)

const fullConfig = `
server: {name: production-01}
collectors: {services: true, logs: true}
security:
  allowed_services:
    - {unit: nginx.service, required: true}
    - {unit: postgresql.service}
`

func connect(t *testing.T, y string) (*sdk.ClientSession, *testutil.Runner) {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	r := &testutil.Runner{}
	sys := testutil.SystemctlShow(map[string]testutil.UnitState{
		"nginx.service": {Load: "loaded", Active: "active", Sub: "running", Result: "success", Restarts: "1", Since: "@1797000000"},
	})
	r.Respond = func(bin string, args []string) ([]string, string, error) {
		if testutil.IsSystemctl(bin) {
			return sys(bin, args)
		}
		return []string{`{"__REALTIME_TIMESTAMP":"1797000000000000","PRIORITY":"3","MESSAGE":"connect() failed: Connection refused"}`}, "", nil
	}
	a := app.New(c, testutil.Deps(testutil.HealthyHost(), r), nil, slog.LevelInfo)
	srv, err := mcp.NewServer(a, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	st, ct := sdk.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, r
}

// T-01: tools/list exposes 9 tools with full configuration.
func TestListTools(t *testing.T) {
	cs, _ := connect(t, fullConfig)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"system_health", "system_info", "cpu_stats", "memory_stats", "disk_stats", "top_processes", "list_services", "service_status", "service_logs"}
	if len(res.Tools) != len(want) {
		t.Fatalf("got %d tools", len(res.Tools))
	}
	names := map[string]*sdk.Tool{}
	for _, tl := range res.Tools {
		names[tl.Name] = tl
	}
	for _, w := range want {
		tl, ok := names[w]
		if !ok {
			t.Fatalf("missing tool %s", w)
		}
		if tl.Description == "" || tl.OutputSchema == nil || tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Errorf("%s: incomplete contract", w)
		}
		in := tl.InputSchema.(map[string]any)
		if in["type"] != "object" || in["additionalProperties"] != false {
			t.Errorf("%s: input schema must be a closed object: %v", w, in)
		}
		for _, bad := range []string{"exec", "shell", "command"} {
			if strings.Contains(tl.Name, bad) {
				t.Fatalf("forbidden tool %s", tl.Name)
			}
		}
	}
}

func TestDisabledToolsNotRegistered(t *testing.T) {
	cs, _ := connect(t, "")
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 6 {
		t.Fatalf("default config: %d tools", len(res.Tools))
	}
	r, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "service_logs", Arguments: map[string]any{"service": "nginx.service"}})
	if err == nil && (r == nil || !r.IsError) {
		t.Fatal("unregistered tool callable")
	}
}

func resolve(t *testing.T, schema any) *jsonschema.Resolved {
	t.Helper()
	raw, _ := json.Marshal(schema)
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	r, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// T-02: every tool returns structuredContent valid against its
// outputSchema, plus a text copy of the same JSON.
func TestCallEveryTool(t *testing.T) {
	cs, _ := connect(t, fullConfig)
	ctx := context.Background()
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]map[string]any{
		"cpu_stats":      {"sample_ms": 250},
		"top_processes":  {"sort": "memory", "limit": 5, "sample_ms": 250},
		"service_status": {"service": "nginx.service"},
		"service_logs":   {"service": "nginx.service", "lines": 50, "since": "30m", "level": "error"},
	}
	for _, tl := range list.Tools {
		t.Run(tl.Name, func(t *testing.T) {
			in := args[tl.Name]
			if in == nil {
				in = map[string]any{}
			}
			if err := resolve(t, tl.InputSchema).Validate(in); err != nil {
				t.Fatalf("example input invalid: %v", err)
			}
			res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: tl.Name, Arguments: in})
			if err != nil {
				t.Fatal(err)
			}
			if res.IsError {
				t.Fatalf("tool error: %v", res.Content)
			}
			raw, _ := json.Marshal(res.StructuredContent)
			var doc any
			_ = json.Unmarshal(raw, &doc)
			if err := resolve(t, tl.OutputSchema).Validate(doc); err != nil {
				t.Fatalf("output does not match schema: %v\n%s", err, raw)
			}
			text := res.Content[0].(*sdk.TextContent).Text
			var fromText any
			if err := json.Unmarshal([]byte(text), &fromText); err != nil {
				t.Fatalf("text copy is not JSON: %v", err)
			}
			full, _ := json.Marshal(res)
			if len(full) > 65536 {
				t.Fatalf("result %d bytes", len(full))
			}
			env := doc.(map[string]any)
			if env["schema_version"] != "1.0" || env["host"] != "production-01" {
				t.Fatalf("envelope %v", env)
			}
		})
	}
}

// Units and semantics on the wire.
func TestWireValues(t *testing.T) {
	cs, _ := connect(t, fullConfig)
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "memory_stats", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var env struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	if string(env.Data["swap_usage_pct"]) != "null" || string(env.Data["total_bytes"]) != "8589934592" {
		t.Fatalf("data %s", raw)
	}
	res, _ = cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "service_logs", Arguments: map[string]any{"service": "nginx.service"}})
	raw, _ = json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"timestamp":"2026-12-11T14:40:00Z"`) || !strings.Contains(string(raw), `"level":"error"`) {
		t.Fatalf("logs %s", raw)
	}
}

// T-03 over MCP: rejected input is an isError result and starts nothing.
func TestErrorsOverMCP(t *testing.T) {
	cs, r := connect(t, fullConfig)
	cases := []struct {
		tool string
		args map[string]any
		code string
	}{
		{"service_status", map[string]any{"service": "sshd.service"}, "FORBIDDEN"},
		{"service_logs", map[string]any{"service": "nginx.service", "lines": 500}, "INVALID_ARGUMENT"},
		{"cpu_stats", map[string]any{"sample_ms": 1, "unknown": true}, "INVALID_ARGUMENT"},
		{"top_processes", map[string]any{"sort": "name"}, "INVALID_ARGUMENT"},
	}
	for _, c := range cases {
		res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: c.tool, Arguments: c.args})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || res.StructuredContent != nil {
			t.Fatalf("%s: want isError without structured content", c.tool)
		}
		text := res.Content[0].(*sdk.TextContent).Text
		if !strings.HasPrefix(text, c.code+":") {
			t.Fatalf("%s: got %q", c.tool, text)
		}
	}
	if r.CallCount() != 0 {
		t.Fatal("a subprocess started for rejected input")
	}
}

// All envelope fields are required and status is a closed enum.
func TestOutputSchemaEnvelope(t *testing.T) {
	cs, _ := connect(t, fullConfig)
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range list.Tools {
		s := tl.OutputSchema.(map[string]any)
		req := map[string]bool{}
		for _, r := range s["required"].([]any) {
			req[r.(string)] = true
		}
		for _, f := range []string{"schema_version", "host", "collected_at", "duration_ms", "status", "data", "warnings", "truncated"} {
			if !req[f] {
				t.Errorf("%s: %s not required", tl.Name, f)
			}
		}
		status := s["properties"].(map[string]any)["status"].(map[string]any)
		if len(status["enum"].([]any)) != 3 {
			t.Errorf("%s: status enum %v", tl.Name, status["enum"])
		}
	}
}
