package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildBinary compiles the real program once per test run.
func buildBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "serverdoctor")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func writeConfig(t *testing.T, y string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// T-01: the real binary over STDIO lists the tools and writes nothing but
// JSON-RPC messages to stdout.
func TestServeStdoutIsPureMCP(t *testing.T) {
	bin := buildBinary(t)
	cfg := writeConfig(t, "collectors: {services: true, logs: true}\nsecurity:\n  allowed_services: [{unit: systemd-journald.service}]\nlogging: {level: debug}\n")
	cmd := exec.Command(bin, "serve", "--config", cfg)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	msgs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_stats","arguments":{}}}`,
	}
	for _, m := range msgs {
		if _, err := io.WriteString(stdin, m+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	seen := map[float64]json.RawMessage{}
	deadline := time.After(20 * time.Second)
	lines := make(chan string)
	go func() {
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for len(seen) < 3 {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("stdout closed early; seen %d responses", len(seen))
			}
			var msg struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      *float64        `json:"id"`
				Result  json.RawMessage `json:"result"`
			}
			if err := json.Unmarshal([]byte(l), &msg); err != nil || msg.JSONRPC != "2.0" {
				t.Fatalf("non JSON-RPC line on stdout: %q", l)
			}
			if msg.ID != nil {
				seen[*msg.ID] = msg.Result
			}
		case <-deadline:
			t.Fatal("timeout waiting for responses")
		}
	}
	var list struct {
		Tools []struct{ Name string } `json:"tools"`
	}
	if err := json.Unmarshal(seen[2], &list); err != nil || len(list.Tools) != 9 {
		t.Fatalf("tools/list: %v %s", err, seen[2])
	}
	if !strings.Contains(string(seen[3]), `"structuredContent"`) {
		t.Fatalf("memory_stats: %s", seen[3])
	}
	_ = stdin.Close() // EOF ends the session
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit after EOF: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("process did not exit on EOF")
	}
}

// The binary works with the SDK client over a command transport, the way
// MCP clients launch it locally or through ssh.
func TestServeWithSDKClient(t *testing.T) {
	bin := buildBinary(t)
	cfg := writeConfig(t, "server: {name: e2e}\n")
	client := sdk.NewClient(&sdk.Implementation{Name: "e2e", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &sdk.CommandTransport{Command: exec.Command(bin, "serve", "--config", cfg)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "system_health", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("system_health error: %v", res.Content)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"host":"e2e"`) || !strings.Contains(string(raw), `"overall"`) {
		t.Fatalf("result %s", raw)
	}
}

// Invalid configuration stops the start.
func TestServeRefusesInvalidConfig(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "serve", "--config", writeConfig(t, "server: {nope: 1}\n"))
	out, err := cmd.Output()
	var ee *exec.ExitError
	if err == nil || !errAs(err, &ee) || ee.ExitCode() != 3 || len(out) != 0 {
		t.Fatalf("err %v stdout %q", err, out)
	}
}

func errAs(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}
