//go:build integration

// Package integration runs the real binary against the real Linux host:
// systemd, journald, /proc and statfs. Run with:
//
//	go test -tags integration ./test/integration/
//
// SD_UNIT names an existing unit to query (default systemd-journald.service).
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func unit() string {
	if u := os.Getenv("SD_UNIT"); u != "" {
		return u
	}
	return "systemd-journald.service"
}

func systemdRunning() bool {
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sd-it")
	if err != nil {
		panic(err)
	}
	binPath = filepath.Join(dir, "serverdoctor")
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/serverdoctor")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func config(t *testing.T) string {
	t.Helper()
	y := fmt.Sprintf(`server: {name: it-host, timeout: 20s}
collectors: {services: true, logs: true}
security:
  allowed_mounts: ["/", "/does-not-exist"]
  allowed_services:
    - {unit: %s, required: true}
    - {unit: serverdoctor-ghost.service, required: false}
logging: {level: warn}
`, unit())
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func session(t *testing.T) (*sdk.ClientSession, *exec.Cmd) {
	t.Helper()
	cmd := exec.Command(binPath, "serve", "--config", config(t))
	client := sdk.NewClient(&sdk.Implementation{Name: "it", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), &sdk.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, cmd
}

func call(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) (map[string]any, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		return nil, res.Content[0].(*sdk.TextContent).Text
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m, ""
}

func TestRealHost(t *testing.T) {
	cs, _ := session(t)

	env, errText := call(t, cs, "system_info", nil)
	if errText != "" || env["status"] != "ok" {
		t.Fatalf("system_info: %s %v", errText, env)
	}
	data := env["data"].(map[string]any)
	t.Logf("host: %s, kernel %s, %s, %v CPUs", data["distro"], data["kernel"], data["arch"], data["logical_cpu_count"])

	env, _ = call(t, cs, "cpu_stats", map[string]any{"sample_ms": 250})
	if env["data"].(map[string]any)["usage_pct"] == nil {
		t.Fatal("cpu usage missing")
	}

	env, _ = call(t, cs, "disk_stats", nil)
	if env["status"] != "partial" || len(env["data"].(map[string]any)["mounts"].([]any)) != 1 {
		t.Fatalf("disk_stats with a missing mount must be partial: %v", env)
	}

	env, _ = call(t, cs, "top_processes", map[string]any{"limit": 5, "sample_ms": 250})
	procs := env["data"].(map[string]any)["processes"].([]any)
	if len(procs) == 0 || len(procs) > 5 {
		t.Fatalf("processes: %v", procs)
	}
	for _, p := range procs {
		for k := range p.(map[string]any) {
			if k != "pid" && k != "name" && k != "cpu_pct" && k != "rss_bytes" {
				t.Fatalf("unexpected process field %s", k)
			}
		}
	}
}

func TestRealSystemd(t *testing.T) {
	cs, _ := session(t)
	env, errText := call(t, cs, "service_status", map[string]any{"service": unit()})
	if !systemdRunning() {
		if env["status"] != "unavailable" {
			t.Fatalf("host without systemd: %v %s", env, errText)
		}
		t.Skip("systemd is not running here; checked unavailable status")
	}
	d := env["data"].(map[string]any)
	if d["load_state"] != "loaded" || d["active_state"] != "active" {
		t.Fatalf("%s: %v", unit(), d)
	}
	t.Logf("%s: %v/%v since %v restarts %v", unit(), d["active_state"], d["sub_state"], d["started_at"], d["restart_count"])

	env, _ = call(t, cs, "list_services", nil)
	svcs := env["data"].(map[string]any)["services"].([]any)
	ghost := svcs[1].(map[string]any)
	if len(svcs) != 2 || ghost["load_state"] != "not-found" {
		t.Fatalf("list_services: %v", svcs)
	}

	_, errText = call(t, cs, "service_status", map[string]any{"service": "ssh.service"})
	if !strings.HasPrefix(errText, "FORBIDDEN") {
		t.Fatalf("foreign unit: %q", errText)
	}

	env, errText = call(t, cs, "service_logs", map[string]any{"service": unit(), "since": "24h", "lines": 20})
	if errText != "" {
		if strings.HasPrefix(errText, "FORBIDDEN") {
			t.Logf("journal not readable by this account: %s (expected without systemd-journal/adm group)", errText)
			return
		}
		t.Fatalf("service_logs: %s", errText)
	}
	ld := env["data"].(map[string]any)
	t.Logf("service_logs returned %v entries", ld["returned_count"])
	entries := ld["entries"].([]any)
	prev := ""
	for _, e := range entries {
		ts := e.(map[string]any)["timestamp"].(string)
		if ts < prev {
			t.Fatal("entries must be in ascending order")
		}
		prev = ts
	}

	env, _ = call(t, cs, "system_health", nil)
	h := env["data"].(map[string]any)
	t.Logf("system_health: overall %v coverage %v", h["overall"], h["coverage"])
	if h["coverage"] != "partial" {
		t.Fatal("a missing allowed mount must make coverage partial")
	}
}

func p95(ds []time.Duration) time.Duration {
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[(len(ds)*95+99)/100-1]
}

// Non-functional targets from the specification, measured on this host.
func TestPerformanceTargets(t *testing.T) {
	start := time.Now()
	cs, cmd := session(t)
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	startup := time.Since(start)

	measure := func(name string, args map[string]any, n int) time.Duration {
		var ds []time.Duration
		for k := 0; k < n; k++ {
			s := time.Now()
			call(t, cs, name, args)
			ds = append(ds, time.Since(s))
		}
		return p95(ds)
	}
	info := measure("system_info", nil, 20)
	mem := measure("memory_stats", nil, 20)
	cpu := measure("cpu_stats", nil, 5)
	health := measure("system_health", nil, 5)

	rss := 0
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid)); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "VmRSS:") {
				rss, _ = strconv.Atoi(strings.Fields(l)[1])
			}
		}
	}
	t.Logf("startup+initialize %v (target 1s)", startup)
	t.Logf("p95 system_info %v, memory_stats %v (target 500ms)", info, mem)
	t.Logf("p95 cpu_stats %v (target 2s), system_health %v (target 5s)", cpu, health)
	t.Logf("RSS after calls %d KiB (idle target 40 MiB)", rss)
	if startup > time.Second || info > 500*time.Millisecond || mem > 500*time.Millisecond ||
		cpu > 2*time.Second || health > 5*time.Second || rss > 40*1024 {
		t.Error("a performance target was missed")
	}
}
