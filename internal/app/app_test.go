package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
	"github.com/TheInquisitiveMind/serverdoctor/internal/testutil"
)

const fullConfig = `
server: {name: production-01}
collectors: {services: true, logs: true}
security:
  allowed_mounts: ["/", "/var"]
  allowed_services:
    - {unit: nginx.service, required: true}
    - {unit: backend.service, required: true}
    - {unit: postgresql.service, required: false}
`

func cfg(t *testing.T, y string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func units() map[string]testutil.UnitState {
	return map[string]testutil.UnitState{
		"nginx.service":      {Load: "loaded", Active: "active", Sub: "running", Result: "success", Restarts: "0", Since: "@1797000000"},
		"backend.service":    {Load: "loaded", Active: "active", Sub: "running", Result: "success", Restarts: "0", Since: "@1797000000"},
		"postgresql.service": {Load: "loaded", Active: "inactive", Sub: "dead", Result: "success", Restarts: "0"},
	}
}

type fixture struct {
	app    *app.App
	src    *testutil.Source
	runner *testutil.Runner
	audit  *bytes.Buffer
}

func newFixture(t *testing.T, y string) *fixture {
	t.Helper()
	src := testutil.HealthyHost()
	r := &testutil.Runner{}
	sys := testutil.SystemctlShow(units())
	r.Respond = func(bin string, args []string) ([]string, string, error) {
		if testutil.IsSystemctl(bin) {
			return sys(bin, args)
		}
		return []string{`{"__REALTIME_TIMESTAMP":"1797000000000000","PRIORITY":"3","MESSAGE":"upstream failed password=hunter2"}`}, "", nil
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	a := app.New(cfg(t, y), testutil.Deps(src, r), logger, slog.LevelInfo)
	return &fixture{app: a, src: src, runner: r, audit: &buf}
}

func TestToolsDependOnConfig(t *testing.T) {
	if n := len(newFixture(t, fullConfig).app.Tools()); n != 9 {
		t.Fatalf("full config: %d tools", n)
	}
	if n := len(newFixture(t, "").app.Tools()); n != 6 {
		t.Fatalf("default config: %d tools", n)
	}
}

func TestEnvelope(t *testing.T) {
	f := newFixture(t, fullConfig)
	env, err := f.app.MemoryStats(context.Background(), app.EmptyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if env.SchemaVersion != "1.0" || env.Host != "production-01" || env.Status != model.StatusOK || env.Warnings == nil || env.Data == nil {
		t.Fatalf("envelope %+v", env)
	}
	if _, err := time.Parse(time.RFC3339, env.CollectedAt); err != nil || !strings.HasSuffix(env.CollectedAt, "Z") {
		t.Fatalf("collected_at %q", env.CollectedAt)
	}
	raw, _ := json.Marshal(env)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"schema_version", "host", "collected_at", "duration_ms", "status", "data", "warnings", "truncated"} {
		if _, ok := m[k]; !ok {
			t.Errorf("envelope field %s missing", k)
		}
	}
}

// T-03: unknown fields, out-of-range values and foreign units are rejected
// and no subprocess starts.
func TestRejectedInputStartsNoSubprocess(t *testing.T) {
	f := newFixture(t, fullConfig)
	bad := []struct{ tool, args string }{
		{app.ToolCPUStats, `{"sample_ms": 100}`},
		{app.ToolCPUStats, `{"sample_ms": 2001}`},
		{app.ToolCPUStats, `{"sample_ms": "1000"}`},
		{app.ToolCPUStats, `{"extra": 1}`},
		{app.ToolTopProcesses, `{"limit": 0}`},
		{app.ToolTopProcesses, `{"limit": 51}`},
		{app.ToolTopProcesses, `{"sort": "pid"}`},
		{app.ToolSystemInfo, `{"x": true}`},
		{app.ToolSystemInfo, `[]`},
		{app.ToolSystemInfo, `{} {}`},
		{app.ToolServiceStat, `{}`},
		{app.ToolServiceStat, `{"service": "sshd.service"}`},
		{app.ToolServiceStat, `{"service": "nginx*"}`},
		{app.ToolServiceStat, `{"service": "--all"}`},
		{app.ToolServiceStat, `{"service": "nginx.service\n"}`},
		{app.ToolServiceStat, `{"service": "nginx.service", "verbose": true}`},
		{app.ToolServiceLogs, `{"service": "sshd.service"}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "lines": 201}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "lines": 0}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "since": "25h"}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "since": "30s"}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "since": "; rm -rf /"}`},
		{app.ToolServiceLogs, `{"service": "nginx.service", "level": "debug"}`},
		{"exec", `{"cmd": "id"}`},
	}
	for _, b := range bad {
		_, err := f.app.Call(context.Background(), b.tool, []byte(b.args))
		code := model.CodeOf(err)
		if code != model.CodeInvalidArgument && code != model.CodeForbidden {
			t.Errorf("%s %s: want INVALID_ARGUMENT or FORBIDDEN, got %v", b.tool, b.args, err)
		}
	}
	if n := f.runner.CallCount(); n != 0 {
		t.Fatalf("%d subprocesses started for rejected input", n)
	}
	if got := strings.Count(f.audit.String(), `"msg":"audit"`); got != len(bad) {
		t.Fatalf("every rejected call must be audited: %d of %d", got, len(bad))
	}
}

func TestDefaultsApplied(t *testing.T) {
	f := newFixture(t, fullConfig)
	out, err := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service"}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(model.Envelope[model.ServiceLogs]).Data.Unit != "nginx.service" {
		t.Fatal("wrong unit")
	}
	args := strings.Join(f.runner.Calls[0].Args, " ")
	if !strings.Contains(args, "--lines=50") || strings.Contains(args, "--priority") {
		t.Fatalf("defaults not applied: %s", args)
	}
}

// Disabled tools are refused even through the CLI path.
func TestDisabledToolsAreRefused(t *testing.T) {
	f := newFixture(t, "")
	_, err := f.app.Call(context.Background(), app.ToolListServices, nil)
	if model.CodeOf(err) != model.CodeForbidden {
		t.Fatalf("got %v", err)
	}
}

// T-06: the audit log has metadata only, never arguments or log content.
func TestAuditHasNoSecrets(t *testing.T) {
	f := newFixture(t, fullConfig)
	_, err := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service","level":"error"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"x.service","since":"token=abc123secret"}`))
	log := f.audit.String()
	for _, bad := range []string{"hunter2", "abc123secret", "upstream failed", "nginx.service", "x.service"} {
		if strings.Contains(log, bad) {
			t.Fatalf("audit leaked %q: %s", bad, log)
		}
	}
	var rec map[string]any
	line := strings.SplitN(log, "\n", 2)[0]
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"request_id", "tool", "outcome", "duration_ms"} {
		if _, ok := rec[k]; !ok {
			t.Errorf("audit record lacks %s: %v", k, rec)
		}
	}
	if !strings.Contains(log, `"error_code":"FORBIDDEN"`) && !strings.Contains(log, `"error_code":"INVALID_ARGUMENT"`) {
		t.Fatalf("rejected call not audited with a code: %s", log)
	}
	// The returned data itself is redacted.
	out, _ := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service"}`))
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("secret in result")
	}
}

// T-07: a large log is reduced by whole records to fit 64 KiB including
// the text copy, and the JSON stays valid.
func TestLargeLogRespectsOutputLimit(t *testing.T) {
	f := newFixture(t, fullConfig)
	f.runner.Respond = func(string, []string) ([]string, string, error) {
		var lines []string
		for k := 0; k < 200; k++ {
			msg := strings.Repeat(fmt.Sprintf("entry %03d \"quoted\" ", k), 200)
			b, _ := json.Marshal(msg)
			lines = append(lines, fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","PRIORITY":"6","MESSAGE":%s}`, 1797000000000000+k, b))
		}
		return lines, "", nil
	}
	out, err := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service","lines":200}`))
	if err != nil {
		t.Fatal(err)
	}
	env := out.(model.Envelope[model.ServiceLogs])
	raw, _ := json.Marshal(env)
	text, _ := json.Marshal(string(raw))
	if len(raw)+len(text) > 65536 {
		t.Fatalf("result %d bytes exceeds 64 KiB", len(raw)+len(text))
	}
	if !env.Truncated || env.Data.ReturnedCount != len(env.Data.Entries) || env.Data.ReturnedCount == 0 {
		t.Fatalf("truncated=%v count=%d", env.Truncated, env.Data.ReturnedCount)
	}
	if !json.Valid(raw) {
		t.Fatal("invalid JSON")
	}
	// The most recent entries are kept.
	last := env.Data.Entries[len(env.Data.Entries)-1]
	if !strings.HasPrefix(last.Message, "entry 199") {
		t.Fatalf("newest entry dropped: %.20s", last.Message)
	}
}

// T-07: timeout and cancellation.
func TestTimeout(t *testing.T) {
	f := newFixture(t, fullConfig+"\n")
	c := cfg(t, "server: {timeout: 1s}\ncollectors: {services: true, logs: true}\nsecurity:\n  allowed_services: [{unit: nginx.service}]\n")
	r := &testutil.Runner{Delay: 10 * time.Second}
	a := app.New(c, testutil.Deps(f.src, r), nil, slog.LevelInfo)
	start := time.Now()
	_, err := a.Call(context.Background(), app.ToolServiceStat, []byte(`{"service":"nginx.service"}`))
	if model.CodeOf(err) != model.CodeTimeout {
		t.Fatalf("want TIMEOUT, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout not enforced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err = a.Call(ctx, app.ToolServiceStat, []byte(`{"service":"nginx.service"}`))
	if err == nil {
		t.Fatal("cancelled call succeeded")
	}
}

// T-07: too many calls.
func TestRateLimit(t *testing.T) {
	c := cfg(t, "server: {calls_per_minute: 5}\n")
	a := app.New(c, testutil.Deps(testutil.HealthyHost(), &testutil.Runner{}), nil, slog.LevelInfo)
	var busy int
	for k := 0; k < 8; k++ {
		_, err := a.Call(context.Background(), app.ToolMemoryStats, nil)
		if model.CodeOf(err) == model.CodeBusy {
			busy++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if busy != 3 {
		t.Fatalf("want 3 BUSY, got %d", busy)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	lim := app.NewLimiter(2, 60, nil)
	r1, err1 := lim.Acquire(context.Background())
	r2, err2 := lim.Acquire(context.Background())
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := lim.Acquire(ctx); model.CodeOf(err) != model.CodeBusy {
		t.Fatalf("third call: %v", err)
	}
	r1()
	r3, err := lim.Acquire(context.Background())
	if err != nil {
		t.Fatal("slot not released")
	}
	r2()
	r3()

	// Queued calls proceed when slots free up.
	var wg sync.WaitGroup
	var mu sync.Mutex
	active, peak := 0, 0
	for k := 0; k < 10; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := lim.Acquire(context.Background())
			if err != nil {
				return
			}
			mu.Lock()
			active++
			peak = max(peak, active)
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
			rel()
		}()
	}
	wg.Wait()
	if peak > 2 {
		t.Fatalf("peak concurrency %d > 2", peak)
	}
}

// F-11 / T-05: no journal permission does not block CPU and RAM, and
// health never claims ok without mandatory data.
func TestPartialData(t *testing.T) {
	f := newFixture(t, fullConfig)
	f.runner.Respond = func(bin string, args []string) ([]string, string, error) {
		if testutil.IsSystemctl(bin) {
			return nil, "Failed to connect to bus", fmt.Errorf("exit status 1")
		}
		return nil, "No journal files were opened due to insufficient permissions.", nil
	}
	_, err := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service"}`))
	if model.CodeOf(err) != model.CodeForbidden {
		t.Fatalf("logs: %v", err)
	}
	if _, err := f.app.Call(context.Background(), app.ToolMemoryStats, nil); err != nil {
		t.Fatalf("memory blocked: %v", err)
	}
	if _, err := f.app.Call(context.Background(), app.ToolCPUStats, []byte(`{"sample_ms":250}`)); err != nil {
		t.Fatalf("cpu blocked: %v", err)
	}
	env, err := f.app.SystemHealth(context.Background(), app.EmptyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if env.Status != model.StatusPartial || env.Data.Coverage != model.CoveragePartial || env.Data.Overall == model.SeverityOK {
		t.Fatalf("health %s %s %s", env.Status, env.Data.Coverage, env.Data.Overall)
	}
}

func TestHealthEndToEnd(t *testing.T) {
	f := newFixture(t, fullConfig)
	f.src.FS["/"] = collectors.FSRaw{TotalBytes: 100, FreeBytes: 6, AvailableBytes: 6, InodesTotal: 100, InodesFree: 0}
	sys := testutil.SystemctlShow(map[string]testutil.UnitState{
		"nginx.service":   {Load: "loaded", Active: "active", Sub: "running"},
		"backend.service": {Load: "loaded", Active: "failed", Sub: "failed", Result: "exit-code"},
	})
	f.runner.Respond = sys
	env, err := f.app.SystemHealth(context.Background(), app.EmptyInput{})
	if err != nil {
		t.Fatal(err)
	}
	h := env.Data
	if h.Overall != model.SeverityCritical || h.Coverage != model.CoverageComplete || env.Status != model.StatusOK {
		t.Fatalf("got %+v", h)
	}
	found := map[string]model.Severity{}
	for _, c := range h.Checks {
		found[c.ID+" "+c.Evidence] = c.Severity
	}
	if found["DISK_USED /"] != model.SeverityCritical || found["INODES_USED /"] != model.SeverityCritical ||
		found["SERVICE_REQUIRED backend.service"] != model.SeverityCritical || found["SERVICE_REQUIRED nginx.service"] != model.SeverityOK {
		t.Fatalf("checks %v", found)
	}
	if _, ok := found["SERVICE_REQUIRED postgresql.service"]; ok {
		t.Fatal("optional services are not health checks")
	}
	// Logs are never read by system_health.
	for _, c := range f.runner.Calls {
		if !testutil.IsSystemctl(c.Bin) {
			t.Fatal("system_health must not read logs")
		}
	}
}

func TestDecodeArgs(t *testing.T) {
	var in app.TopProcessesInput
	if err := app.DecodeArgs(nil, &in); err != nil || in.Limit != nil {
		t.Fatal("nil args must be {}")
	}
	if err := app.DecodeArgs([]byte(`null`), &in); err != nil {
		t.Fatal("null args must be {}")
	}
	if err := app.DecodeArgs([]byte(`{"limit": 5}`), &in); err != nil || *in.Limit != 5 {
		t.Fatal(err)
	}
	big := `{"sort":"` + strings.Repeat("x", 5000) + `"}`
	if err := app.DecodeArgs([]byte(big), &in); model.CodeOf(err) != model.CodeInvalidArgument {
		t.Fatal("oversized args accepted")
	}
}

func FuzzCall(f *testing.F) {
	for _, s := range []string{`{}`, `{"service":"nginx.service"}`, `{"lines":-1}`, `{"since":"1d"}`, `null`, `{"level":"error","service":"a.service"}`} {
		f.Add(app.ToolServiceLogs, s)
		f.Add(app.ToolTopProcesses, s)
	}
	c, _ := config.Parse([]byte(fullConfig))
	f.Fuzz(func(t *testing.T, tool, args string) {
		r := &testutil.Runner{}
		a := app.New(c, testutil.Deps(testutil.HealthyHost(), r), nil, slog.LevelInfo)
		out, err := a.Call(context.Background(), tool, []byte(args))
		if err != nil {
			var code = model.CodeOf(err)
			if code == model.CodeInternal {
				t.Fatalf("internal error for %s %q: %v", tool, args, err)
			}
			return
		}
		if _, err := json.Marshal(out); err != nil {
			t.Fatal(err)
		}
		for _, call := range r.Calls {
			for _, arg := range call.Args {
				if strings.Contains(arg, "--unit=") && !strings.Contains(arg, ".service") {
					t.Fatalf("unvalidated unit reached journalctl: %q", arg)
				}
			}
		}
	})
}

// T-07: huge journal lines are bounded before redaction. The real runner
// stops reading journalctl at 16 MiB, so 18 entries of ~900 KiB are the
// worst case; they must be processed quickly and still fit the limit.
func TestHugeLogMessagesAreCheap(t *testing.T) {
	if raceEnabled {
		t.Skip("timing test; the race detector distorts it")
	}
	f := newFixture(t, fullConfig)
	huge := strings.Repeat("password=abc ", 70000) // ~900 KiB
	b, _ := json.Marshal(huge)
	f.runner.Respond = func(string, []string) ([]string, string, error) {
		lines := make([]string, 18)
		for k := range lines {
			lines[k] = fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","PRIORITY":"3","MESSAGE":%s}`, 1797000000000000+k, b)
		}
		return lines, "", nil
	}
	start := time.Now()
	out, err := f.app.Call(context.Background(), app.ToolServiceLogs, []byte(`{"service":"nginx.service","lines":200}`))
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	env := out.(model.Envelope[model.ServiceLogs])
	raw, _ := json.Marshal(env)
	if strings.Contains(string(raw), "abc") || !env.Truncated {
		t.Fatal("secret survived or truncation not reported")
	}
}

// Health trimming drops only ok checks and keeps every problem.
func TestHealthOutputLimitKeepsProblems(t *testing.T) {
	var y strings.Builder
	y.WriteString("security:\n  max_response_bytes: 8192\n  allowed_mounts: [\"/\"")
	src := testutil.HealthyHost()
	for k := 0; k < 60; k++ {
		m := fmt.Sprintf("/mnt/volume-with-a-long-name-%02d", k)
		y.WriteString(`, "` + m + `"`)
		src.Mounts[m] = "ext4"
		src.FS[m] = collectors.FSRaw{TotalBytes: 100, FreeBytes: 50, AvailableBytes: 50, InodesTotal: 10, InodesFree: 9}
	}
	src.FS["/mnt/volume-with-a-long-name-59"] = collectors.FSRaw{TotalBytes: 100, FreeBytes: 1, AvailableBytes: 1, InodesTotal: 10, InodesFree: 9}
	y.WriteString("]\n")
	a := app.New(cfg(t, y.String()), testutil.Deps(src, &testutil.Runner{}), nil, slog.LevelInfo)
	env, err := a.SystemHealth(context.Background(), app.EmptyInput{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	text, _ := json.Marshal(string(raw))
	if len(raw)+len(text) > 8192 || !env.Truncated {
		t.Fatalf("size %d truncated %v", len(raw)+len(text), env.Truncated)
	}
	if env.Data.Overall != model.SeverityCritical {
		t.Fatalf("overall %s", env.Data.Overall)
	}
	found := false
	for _, c := range env.Data.Checks {
		if c.Severity == model.SeverityCritical && c.Evidence == "/mnt/volume-with-a-long-name-59" {
			found = true
		}
	}
	if !found {
		t.Fatal("the critical check was dropped")
	}
}
