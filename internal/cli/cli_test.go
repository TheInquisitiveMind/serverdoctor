package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/cli"
	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
	"github.com/TheInquisitiveMind/serverdoctor/internal/testutil"
)

func writeConfig(t *testing.T, y string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, src *testutil.Source, r *testutil.Runner, args ...string) (int, string, string) {
	t.Helper()
	if r == nil {
		r = &testutil.Runner{}
	}
	deps := testutil.Deps(src, r)
	var out, errb bytes.Buffer
	code := cli.Main(args, cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Version: "v0.1.0-test", Deps: &deps})
	return code, out.String(), errb.String()
}

const svcConfig = "server: {name: web-1}\ncollectors: {services: true, logs: true}\nsecurity:\n  allowed_services: [{unit: app.service, required: true}]\n"

// T-09: CLI health with every status: JSON and exit codes 0/1/2/3.
func TestHealthExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		mod     func(*testutil.Source)
		config  string
		state   string
		code    int
		overall model.Severity
	}{
		{"ok", func(*testutil.Source) {}, "", "", 0, model.SeverityOK},
		{"warning", func(s *testutil.Source) { s.Mem = collectors.MemRaw{Total: 100, Available: 15} }, "", "", 1, model.SeverityWarning},
		{"critical", func(s *testutil.Source) { s.CPUSeq = testutil.CPUAt(99) }, "", "", 2, model.SeverityCritical},
		{"critical service", func(*testutil.Source) {}, svcConfig, "failed", 2, model.SeverityCritical},
		{"unknown", func(s *testutil.Source) { s.CPUErr = errors.New("eperm") }, "", "", 3, model.SeverityUnknown},
		{"partial keeps warning", func(s *testutil.Source) {
			s.CPUErr = errors.New("x")
			s.Mem = collectors.MemRaw{Total: 100, Available: 15}
		}, "", "", 1, model.SeverityWarning},
		{"partial keeps critical", func(s *testutil.Source) {
			s.CPUErr = errors.New("x")
			s.Mem = collectors.MemRaw{Total: 100, Available: 1}
		}, "", "", 2, model.SeverityCritical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := testutil.HealthyHost()
			c.mod(src)
			r := &testutil.Runner{}
			if c.state != "" {
				r.Respond = testutil.SystemctlShow(map[string]testutil.UnitState{"app.service": {Load: "loaded", Active: c.state}})
			}
			cfgPath := writeConfig(t, c.config)
			code, out, stderr := run(t, src, r, "health", "--format", "json", "--config", cfgPath)
			if code != c.code {
				t.Fatalf("exit %d, want %d (stderr %s)", code, c.code, stderr)
			}
			var env model.Envelope[model.Health]
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Fatalf("stdout is not JSON: %v\n%s", err, out)
			}
			if env.Data.Overall != c.overall {
				t.Fatalf("overall %s", env.Data.Overall)
			}
			// Text output has the same verdict (fresh source: CPU samples are consumed).
			src2 := testutil.HealthyHost()
			c.mod(src2)
			code2, text, _ := run(t, src2, r, "health", "--config", cfgPath)
			if code2 != c.code || !strings.Contains(text, strings.ToUpper(string(c.overall))) {
				t.Fatalf("text output: %d %s", code2, text)
			}
		})
	}
}

func TestHealthExecutionErrorIs3(t *testing.T) {
	code, _, stderr := run(t, testutil.HealthyHost(), nil, "health", "--config", "/nonexistent/config.yaml")
	if code != 3 || !strings.Contains(stderr, "not found") {
		t.Fatalf("code %d stderr %s", code, stderr)
	}
}

func TestReport(t *testing.T) {
	code, out, _ := run(t, testutil.HealthyHost(), nil, "report", "--format", "json", "--config", writeConfig(t, ""))
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var r model.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.SystemInfo.Data.Distro == "" || r.SystemHealth.Data == nil {
		t.Fatalf("report %+v", r)
	}
}

func TestInfoText(t *testing.T) {
	code, out, _ := run(t, testutil.HealthyHost(), nil, "info", "--config", writeConfig(t, ""))
	if code != 0 || !strings.Contains(out, "Debian GNU/Linux 13") || !strings.Contains(out, "1h 0m") {
		t.Fatalf("%d %s", code, out)
	}
}

// F-09: the CLI gives results equivalent to MCP and keeps the same policy.
func TestCallSharesPolicy(t *testing.T) {
	r := &testutil.Runner{Respond: testutil.SystemctlShow(nil)}
	cfgPath := writeConfig(t, svcConfig)
	code, out, _ := run(t, testutil.HealthyHost(), r, "call", "service_status", `{"service":"app.service"}`, "--config", cfgPath)
	if code != 0 || !strings.Contains(out, `"unit": "app.service"`) {
		t.Fatalf("%d %s", code, out)
	}
	code, _, stderr := run(t, testutil.HealthyHost(), r, "call", "service_status", `{"service":"sshd.service"}`, "--config", cfgPath)
	if code != 3 || !strings.Contains(stderr, "FORBIDDEN") {
		t.Fatalf("%d %s", code, stderr)
	}
	code, _, stderr = run(t, testutil.HealthyHost(), r, "call", "service_status", `{"service":"app.service"}`, "--config", writeConfig(t, ""))
	if code != 3 || !strings.Contains(stderr, "not an enabled tool") {
		t.Fatalf("disabled tool: %d %s", code, stderr)
	}
	if r.CallCount() != 1 {
		t.Fatalf("subprocess calls: %d", r.CallCount())
	}
}

func TestConfigValidate(t *testing.T) {
	code, out, _ := run(t, nil, nil, "config", "validate", "--config", writeConfig(t, svcConfig))
	if code != 0 || !strings.Contains(out, "configuration OK") || !strings.Contains(out, "service_logs") {
		t.Fatalf("%d %s", code, out)
	}
	code, _, stderr := run(t, nil, nil, "config", "validate", "--config", writeConfig(t, "server: {bogus: 1}\n"))
	if code != 3 || !strings.Contains(stderr, "bogus") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestVersionAndUsage(t *testing.T) {
	code, out, _ := run(t, nil, nil, "version")
	if code != 0 || !strings.Contains(out, "v0.1.0-test") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := run(t, nil, nil); code != 3 {
		t.Fatal("no command must exit 3")
	}
	if code, _, _ := run(t, nil, nil, "rm", "-rf"); code != 3 {
		t.Fatal("unknown command must exit 3")
	}
}

func TestDoctor(t *testing.T) {
	r := &testutil.Runner{Respond: testutil.SystemctlShow(map[string]testutil.UnitState{"app.service": {Load: "loaded", Active: "active"}})}
	code, out, _ := run(t, testutil.HealthyHost(), r, "doctor", "--format", "json", "--config", writeConfig(t, svcConfig))
	var rep app.DoctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != 0 || !rep.OK {
		t.Fatalf("%d %+v", code, rep)
	}
	src := testutil.HealthyHost()
	src.MemErr = errors.New("eperm")
	code, out, _ = run(t, src, r, "doctor", "--config", writeConfig(t, svcConfig))
	if code != 3 || !strings.Contains(out, "[FAIL] memory") {
		t.Fatalf("%d %s", code, out)
	}
}

// serve writes nothing but MCP to stdout and exits on EOF.
func TestServeEOF(t *testing.T) {
	code, out, stderr := run(t, testutil.HealthyHost(), nil, "serve", "--config", writeConfig(t, ""))
	if code != 0 || out != "" {
		t.Fatalf("code %d stdout %q stderr %s", code, out, stderr)
	}
}
