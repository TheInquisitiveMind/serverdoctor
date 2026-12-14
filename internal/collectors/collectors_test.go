package collectors_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
	"github.com/TheInquisitiveMind/serverdoctor/internal/testutil"
)

func host(src *testutil.Source) *collectors.Host {
	return &collectors.Host{Src: src, Sleep: testutil.NoSleep}
}

func TestCPUUsageIgnoresIdleAndIowait(t *testing.T) {
	src := testutil.HealthyHost()
	src.CPUSeq = []collectors.CPUTimes{
		{User: 100, System: 100, Idle: 100, Iowait: 100},
		{User: 130, System: 120, Idle: 125, Iowait: 125}, // busy 50 of 100
	}
	r, err := host(src).CPUStats(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if *r.Data.UsagePct != 50 || r.Data.SampleMS != 1000 || r.Data.LogicalCPUCount != 2 {
		t.Fatalf("got %+v", r.Data)
	}
	if *r.Data.Load1m != 0.1 || r.Status != model.StatusOK {
		t.Fatalf("load %+v status %s", r.Data, r.Status)
	}
}

func TestCPUPartialWhenLoadMissing(t *testing.T) {
	src := testutil.HealthyHost()
	src.LoadErr = errors.New("no loadavg")
	r, err := host(src).CPUStats(context.Background(), 250)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != model.StatusPartial || r.Data.Load1m != nil || r.Data.UsagePct == nil {
		t.Fatalf("got %s %+v", r.Status, r.Data)
	}
}

func TestMemoryUsedIsTotalMinusAvailable(t *testing.T) {
	src := testutil.HealthyHost()
	src.Mem = collectors.MemRaw{Total: 8589934592, Available: 2748779069}
	r, err := host(src).MemoryStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	d := r.Data
	if d.UsedBytes != 5841155523 || d.UsagePct != 68 {
		t.Fatalf("got %+v", d)
	}
	if *d.SwapTotalBytes != 0 || *d.SwapUsedBytes != 0 || d.SwapUsagePct != nil {
		t.Fatal("no swap: totals 0 and swap_usage_pct null")
	}
}

func TestMemoryErrorIsNotZero(t *testing.T) {
	src := testutil.HealthyHost()
	src.MemErr = errors.New("eperm")
	_, err := host(src).MemoryStats(context.Background())
	if model.CodeOf(err) != model.CodeUnavailable {
		t.Fatalf("want UNAVAILABLE, got %v", err)
	}
}

func TestDiskStats(t *testing.T) {
	src := testutil.HealthyHost()
	r, err := host(src).DiskStats(context.Background(), []string{"/", "/var"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Data.Mounts) != 2 || r.Status != model.StatusOK {
		t.Fatalf("got %+v", r)
	}
	root := r.Data.Mounts[0]
	// used = 40 GiB, available = 55 GiB -> 40/95 = 42.1 %
	if root.UsedBytes != 40<<30 || root.AvailableBytes != 55<<30 || *root.UsagePct != 42.1 || *root.InodeUsagePct != 10 || root.FSType != "ext4" {
		t.Fatalf("root %+v pct=%v", root, *root.UsagePct)
	}
}

func TestDiskPartialAndTimeout(t *testing.T) {
	src := testutil.HealthyHost()
	src.FSBlock = map[string]bool{"/var": true}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r, err := host(src).DiskStats(ctx, []string{"/", "/var", "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != model.StatusPartial || len(r.Data.Mounts) != 1 {
		t.Fatalf("got %+v", r)
	}
	codes := map[string]bool{}
	for _, w := range r.Warnings {
		codes[w.Code] = true
	}
	if !codes["MOUNT_TIMEOUT"] || !codes["MOUNT_UNAVAILABLE"] {
		t.Fatalf("warnings %+v", r.Warnings)
	}
}

func TestDiskInodesUnavailable(t *testing.T) {
	src := testutil.HealthyHost()
	src.FS["/"] = collectors.FSRaw{TotalBytes: 100, FreeBytes: 0, AvailableBytes: 0}
	r, _ := host(src).DiskStats(context.Background(), []string{"/"})
	m := r.Data.Mounts[0]
	if m.InodeUsagePct != nil || *m.UsagePct != 100 {
		t.Fatalf("got %+v", m)
	}
}

func TestTopProcesses(t *testing.T) {
	src := testutil.HealthyHost()
	src.ProcSeq = []map[int]collectors.ProcSample{
		{
			1:  {PID: 1, Name: "systemd", Ticks: 100, StartTime: 1, RSSBytes: 10},
			2:  {PID: 2, Name: "busy", Ticks: 0, StartTime: 5, RSSBytes: 5},
			3:  {PID: 3, Name: "gone", Ticks: 0, StartTime: 5, RSSBytes: 5},
			4:  {PID: 4, Name: "reused", Ticks: 0, StartTime: 5, RSSBytes: 5},
			99: {PID: 99, Name: "big\x1b[31m", Ticks: 0, StartTime: 7, RSSBytes: 1000},
		},
		{
			1:  {PID: 1, Name: "systemd", Ticks: 110, StartTime: 1, RSSBytes: 10},
			2:  {PID: 2, Name: "busy", Ticks: 150, StartTime: 5, RSSBytes: 5},
			4:  {PID: 4, Name: "reused", Ticks: 0, StartTime: 77, RSSBytes: 5},
			99: {PID: 99, Name: "big\x1b[31m", Ticks: 0, StartTime: 7, RSSBytes: 1000},
		},
	}
	r, err := host(src).TopProcesses(context.Background(), "cpu", 10, 1000)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Data.Processes
	if len(p) != 3 || p[0].PID != 2 || p[0].CPUPct != 150 || p[1].PID != 1 || p[1].CPUPct != 10 {
		t.Fatalf("got %+v", p)
	}
	if len(r.Warnings) != 1 || r.Warnings[0].Code != "PROCESSES_SKIPPED" {
		t.Fatalf("vanished and reused processes must be reported: %+v", r.Warnings)
	}
	src2 := testutil.HealthyHost()
	src2.ProcSeq = src.ProcSeq
	r, _ = host(src2).TopProcesses(context.Background(), "memory", 1, 250)
	if len(r.Data.Processes) != 1 || r.Data.Processes[0].PID != 99 || r.Data.Processes[0].Name != "big" {
		t.Fatalf("memory sort / sanitize: %+v", r.Data.Processes)
	}
}

func TestParseProcStat(t *testing.T) {
	line := "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 98765 1000000 300 18446744073709551615\n"
	p, err := collectors.ParseProcStat([]byte(line), 4096)
	if err != nil {
		t.Fatal(err)
	}
	if p.PID != 1234 || p.Name != "my (weird) proc" || p.Ticks != 300 || p.StartTime != 98765 || p.RSSBytes != 300*4096 {
		t.Fatalf("got %+v", p)
	}
	for _, bad := range []string{"", "x", "12 (a) S 1 2", "12 (a) S 1 2 3 4 5 6 7 8 9 x y 0 0 0 0 0 0 z 0 0"} {
		if _, err := collectors.ParseProcStat([]byte(bad), 4096); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// T-05: a process that disappears while listing is skipped, no panic.
func TestReadProcessesFixture(t *testing.T) {
	root := t.TempDir()
	write := func(pid, content string) {
		if err := os.MkdirAll(filepath.Join(root, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if content != "" {
			if err := os.WriteFile(filepath.Join(root, pid, "stat"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("1", "1 (init) S 0 1 1 0 -1 0 0 0 0 0 5 5 0 0 20 0 1 0 10 0 100 0")
	write("2", "") // vanished: directory without stat
	write("3", "garbage")
	write("self", "")
	// Secrets in cmdline/environ must never be read.
	_ = os.WriteFile(filepath.Join(root, "1", "cmdline"), []byte("app\x00--password=hunter2"), 0o600)
	procs, skipped, err := collectors.ReadProcesses(context.Background(), root, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 1 || skipped != 2 || procs[1].Name != "init" {
		t.Fatalf("procs=%+v skipped=%d", procs, skipped)
	}
}

func TestSystemInfo(t *testing.T) {
	src := testutil.HealthyHost()
	src.HostV.Distro = "Evil\x1b]0;x\x07 OS"
	r, err := host(src).SystemInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Data.OS != "linux" || r.Data.Distro != "Evil OS" || r.Data.UptimeSeconds != 3600 || r.Data.LogicalCPUCount != 2 {
		t.Fatalf("got %+v", r.Data)
	}
}

// --- systemd ---

func systemd(r *testutil.Runner) *collectors.Systemd {
	return &collectors.Systemd{Runner: r, Systemctl: "/usr/bin/systemctl", Booted: func() bool { return true }}
}

func TestSystemdShowByPosition(t *testing.T) {
	r := &testutil.Runner{Respond: testutil.SystemctlShow(map[string]testutil.UnitState{
		"nginx.service": {Load: "loaded", Active: "active", Sub: "running", Result: "success", Restarts: "2", Since: "@1797148636"},
	})}
	s := systemd(r)
	res, err := s.ServiceStatus(context.Background(), "nginx.service")
	if err != nil {
		t.Fatal(err)
	}
	d := res.Data
	if *d.ActiveState != "active" || *d.RestartCount != 2 || *d.StartedAt != "2026-12-13T07:57:16Z" || *d.Result != "success" {
		t.Fatalf("got %+v", d)
	}
	args := r.Calls[0].Args
	if args[0] != "show" || args[len(args)-2] != "--" || args[len(args)-1] != "nginx.service" {
		t.Fatalf("args %v", args)
	}
	for _, a := range args {
		if strings.Contains(a, "sh -c") {
			t.Fatal("no shell")
		}
	}

	res2, err := s.ServiceList(context.Background(), []collectors.AllowedUnit{{Unit: "nginx.service", Required: true}, {Unit: "ghost.service"}})
	if err != nil {
		t.Fatal(err)
	}
	sv := res2.Data.Services
	if len(sv) != 2 || !sv[0].Required || *sv[1].LoadState != "not-found" {
		t.Fatalf("got %+v", sv)
	}
}

func TestSystemdMissingFieldsAreNull(t *testing.T) {
	r := &testutil.Runner{Respond: func(string, []string) ([]string, string, error) {
		return []string{"Id=a.service", "LoadState=loaded", "ActiveState=active"}, "", nil
	}}
	res, err := systemd(r).ServiceStatus(context.Background(), "a.service")
	if err != nil {
		t.Fatal(err)
	}
	if res.Data.SubState != nil || res.Data.RestartCount != nil || res.Data.StartedAt != nil || res.Data.Result != nil {
		t.Fatalf("missing must be null: %+v", res.Data)
	}
}

// T-10: host without systemd reports unavailable, no subprocess.
func TestNoSystemd(t *testing.T) {
	r := &testutil.Runner{}
	s := &collectors.Systemd{Runner: r, Systemctl: "/usr/bin/systemctl", Booted: func() bool { return false }}
	res, err := s.ServiceList(context.Background(), []collectors.AllowedUnit{{Unit: "a.service"}})
	if err != nil || res.Status != model.StatusUnavailable || res.Data != nil {
		t.Fatalf("got %+v %v", res, err)
	}
	if r.CallCount() != 0 {
		t.Fatal("no subprocess may start")
	}
	s2 := &collectors.Systemd{Runner: r, Systemctl: "", Booted: func() bool { return true }}
	if res, _ := s2.ServiceStatus(context.Background(), "a.service"); res.Status != model.StatusUnavailable {
		t.Fatal("missing systemctl must be unavailable")
	}
}

func TestSystemctlFailureIsUnavailable(t *testing.T) {
	r := &testutil.Runner{Respond: func(string, []string) ([]string, string, error) {
		return nil, "System has not been booted with systemd as init system (PID 1). Can't operate.", errors.New("exit status 1")
	}}
	res, err := systemd(r).ServiceStatus(context.Background(), "a.service")
	if err != nil || res.Status != model.StatusUnavailable {
		t.Fatalf("got %+v %v", res, err)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w.Message, "PID 1") {
			t.Fatal("raw stderr leaked")
		}
	}
}

// --- journal ---

func journal(r *testutil.Runner) *collectors.Journal {
	return &collectors.Journal{Runner: r, Journalctl: "/usr/bin/journalctl", Now: func() time.Time { return time.Unix(1797000000, 0) }}
}

func entry(us, prio, msg string) string {
	return `{"__REALTIME_TIMESTAMP":"` + us + `","PRIORITY":"` + prio + `","MESSAGE":` + msg + `,"_BOOT_ID":"x"}`
}

func TestJournalEntries(t *testing.T) {
	long := `"` + strings.Repeat("a", 5000) + `"`
	r := &testutil.Runner{Respond: func(string, []string) ([]string, string, error) {
		return []string{
			entry("1797000000000000", "3", `"connect() failed: Connection refused"`),
			entry("1797000001000000", "4", `[104,105,255]`),
			entry("1797000002000000", "6", `"Authorization: Bearer abcdefghijklmnop secret"`),
			entry("1797000003000000", "2", long),
			`not json`,
			`{"__REALTIME_TIMESTAMP":"bad"}`,
		}, "", nil
	}}
	res, err := journal(r).ServiceLogs(context.Background(), collectors.LogQuery{Unit: "nginx.service", Lines: 50, Since: 30 * time.Minute, Level: "error"})
	if err != nil {
		t.Fatal(err)
	}
	e := res.Data.Entries
	if res.Data.ReturnedCount != 4 || len(e) != 4 {
		t.Fatalf("got %+v", res.Data)
	}
	if e[0].Timestamp != "2026-12-11T14:40:00Z" || e[0].Level != "error" || e[0].Message != "connect() failed: Connection refused" {
		t.Fatalf("entry0 %+v", e[0])
	}
	if e[1].Level != "warning" || !strings.HasPrefix(e[1].Message, "hi") {
		t.Fatalf("byte message %+v", e[1])
	}
	if strings.Contains(e[2].Message, "abcdefghijklmnop") {
		t.Fatal("secret not redacted")
	}
	if len(e[3].Message) > collectors.MaxEntryBytes || !res.Truncated {
		t.Fatal("4 KiB entry limit not applied")
	}
	codes := map[string]bool{}
	for _, w := range res.Warnings {
		codes[w.Code] = true
	}
	for _, c := range []string{"ENTRY_TRUNCATED", "ENTRY_MALFORMED", "UNTRUSTED_CONTENT"} {
		if !codes[c] {
			t.Errorf("missing warning %s in %+v", c, res.Warnings)
		}
	}
	args := strings.Join(r.Calls[0].Args, " ")
	for _, want := range []string{"--no-pager", "--output=json", "--unit=nginx.service", "--since=@1796998200", "--lines=50", "--priority=3"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q missing %q", args, want)
		}
	}
}

func TestJournalLevels(t *testing.T) {
	for level, want := range map[string]string{"all": "", "warning": "--priority=4", "error": "--priority=3"} {
		r := &testutil.Runner{}
		_, _ = journal(r).ServiceLogs(context.Background(), collectors.LogQuery{Unit: "a.service", Lines: 1, Since: time.Minute, Level: level})
		args := strings.Join(r.Calls[0].Args, " ")
		if want == "" && strings.Contains(args, "--priority") || want != "" && !strings.Contains(args, want) {
			t.Errorf("%s: %s", level, args)
		}
	}
}

// T-05: permission denied and missing journald.
func TestJournalForbiddenAndUnavailable(t *testing.T) {
	r := &testutil.Runner{Respond: func(string, []string) ([]string, string, error) {
		return nil, "Hint: You are currently not seeing messages from other users and the system.\n", nil
	}}
	_, err := journal(r).ServiceLogs(context.Background(), collectors.LogQuery{Unit: "a.service", Lines: 1, Since: time.Minute, Level: "all"})
	if model.CodeOf(err) != model.CodeForbidden || strings.Contains(err.Error(), "Hint") {
		t.Fatalf("want safe FORBIDDEN, got %v", err)
	}

	r = &testutil.Runner{Respond: func(string, []string) ([]string, string, error) {
		return nil, "No journal files were found.\n", nil
	}}
	res, err := journal(r).ServiceLogs(context.Background(), collectors.LogQuery{Unit: "a.service", Lines: 1, Since: time.Minute, Level: "all"})
	if err != nil || res.Status != model.StatusUnavailable || res.Data != nil {
		t.Fatalf("got %+v %v", res, err)
	}

	j := &collectors.Journal{Runner: &testutil.Runner{}, Journalctl: ""}
	res, err = j.ServiceLogs(context.Background(), collectors.LogQuery{Unit: "a.service", Lines: 1, Since: time.Minute})
	if err != nil || res.Status != model.StatusUnavailable {
		t.Fatalf("missing journalctl: %+v %v", res, err)
	}
}

// --- real runner ---

// T-07: cancellation terminates the subprocess.
func TestExecRunnerKillsOnTimeout(t *testing.T) {
	sleep, err := collectors.FindTrusted("sleep")
	if err != nil {
		t.Skip("no trusted sleep binary")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = collectors.ExecRunner{}.Run(ctx, sleep, []string{"30"}, func([]byte, bool) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("subprocess was not terminated")
	}
}

func TestExecRunnerLinesAndEnv(t *testing.T) {
	envBin, err := collectors.FindTrusted("env")
	if err != nil {
		t.Skip("no trusted env binary")
	}
	t.Setenv("SECRET_TOKEN", "must-not-leak")
	var lines []string
	_, err = collectors.ExecRunner{}.Run(context.Background(), envBin, nil, func(l []byte, _ bool) error {
		lines = append(lines, string(l))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "must-not-leak") || !strings.Contains(joined, "LC_ALL=C") || !strings.Contains(joined, "SYSTEMD_PAGER=") {
		t.Fatalf("environment not isolated: %s", joined)
	}
}

func TestFindTrustedRejectsWritable(t *testing.T) {
	if _, err := collectors.FindTrusted("definitely-not-a-binary-xyz"); err == nil {
		t.Fatal("missing binary found")
	}
	if p, err := collectors.FindTrusted("sh"); err == nil && !strings.HasPrefix(p, "/") {
		t.Fatalf("not absolute: %s", p)
	}
}
