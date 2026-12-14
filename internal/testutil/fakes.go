// Package testutil provides fake data sources and command runners so that
// every layer can be tested without touching the real host.
package testutil

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
)

// Source is a configurable collectors.Source.
type Source struct {
	HostV     collectors.HostRaw
	HostErr   error
	CPUs      int
	CPUSeq    []collectors.CPUTimes // returned in order, last one repeats
	CPUErr    error
	LoadV     collectors.LoadRaw
	LoadErr   error
	Mem       collectors.MemRaw
	MemErr    error
	SwapV     collectors.SwapRaw
	SwapErr   error
	Mounts    map[string]string
	MountsErr error
	FS        map[string]collectors.FSRaw
	FSErr     map[string]error
	FSBlock   map[string]bool // StatFS blocks until ctx is done
	ProcSeq   []map[int]collectors.ProcSample
	ProcErr   error

	mu      sync.Mutex
	cpuCall int
	prCall  int
}

func (s *Source) Host(context.Context) (collectors.HostRaw, error) { return s.HostV, s.HostErr }
func (s *Source) CPUCount(context.Context) (int, error) {
	if s.CPUs == 0 {
		return 0, errors.New("no cpus")
	}
	return s.CPUs, nil
}

func (s *Source) CPUTimes(context.Context) (collectors.CPUTimes, error) {
	if s.CPUErr != nil {
		return collectors.CPUTimes{}, s.CPUErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.CPUSeq) == 0 {
		return collectors.CPUTimes{}, errors.New("no cpu data")
	}
	i := min(s.cpuCall, len(s.CPUSeq)-1)
	s.cpuCall++
	return s.CPUSeq[i], nil
}

func (s *Source) Load(context.Context) (collectors.LoadRaw, error)  { return s.LoadV, s.LoadErr }
func (s *Source) Memory(context.Context) (collectors.MemRaw, error) { return s.Mem, s.MemErr }
func (s *Source) Swap(context.Context) (collectors.SwapRaw, error)  { return s.SwapV, s.SwapErr }
func (s *Source) MountTypes(context.Context) (map[string]string, error) {
	return s.Mounts, s.MountsErr
}

func (s *Source) StatFS(ctx context.Context, p string) (collectors.FSRaw, error) {
	if s.FSBlock[p] {
		<-ctx.Done()
		return collectors.FSRaw{}, ctx.Err()
	}
	if err := s.FSErr[p]; err != nil {
		return collectors.FSRaw{}, err
	}
	fs, ok := s.FS[p]
	if !ok {
		return collectors.FSRaw{}, errors.New("no such file or directory")
	}
	return fs, nil
}

func (s *Source) Processes(context.Context) (map[int]collectors.ProcSample, int, error) {
	if s.ProcErr != nil {
		return nil, 0, s.ProcErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ProcSeq) == 0 {
		return map[int]collectors.ProcSample{}, 0, nil
	}
	i := min(s.prCall, len(s.ProcSeq)-1)
	s.prCall++
	return s.ProcSeq[i], 0, nil
}

func (s *Source) ClockTicks() float64 { return 100 }

// CPUAt builds two CPU snapshots whose delta has the given busy percentage.
func CPUAt(busyPct float64) []collectors.CPUTimes {
	return []collectors.CPUTimes{
		{User: 1000, Idle: 1000},
		{User: 1000 + busyPct, Idle: 1000 + (100 - busyPct)},
	}
}

// Call is one recorded Runner invocation.
type Call struct {
	Bin  string
	Args []string
}

// Runner is a fake collectors.Runner. Respond returns stdout lines, stderr
// and an error for a call.
type Runner struct {
	Respond func(bin string, args []string) (stdout []string, stderr string, err error)
	// Delay makes every call wait (respecting ctx), for timeout tests.
	Delay time.Duration

	mu    sync.Mutex
	Calls []Call
}

func (r *Runner) Run(ctx context.Context, bin string, args []string, onLine func([]byte, bool) error) (string, error) {
	r.mu.Lock()
	r.Calls = append(r.Calls, Call{Bin: bin, Args: append([]string(nil), args...)})
	r.mu.Unlock()
	if r.Delay > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(r.Delay):
		}
	}
	if r.Respond == nil {
		return "", nil
	}
	lines, stderr, err := r.Respond(bin, args)
	for _, l := range lines {
		if err := onLine([]byte(l), len(l) > 1<<20); err != nil {
			return stderr, err
		}
	}
	return stderr, err
}

// CallCount returns the number of recorded calls.
func (r *Runner) CallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.Calls)
}

// UnitState is the fake state of one unit for SystemctlShow.
type UnitState struct {
	Load, Active, Sub, Result, Restarts, Since string
}

// SystemctlShow answers "systemctl show" from a map of unit states;
// unknown units are reported as not-found, like systemctl does.
func SystemctlShow(units map[string]UnitState) func(string, []string) ([]string, string, error) {
	return func(_ string, args []string) ([]string, string, error) {
		var out []string
		dash := false
		first := true
		for _, a := range args {
			if a == "--" {
				dash = true
				continue
			}
			if !dash {
				continue
			}
			if !first {
				out = append(out, "")
			}
			first = false
			u, ok := units[a]
			if !ok {
				u = UnitState{Load: "not-found", Active: "inactive", Sub: "dead", Result: "success", Restarts: "0"}
			}
			out = append(out,
				"Id="+a, "LoadState="+u.Load, "ActiveState="+u.Active, "SubState="+u.Sub,
				"ActiveEnterTimestamp="+u.Since, "Result="+u.Result, "NRestarts="+u.Restarts)
		}
		return out, "", nil
	}
}

// HealthyHost returns a source describing a calm host.
func HealthyHost() *Source {
	return &Source{
		HostV:  collectors.HostRaw{Distro: "Debian GNU/Linux 13 (trixie)", Kernel: "6.12.0", Arch: "x86_64", UptimeSeconds: 3600},
		CPUs:   2,
		CPUSeq: CPUAt(10),
		LoadV:  collectors.LoadRaw{Load1: 0.1, Load5: 0.2, Load15: 0.3},
		Mem:    collectors.MemRaw{Total: 8 << 30, Available: 6 << 30},
		SwapV:  collectors.SwapRaw{Total: 0, Free: 0},
		Mounts: map[string]string{"/": "ext4", "/var": "xfs"},
		FS: map[string]collectors.FSRaw{
			"/":    {TotalBytes: 100 << 30, FreeBytes: 60 << 30, AvailableBytes: 55 << 30, InodesTotal: 1000, InodesFree: 900},
			"/var": {TotalBytes: 50 << 30, FreeBytes: 40 << 30, AvailableBytes: 40 << 30, InodesTotal: 1000, InodesFree: 500},
		},
		ProcSeq: []map[int]collectors.ProcSample{
			{1: {PID: 1, Name: "systemd", Ticks: 100, StartTime: 1, RSSBytes: 10 << 20}, 42: {PID: 42, Name: "nginx", Ticks: 500, StartTime: 9, RSSBytes: 50 << 20}},
			{1: {PID: 1, Name: "systemd", Ticks: 101, StartTime: 1, RSSBytes: 10 << 20}, 42: {PID: 42, Name: "nginx", Ticks: 550, StartTime: 9, RSSBytes: 50 << 20}},
		},
	}
}

// NoSleep is a SleepFunc that returns at once unless ctx is done.
func NoSleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }

// Deps assembles application dependencies around fakes.
func Deps(src collectors.Source, runner collectors.Runner) app.Deps {
	return app.Deps{
		Host:    &collectors.Host{Src: src, Sleep: NoSleep},
		Systemd: &collectors.Systemd{Runner: runner, Systemctl: "/usr/bin/systemctl", Booted: func() bool { return true }},
		Journal: &collectors.Journal{Runner: runner, Journalctl: "/usr/bin/journalctl", Now: func() time.Time { return time.Unix(1797000000, 0) }},
		Now:     time.Now,
	}
}

// IsSystemctl reports whether a recorded call is systemctl.
func IsSystemctl(bin string) bool { return strings.HasSuffix(bin, "/systemctl") }
