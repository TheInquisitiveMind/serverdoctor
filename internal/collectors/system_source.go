package collectors

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"golang.org/x/sys/unix"
)

// userHZ is the unit of /proc/<pid>/stat times. Linux exposes USER_HZ=100 to
// userspace on every supported architecture, independent of CONFIG_HZ.
const userHZ = 100

// SystemSource reads the local host through gopsutil and /proc.
// Processes are read directly from /proc/<pid>/stat so that argv and
// environment are never touched.
type SystemSource struct {
	// ProcRoot is the procfs mount, "/proc" by default.
	ProcRoot string
	// OSReleasePath is "/etc/os-release" by default.
	OSReleasePath string
}

// NewSystemSource returns a source for the real host.
func NewSystemSource() *SystemSource {
	return &SystemSource{ProcRoot: "/proc", OSReleasePath: "/etc/os-release"}
}

func (s *SystemSource) Host(ctx context.Context) (HostRaw, error) {
	var h HostRaw
	var errs []error
	h.Distro = s.distro(ctx)
	if v, err := host.KernelVersionWithContext(ctx); err == nil {
		h.Kernel = v
	} else {
		errs = append(errs, err)
	}
	if v, err := host.KernelArch(); err == nil {
		h.Arch = v
	} else {
		errs = append(errs, err)
	}
	if v, err := host.UptimeWithContext(ctx); err == nil {
		h.UptimeSeconds = v
	} else {
		errs = append(errs, err)
	}
	return h, errors.Join(errs...)
}

// distro returns PRETTY_NAME from os-release, falling back to gopsutil.
func (s *SystemSource) distro(ctx context.Context) string {
	if f, err := os.Open(s.OSReleasePath); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if ok && k == "PRETTY_NAME" {
				if u, err := strconv.Unquote(v); err == nil {
					return u
				}
				return strings.Trim(v, `"'`)
			}
		}
	}
	platform, _, version, err := host.PlatformInformationWithContext(ctx)
	if err != nil || platform == "" {
		return ""
	}
	return strings.TrimSpace(platform + " " + version)
}

func (s *SystemSource) CPUCount(ctx context.Context) (int, error) {
	return cpu.CountsWithContext(ctx, true)
}

func (s *SystemSource) CPUTimes(ctx context.Context) (CPUTimes, error) {
	ts, err := cpu.TimesWithContext(ctx, false)
	if err != nil {
		return CPUTimes{}, err
	}
	if len(ts) == 0 {
		return CPUTimes{}, errors.New("no cpu times")
	}
	t := ts[0]
	return CPUTimes{
		User: t.User, Nice: t.Nice, System: t.System, Idle: t.Idle,
		Iowait: t.Iowait, Irq: t.Irq, Softirq: t.Softirq, Steal: t.Steal,
	}, nil
}

func (s *SystemSource) Load(ctx context.Context) (LoadRaw, error) {
	a, err := load.AvgWithContext(ctx)
	if err != nil {
		return LoadRaw{}, err
	}
	return LoadRaw{Load1: a.Load1, Load5: a.Load5, Load15: a.Load15}, nil
}

func (s *SystemSource) Memory(ctx context.Context) (MemRaw, error) {
	v, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return MemRaw{}, err
	}
	if v.Total == 0 {
		return MemRaw{}, errors.New("memory total is zero")
	}
	return MemRaw{Total: v.Total, Available: v.Available}, nil
}

func (s *SystemSource) Swap(ctx context.Context) (SwapRaw, error) {
	v, err := mem.SwapMemoryWithContext(ctx)
	if err != nil {
		return SwapRaw{}, err
	}
	return SwapRaw{Total: v.Total, Free: v.Free}, nil
}

func (s *SystemSource) MountTypes(ctx context.Context) (map[string]string, error) {
	parts, err := disk.PartitionsWithContext(ctx, true)
	if err != nil && len(parts) == 0 {
		return nil, err
	}
	m := make(map[string]string, len(parts))
	for _, p := range parts {
		// Later entries shadow earlier ones mounted on the same path.
		m[p.Mountpoint] = p.Fstype
	}
	return m, nil
}

func (s *SystemSource) StatFS(ctx context.Context, path string) (FSRaw, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return FSRaw{}, err
	}
	bs := uint64(st.Bsize)
	return FSRaw{
		TotalBytes:     st.Blocks * bs,
		FreeBytes:      st.Bfree * bs,
		AvailableBytes: st.Bavail * bs,
		InodesTotal:    st.Files,
		InodesFree:     st.Ffree,
	}, nil
}

func (s *SystemSource) ClockTicks() float64 { return userHZ }

func (s *SystemSource) Processes(ctx context.Context) (map[int]ProcSample, int, error) {
	return ReadProcesses(ctx, s.ProcRoot, int64(os.Getpagesize()))
}

// ReadProcesses lists processes from a procfs tree. It reads only
// /proc/<pid>/stat; argv (cmdline) and environ are never opened.
func ReadProcesses(ctx context.Context, root string, pageSize int64) (map[int]ProcSample, int, error) {
	d, err := os.Open(root)
	if err != nil {
		return nil, 0, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, 0, err
	}
	procs := make(map[int]ProcSample, len(names))
	skipped := 0
	for i, n := range names {
		if i%64 == 0 && ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		pid, err := strconv.Atoi(n)
		if err != nil || pid <= 0 {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, n, "stat"))
		if err != nil {
			skipped++ // vanished or not readable
			continue
		}
		p, err := ParseProcStat(data, pageSize)
		if err != nil {
			skipped++
			continue
		}
		procs[pid] = p
	}
	return procs, skipped, nil
}

// ParseProcStat parses the content of /proc/<pid>/stat.
func ParseProcStat(data []byte, pageSize int64) (ProcSample, error) {
	s := string(data)
	open := strings.IndexByte(s, '(')
	closing := strings.LastIndexByte(s, ')')
	if open < 1 || closing < open {
		return ProcSample{}, errors.New("malformed stat")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(s[:open]))
	if err != nil {
		return ProcSample{}, fmt.Errorf("malformed pid: %w", err)
	}
	name := s[open+1 : closing]
	// Fields after the command name start at field 3 (state).
	rest := strings.Fields(s[closing+1:])
	const (
		idxUtime = 14 - 3
		idxStime = 15 - 3
		idxStart = 22 - 3
		idxRSS   = 24 - 3
	)
	if len(rest) <= idxRSS {
		return ProcSample{}, errors.New("short stat")
	}
	utime, err1 := strconv.ParseUint(rest[idxUtime], 10, 64)
	stime, err2 := strconv.ParseUint(rest[idxStime], 10, 64)
	start, err3 := strconv.ParseUint(rest[idxStart], 10, 64)
	rss, err4 := strconv.ParseInt(rest[idxRSS], 10, 64)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return ProcSample{}, fmt.Errorf("malformed stat numbers: %w", err)
	}
	if rss < 0 {
		rss = 0
	}
	return ProcSample{PID: pid, Name: name, Ticks: utime + stime, StartTime: start, RSSBytes: rss * pageSize}, nil
}
