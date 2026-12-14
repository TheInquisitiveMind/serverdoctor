package collectors

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
	"github.com/TheInquisitiveMind/serverdoctor/internal/security"
)

// Result is what a collector returns: data (nil when there is none), a
// status, warnings and whether whole records were dropped.
type Result[T any] struct {
	Data      *T
	Status    model.Status
	Warnings  []model.Warning
	Truncated bool
}

func (r *Result[T]) warn(code, msg string) {
	r.Warnings = append(r.Warnings, model.Warning{Code: code, Message: msg})
}

// Host collects host resources.
type Host struct {
	Src   Source
	Sleep SleepFunc
}

// NewHost returns a Host collector reading the real system.
func NewHost() *Host { return &Host{Src: NewSystemSource(), Sleep: Sleep} }

func round(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

func pct(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	v := part / whole * 100
	return round(math.Max(0, math.Min(100, v)), 1)
}

func ptr[T any](v T) *T { return &v }

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// SystemInfo collects system_info.
func (h *Host) SystemInfo(ctx context.Context) (Result[model.SystemInfo], error) {
	var r Result[model.SystemInfo]
	raw, err := h.Src.Host(ctx)
	if err != nil && raw.Kernel == "" && raw.UptimeSeconds == 0 {
		return r, model.Errorf(model.CodeUnavailable, "host information is not readable")
	}
	r.Status = model.StatusOK
	if err != nil {
		r.Status = model.StatusPartial
		r.warn("HOST_INFO_INCOMPLETE", "some host identification fields could not be read")
	}
	n, err := h.Src.CPUCount(ctx)
	if err != nil {
		r.Status = model.StatusPartial
		r.warn("CPU_COUNT_UNAVAILABLE", "logical CPU count could not be read")
	}
	r.Data = &model.SystemInfo{
		OS:              "linux",
		Distro:          security.Sanitize(raw.Distro),
		Kernel:          security.Sanitize(raw.Kernel),
		Arch:            security.Sanitize(raw.Arch),
		UptimeSeconds:   clampInt64(raw.UptimeSeconds),
		LogicalCPUCount: n,
	}
	return r, nil
}

// CPUUsage measures the busy share of all CPUs over sample using the delta
// of cumulative counters. Idle and iowait are not CPU work.
func (h *Host) CPUUsage(ctx context.Context, sample time.Duration) (float64, error) {
	t0, err := h.Src.CPUTimes(ctx)
	if err != nil {
		return 0, err
	}
	if err := h.Sleep(ctx, sample); err != nil {
		return 0, err
	}
	t1, err := h.Src.CPUTimes(ctx)
	if err != nil {
		return 0, err
	}
	total := t1.Total() - t0.Total()
	busy := t1.Busy() - t0.Busy()
	if total <= 0 {
		return 0, errors.New("cpu counters did not advance")
	}
	return pct(busy, total), nil
}

// CPUStats collects cpu_stats.
func (h *Host) CPUStats(ctx context.Context, sampleMS int) (Result[model.CPUStats], error) {
	var r Result[model.CPUStats]
	d := model.CPUStats{SampleMS: sampleMS}
	r.Status = model.StatusOK
	usage, err := h.CPUUsage(ctx, time.Duration(sampleMS)*time.Millisecond)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		r.Status = model.StatusPartial
		r.warn("CPU_USAGE_UNAVAILABLE", "CPU counters could not be sampled")
	} else {
		d.UsagePct = ptr(usage)
	}
	if n, err := h.Src.CPUCount(ctx); err == nil {
		d.LogicalCPUCount = n
	} else {
		r.Status = model.StatusPartial
		r.warn("CPU_COUNT_UNAVAILABLE", "logical CPU count could not be read")
	}
	if l, err := h.Src.Load(ctx); err == nil {
		d.Load1m, d.Load5m, d.Load15m = ptr(round(l.Load1, 2)), ptr(round(l.Load5, 2)), ptr(round(l.Load15, 2))
	} else {
		r.Status = model.StatusPartial
		r.warn("LOAD_UNAVAILABLE", "load averages could not be read")
	}
	if d.UsagePct == nil && d.Load1m == nil {
		return r, model.Errorf(model.CodeUnavailable, "CPU statistics are not readable")
	}
	r.Data = &d
	return r, nil
}

// MemoryStats collects memory_stats. Used is total minus available.
func (h *Host) MemoryStats(ctx context.Context) (Result[model.MemoryStats], error) {
	var r Result[model.MemoryStats]
	m, err := h.Src.Memory(ctx)
	if err != nil {
		return r, model.Errorf(model.CodeUnavailable, "memory statistics are not readable")
	}
	avail := min(m.Available, m.Total)
	used := m.Total - avail
	d := model.MemoryStats{
		TotalBytes:     clampInt64(m.Total),
		AvailableBytes: clampInt64(avail),
		UsedBytes:      clampInt64(used),
		UsagePct:       pct(float64(used), float64(m.Total)),
	}
	r.Status = model.StatusOK
	if s, err := h.Src.Swap(ctx); err == nil {
		free := min(s.Free, s.Total)
		d.SwapTotalBytes = ptr(clampInt64(s.Total))
		d.SwapUsedBytes = ptr(clampInt64(s.Total - free))
		if s.Total > 0 {
			d.SwapUsagePct = ptr(pct(float64(s.Total-free), float64(s.Total)))
		}
	} else {
		r.Status = model.StatusPartial
		r.warn("SWAP_UNAVAILABLE", "swap statistics could not be read")
	}
	r.Data = &d
	return r, nil
}

// MountReading is one allowed mount with an optional error.
type MountReading struct {
	Mount model.Mount
	Err   error
}

// DiskStats collects disk_stats for the allowed mount points only. Each
// statfs runs under the context deadline so one hung filesystem cannot
// block the others.
func (h *Host) DiskStats(ctx context.Context, allowed []string) (Result[model.DiskStats], error) {
	var r Result[model.DiskStats]
	types, err := h.Src.MountTypes(ctx)
	if err != nil {
		types = map[string]string{}
		r.warn("MOUNT_TABLE_UNAVAILABLE", "the mount table could not be read; fs_type is empty")
	}
	readings := h.readMounts(ctx, allowed, types)
	d := model.DiskStats{Mounts: []model.Mount{}}
	failed := 0
	for i, rd := range readings {
		if rd.Err != nil {
			failed++
			code := "MOUNT_UNAVAILABLE"
			if errors.Is(rd.Err, context.DeadlineExceeded) {
				code = "MOUNT_TIMEOUT"
			}
			r.warn(code, "mount "+allowed[i]+" could not be read")
			continue
		}
		if _, isMount := types[allowed[i]]; !isMount && len(types) > 0 {
			r.warn("NOT_A_MOUNTPOINT", allowed[i]+" is not a mount point; values describe the filesystem that contains it")
		}
		d.Mounts = append(d.Mounts, rd.Mount)
	}
	r.Status = model.StatusOK
	switch {
	case len(allowed) > 0 && failed == len(allowed):
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		return r, model.Errorf(model.CodeUnavailable, "no allowed mount point could be read")
	case failed > 0 || err != nil:
		r.Status = model.StatusPartial
	}
	r.Data = &d
	return r, nil
}

func (h *Host) readMounts(ctx context.Context, allowed []string, types map[string]string) []MountReading {
	out := make([]MountReading, len(allowed))
	var wg sync.WaitGroup
	for i, path := range allowed {
		wg.Add(1)
		go func() {
			defer wg.Done()
			type res struct {
				fs  FSRaw
				err error
			}
			ch := make(chan res, 1)
			go func() {
				fs, err := h.Src.StatFS(ctx, path)
				ch <- res{fs, err}
			}()
			select {
			case <-ctx.Done():
				out[i] = MountReading{Err: ctx.Err()}
			case v := <-ch:
				if v.err != nil {
					out[i] = MountReading{Err: v.err}
					return
				}
				out[i] = MountReading{Mount: mountFrom(path, types[path], v.fs)}
			}
		}()
	}
	wg.Wait()
	return out
}

func mountFrom(path, fsType string, fs FSRaw) model.Mount {
	free := min(fs.FreeBytes, fs.TotalBytes)
	used := fs.TotalBytes - free
	avail := min(fs.AvailableBytes, fs.TotalBytes)
	m := model.Mount{
		Mount:          path,
		FSType:         security.Sanitize(fsType),
		TotalBytes:     clampInt64(fs.TotalBytes),
		UsedBytes:      clampInt64(used),
		AvailableBytes: clampInt64(avail),
	}
	if den := used + avail; den > 0 {
		m.UsagePct = ptr(pct(float64(used), float64(den)))
	}
	if fs.InodesTotal > 0 && fs.InodesFree <= fs.InodesTotal {
		m.InodeUsagePct = ptr(pct(float64(fs.InodesTotal-fs.InodesFree), float64(fs.InodesTotal)))
	}
	return m
}

// TopProcesses collects top_processes. CPU is the delta of utime+stime over
// the sample; 100 means one full core. Processes present in only one of the
// two snapshots are skipped; vanished ones produce a warning.
func (h *Host) TopProcesses(ctx context.Context, sortBy string, limit, sampleMS int) (Result[model.TopProcesses], error) {
	var r Result[model.TopProcesses]
	start := time.Now()
	p0, skipped0, err := h.Src.Processes(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		return r, model.Errorf(model.CodeUnavailable, "the process list is not readable")
	}
	if err := h.Sleep(ctx, time.Duration(sampleMS)*time.Millisecond); err != nil {
		return r, err
	}
	p1, skipped1, err := h.Src.Processes(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		return r, model.Errorf(model.CodeUnavailable, "the process list is not readable")
	}
	wall := time.Since(start).Seconds()
	if wall <= 0 {
		wall = float64(sampleMS) / 1000
	}
	// Measure against the nominal sample when the clock is faked or the
	// measured wall time is shorter.
	wall = math.Max(wall, float64(sampleMS)/1000)

	hz := h.Src.ClockTicks()
	vanished := skipped1
	list := make([]model.Process, 0, len(p1))
	for pid, a := range p0 {
		b, ok := p1[pid]
		if !ok || b.StartTime != a.StartTime {
			vanished++
			continue
		}
		var dt uint64
		if b.Ticks > a.Ticks {
			dt = b.Ticks - a.Ticks
		}
		list = append(list, model.Process{
			PID:      pid,
			Name:     security.Sanitize(b.Name),
			CPUPct:   round(float64(dt)/hz/wall*100, 1),
			RSSBytes: b.RSSBytes,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if sortBy == "memory" {
			if a.RSSBytes != b.RSSBytes {
				return a.RSSBytes > b.RSSBytes
			}
		} else {
			if a.CPUPct != b.CPUPct {
				return a.CPUPct > b.CPUPct
			}
			if a.RSSBytes != b.RSSBytes {
				return a.RSSBytes > b.RSSBytes
			}
		}
		return a.PID < b.PID
	})
	if len(list) > limit {
		list = list[:limit]
	}
	r.Status = model.StatusOK
	if vanished > 0 || skipped0 > 0 {
		r.warn("PROCESSES_SKIPPED", "some processes exited or were unreadable during the sample and were skipped")
	}
	r.Data = &model.TopProcesses{Sort: sortBy, SampleMS: sampleMS, Processes: list}
	return r, nil
}
