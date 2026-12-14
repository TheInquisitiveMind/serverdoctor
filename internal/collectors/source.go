// Package collectors reads diagnostic data from the local Linux host.
//
// Collectors know nothing about MCP or terminal output. Every low level read
// goes through an injectable Source, Runner or sleep function so the
// calculations can be tested with fixtures.
package collectors

import (
	"context"
	"time"
)

// HostRaw is the raw host identification.
type HostRaw struct {
	Distro        string
	Kernel        string
	Arch          string
	UptimeSeconds uint64
}

// MemRaw is the raw memory reading in bytes.
type MemRaw struct {
	Total     uint64
	Available uint64
}

// SwapRaw is the raw swap reading in bytes.
type SwapRaw struct {
	Total uint64
	Free  uint64
}

// CPUTimes are cumulative CPU times of all cores, in seconds.
type CPUTimes struct {
	User, Nice, System, Idle, Iowait, Irq, Softirq, Steal float64
}

// Total is the sum of all accounted states. Guest time is already part of
// user and nice on Linux and is not added again.
func (t CPUTimes) Total() float64 {
	return t.User + t.Nice + t.System + t.Idle + t.Iowait + t.Irq + t.Softirq + t.Steal
}

// Busy is the time that was real CPU work: idle and iowait are not.
func (t CPUTimes) Busy() float64 { return t.Total() - t.Idle - t.Iowait }

// LoadRaw are load averages.
type LoadRaw struct {
	Load1, Load5, Load15 float64
}

// FSRaw is a statfs result in bytes and inodes.
type FSRaw struct {
	TotalBytes     uint64
	FreeBytes      uint64 // free blocks including those reserved for root
	AvailableBytes uint64 // free blocks available to unprivileged users
	InodesTotal    uint64
	InodesFree     uint64
}

// ProcSample is one process at one moment.
type ProcSample struct {
	PID       int
	Name      string
	Ticks     uint64 // utime + stime in clock ticks
	StartTime uint64 // start time in ticks since boot, detects PID reuse
	RSSBytes  int64
}

// Source performs the raw reads. SystemSource is the real implementation.
type Source interface {
	Host(ctx context.Context) (HostRaw, error)
	CPUCount(ctx context.Context) (int, error)
	CPUTimes(ctx context.Context) (CPUTimes, error)
	Load(ctx context.Context) (LoadRaw, error)
	Memory(ctx context.Context) (MemRaw, error)
	Swap(ctx context.Context) (SwapRaw, error)
	// MountTypes maps mount points to filesystem types.
	MountTypes(ctx context.Context) (map[string]string, error)
	StatFS(ctx context.Context, path string) (FSRaw, error)
	// Processes returns visible processes by PID; skipped counts entries that
	// vanished or could not be read while listing.
	Processes(ctx context.Context) (procs map[int]ProcSample, skipped int, err error)
	// ClockTicks is the unit of ProcSample.Ticks per second.
	ClockTicks() float64
}

// SleepFunc waits for d or until ctx is done.
type SleepFunc func(ctx context.Context, d time.Duration) error

// Sleep is the real SleepFunc.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
