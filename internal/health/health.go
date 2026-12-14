// Package health evaluates deterministic rules over a snapshot of readings.
// It performs no I/O and has no clock, so every rule is testable.
package health

import (
	"fmt"

	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Check IDs.
const (
	CPUBusy         = "CPU_BUSY"
	MemoryUsed      = "MEMORY_USED"
	DiskUsed        = "DISK_USED"
	InodesUsed      = "INODES_USED"
	SwapUsed        = "SWAP_USED"
	ServiceRequired = "SERVICE_REQUIRED"
	DataMissing     = "DATA_MISSING"
)

// DiskReading is one allowed mount; nil percentages mean "not reported".
type DiskReading struct {
	Mount         string
	UsagePct      *float64
	InodeUsagePct *float64
	Err           bool // the mount could not be read
}

// ServiceReading is the state of one required unit.
type ServiceReading struct {
	Unit        string
	LoadState   string
	ActiveState string
	Err         bool // the state could not be read
}

// Snapshot holds everything the rules need. A nil pointer or Err=true
// marks a mandatory reading that is missing.
type Snapshot struct {
	CPUUsagePct  *float64
	MemUsagePct  *float64
	SwapTotal    *int64 // nil when swap could not be read
	SwapUsagePct *float64
	Disks        []DiskReading
	Services     []ServiceReading
}

// Evaluate applies the rules and aggregates the result.
func Evaluate(s Snapshot, t config.Health) model.Health {
	var checks []model.Check
	add := func(c model.Check) { checks = append(checks, c) }

	if s.CPUUsagePct != nil {
		add(metric(CPUBusy, *s.CPUUsagePct, t.CPU, "cpu (single 1 s sample)",
			"CPU usage is high in a single sample. Check top_processes sorted by cpu and measure again to confirm it is sustained."))
	} else {
		add(missing("cpu"))
	}

	if s.MemUsagePct != nil {
		add(metric(MemoryUsed, *s.MemUsagePct, t.Memory, "memory (total minus available)",
			"Memory is nearly exhausted. Check top_processes sorted by memory for leaking or oversized processes."))
	} else {
		add(missing("memory"))
	}

	for _, d := range s.Disks {
		if d.Err || d.UsagePct == nil {
			add(missing("disk " + d.Mount))
			continue
		}
		add(metric(DiskUsed, *d.UsagePct, t.Disk, d.Mount,
			fmt.Sprintf("Check disk usage of %s: rotate or remove old logs, caches and backups, and find which directories grow.", d.Mount)))
		if d.InodeUsagePct != nil {
			add(metric(InodesUsed, *d.InodeUsagePct, t.Inodes, d.Mount,
				fmt.Sprintf("Inodes on %s are running out: look for directories with very many small files (sessions, caches, mail or job queues).", d.Mount)))
		}
	}

	// Swap is skipped when there is none; it is not a mandatory reading.
	if s.SwapTotal != nil && *s.SwapTotal > 0 && s.SwapUsagePct != nil {
		add(metric(SwapUsed, *s.SwapUsagePct, t.Swap, "swap",
			"Heavy swap use slows the host down. Check top_processes sorted by memory and consider adding RAM."))
	}

	for _, sv := range s.Services {
		if sv.Err {
			add(missing("service " + sv.Unit))
			continue
		}
		add(service(sv))
	}

	return aggregate(checks)
}

func thr(v float64) *float64 { return &v }

// metric applies inclusive thresholds: reaching a value triggers it.
func metric(id string, observed float64, t config.Thresholds, evidence, advice string) model.Check {
	c := model.Check{ID: id, Observed: observed, Evidence: evidence}
	switch {
	case observed >= t.Critical:
		c.Severity, c.Threshold, c.Recommendation = model.SeverityCritical, thr(t.Critical), advice
	case observed >= t.Warning:
		c.Severity, c.Threshold, c.Recommendation = model.SeverityWarning, thr(t.Warning), advice
	default:
		c.Severity, c.Threshold, c.Recommendation = model.SeverityOK, thr(t.Warning), "No action needed."
	}
	return c
}

func missing(what string) model.Check {
	return model.Check{
		ID:             DataMissing,
		Severity:       model.SeverityUnknown,
		Observed:       nil,
		Evidence:       what,
		Recommendation: fmt.Sprintf("The %s reading is missing, so its state is unknown. Run 'serverdoctor doctor' to check permissions and collector availability.", what),
	}
}

// service maps a unit state to a severity. Unknown states are never
// interpreted as running.
func service(sv ServiceReading) model.Check {
	c := model.Check{ID: ServiceRequired, Evidence: sv.Unit, Observed: sv.ActiveState}
	look := fmt.Sprintf("Check service_status and service_logs for %s; restart it only after finding the cause.", sv.Unit)
	switch sv.LoadState {
	case "not-found", "masked", "error", "bad-setting":
		c.Severity = model.SeverityCritical
		c.Observed = sv.LoadState
		c.Recommendation = fmt.Sprintf("Unit %s is %s. Check that it is installed and that its name in the allowlist is correct.", sv.Unit, sv.LoadState)
		return c
	}
	switch sv.ActiveState {
	case "active", "reloading":
		c.Severity, c.Recommendation = model.SeverityOK, "No action needed."
	case "activating", "deactivating":
		c.Severity, c.Recommendation = model.SeverityWarning, fmt.Sprintf("%s is changing state (%s). Check again shortly; %s", sv.Unit, sv.ActiveState, look)
	case "inactive", "failed":
		c.Severity, c.Recommendation = model.SeverityCritical, look
	default:
		c.Severity = model.SeverityUnknown
		if sv.ActiveState == "" {
			c.Observed = nil
		}
		c.Recommendation = fmt.Sprintf("The state of %s is not recognized, so it is not treated as running. %s", sv.Unit, look)
	}
	return c
}

// aggregate picks the highest known severity (critical > warning >
// unknown > ok). Coverage is partial when any mandatory reading is missing,
// and the overall result is never ok in that case.
func aggregate(checks []model.Check) model.Health {
	h := model.Health{Overall: model.SeverityOK, Coverage: model.CoverageComplete, Checks: checks}
	if h.Checks == nil {
		h.Checks = []model.Check{}
	}
	for _, c := range checks {
		if c.ID == DataMissing {
			h.Coverage = model.CoveragePartial
		}
		if c.Severity.Rank() > h.Overall.Rank() {
			h.Overall = c.Severity
		}
	}
	if h.Coverage == model.CoveragePartial && h.Overall == model.SeverityOK {
		h.Overall = model.SeverityUnknown
	}
	return h
}
