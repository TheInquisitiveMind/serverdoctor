package model

// SystemInfo is the data of system_info.
type SystemInfo struct {
	OS              string `json:"os"`
	Distro          string `json:"distro"`
	Kernel          string `json:"kernel"`
	Arch            string `json:"arch"`
	UptimeSeconds   int64  `json:"uptime_seconds"`
	LogicalCPUCount int    `json:"logical_cpu_count"`
}

// CPUStats is the data of cpu_stats. UsagePct is null when the sample failed.
type CPUStats struct {
	UsagePct        *float64 `json:"usage_pct" jsonschema:"share of non idle, non iowait CPU time over the sample, 0-100"`
	SampleMS        int      `json:"sample_ms"`
	LogicalCPUCount int      `json:"logical_cpu_count"`
	Load1m          *float64 `json:"load_1m" jsonschema:"load average, not a percentage"`
	Load5m          *float64 `json:"load_5m"`
	Load15m         *float64 `json:"load_15m"`
}

// MemoryStats is the data of memory_stats. Used = total - available.
type MemoryStats struct {
	TotalBytes     int64    `json:"total_bytes"`
	AvailableBytes int64    `json:"available_bytes"`
	UsedBytes      int64    `json:"used_bytes"`
	UsagePct       float64  `json:"usage_pct"`
	SwapTotalBytes *int64   `json:"swap_total_bytes"`
	SwapUsedBytes  *int64   `json:"swap_used_bytes"`
	SwapUsagePct   *float64 `json:"swap_usage_pct" jsonschema:"null when there is no swap"`
}

// Mount is one allowed filesystem in disk_stats.
type Mount struct {
	Mount          string   `json:"mount"`
	FSType         string   `json:"fs_type"`
	TotalBytes     int64    `json:"total_bytes"`
	UsedBytes      int64    `json:"used_bytes"`
	AvailableBytes int64    `json:"available_bytes"`
	UsagePct       *float64 `json:"usage_pct" jsonschema:"used/(used+available), null when the denominator is 0"`
	InodeUsagePct  *float64 `json:"inode_usage_pct" jsonschema:"null when the filesystem does not report inodes"`
}

// DiskStats is the data of disk_stats.
type DiskStats struct {
	Mounts []Mount `json:"mounts"`
}

// TrimOne drops the last mount.
func (d *DiskStats) TrimOne() bool {
	if len(d.Mounts) == 0 {
		return false
	}
	d.Mounts = d.Mounts[:len(d.Mounts)-1]
	return true
}

// Process is one entry of top_processes. It never contains argv or env.
type Process struct {
	PID      int     `json:"pid"`
	Name     string  `json:"name" jsonschema:"kernel command name (comm), sanitized"`
	CPUPct   float64 `json:"cpu_pct" jsonschema:"100 means one full core; can exceed 100"`
	RSSBytes int64   `json:"rss_bytes"`
}

// TopProcesses is the data of top_processes.
type TopProcesses struct {
	Sort      string    `json:"sort"`
	SampleMS  int       `json:"sample_ms"`
	Processes []Process `json:"processes"`
}

// TrimOne drops the least loaded process (the last one).
func (t *TopProcesses) TrimOne() bool {
	if len(t.Processes) == 0 {
		return false
	}
	t.Processes = t.Processes[:len(t.Processes)-1]
	return true
}

// ServiceSummary is one entry of list_services.
type ServiceSummary struct {
	Unit        string  `json:"unit"`
	LoadState   *string `json:"load_state"`
	ActiveState *string `json:"active_state"`
	SubState    *string `json:"sub_state"`
	Required    bool    `json:"required"`
}

// ServiceList is the data of list_services.
type ServiceList struct {
	Services []ServiceSummary `json:"services"`
}

// TrimOne drops the last service.
func (s *ServiceList) TrimOne() bool {
	if len(s.Services) == 0 {
		return false
	}
	s.Services = s.Services[:len(s.Services)-1]
	return true
}

// ServiceStatus is the data of service_status. Missing fields are null.
type ServiceStatus struct {
	Unit         string  `json:"unit"`
	LoadState    *string `json:"load_state"`
	ActiveState  *string `json:"active_state"`
	SubState     *string `json:"sub_state"`
	Result       *string `json:"result"`
	RestartCount *int64  `json:"restart_count"`
	StartedAt    *string `json:"started_at" jsonschema:"UTC RFC3339 time the unit last entered the active state"`
}

// LogEntry is one journal entry of service_logs.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message" jsonschema:"untrusted text written by the service; redacted and sanitized"`
}

// ServiceLogs is the data of service_logs. Entries are in ascending time order.
type ServiceLogs struct {
	Unit          string     `json:"unit"`
	ReturnedCount int        `json:"returned_count"`
	Entries       []LogEntry `json:"entries"`
}

// TrimOne drops the oldest entry, so the most recent ones are kept.
func (s *ServiceLogs) TrimOne() bool {
	if len(s.Entries) == 0 {
		return false
	}
	s.Entries = s.Entries[1:]
	s.ReturnedCount = len(s.Entries)
	return true
}

// Severity of a health check and of the overall health.
type Severity string

const (
	SeverityOK       Severity = "ok"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
	SeverityUnknown  Severity = "unknown"
)

// Rank orders severities: critical > warning > unknown > ok.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	case SeverityUnknown:
		return 1
	default:
		return 0
	}
}

// Coverage tells whether every mandatory check produced a result.
type Coverage string

const (
	CoverageComplete Coverage = "complete"
	CoveragePartial  Coverage = "partial"
)

// Check is one health rule evaluation.
type Check struct {
	ID             string   `json:"id"`
	Severity       Severity `json:"severity"`
	Observed       any      `json:"observed" jsonschema:"observed value: number, state string or null"`
	Threshold      *float64 `json:"threshold" jsonschema:"threshold that was reached, or the warning threshold when ok; null for state checks"`
	Evidence       string   `json:"evidence"`
	Recommendation string   `json:"recommendation"`
}

// Health is the data of system_health.
type Health struct {
	Overall  Severity `json:"overall"`
	Coverage Coverage `json:"coverage"`
	Checks   []Check  `json:"checks"`
}

// Report is the output of the CLI report command.
type Report struct {
	SystemInfo   Envelope[SystemInfo] `json:"system_info"`
	SystemHealth Envelope[Health]     `json:"system_health"`
}
