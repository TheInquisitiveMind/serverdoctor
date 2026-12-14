package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/health"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Input ranges and defaults from the contract.
const (
	SampleMSMin     = 250
	SampleMSMax     = 2000
	SampleMSDefault = 1000
	ProcLimitMin    = 1
	ProcLimitMax    = 50
	ProcLimitDef    = 10
	LogLinesMin     = 1
	LogLinesDefault = 50
	LogSinceDefault = 30 * time.Minute
	healthCPUSample = time.Second
	maxArgsBytes    = 4096
)

// Inputs. Pointer fields distinguish "absent" from zero values.
type (
	EmptyInput struct{}

	CPUStatsInput struct {
		SampleMS *int `json:"sample_ms"`
	}

	TopProcessesInput struct {
		Sort     *string `json:"sort"`
		Limit    *int    `json:"limit"`
		SampleMS *int    `json:"sample_ms"`
	}

	ServiceInput struct {
		Service *string `json:"service"`
	}

	ServiceLogsInput struct {
		Service *string `json:"service"`
		Lines   *int    `json:"lines"`
		Since   *string `json:"since"`
		Level   *string `json:"level"`
	}
)

// DecodeArgs strictly decodes tool arguments: an object without unknown
// fields and with correctly typed values. Absent or null arguments mean {}.
func DecodeArgs(raw []byte, dst any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	if len(raw) > maxArgsBytes {
		return model.Errorf(model.CodeInvalidArgument, "arguments are too large")
	}
	if raw[0] != '{' {
		return model.Errorf(model.CodeInvalidArgument, "arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return model.Errorf(model.CodeInvalidArgument, "invalid arguments: %s", safeDecodeError(err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return model.Errorf(model.CodeInvalidArgument, "invalid arguments: trailing data")
	}
	return nil
}

// safeDecodeError reports which field was wrong without echoing values.
func safeDecodeError(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return "field " + te.Field + " has the wrong type"
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "json: unknown field ") {
		field := strings.Trim(strings.TrimPrefix(msg, "json: unknown field "), `"`)
		if len(field) > 40 || strings.ContainsFunc(field, func(r rune) bool { return r < 0x20 }) {
			return "unknown field"
		}
		return "unknown field " + field
	}
	return "malformed JSON"
}

func intArg(v *int, def, lo, hi int, name string) (int, error) {
	if v == nil {
		return def, nil
	}
	if *v < lo || *v > hi {
		return 0, model.Errorf(model.CodeInvalidArgument, "%s must be between %d and %d", name, lo, hi)
	}
	return *v, nil
}

func enumArg(v *string, def string, allowed []string, name string) (string, error) {
	if v == nil {
		return def, nil
	}
	for _, a := range allowed {
		if *v == a {
			return a, nil
		}
	}
	return "", model.Errorf(model.CodeInvalidArgument, "%s must be one of %s", name, strings.Join(allowed, ", "))
}

// guard checks that a tool is enabled and records rejected calls.
func (a *App) guard(ctx context.Context, tool string, err error) error {
	if err == nil && !a.Enabled(tool) {
		err = model.Errorf(model.CodeForbidden, "tool %s is disabled by the configuration", tool)
	}
	if err != nil {
		a.auditRejected(ctx, tool, err)
	}
	return err
}

// SystemInfo implements system_info.
func (a *App) SystemInfo(ctx context.Context, _ EmptyInput) (model.Envelope[model.SystemInfo], error) {
	if err := a.guard(ctx, ToolSystemInfo, nil); err != nil {
		return model.Envelope[model.SystemInfo]{}, err
	}
	return run(ctx, a, ToolSystemInfo, a.deps.Host.SystemInfo)
}

// CPUStats implements cpu_stats.
func (a *App) CPUStats(ctx context.Context, in CPUStatsInput) (model.Envelope[model.CPUStats], error) {
	sample, err := intArg(in.SampleMS, SampleMSDefault, SampleMSMin, SampleMSMax, "sample_ms")
	if err := a.guard(ctx, ToolCPUStats, err); err != nil {
		return model.Envelope[model.CPUStats]{}, err
	}
	return run(ctx, a, ToolCPUStats, func(ctx context.Context) (collectors.Result[model.CPUStats], error) {
		return a.deps.Host.CPUStats(ctx, sample)
	})
}

// MemoryStats implements memory_stats.
func (a *App) MemoryStats(ctx context.Context, _ EmptyInput) (model.Envelope[model.MemoryStats], error) {
	if err := a.guard(ctx, ToolMemoryStats, nil); err != nil {
		return model.Envelope[model.MemoryStats]{}, err
	}
	return run(ctx, a, ToolMemoryStats, a.deps.Host.MemoryStats)
}

// DiskStats implements disk_stats for the allowed mounts only.
func (a *App) DiskStats(ctx context.Context, _ EmptyInput) (model.Envelope[model.DiskStats], error) {
	if err := a.guard(ctx, ToolDiskStats, nil); err != nil {
		return model.Envelope[model.DiskStats]{}, err
	}
	mounts := a.policy.Mounts()
	return run(ctx, a, ToolDiskStats, func(ctx context.Context) (collectors.Result[model.DiskStats], error) {
		return a.deps.Host.DiskStats(ctx, mounts)
	})
}

// TopProcesses implements top_processes.
func (a *App) TopProcesses(ctx context.Context, in TopProcessesInput) (model.Envelope[model.TopProcesses], error) {
	sortBy, err1 := enumArg(in.Sort, "cpu", []string{"cpu", "memory"}, "sort")
	limit, err2 := intArg(in.Limit, ProcLimitDef, ProcLimitMin, ProcLimitMax, "limit")
	sample, err3 := intArg(in.SampleMS, SampleMSDefault, SampleMSMin, SampleMSMax, "sample_ms")
	if err := a.guard(ctx, ToolTopProcesses, firstErr(err1, err2, err3)); err != nil {
		return model.Envelope[model.TopProcesses]{}, err
	}
	return run(ctx, a, ToolTopProcesses, func(ctx context.Context) (collectors.Result[model.TopProcesses], error) {
		return a.deps.Host.TopProcesses(ctx, sortBy, limit, sample)
	})
}

// ListServices implements list_services for the allowlisted units.
func (a *App) ListServices(ctx context.Context, _ EmptyInput) (model.Envelope[model.ServiceList], error) {
	if err := a.guard(ctx, ToolListServices, nil); err != nil {
		return model.Envelope[model.ServiceList]{}, err
	}
	units := a.allowedUnits(false)
	return run(ctx, a, ToolListServices, func(ctx context.Context) (collectors.Result[model.ServiceList], error) {
		if len(units) == 0 {
			return collectors.Result[model.ServiceList]{
				Status: model.StatusOK,
				Data:   &model.ServiceList{Services: []model.ServiceSummary{}},
				Warnings: []model.Warning{{Code: "ALLOWLIST_EMPTY",
					Message: "no services are allowlisted in security.allowed_services"}},
			}, nil
		}
		return a.deps.Systemd.ServiceList(ctx, units)
	})
}

// ServiceStatus implements service_status for one allowlisted unit.
func (a *App) ServiceStatus(ctx context.Context, in ServiceInput) (model.Envelope[model.ServiceStatus], error) {
	unit, err := a.authorizeService(in.Service)
	if err := a.guard(ctx, ToolServiceStat, err); err != nil {
		return model.Envelope[model.ServiceStatus]{}, err
	}
	return run(ctx, a, ToolServiceStat, func(ctx context.Context) (collectors.Result[model.ServiceStatus], error) {
		return a.deps.Systemd.ServiceStatus(ctx, unit)
	})
}

// ServiceLogs implements service_logs for one allowlisted unit.
func (a *App) ServiceLogs(ctx context.Context, in ServiceLogsInput) (model.Envelope[model.ServiceLogs], error) {
	unit, err := a.authorizeService(in.Service)
	maxLines := a.policy.MaxLogLines()
	lines, err2 := intArg(in.Lines, min(LogLinesDefault, maxLines), LogLinesMin, maxLines, "lines")
	since := min(LogSinceDefault, a.policy.MaxLogAge())
	var err3 error
	if in.Since != nil {
		since, err3 = a.policy.ParseSince(*in.Since)
	}
	level, err4 := enumArg(in.Level, "all", []string{"all", "warning", "error"}, "level")
	if err := a.guard(ctx, ToolServiceLogs, firstErr(err, err2, err3, err4)); err != nil {
		return model.Envelope[model.ServiceLogs]{}, err
	}
	q := collectors.LogQuery{Unit: unit, Lines: lines, Since: since, Level: level}
	return run(ctx, a, ToolServiceLogs, func(ctx context.Context) (collectors.Result[model.ServiceLogs], error) {
		return a.deps.Journal.ServiceLogs(ctx, q)
	})
}

func (a *App) authorizeService(s *string) (string, error) {
	if s == nil {
		return "", model.Errorf(model.CodeInvalidArgument, "service is required")
	}
	u, err := a.policy.AuthorizeService(*s)
	return u.Unit, err
}

func (a *App) allowedUnits(requiredOnly bool) []collectors.AllowedUnit {
	var out []collectors.AllowedUnit
	for _, s := range a.policy.Services() {
		if requiredOnly && !s.Required {
			continue
		}
		out = append(out, collectors.AllowedUnit{Unit: s.Unit, Required: s.Required})
	}
	return out
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// SystemHealth implements system_health: CPU (1 s sample), memory, allowed
// disks and required services are read in parallel; logs are not read.
func (a *App) SystemHealth(ctx context.Context, _ EmptyInput) (model.Envelope[model.Health], error) {
	if err := a.guard(ctx, ToolSystemHealth, nil); err != nil {
		return model.Envelope[model.Health]{}, err
	}
	mounts := a.policy.Mounts()
	required := a.allowedUnits(true)
	return run(ctx, a, ToolSystemHealth, func(ctx context.Context) (collectors.Result[model.Health], error) {
		return a.collectHealth(ctx, mounts, required)
	})
}

func (a *App) collectHealth(ctx context.Context, mounts []string, required []collectors.AllowedUnit) (collectors.Result[model.Health], error) {
	var (
		snap health.Snapshot
		mu   sync.Mutex
		warn []model.Warning
		wg   sync.WaitGroup
	)
	addWarn := func(ws ...model.Warning) {
		mu.Lock()
		warn = append(warn, ws...)
		mu.Unlock()
	}

	wg.Add(4)
	go func() {
		defer wg.Done()
		if v, err := a.deps.Host.CPUUsage(ctx, healthCPUSample); err == nil {
			snap.CPUUsagePct = &v
		}
	}()
	go func() {
		defer wg.Done()
		r, err := a.deps.Host.MemoryStats(ctx)
		if err != nil || r.Data == nil {
			return
		}
		addWarn(r.Warnings...)
		v := r.Data.UsagePct
		snap.MemUsagePct = &v
		snap.SwapTotal = r.Data.SwapTotalBytes
		snap.SwapUsagePct = r.Data.SwapUsagePct
	}()
	go func() {
		defer wg.Done()
		snap.Disks = a.healthDisks(ctx, mounts, addWarn)
	}()
	go func() {
		defer wg.Done()
		snap.Services = a.healthServices(ctx, required, addWarn)
	}()
	wg.Wait()
	if ctx.Err() != nil {
		return collectors.Result[model.Health]{}, ctx.Err()
	}

	h := health.Evaluate(snap, a.cfg.Health)
	status := model.StatusOK
	if h.Coverage == model.CoveragePartial {
		status = model.StatusPartial
	}
	return collectors.Result[model.Health]{Data: &h, Status: status, Warnings: warn}, nil
}

func (a *App) healthDisks(ctx context.Context, mounts []string, addWarn func(...model.Warning)) []health.DiskReading {
	out := make([]health.DiskReading, len(mounts))
	byMount := map[string]model.Mount{}
	if r, err := a.deps.Host.DiskStats(ctx, mounts); err == nil && r.Data != nil {
		addWarn(r.Warnings...)
		for _, m := range r.Data.Mounts {
			byMount[m.Mount] = m
		}
	}
	for i, m := range mounts {
		got, ok := byMount[m]
		out[i] = health.DiskReading{Mount: m, Err: !ok, UsagePct: got.UsagePct, InodeUsagePct: got.InodeUsagePct}
	}
	return out
}

func (a *App) healthServices(ctx context.Context, required []collectors.AllowedUnit, addWarn func(...model.Warning)) []health.ServiceReading {
	if len(required) == 0 {
		return nil
	}
	out := make([]health.ServiceReading, len(required))
	units := make([]string, len(required))
	for i, u := range required {
		units[i] = u.Unit
		out[i] = health.ServiceReading{Unit: u.Unit, Err: true}
	}
	props, err := a.deps.Systemd.Show(ctx, units)
	if err != nil {
		addWarn(model.Warning{Code: "SYSTEMD_UNAVAILABLE", Message: "required services could not be checked"})
		return out
	}
	for i, p := range props {
		out[i] = health.ServiceReading{Unit: p.Unit, LoadState: p.LoadState, ActiveState: p.ActiveState}
	}
	return out
}

// Report runs system_info and system_health for the CLI report command.
func (a *App) Report(ctx context.Context) (model.Report, error) {
	info, err := a.SystemInfo(ctx, EmptyInput{})
	if err != nil {
		return model.Report{}, err
	}
	h, err := a.SystemHealth(ctx, EmptyInput{})
	if err != nil {
		return model.Report{}, err
	}
	return model.Report{SystemInfo: info, SystemHealth: h}, nil
}
