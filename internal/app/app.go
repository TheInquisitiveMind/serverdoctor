// Package app holds the use cases shared by the MCP adapter and the CLI:
// validation, authorization, limits, timeout, collection, data filtering
// and auditing, in that order.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
	"github.com/TheInquisitiveMind/serverdoctor/internal/security"
)

// Tool names. They are part of the public API.
const (
	ToolSystemInfo   = "system_info"
	ToolSystemHealth = "system_health"
	ToolCPUStats     = "cpu_stats"
	ToolMemoryStats  = "memory_stats"
	ToolDiskStats    = "disk_stats"
	ToolTopProcesses = "top_processes"
	ToolListServices = "list_services"
	ToolServiceStat  = "service_status"
	ToolServiceLogs  = "service_logs"
)

// responseOverhead approximates the bytes of an MCP result that are not
// the envelope or its text copy (JSON-RPC framing, field names).
const responseOverhead = 512

// Deps are the collectors used by App. Tests replace them with fakes.
type Deps struct {
	Host    *collectors.Host
	Systemd *collectors.Systemd
	Journal *collectors.Journal
	Now     func() time.Time
}

// DefaultDeps returns collectors for the real host.
func DefaultDeps() Deps {
	return Deps{Host: collectors.NewHost(), Systemd: collectors.NewSystemd(), Journal: collectors.NewJournal(), Now: time.Now}
}

// App runs use cases under the shared security policy.
type App struct {
	cfg     *config.Config
	policy  *security.Policy
	deps    Deps
	limiter *Limiter
	audit   *slog.Logger
	auditLv slog.Level
}

// New creates an App. audit receives one metadata record per operation at
// auditLevel; it never receives arguments, log contents or secrets.
func New(cfg *config.Config, deps Deps, audit *slog.Logger, auditLevel slog.Level) *App {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if audit == nil {
		audit = slog.New(slog.DiscardHandler)
	}
	return &App{
		cfg:     cfg,
		policy:  security.NewPolicy(cfg),
		deps:    deps,
		limiter: NewLimiter(cfg.Server.MaxConcurrent, cfg.Server.CallsPerMinute, deps.Now),
		audit:   audit,
		auditLv: auditLevel,
	}
}

// Config returns the configuration.
func (a *App) Config() *config.Config { return a.cfg }

// Tools lists the tool names that are enabled by the configuration, in
// registration order. Disabled tools are not registered at all.
func (a *App) Tools() []string {
	t := []string{ToolSystemHealth, ToolSystemInfo, ToolCPUStats, ToolMemoryStats, ToolDiskStats, ToolTopProcesses}
	if a.cfg.Collectors.Services {
		t = append(t, ToolListServices, ToolServiceStat)
	}
	if a.cfg.Collectors.Logs {
		t = append(t, ToolServiceLogs)
	}
	return t
}

// UnavailableCollectors lists enabled collectors whose programs are missing.
// It only checks what was found at startup and reads nothing else.
func (a *App) UnavailableCollectors() []string {
	var out []string
	if a.cfg.Collectors.Services && (a.deps.Systemd == nil || !a.deps.Systemd.Available()) {
		out = append(out, "systemd")
	}
	if a.cfg.Collectors.Logs && (a.deps.Journal == nil || !a.deps.Journal.Available()) {
		out = append(out, "journal")
	}
	return out
}

// Enabled reports whether tool is registered under this configuration.
func (a *App) Enabled(tool string) bool {
	for _, t := range a.Tools() {
		if t == tool {
			return true
		}
	}
	return false
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// run executes one operation after validation and authorization have
// passed: limits, timeout, collection, output limit, envelope and audit.
func run[T any](ctx context.Context, a *App, tool string, collect func(context.Context) (collectors.Result[T], error)) (env model.Envelope[T], err error) {
	start := a.deps.Now()
	reqID := newRequestID()
	defer func() {
		a.writeAudit(ctx, reqID, tool, start, string(env.Status), err)
	}()

	release, err := a.limiter.Acquire(ctx)
	if err != nil {
		return env, err
	}
	defer release()

	ctx, cancel := context.WithTimeout(ctx, a.cfg.Server.Timeout.D())
	defer cancel()

	res, err := collectSafely(ctx, collect)
	if err != nil {
		return env, mapErr(ctx, err)
	}

	env = model.Envelope[T]{
		SchemaVersion: model.SchemaVersion,
		Host:          a.cfg.Server.Name,
		CollectedAt:   model.FormatTime(start),
		Status:        res.Status,
		Data:          res.Data,
		Warnings:      res.Warnings,
		Truncated:     res.Truncated,
	}
	if env.Warnings == nil {
		env.Warnings = []model.Warning{}
	}
	if env.Status == "" {
		env.Status = model.StatusOK
	}
	env.DurationMS = a.deps.Now().Sub(start).Milliseconds()
	if err := a.fit(&env); err != nil {
		return model.Envelope[T]{}, err
	}
	return env, nil
}

// collectSafely runs collect in its own goroutine so that a blocked read
// cannot outlive the deadline, and turns panics into INTERNAL errors.
func collectSafely[T any](ctx context.Context, collect func(context.Context) (collectors.Result[T], error)) (collectors.Result[T], error) {
	type out struct {
		r   collectors.Result[T]
		err error
	}
	ch := make(chan out, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("collector panic", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
				ch <- out{err: model.Errorf(model.CodeInternal, "internal error")}
			}
		}()
		r, err := collect(ctx)
		ch <- out{r, err}
	}()
	select {
	case o := <-ch:
		return o.r, o.err
	case <-ctx.Done():
		return collectors.Result[T]{}, ctx.Err()
	}
}

func mapErr(ctx context.Context, err error) error {
	var me *model.Error
	if errors.As(err, &me) {
		return me
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return model.Errorf(model.CodeTimeout, "the operation did not finish within the time limit")
	}
	if errors.Is(err, context.Canceled) {
		return model.Errorf(model.CodeTimeout, "the operation was cancelled")
	}
	return model.Errorf(model.CodeInternal, "internal error")
}

// fit drops whole records until the result, including its text copy,
// fits max_response_bytes. JSON is never cut. The number of records to drop
// is estimated from their individual sizes, so the result is serialized only
// a few times even for large outputs.
func (a *App) fit(env any) error {
	budget := a.policy.MaxResponseBytes() - responseOverhead
	size := func() (int, error) {
		raw, asString, err := model.JSONSize(env)
		return raw + asString, err
	}
	n, err := size()
	if err != nil {
		return model.Errorf(model.CodeInternal, "result could not be serialized")
	}
	if n <= budget {
		return nil
	}
	tr, ok := envelopeData(env)
	if !ok {
		return model.Errorf(model.CodeOutputLimit, "result exceeds %d bytes", a.policy.MaxResponseBytes())
	}
	// Estimate: each record costs its JSON, its escaped copy and separators.
	excess, k, freed := n-budget, 0, 0
	for k < tr.Len() && freed < excess {
		raw, asString, err := model.JSONSize(tr.Droppable(k))
		if err != nil {
			return model.Errorf(model.CodeInternal, "result could not be serialized")
		}
		freed += raw + asString + 2
		k++
	}
	tr.Drop(k)
	setTruncated(env)
	for {
		if n, err = size(); err != nil {
			return model.Errorf(model.CodeInternal, "result could not be serialized")
		}
		if n <= budget {
			return nil
		}
		if tr.Len() == 0 {
			return model.Errorf(model.CodeOutputLimit, "result exceeds %d bytes", a.policy.MaxResponseBytes())
		}
		tr.Drop(1)
	}
}

func envelopeData(env any) (model.Trimmable, bool) {
	switch e := env.(type) {
	case *model.Envelope[model.DiskStats]:
		return e.Data, e.Data != nil
	case *model.Envelope[model.TopProcesses]:
		return e.Data, e.Data != nil
	case *model.Envelope[model.ServiceList]:
		return e.Data, e.Data != nil
	case *model.Envelope[model.ServiceLogs]:
		return e.Data, e.Data != nil
	case *model.Envelope[model.Health]:
		return (*healthTrim)(e.Data), e.Data != nil
	}
	return nil, false
}

// healthTrim drops ok checks only, from the end, never the ones that
// explain a problem.
type healthTrim model.Health

func (h *healthTrim) okIndexes() []int {
	var idx []int
	for i := len(h.Checks) - 1; i >= 0; i-- {
		if h.Checks[i].Severity == model.SeverityOK {
			idx = append(idx, i)
		}
	}
	return idx
}

func (h *healthTrim) Len() int            { return len(h.okIndexes()) }
func (h *healthTrim) Droppable(k int) any { return h.Checks[h.okIndexes()[k]] }
func (h *healthTrim) Drop(k int) {
	drop := map[int]bool{}
	for _, i := range h.okIndexes()[:k] {
		drop[i] = true
	}
	kept := h.Checks[:0]
	for i, c := range h.Checks {
		if !drop[i] {
			kept = append(kept, c)
		}
	}
	h.Checks = kept
}

func setTruncated(env any) {
	switch e := env.(type) {
	case *model.Envelope[model.DiskStats]:
		e.Truncated = true
	case *model.Envelope[model.TopProcesses]:
		e.Truncated = true
	case *model.Envelope[model.ServiceList]:
		e.Truncated = true
	case *model.Envelope[model.ServiceLogs]:
		e.Truncated = true
	case *model.Envelope[model.Health]:
		e.Truncated = true
	}
}

// writeAudit records metadata only: request id, tool, outcome, duration and
// error code. Never arguments, log contents or secrets.
func (a *App) writeAudit(ctx context.Context, reqID, tool string, start time.Time, status string, err error) {
	outcome := status
	if err != nil {
		outcome = "error"
	}
	attrs := []slog.Attr{
		slog.String("request_id", reqID),
		slog.String("tool", tool),
		slog.String("outcome", outcome),
		slog.Int64("duration_ms", a.deps.Now().Sub(start).Milliseconds()),
	}
	if err != nil {
		attrs = append(attrs, slog.String("error_code", string(model.CodeOf(err))))
	}
	a.audit.LogAttrs(ctx, a.auditLv, "audit", attrs...)
}

// auditRejected records a call rejected before run (validation or
// authorization), so every operation leaves an audit record.
func (a *App) auditRejected(ctx context.Context, tool string, err error) {
	a.writeAudit(ctx, newRequestID(), tool, a.deps.Now(), "", err)
}
