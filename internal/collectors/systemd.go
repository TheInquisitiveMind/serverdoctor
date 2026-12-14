package collectors

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// ErrNoSystemd means systemd is not the running init system or systemctl
// is missing. It maps to status "unavailable", not to an error.
var ErrNoSystemd = errors.New("systemd is not available")

// UnitProps are the properties read for one unit. Empty strings mean the
// property was missing.
type UnitProps struct {
	Unit         string // the name that was requested
	LoadState    string
	ActiveState  string
	SubState     string
	Result       string
	NRestarts    string
	ActiveEnterT string
}

// showProperties is the closed set of properties requested from systemctl.
const showProperties = "Id,LoadState,ActiveState,SubState,Result,NRestarts,ActiveEnterTimestamp"

// Systemd reads unit state through "systemctl show".
type Systemd struct {
	Runner Runner
	// Systemctl is the trusted path to systemctl, empty if not found.
	Systemctl string
	// Booted reports whether systemd is the running init system.
	Booted func() bool
}

// NewSystemd finds systemctl in the trusted directories.
func NewSystemd() *Systemd {
	p, _ := FindTrusted("systemctl")
	return &Systemd{Runner: ExecRunner{}, Systemctl: p, Booted: systemdBooted}
}

// systemdBooted is the sd_booted() check.
func systemdBooted() bool {
	fi, err := os.Lstat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

// Available reports whether units can be queried.
func (s *Systemd) Available() bool {
	return s.Systemctl != "" && (s.Booted == nil || s.Booted())
}

// Show returns properties for units, in the same order. Units must already
// be validated and authorized; they are passed after "--" as plain
// arguments, never through a shell.
func (s *Systemd) Show(ctx context.Context, units []string) ([]UnitProps, error) {
	if !s.Available() {
		return nil, ErrNoSystemd
	}
	if len(units) == 0 {
		return nil, nil
	}
	args := []string{"show", "--no-pager", "--timestamp=unix", "--property=" + showProperties, "--"}
	args = append(args, units...)
	var blocks []map[string]string
	cur := map[string]string{}
	_, err := s.Runner.Run(ctx, s.Systemctl, args, func(line []byte, tooLong bool) error {
		if tooLong {
			return nil
		}
		if len(line) == 0 {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = map[string]string{}
			}
			return nil
		}
		k, v, ok := strings.Cut(string(line), "=")
		if ok {
			cur[k] = v
		}
		return nil
	})
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// systemctl show exits non-zero when it cannot reach the manager.
		return nil, ErrNoSystemd
	}
	// systemctl prints one block per requested unit, in order. Aliases have
	// a different Id, so blocks are matched by position, not by Id.
	if len(blocks) != len(units) {
		return nil, errors.New("unexpected systemctl output")
	}
	out := make([]UnitProps, len(units))
	for i, b := range blocks {
		out[i] = UnitProps{
			Unit:         units[i],
			LoadState:    b["LoadState"],
			ActiveState:  b["ActiveState"],
			SubState:     b["SubState"],
			Result:       b["Result"],
			NRestarts:    b["NRestarts"],
			ActiveEnterT: b["ActiveEnterTimestamp"],
		}
	}
	return out, nil
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Summary converts props to a list_services entry.
func (p UnitProps) Summary(required bool) model.ServiceSummary {
	return model.ServiceSummary{
		Unit:        p.Unit,
		LoadState:   strPtr(p.LoadState),
		ActiveState: strPtr(p.ActiveState),
		SubState:    strPtr(p.SubState),
		Required:    required,
	}
}

// Status converts props to service_status data.
func (p UnitProps) Status() model.ServiceStatus {
	st := model.ServiceStatus{
		Unit:        p.Unit,
		LoadState:   strPtr(p.LoadState),
		ActiveState: strPtr(p.ActiveState),
		SubState:    strPtr(p.SubState),
		Result:      strPtr(p.Result),
	}
	if n, err := strconv.ParseInt(p.NRestarts, 10, 64); err == nil && n >= 0 {
		st.RestartCount = &n
	}
	if t, ok := parseUnixTimestamp(p.ActiveEnterT); ok {
		s := model.FormatTime(t)
		st.StartedAt = &s
	}
	return st
}

// parseUnixTimestamp parses systemctl --timestamp=unix values ("@1734000000").
func parseUnixTimestamp(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "@") {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(v[1:], 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// ServiceList collects list_services for the allowlisted units.
func (s *Systemd) ServiceList(ctx context.Context, allowed []AllowedUnit) (Result[model.ServiceList], error) {
	var r Result[model.ServiceList]
	if !s.Available() {
		r.Status = model.StatusUnavailable
		r.warn("SYSTEMD_UNAVAILABLE", "systemd is not running on this host or systemctl was not found")
		return r, nil
	}
	units := make([]string, len(allowed))
	for i, a := range allowed {
		units[i] = a.Unit
	}
	props, err := s.Show(ctx, units)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if errors.Is(err, ErrNoSystemd) {
			r.Status = model.StatusUnavailable
			r.warn("SYSTEMD_UNAVAILABLE", "the systemd manager could not be queried")
			return r, nil
		}
		return r, model.Errorf(model.CodeInternal, "unit state could not be parsed")
	}
	d := model.ServiceList{Services: make([]model.ServiceSummary, 0, len(props))}
	for i, p := range props {
		d.Services = append(d.Services, p.Summary(allowed[i].Required))
	}
	r.Status = model.StatusOK
	r.Data = &d
	return r, nil
}

// ServiceStatus collects service_status for one authorized unit.
func (s *Systemd) ServiceStatus(ctx context.Context, unit string) (Result[model.ServiceStatus], error) {
	var r Result[model.ServiceStatus]
	if !s.Available() {
		r.Status = model.StatusUnavailable
		r.warn("SYSTEMD_UNAVAILABLE", "systemd is not running on this host or systemctl was not found")
		return r, nil
	}
	props, err := s.Show(ctx, []string{unit})
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if errors.Is(err, ErrNoSystemd) {
			r.Status = model.StatusUnavailable
			r.warn("SYSTEMD_UNAVAILABLE", "the systemd manager could not be queried")
			return r, nil
		}
		return r, model.Errorf(model.CodeInternal, "unit state could not be parsed")
	}
	st := props[0].Status()
	r.Status = model.StatusOK
	r.Data = &st
	return r, nil
}

// AllowedUnit is an allowlist entry as seen by collectors.
type AllowedUnit struct {
	Unit     string
	Required bool
}
