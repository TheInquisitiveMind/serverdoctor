package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheInquisitiveMind/serverdoctor/internal/collectors"
	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// DoctorStatus of one doctor check.
type DoctorStatus string

const (
	DoctorOK   DoctorStatus = "ok"
	DoctorInfo DoctorStatus = "info"
	DoctorWarn DoctorStatus = "warn"
	DoctorFail DoctorStatus = "fail"
)

// DoctorCheck is one line of "serverdoctor doctor".
type DoctorCheck struct {
	Name   string       `json:"name"`
	Status DoctorStatus `json:"status"`
	Detail string       `json:"detail"`
}

// DoctorReport is the result of Doctor.
type DoctorReport struct {
	Checks []DoctorCheck `json:"checks"`
	OK     bool          `json:"ok"`
}

// privilegedGroups give more power than a diagnostic account needs.
var privilegedGroups = map[string]string{
	"sudo": "can run sudo", "wheel": "can run sudo", "admin": "can run sudo",
	"docker": "controls Docker and therefore the host", "lxd": "controls containers and therefore the host",
}

// journalGroups allow reading the whole system journal.
var journalGroups = map[string]bool{"systemd-journal": true, "adm": true, "wheel": true}

// Doctor verifies collector availability and the permissions of the
// account. It only reads; it never changes anything.
func (a *App) Doctor(ctx context.Context) DoctorReport {
	ctx, cancel := context.WithTimeout(ctx, 2*a.cfg.Server.Timeout.D())
	defer cancel()
	var r DoctorReport
	add := func(name string, st DoctorStatus, format string, args ...any) {
		r.Checks = append(r.Checks, DoctorCheck{Name: name, Status: st, Detail: fmt.Sprintf(format, args...)})
	}

	// Account.
	groups := currentGroups()
	if os.Geteuid() == 0 {
		add("account", DoctorWarn, "running as root; use a dedicated unprivileged account such as serverdoctor")
	} else {
		var risky []string
		for g := range groups {
			if why, ok := privilegedGroups[g]; ok {
				risky = append(risky, g+" ("+why+")")
			}
		}
		if len(risky) > 0 {
			add("account", DoctorWarn, "uid %d is in privileged groups: %s", os.Geteuid(), strings.Join(risky, ", "))
		} else {
			add("account", DoctorOK, "uid %d without privileged groups", os.Geteuid())
		}
	}

	// Configuration.
	if a.cfg.Source == "" {
		add("config", DoctorInfo, "no file at %s; using defaults (alias local, mount /, no services)", config.DefaultPath)
	} else if unix.Access(a.cfg.Source, unix.W_OK) == nil {
		add("config", DoctorWarn, "%s is writable by this account; it should belong to the administrator", a.cfg.Source)
	} else {
		add("config", DoctorOK, "%s is valid and read-only for this account", a.cfg.Source)
	}
	if exe, err := os.Executable(); err == nil && unix.Access(exe, unix.W_OK) == nil {
		add("binary", DoctorWarn, "%s is writable by this account", exe)
	}

	// Host collectors.
	src := a.deps.Host.Src
	if _, err := src.CPUTimes(ctx); err != nil {
		add("cpu", DoctorFail, "CPU counters are not readable")
	} else {
		add("cpu", DoctorOK, "CPU counters are readable")
	}
	if _, err := src.Memory(ctx); err != nil {
		add("memory", DoctorFail, "memory statistics are not readable")
	} else {
		add("memory", DoctorOK, "memory statistics are readable")
	}
	if procs, _, err := src.Processes(ctx); err != nil {
		add("processes", DoctorFail, "the process list is not readable")
	} else if hidepid() {
		add("processes", DoctorWarn, "/proc is mounted with hidepid: only %d processes are visible", len(procs))
	} else {
		add("processes", DoctorOK, "%d processes visible", len(procs))
	}
	types, _ := src.MountTypes(ctx)
	for _, m := range a.cfg.Security.AllowedMounts {
		if _, err := src.StatFS(ctx, m); err != nil {
			add("mount "+m, DoctorFail, "cannot be read")
			continue
		}
		if _, ok := types[m]; !ok && len(types) > 0 {
			add("mount "+m, DoctorWarn, "readable, but not a mount point")
			continue
		}
		add("mount "+m, DoctorOK, "readable (%s)", types[m])
	}

	// systemd.
	sd := a.deps.Systemd
	required := len(a.allowedUnits(true)) > 0
	if !a.cfg.Collectors.Services {
		add("systemd", DoctorInfo, "services collector disabled; list_services and service_status are not registered")
	} else if !sd.Available() {
		st := DoctorWarn
		if required {
			st = DoctorFail
		}
		add("systemd", st, "systemd is not running or systemctl was not found in trusted paths; service tools report unavailable")
	} else {
		add("systemd", DoctorOK, "systemctl at %s", sd.Systemctl)
		units := a.allowedUnits(false)
		names := make([]string, len(units))
		for i, u := range units {
			names[i] = u.Unit
		}
		props, err := sd.Show(ctx, names)
		if err != nil {
			add("services", DoctorFail, "unit state could not be read")
		}
		for i, p := range props {
			switch {
			case p.LoadState == "loaded":
				add("service "+p.Unit, DoctorOK, "loaded, %s", p.ActiveState)
			case units[i].Required:
				add("service "+p.Unit, DoctorFail, "required unit is %s", p.LoadState)
			default:
				add("service "+p.Unit, DoctorWarn, "unit is %s", p.LoadState)
			}
		}
	}

	// journald.
	j := a.deps.Journal
	if !a.cfg.Collectors.Logs {
		add("journal", DoctorInfo, "logs collector disabled; service_logs is not registered")
	} else if !j.Available() {
		add("journal", DoctorWarn, "journalctl was not found in trusted paths; service_logs reports unavailable")
	} else {
		wide := os.Geteuid() == 0
		for g := range groups {
			wide = wide || journalGroups[g]
		}
		units := a.allowedUnits(false)
		switch {
		case len(units) == 0:
			add("journal", DoctorInfo, "no services are allowlisted, so service_logs cannot read anything")
		default:
			_, err := j.ServiceLogs(ctx, collectors.LogQuery{Unit: units[0].Unit, Lines: 1, Since: time.Minute, Level: "all"})
			var me *model.Error
			switch {
			case errors.As(err, &me) && me.Code == model.CodeForbidden:
				add("journal", DoctorFail, "this account cannot read system unit logs; add it to the systemd-journal group or disable collectors.logs")
			case err != nil:
				add("journal", DoctorFail, "the journal could not be read")
			case wide:
				add("journal", DoctorInfo, "journal readable. Note: journal access covers all units, not only the allowlist; the allowlist limits the ServerDoctor API, not the account")
			default:
				add("journal", DoctorOK, "journal readable")
			}
		}
	}

	r.OK = true
	for _, c := range r.Checks {
		if c.Status == DoctorFail {
			r.OK = false
		}
	}
	return r
}

func currentGroups() map[string]bool {
	out := map[string]bool{}
	gids, err := os.Getgroups()
	if err != nil {
		return out
	}
	for _, gid := range gids {
		if g, err := user.LookupGroupId(fmt.Sprint(gid)); err == nil {
			out[g.Name] = true
		}
	}
	return out
}

// hidepid reports whether /proc is mounted with hidepid or subset=pid.
func hidepid() bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 && f[4] == "/proc" && (strings.Contains(line, "hidepid=") && !strings.Contains(line, "hidepid=0") && !strings.Contains(line, "hidepid=off")) {
			return true
		}
	}
	return false
}
