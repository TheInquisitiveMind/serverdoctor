package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

func writeWarnings(w io.Writer, ws []model.Warning) {
	if len(ws) == 0 {
		return
	}
	fmt.Fprintln(w, "\nWarnings:")
	for _, x := range ws {
		fmt.Fprintf(w, "  %s: %s\n", x.Code, x.Message)
	}
}

func writeHealth(w io.Writer, e model.Envelope[model.Health]) {
	h := e.Data
	if h == nil {
		fmt.Fprintf(w, "Health of %s: no data (%s)\n", e.Host, e.Status)
		writeWarnings(w, e.Warnings)
		return
	}
	fmt.Fprintf(w, "Health of %s: %s (coverage %s)\n", e.Host, strings.ToUpper(string(h.Overall)), h.Coverage)
	fmt.Fprintf(w, "Collected %s in %d ms\n\n", e.CollectedAt, e.DurationMS)
	checks := append([]model.Check(nil), h.Checks...)
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].Severity.Rank() > checks[j].Severity.Rank() })
	for _, c := range checks {
		fmt.Fprintf(w, "  %-9s %-17s %-32s %s\n", strings.ToUpper(string(c.Severity)), c.ID, c.Evidence, observed(c))
		if c.Severity != model.SeverityOK {
			fmt.Fprintf(w, "  %-9s %s\n", "", c.Recommendation)
		}
	}
	if e.Truncated {
		fmt.Fprintln(w, "\n(some ok checks were omitted to respect the output limit)")
	}
	writeWarnings(w, e.Warnings)
}

func observed(c model.Check) string {
	switch v := c.Observed.(type) {
	case nil:
		return "no data"
	case float64:
		if c.Threshold != nil {
			return fmt.Sprintf("%.1f%% (threshold %.0f%%)", v, *c.Threshold)
		}
		return fmt.Sprintf("%.1f%%", v)
	case string:
		return v
	}
	return fmt.Sprint(c.Observed)
}

func writeInfo(w io.Writer, e model.Envelope[model.SystemInfo]) {
	d := e.Data
	if d == nil {
		fmt.Fprintf(w, "Host %s: no data (%s)\n", e.Host, e.Status)
		writeWarnings(w, e.Warnings)
		return
	}
	fmt.Fprintf(w, "Host:    %s\n", e.Host)
	fmt.Fprintf(w, "OS:      %s (%s)\n", d.OS, d.Distro)
	fmt.Fprintf(w, "Kernel:  %s\n", d.Kernel)
	fmt.Fprintf(w, "Arch:    %s\n", d.Arch)
	fmt.Fprintf(w, "Uptime:  %s\n", uptime(d.UptimeSeconds))
	fmt.Fprintf(w, "CPUs:    %d logical\n", d.LogicalCPUCount)
	writeWarnings(w, e.Warnings)
}

func uptime(s int64) string {
	d, h, m := s/86400, (s%86400)/3600, (s%3600)/60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh %dm", d, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm %ds", m, s%60)
}

func writeDoctor(w io.Writer, r app.DoctorReport) {
	for _, c := range r.Checks {
		fmt.Fprintf(w, "[%-4s] %-28s %s\n", strings.ToUpper(string(c.Status)), c.Name, c.Detail)
	}
	if r.OK {
		fmt.Fprintln(w, "\nNo blocking problems found.")
	} else {
		fmt.Fprintln(w, "\nSome checks failed; see FAIL lines above.")
	}
}
