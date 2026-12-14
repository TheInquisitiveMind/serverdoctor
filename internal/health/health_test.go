package health

import (
	"testing"

	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

func f(v float64) *float64 { return &v }
func i(v int64) *int64     { return &v }

func thresholds() config.Health { return config.Default().Health }

func base() Snapshot {
	return Snapshot{
		CPUUsagePct: f(10),
		MemUsagePct: f(10),
		SwapTotal:   i(0),
		Disks:       []DiskReading{{Mount: "/", UsagePct: f(10), InodeUsagePct: f(10)}},
	}
}

func find(h model.Health, id, evidence string) *model.Check {
	for k := range h.Checks {
		if h.Checks[k].ID == id && (evidence == "" || h.Checks[k].Evidence == evidence) {
			return &h.Checks[k]
		}
	}
	return nil
}

func TestAllOK(t *testing.T) {
	h := Evaluate(base(), thresholds())
	if h.Overall != model.SeverityOK || h.Coverage != model.CoverageComplete {
		t.Fatalf("got %s/%s", h.Overall, h.Coverage)
	}
	if find(h, SwapUsed, "") != nil {
		t.Fatal("swap check must be skipped when swap = 0")
	}
	for _, c := range h.Checks {
		if c.Recommendation == "" || c.Threshold == nil {
			t.Fatalf("check %s incomplete: %+v", c.ID, c)
		}
	}
}

// T-04: RAM 80% and 95%, disk 90%, inodes 100%, with inclusive boundaries.
func TestBoundaries(t *testing.T) {
	cases := []struct {
		name  string
		mod   func(*Snapshot)
		id    string
		sev   model.Severity
		thres float64
	}{
		{"ram 79.9 ok", func(s *Snapshot) { s.MemUsagePct = f(79.9) }, MemoryUsed, model.SeverityOK, 80},
		{"ram 80 warning", func(s *Snapshot) { s.MemUsagePct = f(80) }, MemoryUsed, model.SeverityWarning, 80},
		{"ram 94.9 warning", func(s *Snapshot) { s.MemUsagePct = f(94.9) }, MemoryUsed, model.SeverityWarning, 80},
		{"ram 95 critical", func(s *Snapshot) { s.MemUsagePct = f(95) }, MemoryUsed, model.SeverityCritical, 95},
		{"disk 89.9 warning", func(s *Snapshot) { s.Disks[0].UsagePct = f(89.9) }, DiskUsed, model.SeverityWarning, 80},
		{"disk 90 critical", func(s *Snapshot) { s.Disks[0].UsagePct = f(90) }, DiskUsed, model.SeverityCritical, 90},
		{"inodes 100 critical", func(s *Snapshot) { s.Disks[0].InodeUsagePct = f(100) }, InodesUsed, model.SeverityCritical, 90},
		{"inodes 80 warning", func(s *Snapshot) { s.Disks[0].InodeUsagePct = f(80) }, InodesUsed, model.SeverityWarning, 80},
		{"cpu 95 critical", func(s *Snapshot) { s.CPUUsagePct = f(95) }, CPUBusy, model.SeverityCritical, 95},
		{"cpu 80 warning", func(s *Snapshot) { s.CPUUsagePct = f(80) }, CPUBusy, model.SeverityWarning, 80},
		{"swap 50 warning", func(s *Snapshot) { s.SwapTotal = i(1 << 30); s.SwapUsagePct = f(50) }, SwapUsed, model.SeverityWarning, 50},
		{"swap 90 critical", func(s *Snapshot) { s.SwapTotal = i(1 << 30); s.SwapUsagePct = f(90) }, SwapUsed, model.SeverityCritical, 90},
		{"swap 49.9 ok", func(s *Snapshot) { s.SwapTotal = i(1 << 30); s.SwapUsagePct = f(49.9) }, SwapUsed, model.SeverityOK, 50},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := base()
			c.mod(&s)
			h := Evaluate(s, thresholds())
			chk := find(h, c.id, "")
			if chk == nil {
				t.Fatalf("no %s check", c.id)
			}
			if chk.Severity != c.sev || *chk.Threshold != c.thres {
				t.Fatalf("got %s threshold %v, want %s %v", chk.Severity, *chk.Threshold, c.sev, c.thres)
			}
			if h.Overall != c.sev {
				t.Fatalf("overall %s, want %s", h.Overall, c.sev)
			}
		})
	}
}

func TestConfigurableThresholds(t *testing.T) {
	th := thresholds()
	th.Disk = config.Thresholds{Warning: 60, Critical: 70}
	s := base()
	s.Disks[0].UsagePct = f(70)
	if c := find(Evaluate(s, th), DiskUsed, "/"); c.Severity != model.SeverityCritical {
		t.Fatalf("custom threshold ignored: %s", c.Severity)
	}
}

// T-04 + spec example: disk 94% and inodes 100% give critical.
func TestSpecScenario(t *testing.T) {
	s := base()
	s.Disks[0].UsagePct, s.Disks[0].InodeUsagePct = f(94), f(100)
	s.Services = []ServiceReading{
		{Unit: "nginx.service", LoadState: "loaded", ActiveState: "active"},
		{Unit: "backend.service", LoadState: "loaded", ActiveState: "failed"},
	}
	h := Evaluate(s, thresholds())
	if h.Overall != model.SeverityCritical || h.Coverage != model.CoverageComplete {
		t.Fatalf("got %s/%s", h.Overall, h.Coverage)
	}
	d := find(h, DiskUsed, "/")
	if d.Observed != 94.0 || *d.Threshold != 90 {
		t.Fatalf("disk check %+v", d)
	}
	if c := find(h, ServiceRequired, "backend.service"); c.Severity != model.SeverityCritical || c.Observed != "failed" {
		t.Fatalf("backend %+v", c)
	}
	if c := find(h, ServiceRequired, "nginx.service"); c.Severity != model.SeverityOK {
		t.Fatalf("nginx %+v", c)
	}
}

func TestServiceStates(t *testing.T) {
	cases := map[string]struct {
		load, active string
		want         model.Severity
	}{
		"active":       {"loaded", "active", model.SeverityOK},
		"reloading":    {"loaded", "reloading", model.SeverityOK},
		"activating":   {"loaded", "activating", model.SeverityWarning},
		"deactivating": {"loaded", "deactivating", model.SeverityWarning},
		"inactive":     {"loaded", "inactive", model.SeverityCritical},
		"failed":       {"loaded", "failed", model.SeverityCritical},
		"not-found":    {"not-found", "inactive", model.SeverityCritical},
		"masked":       {"masked", "inactive", model.SeverityCritical},
		"maintenance":  {"loaded", "maintenance", model.SeverityUnknown},
		"empty":        {"loaded", "", model.SeverityUnknown},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := base()
			s.Services = []ServiceReading{{Unit: "x.service", LoadState: c.load, ActiveState: c.active}}
			chk := find(Evaluate(s, thresholds()), ServiceRequired, "x.service")
			if chk.Severity != c.want {
				t.Fatalf("got %s want %s", chk.Severity, c.want)
			}
			if chk.Threshold != nil {
				t.Fatal("state checks have no threshold")
			}
		})
	}
}

// Missing mandatory data is never ok.
func TestDataMissing(t *testing.T) {
	s := base()
	s.CPUUsagePct = nil
	h := Evaluate(s, thresholds())
	if h.Overall != model.SeverityUnknown || h.Coverage != model.CoveragePartial {
		t.Fatalf("got %s/%s", h.Overall, h.Coverage)
	}
	c := find(h, DataMissing, "cpu")
	if c == nil || c.Severity != model.SeverityUnknown || c.Observed != nil {
		t.Fatalf("data missing check: %+v", c)
	}

	// A known problem outranks unknown, coverage stays partial.
	s.Disks[0].UsagePct = f(85)
	h = Evaluate(s, thresholds())
	if h.Overall != model.SeverityWarning || h.Coverage != model.CoveragePartial {
		t.Fatalf("got %s/%s", h.Overall, h.Coverage)
	}

	// Unreadable disk and service.
	s = base()
	s.Disks = append(s.Disks, DiskReading{Mount: "/srv", Err: true})
	s.Services = []ServiceReading{{Unit: "db.service", Err: true}}
	h = Evaluate(s, thresholds())
	if find(h, DataMissing, "disk /srv") == nil || find(h, DataMissing, "service db.service") == nil {
		t.Fatalf("missing checks: %+v", h.Checks)
	}
	if h.Overall != model.SeverityUnknown {
		t.Fatalf("overall %s", h.Overall)
	}
}

func TestInodesSkippedWhenUnavailable(t *testing.T) {
	s := base()
	s.Disks[0].InodeUsagePct = nil
	h := Evaluate(s, thresholds())
	if find(h, InodesUsed, "") != nil || h.Coverage != model.CoverageComplete {
		t.Fatal("inode check must be skipped, not missing")
	}
}

func TestAggregationOrder(t *testing.T) {
	order := []model.Severity{model.SeverityOK, model.SeverityUnknown, model.SeverityWarning, model.SeverityCritical}
	for k := 1; k < len(order); k++ {
		if order[k].Rank() <= order[k-1].Rank() {
			t.Fatalf("%s must outrank %s", order[k], order[k-1])
		}
	}
}

func TestDeterministic(t *testing.T) {
	s := base()
	s.Disks[0].UsagePct = f(91)
	a, b := Evaluate(s, thresholds()), Evaluate(s, thresholds())
	if len(a.Checks) != len(b.Checks) {
		t.Fatal("non deterministic")
	}
	for k := range a.Checks {
		if a.Checks[k].ID != b.Checks[k].ID || a.Checks[k].Recommendation != b.Checks[k].Recommendation {
			t.Fatal("non deterministic")
		}
	}
}
