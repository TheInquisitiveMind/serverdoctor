package security

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Policy is the access policy derived from the configuration. Both the MCP
// adapter and the CLI go through it; it cannot be bypassed.
type Policy struct {
	cfg *config.Config
}

// NewPolicy builds a policy for cfg.
func NewPolicy(cfg *config.Config) *Policy { return &Policy{cfg: cfg} }

// errNotAllowed is deliberately identical for unknown and existing units so
// a denial does not reveal whether a unit exists. It depends only on the
// configuration: it points to list_services when that tool is enabled.
func (p *Policy) errNotAllowed() error {
	if p.cfg.Collectors.Services {
		return model.Errorf(model.CodeForbidden, "service is not on the allowlist; list_services shows the allowed units")
	}
	return model.Errorf(model.CodeForbidden, "service is not on the allowlist")
}

// AuthorizeService checks that unit is a syntactically valid name and is on
// the allowlist. Syntax is checked first; neither check touches the system.
func (p *Policy) AuthorizeService(unit string) (config.AllowedService, error) {
	if unit == "" {
		return config.AllowedService{}, model.Errorf(model.CodeInvalidArgument, "service is required")
	}
	if !config.ValidUnitName(unit) {
		return config.AllowedService{}, model.Errorf(model.CodeInvalidArgument, "service must be a plain unit name such as nginx.service")
	}
	s, ok := p.cfg.ServiceAllowed(unit)
	if !ok {
		return config.AllowedService{}, p.errNotAllowed()
	}
	return s, nil
}

// Services returns the allowlisted units in configuration order.
func (p *Policy) Services() []config.AllowedService {
	return append([]config.AllowedService(nil), p.cfg.Security.AllowedServices...)
}

// Mounts returns the allowlisted mount points.
func (p *Policy) Mounts() []string {
	return append([]string(nil), p.cfg.Security.AllowedMounts...)
}

// MaxLogLines is the effective cap for service_logs lines.
func (p *Policy) MaxLogLines() int { return p.cfg.Security.MaxLogLines }

// MaxLogAge is the effective cap for service_logs since.
func (p *Policy) MaxLogAge() time.Duration { return p.cfg.Security.MaxLogAge.D() }

// MaxResponseBytes is the cap for a complete MCP result.
func (p *Policy) MaxResponseBytes() int { return p.cfg.Security.MaxResponseBytes }

// ParseSince parses the since argument of service_logs: a positive number
// followed by s, m, h or d (for example 30m, 2h, 1d), or a Go duration such
// as 1h30m. It must lie between 1m and the configured max_log_age.
func (p *Policy) ParseSince(s string) (time.Duration, error) {
	d, err := ParseDuration(s)
	if err != nil {
		return 0, model.Errorf(model.CodeInvalidArgument, "since must be a duration such as 30m, 2h or 1d")
	}
	maxAge := p.MaxLogAge()
	if d < config.MinLogAge || d > maxAge {
		return 0, model.Errorf(model.CodeInvalidArgument, "since must be between %s and %s", shortDuration(config.MinLogAge), shortDuration(maxAge))
	}
	return d, nil
}

// ParseDuration accepts Go durations plus a "d" (day) suffix.
func ParseDuration(s string) (time.Duration, error) {
	if s == "" || len(s) > 16 {
		return 0, fmt.Errorf("invalid duration")
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseUint(strings.TrimSuffix(s, "d"), 10, 16)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("invalid duration")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration")
	}
	return d, nil
}

func shortDuration(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return d.String()
	}
}
