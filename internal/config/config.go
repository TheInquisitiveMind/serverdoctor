// Package config loads, defaults and validates the ServerDoctor YAML file.
//
// Read-only mode, redaction and the absence of an arbitrary shell are fixed
// properties of the program and deliberately have no configuration switch.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultPath is used when --config is not given.
const DefaultPath = "/etc/serverdoctor/config.yaml"

// Hard limits from the specification. The configuration may tighten them
// but never exceed them.
const (
	MaxTimeout          = 30 * time.Second
	MinTimeout          = 1 * time.Second
	DefaultTimeout      = 10 * time.Second
	MaxConcurrent       = 4
	MaxCallsPerMinute   = 60
	MaxResponseBytes    = 65536
	MinResponseBytes    = 8192
	MaxLogLines         = 200
	MaxLogAge           = 24 * time.Hour
	MinLogAge           = time.Minute
	MaxAllowedServices  = 64
	MaxAllowedMounts    = 64
	maxConfigFileBytes  = 1 << 20
	maxUnitNameLength   = 255
	maxServerNameLength = 64
)

// Duration is a time.Duration that unmarshals from strings such as "10s".
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string such as \"10s\"", n.Line)
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// D returns the value as time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Config is the typed configuration file.
type Config struct {
	Server     Server     `yaml:"server"`
	Collectors Collectors `yaml:"collectors"`
	Security   Security   `yaml:"security"`
	Health     Health     `yaml:"health"`
	Logging    Logging    `yaml:"logging"`

	// Source is the file the configuration came from, empty for defaults.
	Source string `yaml:"-"`
}

type Server struct {
	Name           string   `yaml:"name"`
	Timeout        Duration `yaml:"timeout"`
	MaxConcurrent  int      `yaml:"max_concurrent"`
	CallsPerMinute int      `yaml:"calls_per_minute"`
}

type Collectors struct {
	Services bool `yaml:"services"`
	Logs     bool `yaml:"logs"`
}

type Security struct {
	MaxResponseBytes int              `yaml:"max_response_bytes"`
	MaxLogLines      int              `yaml:"max_log_lines"`
	MaxLogAge        Duration         `yaml:"max_log_age"`
	AllowedMounts    []string         `yaml:"allowed_mounts"`
	AllowedServices  []AllowedService `yaml:"allowed_services"`
}

type AllowedService struct {
	Unit     string `yaml:"unit"`
	Required bool   `yaml:"required"`
}

// Thresholds of one health metric, in percent. Reaching a value triggers it.
type Thresholds struct {
	Warning  float64 `yaml:"warning"`
	Critical float64 `yaml:"critical"`
}

type Health struct {
	CPU    Thresholds `yaml:"cpu"`
	Memory Thresholds `yaml:"memory"`
	Disk   Thresholds `yaml:"disk"`
	Inodes Thresholds `yaml:"inodes"`
	Swap   Thresholds `yaml:"swap"`
}

type Logging struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Default returns the configuration used when no file exists: basic
// collectors only, alias "local", mount "/" and empty service allowlist.
func Default() *Config {
	return &Config{
		Server: Server{
			Name:           "local",
			Timeout:        Duration(DefaultTimeout),
			MaxConcurrent:  MaxConcurrent,
			CallsPerMinute: MaxCallsPerMinute,
		},
		Collectors: Collectors{Services: false, Logs: false},
		Security: Security{
			MaxResponseBytes: MaxResponseBytes,
			MaxLogLines:      MaxLogLines,
			MaxLogAge:        Duration(MaxLogAge),
			AllowedMounts:    []string{"/"},
			AllowedServices:  []AllowedService{},
		},
		Health: Health{
			CPU:    Thresholds{Warning: 80, Critical: 95},
			Memory: Thresholds{Warning: 80, Critical: 95},
			Disk:   Thresholds{Warning: 80, Critical: 90},
			Inodes: Thresholds{Warning: 80, Critical: 90},
			Swap:   Thresholds{Warning: 50, Critical: 90},
		},
		Logging: Logging{Level: "info", Format: "json"},
	}
}

// ErrNotFound is returned by Load when an explicitly requested file is missing.
var ErrNotFound = errors.New("configuration file not found")

// Load reads the configuration. With explicit=false a missing file at path
// yields the defaults; with explicit=true (the --config flag) it is an error.
// A present but invalid file is always an error: the program must not start.
func Load(path string, explicit bool) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return Default(), nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("open configuration: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("configuration file is larger than %d bytes", maxConfigFileBytes)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Source = path
	return cfg, nil
}

// Parse decodes YAML on top of the defaults and validates the result.
// Unknown keys, duplicated keys and duplicated units are errors.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	// Fields that are present in the file replace the defaults; lists are
	// replaced, not merged.
	cfg.Security.AllowedMounts = nil
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			// Empty file: defaults.
			cfg = Default()
		} else {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
	} else {
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, errors.New("invalid YAML: only one document is allowed")
		}
	}
	if cfg.Security.AllowedMounts == nil {
		cfg.Security.AllowedMounts = []string{"/"}
	}
	if cfg.Security.AllowedServices == nil {
		cfg.Security.AllowedServices = []AllowedService{}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

var serverNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// unitNameRE accepts plain systemd unit names: no globs, no options, no
// escapes, no control characters. Template instances (name@inst) are allowed.
var unitNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@-]*\.(service|socket|timer|target|path|mount)$`)

// ValidUnitName reports whether s is an acceptable unit name.
func ValidUnitName(s string) bool {
	return len(s) <= maxUnitNameLength && unitNameRE.MatchString(s)
}

// Validate checks types, limits and consistency.
func (c *Config) Validate() error {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	if !serverNameRE.MatchString(c.Server.Name) || len(c.Server.Name) > maxServerNameLength {
		add("server.name must be 1-%d characters of letters, digits, '.', '_' or '-'", maxServerNameLength)
	}
	if t := c.Server.Timeout.D(); t < MinTimeout || t > MaxTimeout {
		add("server.timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	if c.Server.MaxConcurrent < 1 || c.Server.MaxConcurrent > MaxConcurrent {
		add("server.max_concurrent must be between 1 and %d", MaxConcurrent)
	}
	if c.Server.CallsPerMinute < 1 || c.Server.CallsPerMinute > MaxCallsPerMinute {
		add("server.calls_per_minute must be between 1 and %d", MaxCallsPerMinute)
	}

	s := c.Security
	if s.MaxResponseBytes < MinResponseBytes || s.MaxResponseBytes > MaxResponseBytes {
		add("security.max_response_bytes must be between %d and %d", MinResponseBytes, MaxResponseBytes)
	}
	if s.MaxLogLines < 1 || s.MaxLogLines > MaxLogLines {
		add("security.max_log_lines must be between 1 and %d", MaxLogLines)
	}
	if a := s.MaxLogAge.D(); a < MinLogAge || a > MaxLogAge {
		add("security.max_log_age must be between %s and %s", MinLogAge, MaxLogAge)
	}
	if len(s.AllowedMounts) > MaxAllowedMounts {
		add("security.allowed_mounts may list at most %d paths", MaxAllowedMounts)
	}
	seenMount := map[string]bool{}
	for _, m := range s.AllowedMounts {
		switch {
		case !filepath.IsAbs(m) || filepath.Clean(m) != m:
			add("security.allowed_mounts: %q must be a clean absolute path", m)
		case strings.ContainsFunc(m, isControl):
			add("security.allowed_mounts: %q contains control characters", m)
		case seenMount[m]:
			add("security.allowed_mounts: %q is listed twice", m)
		}
		seenMount[m] = true
	}
	if len(s.AllowedServices) > MaxAllowedServices {
		add("security.allowed_services may list at most %d units", MaxAllowedServices)
	}
	seenUnit := map[string]bool{}
	anyRequired := false
	for _, u := range s.AllowedServices {
		switch {
		case !ValidUnitName(u.Unit):
			add("security.allowed_services: %q is not a valid unit name (letters, digits, ':', '_', '.', '@', '-' and a unit suffix such as .service; no globs)", u.Unit)
		case seenUnit[u.Unit]:
			add("security.allowed_services: %q is listed twice", u.Unit)
		}
		seenUnit[u.Unit] = true
		anyRequired = anyRequired || u.Required
	}
	if anyRequired && !c.Collectors.Services {
		add("security.allowed_services marks required units, but collectors.services is disabled")
	}

	for _, t := range []struct {
		name string
		th   Thresholds
	}{
		{"cpu", c.Health.CPU}, {"memory", c.Health.Memory}, {"disk", c.Health.Disk},
		{"inodes", c.Health.Inodes}, {"swap", c.Health.Swap},
	} {
		if t.th.Warning <= 0 || t.th.Critical > 100 || t.th.Warning >= t.th.Critical {
			add("health.%s: thresholds must satisfy 0 < warning < critical <= 100", t.name)
		}
	}

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level must be debug, info, warn or error")
	}
	switch c.Logging.Format {
	case "json", "text":
	default:
		add("logging.format must be json or text")
	}

	if len(errs) > 0 {
		return &ValidationError{Problems: errs}
	}
	return nil
}

// ValidationError lists every problem found in a configuration.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// ServiceAllowed returns the allowlist entry for unit.
func (c *Config) ServiceAllowed(unit string) (AllowedService, bool) {
	for _, s := range c.Security.AllowedServices {
		if s.Unit == unit {
			return s, true
		}
	}
	return AllowedService{}, false
}
