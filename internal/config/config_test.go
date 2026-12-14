package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultsWhenFileMissing(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Name != "local" || cfg.Collectors.Services || cfg.Collectors.Logs {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if len(cfg.Security.AllowedMounts) != 1 || cfg.Security.AllowedMounts[0] != "/" {
		t.Fatalf("default mounts: %v", cfg.Security.AllowedMounts)
	}
	if len(cfg.Security.AllowedServices) != 0 {
		t.Fatal("default service allowlist must be empty")
	}
	if cfg.Source != "" {
		t.Fatal("defaults must not have a source")
	}
}

func TestExplicitMissingFileIsError(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), true)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	cfg, err := Load("../../configs/config.example.yaml", true)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Name != "production-01" || cfg.Server.Timeout.D() != 10*time.Second {
		t.Fatalf("server: %+v", cfg.Server)
	}
	if len(cfg.Security.AllowedServices) != 2 || !cfg.Security.AllowedServices[0].Required {
		t.Fatalf("services: %+v", cfg.Security.AllowedServices)
	}
	if !cfg.Collectors.Services || !cfg.Collectors.Logs {
		t.Fatal("collectors should be enabled")
	}
}

func TestPartialFileKeepsDefaults(t *testing.T) {
	cfg, err := Parse([]byte("server:\n  name: web-1\nhealth:\n  cpu: {warning: 70}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Name != "web-1" || cfg.Health.CPU.Warning != 70 || cfg.Health.CPU.Critical != 95 {
		t.Fatalf("merge failed: %+v", cfg.Health.CPU)
	}
	if cfg.Server.MaxConcurrent != 4 || cfg.Security.AllowedMounts[0] != "/" {
		t.Fatal("defaults lost")
	}
}

func TestEmptyFileIsDefaults(t *testing.T) {
	cfg, err := Parse([]byte("  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Name != "local" {
		t.Fatal("empty file must yield defaults")
	}
}

func TestInvalidConfigs(t *testing.T) {
	cases := map[string]string{
		"unknown key":          "server:\n  name: a\n  colour: red\n",
		"unknown top key":      "debug: true\n",
		"duplicate key":        "server:\n  name: a\n  name: b\n",
		"duplicate unit":       "collectors: {services: true}\nsecurity:\n  allowed_services:\n    - {unit: a.service}\n    - {unit: a.service}\n",
		"glob unit":            "collectors: {services: true}\nsecurity:\n  allowed_services: [{unit: \"nginx*.service\"}]\n",
		"option unit":          "collectors: {services: true}\nsecurity:\n  allowed_services: [{unit: \"--all.service\"}]\n",
		"no suffix":            "collectors: {services: true}\nsecurity:\n  allowed_services: [{unit: nginx}]\n",
		"control char unit":    "collectors: {services: true}\nsecurity:\n  allowed_services: [{unit: \"a\\nb.service\"}]\n",
		"timeout too long":     "server: {timeout: 31s}\n",
		"timeout not duration": "server: {timeout: 10}\n",
		"too concurrent":       "server: {max_concurrent: 5}\n",
		"rate too high":        "server: {calls_per_minute: 61}\n",
		"response too big":     "security: {max_response_bytes: 70000}\n",
		"log lines too many":   "security: {max_log_lines: 201}\n",
		"log age too long":     "security: {max_log_age: 25h}\n",
		"relative mount":       "security: {allowed_mounts: [var]}\n",
		"unclean mount":        "security: {allowed_mounts: [/var/]}\n",
		"duplicate mount":      "security: {allowed_mounts: [/, /]}\n",
		"warning >= critical":  "health: {disk: {warning: 90, critical: 90}}\n",
		"critical over 100":    "health: {disk: {warning: 90, critical: 101}}\n",
		"required w/o systemd": "collectors: {services: false}\nsecurity:\n  allowed_services: [{unit: a.service, required: true}]\n",
		"bad log level":        "logging: {level: trace}\n",
		"bad log format":       "logging: {format: xml}\n",
		"bad name":             "server: {name: \"prod 01\"}\n",
		"two documents":        "server: {name: a}\n---\nserver: {name: b}\n",
		"wrong type":           "server: {max_concurrent: four}\n",
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err == nil {
				t.Fatalf("expected error for %q", y)
			}
		})
	}
}

func TestInvalidFileStopsStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("server: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, false); err == nil {
		t.Fatal("a present but invalid file must be an error even without --config")
	}
}

func TestValidationReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte("server: {max_concurrent: 9, calls_per_minute: 0}\n"))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Fatalf("want 2 problems, got %v", err)
	}
	if !strings.Contains(err.Error(), "max_concurrent") {
		t.Fatal(err)
	}
}

func TestValidUnitName(t *testing.T) {
	good := []string{"nginx.service", "getty@tty1.service", "php8.2-fpm.service", "a_b:c.timer", "dbus.socket"}
	bad := []string{"", "nginx", "-x.service", "*.service", "a b.service", "a/b.service", "a\\x2d.service", "a.service;rm", strings.Repeat("a", 300) + ".service", "a.device"}
	for _, g := range good {
		if !ValidUnitName(g) {
			t.Errorf("%q should be valid", g)
		}
	}
	for _, b := range bad {
		if ValidUnitName(b) {
			t.Errorf("%q should be invalid", b)
		}
	}
}
