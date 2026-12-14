package security

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// T-06: known secret patterns are masked.
func TestRedactKnownPatterns(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"Authorization: Bearer abcdefghijklmnop12345", "abcdefghijklmnop12345"},
		{`"authorization":"Basic dXNlcjpwYXNzd29yZA=="`, "dXNlcjpwYXNzd29yZA=="},
		{"login failed password=hunter2xyz for root", "hunter2xyz"},
		{"PASSWORD: 'S3cr3t!'", "S3cr3t!"},
		{`{"api_key": "k-123456789", "user": "bob"}`, "k-123456789"},
		{"token=abc.def.ghi&next=/", "abc.def.ghi"},
		{"db url postgres://app:pa55word@db:5432/app", "pa55word"},
		{"key AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"},
		{"gh token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"slack xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"},
		{"stripe sk_live_abcdefghijklmnop1234", "sk_live_abcdefghijklmnop1234"},
		{"api key sk-ant-api03-abcdefghijklmnopqrstuv", "sk-ant-api03-abcdefghijklmnopqrstuv"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJzdWIiOiIxMjM0NTY3ODkwIn0"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEow"},
		{"Cookie: session_id=deadbeefcafe", "deadbeefcafe"},
		{"client_secret=zzz999zzz", "zzz999zzz"},
	}
	for _, c := range cases {
		out := Redact(c.in)
		if strings.Contains(out, c.secret) {
			t.Errorf("secret survived:\n in: %q\nout: %q", c.in, out)
		}
		if !strings.Contains(out, Redacted) {
			t.Errorf("no redaction marker in %q", out)
		}
	}
}

func TestRedactKeepsOrdinaryText(t *testing.T) {
	for _, s := range []string{
		"connect() failed (111: Connection refused) while connecting to upstream",
		"Started nginx.service - A high performance web server.",
		"No space left on device",
		"password authentication failed for user app", // no value to hide
	} {
		if Redact(s) != s {
			t.Errorf("ordinary text changed: %q -> %q", s, Redact(s))
		}
	}
}

// T-06: control characters and escape sequences are removed.
func TestSanitize(t *testing.T) {
	in := "ok\x1b[31mRED\x1b[0m\x00\x07 line1\nline2\ttab ‮evil‬ \x1b]0;title\x07end\x9b"
	out := Sanitize(in)
	for _, bad := range []string{"\x1b", "\x00", "\x07", "\n", "\t", "‮", "\x9b", "title"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q still contains %q", out, bad)
		}
	}
	if !strings.Contains(out, "okRED") || !strings.Contains(out, "line1 line2 tab") {
		t.Errorf("text lost: %q", out)
	}
	if got := Sanitize("bad \xff\xfe utf8"); !utf8.ValidString(got) {
		t.Errorf("invalid utf8 survived: %q", got)
	}
}

func TestCleanUntrustedTruncatesOnRuneBoundary(t *testing.T) {
	s := strings.Repeat("ż", 3000) // 2 bytes each
	out, cut := CleanUntrusted(s, 4096)
	if !cut || len(out) > 4096 || !utf8.ValidString(out) {
		t.Fatalf("cut=%v len=%d valid=%v", cut, len(out), utf8.ValidString(out))
	}
}

func TestCleanUntrustedRedactsAcrossEscapes(t *testing.T) {
	out, _ := CleanUntrusted("pass\x1b[0mword=topsecret99", 4096)
	if strings.Contains(out, "topsecret99") {
		t.Fatalf("secret survived escape removal: %q", out)
	}
}

func policy(t *testing.T, yaml string) *Policy {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return NewPolicy(cfg)
}

func TestAuthorizeService(t *testing.T) {
	p := policy(t, "collectors: {services: true}\nsecurity:\n  allowed_services: [{unit: nginx.service, required: true}]\n")
	if s, err := p.AuthorizeService("nginx.service"); err != nil || !s.Required {
		t.Fatalf("allowed unit rejected: %v", err)
	}
	_, errForeign := p.AuthorizeService("sshd.service")
	_, errMissing := p.AuthorizeService("does-not-exist.service")
	if model.CodeOf(errForeign) != model.CodeForbidden || errForeign.Error() != errMissing.Error() {
		t.Fatalf("denials must be identical FORBIDDEN errors: %v / %v", errForeign, errMissing)
	}
	if !strings.Contains(errForeign.Error(), "list_services shows the allowed units") {
		t.Errorf("denial should point to list_services when it is enabled: %v", errForeign)
	}
	logsOnly := policy(t, "collectors: {services: false, logs: true}\nsecurity:\n  allowed_services: [{unit: nginx.service}]\n")
	if _, err := logsOnly.AuthorizeService("sshd.service"); model.CodeOf(err) != model.CodeForbidden || strings.Contains(err.Error(), "list_services") {
		t.Errorf("without list_services the denial must not name it: %v", err)
	}
	for _, bad := range []string{"", "nginx*", "--help", "nginx.service\n", "../x.service"} {
		_, err := p.AuthorizeService(bad)
		if model.CodeOf(err) != model.CodeInvalidArgument {
			t.Errorf("%q: want INVALID_ARGUMENT, got %v", bad, err)
		}
	}
}

func TestParseSince(t *testing.T) {
	p := policy(t, "security: {max_log_age: 2h}\n")
	ok := map[string]time.Duration{"1m": time.Minute, "30m": 30 * time.Minute, "2h": 2 * time.Hour, "1h30m": 90 * time.Minute}
	for in, want := range ok {
		got, err := p.ParseSince(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "30s", "3h", "1d", "-5m", "abc", "10", "1e9h"} {
		if _, err := p.ParseSince(bad); model.CodeOf(err) != model.CodeInvalidArgument {
			t.Errorf("%q should be rejected, got %v", bad, err)
		}
	}
	p24 := policy(t, "")
	if d, err := p24.ParseSince("1d"); err != nil || d != 24*time.Hour {
		t.Errorf("1d: %v %v", d, err)
	}
}

func FuzzRedactSanitize(f *testing.F) {
	for _, s := range []string{"password=x", "Authorization: Bearer abc", "\x1b[1m", "ż\xff", "-----BEGIN PRIVATE KEY-----"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, _ := CleanUntrusted(s, 4096)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid utf8: %q", out)
		}
		if len(out) > 4096 {
			t.Fatalf("too long: %d", len(out))
		}
		for _, r := range out {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiControl(r) {
				t.Fatalf("control rune %U in %q", r, out)
			}
		}
		// A known secret injected anywhere must not survive.
		secret := "ghp_" + strings.Repeat("Z", 36)
		if strings.Contains(Redact(s+" "+secret+" "+s), secret) {
			t.Fatalf("secret survived next to %q", s)
		}
	})
}

func FuzzParseDuration(f *testing.F) {
	for _, s := range []string{"30m", "1d", "24h", "0", "-1h", "99999999999d"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDuration(s)
		if err == nil && d <= 0 {
			t.Fatalf("non-positive duration accepted: %q -> %v", s, d)
		}
	})
}

func FuzzAuthorizeService(f *testing.F) {
	p := NewPolicy(config.Default())
	for _, s := range []string{"nginx.service", "--all", "*", "a\x00.service"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, err := p.AuthorizeService(s)
		if err == nil {
			t.Fatalf("empty allowlist accepted %q", s)
		}
		var me *model.Error
		if !errors.As(err, &me) {
			t.Fatalf("non-model error %v", err)
		}
	})
}
