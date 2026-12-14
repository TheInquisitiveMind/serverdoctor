// Package security holds the policy shared by MCP and CLI: allowlists,
// redaction of secrets, sanitization of untrusted text and size limits.
package security

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Redacted replaces secret values.
const Redacted = "[REDACTED]"

// ansiRE matches ANSI/VT100 escape sequences (CSI, OSC and two-byte ESC).
var ansiRE = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// Sanitize makes untrusted text safe to show: it removes escape sequences,
// control characters and bidirectional overrides, turns line breaks and tabs
// into spaces and repairs invalid UTF-8.
func Sanitize(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	s = ansiRE.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// C0 and C1 control characters are dropped.
		case isBidiControl(r):
			// Bidi overrides can disguise text; drop them.
		case r == '\uFEFF' || r == '\u200B' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case !unicode.IsPrint(r) && !unicode.IsSpace(r):
			// Other non-printable runes (format characters) are dropped.
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

// TruncateUTF8 cuts s to at most max bytes on a rune boundary.
// It reports whether s was cut.
func TruncateUTF8(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

type redactRule struct {
	re   *regexp.Regexp
	repl string
	// hints are lowercase substrings; the expensive regexp runs only when
	// the lowercased text contains at least one of them.
	hints []string
}

// secretKeys are names whose values are treated as secrets in key=value,
// key: value and "key":"value" forms.
const secretKeys = `(?:password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|auth_token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|session[_-]?id|sessionid|cookie|set-cookie|x-api-key|credentials?)`

var keyHints = []string{"pass", "pwd", "secret", "token", "key", "cookie", "session", "credential"}

func rule(re, repl string, hints ...string) redactRule {
	return redactRule{re: regexp.MustCompile(re), repl: repl, hints: hints}
}

var redactRules = []redactRule{
	// PEM private keys (possibly flattened onto one line).
	rule(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`, Redacted, "private key"),
	// HTTP Authorization headers, any scheme.
	rule(`(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*|"\s*:\s*")(?:[A-Za-z]+\s+)?[^\s",;]+`, "${1}${2}"+Redacted, "authorization"),
	// Bearer / Basic tokens standing alone.
	rule(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`, "${1} "+Redacted, "bearer", "basic"),
	// Credentials in URLs: scheme://user:pass@host.
	rule(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+):[^\s/@]+@`, "${1}:"+Redacted+"@", "://"),
	// JSON style "key": "value".
	rule(`(?i)("`+secretKeys+`"\s*:\s*")(?:[^"\\]|\\.)*"`, "${1}"+Redacted+`"`, keyHints...),
	// key=value and key: value.
	rule(`(?i)\b(`+secretKeys+`)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`, "${1}${2}"+Redacted, keyHints...),
	// JSON Web Tokens.
	rule(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, Redacted, "eyj"),
	// Well known token formats.
	rule(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, Redacted, "akia", "asia"),                          // AWS access key id
	rule(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`, Redacted, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"), // GitHub tokens
	rule(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`, Redacted, "github_pat_"),                        // GitHub fine-grained
	rule(`\bglpat-[A-Za-z0-9_-]{20,}\b`, Redacted, "glpat-"),                                 // GitLab
	rule(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`, Redacted, "xox"),                               // Slack
	rule(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`, Redacted, "_live_", "_test_"),    // Stripe
	rule(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b`, Redacted, "sk-"),                        // API keys with the sk- prefix
	rule(`\bAIza[0-9A-Za-z_-]{35}\b`, Redacted, "aiza"),                                      // Google API key
	rule(`\bnpm_[A-Za-z0-9]{36}\b`, Redacted, "npm_"),                                        // npm
	rule(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`, Redacted, "sg."),                  // SendGrid
}

// Redact masks known secret patterns. It cannot detect every secret.
func Redact(s string) string {
	lower := strings.ToLower(s)
	for _, r := range redactRules {
		if !containsAny(lower, r.hints) {
			continue
		}
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// CleanUntrusted sanitizes, redacts and length-limits untrusted text, in the
// order that keeps redaction effective: redact before cutting, so a secret
// cannot survive by being split, then sanitize the result.
func CleanUntrusted(s string, maxBytes int) (string, bool) {
	s = Sanitize(Redact(s))
	s = Redact(s) // escape removal can join previously separated tokens
	return TruncateUTF8(s, maxBytes)
}
