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
}

// secretKeys are names whose values are treated as secrets in key=value,
// key: value and "key":"value" forms.
const secretKeys = `(?:password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|auth_token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|session[_-]?id|sessionid|cookie|set-cookie|x-api-key|credentials?)`

var redactRules = []redactRule{
	// PEM private keys (possibly flattened onto one line).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), Redacted},
	// HTTP Authorization headers, any scheme.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*|"\s*:\s*")(?:[A-Za-z]+\s+)?[^\s",;]+`), "${1}${2}" + Redacted},
	// Bearer / Basic tokens standing alone.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + Redacted},
	// Credentials in URLs: scheme://user:pass@host.
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+):[^\s/@]+@`), "${1}:" + Redacted + "@"},
	// JSON style "key": "value".
	{regexp.MustCompile(`(?i)("` + secretKeys + `"\s*:\s*")(?:[^"\\]|\\.)*"`), "${1}" + Redacted + `"`},
	// key=value and key: value.
	{regexp.MustCompile(`(?i)\b(` + secretKeys + `)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`), "${1}${2}" + Redacted},
	// JSON Web Tokens.
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), Redacted},
	// Well known token formats.
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), Redacted},                   // AWS access key id
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`), Redacted},                  // GitHub tokens
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`), Redacted},                // GitHub fine-grained
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`), Redacted},                    // GitLab
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`), Redacted},               // Slack
	{regexp.MustCompile(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), Redacted}, // Stripe
	{regexp.MustCompile(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b`), Redacted},        // API keys with the sk- prefix
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), Redacted},                       // Google API key
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), Redacted},                         // npm
	{regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`), Redacted},  // SendGrid
}

// Redact masks known secret patterns. It cannot detect every secret.
func Redact(s string) string {
	for _, r := range redactRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// CleanUntrusted sanitizes, redacts and length-limits untrusted text, in the
// order that keeps redaction effective: redact before cutting, so a secret
// cannot survive by being split, then sanitize the result.
func CleanUntrusted(s string, maxBytes int) (string, bool) {
	s = Sanitize(Redact(s))
	s = Redact(s) // escape removal can join previously separated tokens
	return TruncateUTF8(s, maxBytes)
}
