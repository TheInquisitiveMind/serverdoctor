// Package cli implements the serverdoctor command line. It uses the same
// application services and security policy as the MCP server.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/TheInquisitiveMind/serverdoctor/internal/app"
	"github.com/TheInquisitiveMind/serverdoctor/internal/config"
	"github.com/TheInquisitiveMind/serverdoctor/internal/mcp"
	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitError    = 3 // unknown health or execution error
)

// Env is the process environment of one invocation; tests replace it.
type Env struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Version string
	// Deps overrides the collectors (tests). Nil means the real host.
	Deps *app.Deps
	// Real is true when Stdout is the process stdout (enables the serve
	// guard that redirects accidental writes to stderr).
	Real bool
}

const usage = `ServerDoctor: read-only Linux server diagnostics over MCP.

Usage:
  serverdoctor serve            [--config PATH]   MCP server on STDIO (no output except MCP on stdout)
  serverdoctor health           [--config PATH] [--format text|json]
  serverdoctor info             [--config PATH] [--format text|json]
  serverdoctor report           [--config PATH] [--format text|json]
  serverdoctor doctor           [--config PATH] [--format text|json]
  serverdoctor call TOOL [ARGS] [--config PATH]   run one tool; ARGS is a JSON object
  serverdoctor tools            [--config PATH]   list the tools enabled by the configuration
  serverdoctor config validate  [--config PATH]
  serverdoctor version

Exit codes of health and report: 0 ok, 1 warning, 2 critical, 3 unknown or error.
Other commands: 0 success, 3 error.
Default configuration: ` + config.DefaultPath + "\n"

// Main runs the command line and returns the exit code.
func Main(args []string, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitError
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return serve(rest, env)
	case "health":
		return health(rest, env)
	case "info":
		return info(rest, env)
	case "report":
		return report(rest, env)
	case "doctor":
		return doctor(rest, env)
	case "call":
		return callTool(rest, env)
	case "tools":
		return tools(rest, env)
	case "config":
		if len(rest) > 0 && rest[0] == "validate" {
			return validate(rest[1:], env)
		}
		fmt.Fprintln(env.Stderr, "usage: serverdoctor config validate [--config PATH]")
		return ExitError
	case "version", "--version", "-v":
		fmt.Fprintf(env.Stdout, "serverdoctor %s (%s, %s/%s, schema %s)\n", env.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH, model.SchemaVersion)
		return ExitOK
	case "help", "--help", "-h":
		fmt.Fprint(env.Stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(env.Stderr, "unknown command %q\n\n%s", cmd, usage)
	return ExitError
}

type common struct {
	fs         *flag.FlagSet
	configPath string
	format     string
}

func newFlags(name string, env Env, withFormat bool) *common {
	c := &common{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	c.fs.SetOutput(env.Stderr)
	c.fs.StringVar(&c.configPath, "config", "", "configuration file (default "+config.DefaultPath+")")
	if withFormat {
		c.fs.StringVar(&c.format, "format", "text", "output format: text or json")
	}
	return c
}

// parse accepts flags before and after positional arguments.
func (c *common) parse(args []string) ([]string, error) {
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, err
		}
		args = c.fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if c.format != "" && c.format != "text" && c.format != "json" {
		return nil, errors.New("--format must be text or json")
	}
	return pos, nil
}

func (c *common) load() (*config.Config, error) {
	if c.configPath != "" {
		return config.Load(c.configPath, true)
	}
	return config.Load(config.DefaultPath, false)
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	var lv slog.Level
	switch cfg.Logging.Level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lv}
	if cfg.Logging.Format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// setup parses flags, loads the configuration and builds the App. CLI
// audit records go to stderr at debug level so normal output stays clean.
func setup(name string, args []string, env Env, withFormat bool, auditLevel slog.Level) (*common, *app.App, *slog.Logger, []string, int) {
	c := newFlags(name, env, withFormat)
	pos, err := c.parse(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, nil, nil, nil, ExitOK
		}
		fmt.Fprintln(env.Stderr, err)
		return nil, nil, nil, nil, ExitError
	}
	cfg, err := c.load()
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return nil, nil, nil, nil, ExitError
	}
	logger := newLogger(cfg, env.Stderr)
	deps := app.DefaultDeps()
	if env.Deps != nil {
		deps = *env.Deps
	}
	return c, app.New(cfg, deps, logger, auditLevel), logger, pos, -1
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
}

func serve(args []string, env Env) int {
	_, a, logger, pos, code := setup("serve", args, env, false, slog.LevelInfo)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintln(env.Stderr, "serve takes no arguments")
		return ExitError
	}
	out, ok := env.Stdout.(io.WriteCloser)
	if !ok {
		out = nopWriteCloser{env.Stdout}
	}
	in, ok := env.Stdin.(io.ReadCloser)
	if !ok {
		in = io.NopCloser(env.Stdin)
	}
	if env.Real {
		// Anything that accidentally prints to os.Stdout would corrupt the
		// MCP stream; send it to stderr instead.
		os.Stdout = os.Stderr
	}
	cfg := a.Config()
	for _, w := range a.UnavailableCollectors() {
		logger.Warn("collector unavailable; its tools will report status unavailable", "collector", w)
	}
	srv, err := mcp.NewServer(a, env.Version, logger)
	if err != nil {
		logger.Error("cannot start", "error", err.Error())
		return ExitError
	}
	logger.Debug("serving MCP over stdio", "tools", strings.Join(a.Tools(), ","), "host", cfg.Server.Name)
	ctx, stop := signalContext()
	defer stop()
	if err := srv.Run(ctx, &sdk.IOTransport{Reader: in, Writer: out}); err != nil && ctx.Err() == nil && !isClosed(err) {
		logger.Error("server stopped", "error", err.Error())
		return ExitError
	}
	return ExitOK
}

func isClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed) ||
		strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), "EOF")
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func healthExit(h *model.Health) int {
	if h == nil {
		return ExitError
	}
	switch h.Overall {
	case model.SeverityOK:
		return ExitOK
	case model.SeverityWarning:
		return ExitWarning
	case model.SeverityCritical:
		return ExitCritical
	}
	return ExitError
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func printErr(env Env, err error) {
	fmt.Fprintln(env.Stderr, "error:", model.AsError(err).Error())
}

func health(args []string, env Env) int {
	c, a, _, _, code := setup("health", args, env, true, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	ctx, stop := signalContext()
	defer stop()
	env2, err := a.SystemHealth(ctx, app.EmptyInput{})
	if err != nil {
		printErr(env, err)
		return ExitError
	}
	if c.format == "json" {
		_ = printJSON(env.Stdout, env2)
	} else {
		writeHealth(env.Stdout, env2)
	}
	return healthExit(env2.Data)
}

func info(args []string, env Env) int {
	c, a, _, _, code := setup("info", args, env, true, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	ctx, stop := signalContext()
	defer stop()
	e, err := a.SystemInfo(ctx, app.EmptyInput{})
	if err != nil {
		printErr(env, err)
		return ExitError
	}
	if c.format == "json" {
		_ = printJSON(env.Stdout, e)
	} else {
		writeInfo(env.Stdout, e)
	}
	return ExitOK
}

func report(args []string, env Env) int {
	c, a, _, _, code := setup("report", args, env, true, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	ctx, stop := signalContext()
	defer stop()
	r, err := a.Report(ctx)
	if err != nil {
		printErr(env, err)
		return ExitError
	}
	if c.format == "json" {
		_ = printJSON(env.Stdout, r)
	} else {
		writeInfo(env.Stdout, r.SystemInfo)
		fmt.Fprintln(env.Stdout)
		writeHealth(env.Stdout, r.SystemHealth)
	}
	return healthExit(r.SystemHealth.Data)
}

func doctor(args []string, env Env) int {
	c, a, _, _, code := setup("doctor", args, env, true, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	ctx, stop := signalContext()
	defer stop()
	r := a.Doctor(ctx)
	if c.format == "json" {
		_ = printJSON(env.Stdout, r)
	} else {
		writeDoctor(env.Stdout, r)
	}
	if !r.OK {
		return ExitError
	}
	return ExitOK
}

func callTool(args []string, env Env) int {
	_, a, _, pos, code := setup("call", args, env, false, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprintln(env.Stderr, "usage: serverdoctor call TOOL ['{\"arg\":\"value\"}']")
		return ExitError
	}
	var raw []byte
	if len(pos) == 2 {
		raw = []byte(pos[1])
	}
	if !a.Enabled(pos[0]) {
		fmt.Fprintf(env.Stderr, "error: %s is not an enabled tool; enabled: %s\n", sanitizeArg(pos[0]), strings.Join(a.Tools(), ", "))
		return ExitError
	}
	ctx, stop := signalContext()
	defer stop()
	out, err := a.Call(ctx, pos[0], raw)
	if err != nil {
		printErr(env, err)
		return ExitError
	}
	_ = printJSON(env.Stdout, out)
	return ExitOK
}

func sanitizeArg(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func tools(args []string, env Env) int {
	_, a, _, _, code := setup("tools", args, env, false, slog.LevelDebug)
	if code >= 0 {
		return code
	}
	defs := mcp.Definitions(a.Config())
	for _, t := range a.Tools() {
		fmt.Fprintf(env.Stdout, "%-15s %s\n", t, defs[t].Title)
	}
	return ExitOK
}

func validate(args []string, env Env) int {
	c := newFlags("config validate", env, false)
	if _, err := c.parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		fmt.Fprintln(env.Stderr, err)
		return ExitError
	}
	cfg, err := c.load()
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return ExitError
	}
	src := cfg.Source
	if src == "" {
		src = "defaults (no file at " + config.DefaultPath + ")"
	}
	a := app.New(cfg, app.Deps{}, nil, slog.LevelDebug)
	fmt.Fprintf(env.Stdout, "configuration OK: %s\nhost alias: %s\ntools: %s\n", src, cfg.Server.Name, strings.Join(a.Tools(), ", "))
	return ExitOK
}
