package collectors

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Limits for subprocess output.
const (
	maxLineBytes   = 1 << 20  // one stdout line (one journal entry)
	maxStdoutBytes = 16 << 20 // whole stdout
	maxStderrBytes = 8 << 10  // stderr kept for classification, never shown
)

// ErrLineTooLong is passed to onLine handlers for an oversized line.
var ErrLineTooLong = errors.New("line too long")

// ErrOutputTooLarge is returned when a subprocess writes more than allowed.
var ErrOutputTooLarge = errors.New("subprocess output too large")

// errStop may be returned by an onLine handler to stop reading early.
var errStop = errors.New("stop")

// Runner starts a trusted program without a shell. Each stdout line is
// passed to onLine as it is read; stderr is captured (bounded) and returned
// for classification only.
type Runner interface {
	Run(ctx context.Context, bin string, args []string, onLine func(line []byte, tooLong bool) error) (stderr string, err error)
}

// ExecRunner is the real Runner.
type ExecRunner struct{}

// subprocessEnv is the complete environment of subprocesses: nothing is
// inherited from the caller. Pagers and colors are disabled.
var subprocessEnv = []string{
	"PATH=/usr/bin:/bin",
	"LC_ALL=C",
	"LANG=C",
	"SYSTEMD_PAGER=",
	"PAGER=cat",
	"SYSTEMD_COLORS=0",
	"SYSTEMD_LESS=",
	"SYSTEMD_URLIFY=0",
}

func (ExecRunner) Run(ctx context.Context, bin string, args []string, onLine func([]byte, bool) error) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = subprocessEnv
	cmd.Dir = "/"
	cmd.Stdin = nil
	// Own process group, so cancellation kills any helper it spawned.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	var stderr limitedBuffer
	stderr.max = maxStderrBytes
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	readErr := readLines(stdout, onLine)
	if readErr != nil {
		// Stop the program early: kill and drain.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return stderr.String(), ctx.Err()
	}
	if readErr != nil && !errors.Is(readErr, errStop) {
		return stderr.String(), readErr
	}
	if readErr == nil && waitErr != nil {
		return stderr.String(), waitErr
	}
	return stderr.String(), nil
}

func readLines(r io.Reader, onLine func([]byte, bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	total := 0
	var line []byte
	tooLong := false
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		total += len(chunk) + 1
		if total > maxStdoutBytes {
			return ErrOutputTooLarge
		}
		if !tooLong {
			if len(line)+len(chunk) > maxLineBytes {
				tooLong = true
				line = line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		if isPrefix {
			continue
		}
		if err := onLine(line, tooLong); err != nil {
			return err
		}
		line = line[:0]
		tooLong = false
	}
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// trustedDirs are the only places programs are taken from; PATH is ignored.
var trustedDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// FindTrusted returns the path of a root owned, not group or world writable
// program in one of the trusted directories.
func FindTrusted(name string) (string, error) {
	var last error = fmt.Errorf("%s not found", name)
	for _, dir := range trustedDirs {
		p := filepath.Join(dir, name)
		if err := checkTrusted(p); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				last = err
			}
			continue
		}
		return p, nil
	}
	return "", last
}

func checkTrusted(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others", p)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", p)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", p)
	}
	return nil
}
