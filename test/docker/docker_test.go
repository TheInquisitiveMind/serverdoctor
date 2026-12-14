//go:build docker

// Package docker runs acceptance tests that need containers:
//
//	T-08  SSH transport: allowed key works, foreign key is refused, no shell,
//	      no PTY, no forwarding (authorized_keys restrict + command=)
//	T-10  host without systemd (Alpine) and the arm64 build under emulation
//
// Run with: go test -tags docker -v ./test/docker/
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const image = "serverdoctor-ssh-test:local"

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func build(t *testing.T, arch, dst string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-o", dst, "../../cmd/serverdoctor")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", arch, err, out)
	}
}

type sshEnv struct {
	dir, port, goodKey, badKey, knownHosts string
}

func (e sshEnv) args(key string, extra ...string) []string {
	a := []string{
		"-F", "/dev/null", "-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + e.knownHosts,
		"-o", "HostKeyAlias=serverdoctor-test",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=" + key,
		"-o", "ConnectTimeout=5",
		"-p", e.port,
	}
	a = append(a, extra...)
	return append(a, "serverdoctor@127.0.0.1")
}

func startHost(t *testing.T) sshEnv {
	t.Helper()
	dir := t.TempDir()
	ctxDir := filepath.Join(dir, "ctx")
	sh(t, "cp", "-r", "ssh", ctxDir)
	build(t, "amd64", filepath.Join(ctxDir, "serverdoctor"))
	sh(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-host", "-f", filepath.Join(ctxDir, "ssh_host_ed25519_key"))
	sh(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "allowed-client", "-f", filepath.Join(dir, "good"))
	sh(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "foreign-client", "-f", filepath.Join(dir, "bad"))
	pub, _ := os.ReadFile(filepath.Join(dir, "good.pub"))
	ak := `restrict,command="/usr/local/bin/serverdoctor serve" ` + string(pub)
	if err := os.WriteFile(filepath.Join(ctxDir, "authorized_keys"), []byte(ak), 0o644); err != nil {
		t.Fatal(err)
	}
	hostPub, _ := os.ReadFile(filepath.Join(ctxDir, "ssh_host_ed25519_key.pub"))
	kh := filepath.Join(dir, "known_hosts")
	f := strings.Fields(string(hostPub))
	if err := os.WriteFile(kh, []byte("serverdoctor-test "+f[0]+" "+f[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh(t, "docker", "build", "-q", "-t", image, ctxDir)
	id := sh(t, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::22", image)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	port := sh(t, "docker", "port", id, "22/tcp")
	port = port[strings.LastIndex(port, ":")+1:]
	env := sshEnv{dir: dir, port: port, goodKey: filepath.Join(dir, "good"), badKey: filepath.Join(dir, "bad"), knownHosts: kh}
	// Wait for sshd.
	deadline := time.Now().Add(20 * time.Second)
	for {
		out, _ := exec.Command("ssh", env.args(env.badKey)...).CombinedOutput()
		if strings.Contains(string(out), "Permission denied") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshd did not start: %s\n%s", out, sh(t, "docker", "logs", id))
		}
		time.Sleep(300 * time.Millisecond)
	}
	return env
}

func mcpSession(t *testing.T, env sshEnv) *sdk.ClientSession {
	t.Helper()
	// The same command line an MCP client config uses.
	args := append(env.args(env.goodKey), "/usr/local/bin/serverdoctor", "serve")
	client := sdk.NewClient(&sdk.Implementation{Name: "docker-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cs, err := client.Connect(ctx, &sdk.CommandTransport{Command: exec.Command("ssh", args...)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("%s: %s", name, res.Content[0].(*sdk.TextContent).Text)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func runSSH(env sshEnv, key string, extra []string, remote ...string) (string, string, int) {
	cmd := exec.Command("ssh", append(env.args(key, extra...), remote...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.Stdin = strings.NewReader("")
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return out.String(), errb.String(), code
}

func TestSSH(t *testing.T) {
	env := startHost(t)

	t.Run("T-08 allowed key runs the MCP server", func(t *testing.T) {
		cs := mcpSession(t, env)
		list, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Tools) != 9 {
			t.Fatalf("%d tools", len(list.Tools))
		}
		info := call(t, cs, "system_info", nil)
		if info["host"] != "docker-test" || info["status"] != "ok" {
			t.Fatalf("system_info %v", info)
		}
	})

	t.Run("T-08 foreign key is refused", func(t *testing.T) {
		_, stderr, code := runSSH(env, env.badKey, nil, "/usr/local/bin/serverdoctor", "serve")
		if code != 255 || !strings.Contains(stderr, "Permission denied") {
			t.Fatalf("code %d stderr %s", code, stderr)
		}
	})

	t.Run("T-08 no shell: any command runs serverdoctor serve", func(t *testing.T) {
		out, _, _ := runSSH(env, env.goodKey, nil, "id; cat /etc/passwd; sh -i")
		if strings.Contains(out, "uid=") || strings.Contains(out, "root:") {
			t.Fatalf("a shell command ran: %q", out)
		}
		if out != "" {
			t.Fatalf("serve must print nothing without MCP input, got %q", out)
		}
	})

	t.Run("T-08 no PTY", func(t *testing.T) {
		_, stderr, _ := runSSH(env, env.goodKey, []string{"-tt"})
		if !strings.Contains(stderr, "PTY allocation request failed") {
			t.Fatalf("PTY was not refused: %s", stderr)
		}
	})

	t.Run("T-08 no forwarding", func(t *testing.T) {
		_, stderr, code := runSSH(env, env.goodKey, []string{"-W", "127.0.0.1:22"})
		if code == 0 || !(strings.Contains(stderr, "administratively prohibited") || strings.Contains(stderr, "open failed")) {
			t.Fatalf("forwarding was not refused: %d %s", code, stderr)
		}
	})

	t.Run("T-08 password authentication is disabled", func(t *testing.T) {
		_, stderr, code := runSSH(env, env.goodKey, []string{"-o", "PreferredAuthentications=password,keyboard-interactive"})
		if code != 255 || !strings.Contains(stderr, "Permission denied") {
			t.Fatalf("code %d stderr %s", code, stderr)
		}
	})

	t.Run("T-08 unknown host key is refused", func(t *testing.T) {
		empty := filepath.Join(env.dir, "empty_known_hosts")
		_ = os.WriteFile(empty, nil, 0o600)
		e2 := env
		e2.knownHosts = empty
		_, stderr, code := runSSH(e2, env.goodKey, nil)
		if code != 255 || !strings.Contains(stderr, "Host key verification failed") {
			t.Fatalf("code %d stderr %s", code, stderr)
		}
	})

	t.Run("T-10 host without systemd", func(t *testing.T) {
		cs := mcpSession(t, env)
		for _, tool := range []string{"cpu_stats", "memory_stats", "disk_stats", "top_processes"} {
			args := map[string]any{}
			if tool == "cpu_stats" || tool == "top_processes" {
				args["sample_ms"] = 250
			}
			if r := call(t, cs, tool, args); r["status"] == "unavailable" || r["data"] == nil {
				t.Fatalf("%s must work without systemd: %v", tool, r)
			}
		}
		ls := call(t, cs, "list_services", nil)
		if ls["status"] != "unavailable" || ls["data"] != nil {
			t.Fatalf("list_services: %v", ls)
		}
		logs := call(t, cs, "service_logs", map[string]any{"service": "nginx.service"})
		if logs["status"] != "unavailable" {
			t.Fatalf("service_logs: %v", logs)
		}
		h := call(t, cs, "system_health", nil)["data"].(map[string]any)
		if h["coverage"] != "partial" || h["overall"] == "ok" {
			t.Fatalf("health without systemd must not be ok: %v", h)
		}
	})
}

// T-10: the arm64 binary works on an arm64 userland (QEMU emulation).
func TestArm64(t *testing.T) {
	if runtime.GOARCH == "arm64" {
		t.Skip("native arm64 host: covered by the other tests")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "serverdoctor")
	build(t, "arm64", bin)
	cmd := exec.Command("docker", "run", "--rm", "--platform", "linux/arm64",
		"-v", bin+":/usr/local/bin/serverdoctor:ro", "alpine:3.25",
		"sh", "-c", "uname -m && /usr/local/bin/serverdoctor info --format json && /usr/local/bin/serverdoctor call memory_stats")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr // image pull progress and platform notices go here
	out, err := cmd.Output()
	if err != nil {
		if strings.Contains(stderr.String(), "exec format error") {
			t.Skip("no arm64 emulation (binfmt) on this host")
		}
		t.Fatalf("%v\n%s\n%s", err, out, stderr.String())
	}
	s := string(out)
	if !strings.HasPrefix(s, "aarch64") || !strings.Contains(s, `"arch": "aarch64"`) || !strings.Contains(s, `"total_bytes"`) {
		t.Fatalf("unexpected output:\n%s", s)
	}
	fmt.Println(strings.SplitN(s, "\n", 2)[0], "ok")
}
