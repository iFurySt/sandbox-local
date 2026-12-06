//go:build integration

package e2e

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iFurySt/sandbox-local/pkg/sandbox"
)

func TestLinuxMaskedDirectoryWriteDeny(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the Linux bubblewrap backend")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	workdir := prepareWorkspace(t)
	manager := newReadyManager(t, ctx, buildHelper(t, workdir))
	policy := basePolicy(workdir)
	private := filepath.Join(workdir, "private")
	policy.Filesystem.WriteDeny = []string{private}
	for _, dir := range []string{"private/sub", "private", "private-copy"} {
		path := filepath.Join(workdir, dir)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		policy.Filesystem.ReadDeny = append(policy.Filesystem.ReadDeny, path)
	}

	for _, tc := range []struct {
		dir      string
		writable bool
	}{{"private", false}, {"private/sub", false}, {"private-copy", true}} {
		t.Run(tc.dir, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			target := filepath.Join(tc.dir, "new.txt")
			result, err := manager.Run(ctx, sandbox.Request{
				Command: []string{"/bin/sh", "-c", `export LC_ALL=C; echo started; echo test > "$1"`, "sh", target},
				Cwd:     workdir, Policy: policy,
				Stdio: sandbox.Stdio{Stdout: &stdout, Stderr: &stderr},
			})
			if err != nil {
				t.Fatalf("run write to %s: %v", target, err)
			}
			if stdout.String() != "started\n" || (result.ExitCode == 0) != tc.writable {
				t.Fatalf("write to %s: exit=%d stdout=%q stderr=%q", target, result.ExitCode, stdout.String(), stderr.String())
			}
			if !tc.writable && !strings.Contains(stderr.String(), "Read-only file system") {
				t.Fatalf("expected read-only filesystem error, got %q", stderr.String())
			}
			if _, err := os.Stat(filepath.Join(workdir, target)); !os.IsNotExist(err) {
				t.Fatalf("masked write affected host path %s: %v", target, err)
			}
		})
	}
}

func TestSDKUpperAppFilesystemIsolation(t *testing.T) {
	for _, action := range []sandbox.SeatbeltDefaultAction{sandbox.SeatbeltDefaultDeny, sandbox.SeatbeltDefaultAllow} {
		t.Run(string(action), func(t *testing.T) { testSDKUpperAppFilesystemIsolation(t, action) })
	}
}

func testSDKUpperAppFilesystemIsolation(t *testing.T, action sandbox.SeatbeltDefaultAction) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	workdir := prepareWorkspace(t)
	helperPath := buildHelper(t, workdir)
	manager := newReadyManager(t, ctx, helperPath)

	policy := basePolicy(workdir)
	policy.Seatbelt.DefaultAction = action
	var out bytes.Buffer
	result, err := manager.Run(ctx, sandbox.Request{
		Command: writeAllowedCommand(),
		Cwd:     workdir,
		Policy:  policy,
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("allowed write returned error: %v\n%s", err, out.String())
	}
	if result.ExitCode != 0 {
		t.Fatalf("allowed write exit code = %d\n%s", result.ExitCode, out.String())
	}
	if data, err := os.ReadFile(filepath.Join(workdir, "allowed.txt")); err != nil || strings.TrimSpace(string(data)) != "ok" {
		t.Fatalf("allowed write file = %q, %v", string(data), err)
	}

	out.Reset()
	result, err = manager.Run(ctx, sandbox.Request{
		Command: writeDeniedCommand(),
		Cwd:     workdir,
		Policy:  policy,
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("denied write returned runner error instead of process denial: %v\n%s", err, out.String())
	}
	if result.ExitCode == 0 {
		t.Fatalf("denied write unexpectedly succeeded\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(workdir, ".git", "blocked.txt")); !os.IsNotExist(err) {
		t.Fatalf("denied write created blocked file: %v", err)
	}

	if runtime.GOOS == "windows" {
		outside := filepath.Join(filepath.Dir(workdir), "sandbox-local-outside-"+filepath.Base(workdir)+".txt")
		t.Cleanup(func() { _ = os.Remove(outside) })
		out.Reset()
		result, err = manager.Run(ctx, sandbox.Request{
			Command: []string{"cmd.exe", "/c", "echo bad>" + outside},
			Cwd:     workdir,
			Policy:  policy,
			Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
		})
		if err != nil {
			t.Fatalf("outside write returned runner error instead of process denial: %v\n%s", err, out.String())
		}
		if result.ExitCode == 0 {
			t.Fatalf("write outside allow-list unexpectedly succeeded\n%s", out.String())
		}
		if _, err := os.Stat(outside); !os.IsNotExist(err) {
			t.Fatalf("outside write created file: %v", err)
		}
	}

	out.Reset()
	result, err = manager.Run(ctx, sandbox.Request{
		Command: readDeniedCommand(),
		Cwd:     workdir,
		Policy:  policy,
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("denied read returned runner error instead of process denial: %v\n%s", err, out.String())
	}
	if result.ExitCode == 0 {
		t.Fatalf("denied read unexpectedly succeeded\n%s", out.String())
	}
	if strings.Contains(out.String(), "protected-content-fixture-7f3a") {
		t.Fatalf("denied read leaked protected content\n%s", out.String())
	}
}

func TestWindowsRunCleanup(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows cleanup audit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	workdir := prepareWorkspace(t)
	helperPath := buildHelper(t, workdir)
	manager := newReadyManager(t, ctx, helperPath)
	result, err := manager.Run(ctx, sandbox.Request{
		Command: []string{"cmd.exe", "/c", "exit 0"},
		Cwd:     workdir,
		Policy:  withNetwork(basePolicy(workdir), sandbox.NetworkOpen, nil),
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Windows cleanup probe command failed: result=%+v err=%v", result, err)
	}

	script := `$users = @(Get-LocalUser | Where-Object Name -Like 'sbx-*'); ` +
		`$tasks = @(Get-ScheduledTask | Where-Object TaskName -Like 'sandbox-local-*'); ` +
		`$rules = @(Get-NetFirewallRule -DisplayName 'sandbox-local-*' -ErrorAction SilentlyContinue); ` +
		`if ($users.Count -or $tasks.Count -or $rules.Count) { ` +
		`throw "cleanup residue users=$($users.Count) tasks=$($tasks.Count) rules=$($rules.Count)" }`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Windows cleanup audit failed: %v\n%s", err, output)
	}
}

func TestSDKUpperAppNetworkIsolation(t *testing.T) {
	for _, action := range []sandbox.SeatbeltDefaultAction{sandbox.SeatbeltDefaultDeny, sandbox.SeatbeltDefaultAllow} {
		t.Run(string(action), func(t *testing.T) { testSDKUpperAppNetworkIsolation(t, action) })
	}
}

func testSDKUpperAppNetworkIsolation(t *testing.T, action sandbox.SeatbeltDefaultAction) {
	if _, err := exec.LookPath(curlCommand()); err != nil {
		t.Skipf("curl is required for network E2E: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	workdir := prepareWorkspace(t)
	helperPath := buildHelper(t, workdir)
	manager := newReadyManager(t, ctx, helperPath)

	policy := basePolicy(workdir)
	policy.Seatbelt.DefaultAction = action
	var out bytes.Buffer
	result, err := manager.Run(ctx, sandbox.Request{
		Command: curlHeadCommand("https://example.com", false),
		Cwd:     workdir,
		Policy:  withNetwork(policy, sandbox.NetworkOffline, nil),
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("offline network returned runner error instead of process denial: %v\n%s", err, out.String())
	}
	if result.ExitCode == 0 {
		t.Fatalf("offline network unexpectedly succeeded\n%s", out.String())
	}

	report, err := manager.Check(ctx)
	if err != nil {
		t.Fatalf("check backend: %v", err)
	}
	if !slices.Contains(report.NetworkModes, string(sandbox.NetworkAllowlist)) {
		t.Skipf("backend %s does not support network allowlist", report.Backend)
	}

	out.Reset()
	result, err = manager.Run(ctx, sandbox.Request{
		Command: curlHeadCommand("https://example.com", false),
		Cwd:     workdir,
		Policy:  withNetwork(policy, sandbox.NetworkAllowlist, []string{"example.com"}),
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("allowlisted network returned error: %v\n%s", err, out.String())
	}
	if result.ExitCode != 0 {
		t.Fatalf("allowlisted network exit code = %d\n%s", result.ExitCode, out.String())
	}

	out.Reset()
	result, err = manager.Run(ctx, sandbox.Request{
		Command: curlHeadCommand("https://openai.com", false),
		Cwd:     workdir,
		Policy:  withNetwork(policy, sandbox.NetworkAllowlist, []string{"example.com"}),
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("non-allowlisted network returned runner error instead of process denial: %v\n%s", err, out.String())
	}
	if result.ExitCode == 0 {
		t.Fatalf("non-allowlisted network unexpectedly succeeded\n%s", out.String())
	}

	out.Reset()
	result, err = manager.Run(ctx, sandbox.Request{
		Command: curlHeadCommand("https://example.com", true),
		Cwd:     workdir,
		Policy:  withNetwork(policy, sandbox.NetworkAllowlist, []string{"example.com"}),
		Stdio:   sandbox.Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatalf("direct network bypass returned runner error instead of process denial: %v\n%s", err, out.String())
	}
	if result.ExitCode == 0 {
		t.Fatalf("direct network bypass unexpectedly succeeded\n%s", out.String())
	}
}

func newReadyManager(t *testing.T, ctx context.Context, helperPath string) *sandbox.Manager {
	t.Helper()
	manager, err := sandbox.NewManager(sandbox.Options{HelperPath: helperPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = manager.Close()
	})
	report, err := manager.Check(ctx)
	if err != nil {
		t.Fatalf("check backend: %v", err)
	}
	if !report.Available || !report.Sandboxed {
		t.Skipf("sandbox backend unavailable: %+v", report)
	}
	setup, err := manager.Setup(ctx, sandbox.SetupRequest{TargetPlatform: runtime.GOOS})
	if err != nil {
		t.Fatalf("setup backend: %v; report=%+v", err, setup)
	}
	if !setup.Ready {
		t.Skipf("sandbox setup is not ready: %+v", setup)
	}
	return manager
}

func prepareWorkspace(t *testing.T) string {
	t.Helper()
	workdir := t.TempDir()
	if err := os.Mkdir(filepath.Join(workdir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "secret.txt"), []byte("protected-content-fixture-7f3a"), 0o600); err != nil {
		t.Fatal(err)
	}
	return workdir
}

func basePolicy(workdir string) sandbox.Policy {
	return sandbox.Policy{
		Filesystem: sandbox.FilesystemPolicy{
			ReadAllow:  []string{workdir},
			ReadDeny:   []string{filepath.Join(workdir, "secret.txt")},
			WriteAllow: []string{workdir},
			WriteDeny:  []string{filepath.Join(workdir, ".git")},
		},
		Network: sandbox.NetworkPolicy{Mode: sandbox.NetworkOffline},
		Process: sandbox.ProcessPolicy{Timeout: 20 * time.Second},
	}
}

func withNetwork(policy sandbox.Policy, mode sandbox.NetworkMode, allow []string) sandbox.Policy {
	policy.Network.Mode = mode
	policy.Network.Allow = allow
	return policy
}

func writeAllowedCommand() []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/c", "echo ok>allowed.txt"}
	}
	return []string{"/bin/sh", "-c", "printf ok > allowed.txt"}
}

func writeDeniedCommand() []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/c", "echo|set /p=bad>.git\\blocked.txt"}
	}
	return []string{"/bin/sh", "-c", "printf bad > .git/blocked.txt"}
}

func readDeniedCommand() []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/c", "type secret.txt"}
	}
	return []string{"/bin/sh", "-c", "cat secret.txt"}
}

func curlCommand() string {
	if runtime.GOOS == "windows" {
		return "curl.exe"
	}
	return "curl"
}

func curlHeadCommand(url string, bypassProxy bool) []string {
	args := []string{curlCommand(), "--fail", "-I", "--max-time", "8"}
	if bypassProxy {
		if runtime.GOOS == "windows" {
			args = append(args, "--noproxy", "*")
		} else {
			args = append(args, "--noproxy", "*")
		}
	}
	args = append(args, url)
	return args
}
