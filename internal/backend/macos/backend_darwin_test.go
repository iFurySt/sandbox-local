package macos

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iFurySt/sandbox-local/internal/model"
)

func runProfile(t *testing.T, policy model.Policy, argv ...string) error {
	t.Helper()
	profile, err := buildProfile(policy, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, sandboxExecPath, append([]string{"-p", profile}, argv...)...).CombinedOutput()
	if err != nil {
		t.Logf("sandbox command: %v: %s", err, output)
	}
	return err
}

func TestProcessControl(t *testing.T) {
	t.Parallel()
	for _, action := range []model.SeatbeltDefaultAction{"", model.SeatbeltDefaultDeny, model.SeatbeltDefaultAllow} {
		t.Run(string(action), func(t *testing.T) {
			t.Parallel()
			child := exec.Command("/bin/sleep", "60")
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
			pid := fmt.Sprint(child.Process.Pid)
			policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: action}}
			for _, signal := range []string{"-0", "-9"} {
				err := runProfile(t, policy, "/bin/kill", signal, pid)
				if (err == nil) != (action == model.SeatbeltDefaultAllow) {
					t.Fatalf("action=%q signal=%s error=%v", action, signal, err)
				}
			}
		})
	}
}

func TestResourceFences(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{root}, WriteDeny: []string{secret}, ReadDeny: []string{secret},
	}}
	for _, tc := range []struct {
		name    string
		argv    []string
		allowed bool
	}{
		{"allowed-write", []string{"/usr/bin/touch", filepath.Join(root, "allowed")}, true},
		{"denied-write", []string{"/usr/bin/touch", secret}, false},
		{"denied-read", []string{"/bin/cat", secret}, false},
		{"outside-write", []string{"/usr/bin/touch", filepath.Join(root, "..", "outside-dsh-test")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, tc.argv...); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	argv := []string{"/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", port}
	if err := runProfile(t, policy, argv...); err == nil {
		t.Fatal("offline connection succeeded")
	}
	policy.Network.Mode = model.NetworkOpen
	if err := runProfile(t, policy, argv...); err != nil {
		t.Fatalf("open connection failed: %v", err)
	}
}

func TestExactFilePermissions(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(root, "allowed.txt")
	sibling := filepath.Join(root, "sibling.txt")
	nestedDir := filepath.Join(root, "nested")
	nested := filepath.Join(nestedDir, "nested.txt")
	for path, content := range map[string]string{allowed: "original", sibling: "sibling", nested: "nested"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{root},
		ReadMasks:  []model.FileMask{{Root: root, AllowFiles: []string{allowed}}},
		WriteMasks: []model.FileMask{{Root: root, AllowFiles: []string{allowed}}},
	}}
	for _, tc := range []struct {
		name    string
		argv    []string
		allowed bool
	}{
		{"read-allowed", []string{"/bin/cat", allowed}, true},
		{"read-sibling", []string{"/bin/cat", sibling}, false},
		{"read-child", []string{"/bin/cat", nested}, false},
		{"write-content", []string{"/bin/sh", "-c", "printf updated > \"$1\"", "sh", allowed}, true},
		{"write-create-sibling", []string{"/usr/bin/touch", filepath.Join(root, "created.txt")}, false},
		{"write-remove-allowed", []string{"/bin/rm", allowed}, false},
		{"write-rename-allowed", []string{"/bin/mv", allowed, filepath.Join(root, "moved.txt")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, tc.argv...); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
	content, err := os.ReadFile(allowed)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "updated" {
		t.Fatalf("allowed file content = %q", content)
	}
}

func TestScopedDirectoryPermissionsIntersectNestedMasks(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowedDirectory := filepath.Join(root, "allowed")
	nestedDirectory := filepath.Join(allowedDirectory, "nested")
	if err := os.MkdirAll(nestedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{allowedDirectory},
		WriteMasks: []model.FileMask{
			{Root: root, AllowDirectories: []string{allowedDirectory}},
			{Root: allowedDirectory, AllowDirectories: []string{nestedDirectory}},
		},
	}}
	for _, tc := range []struct {
		name    string
		path    string
		allowed bool
	}{
		{"nested", filepath.Join(nestedDirectory, "created.txt"), true},
		{"outer-only", filepath.Join(allowedDirectory, "created.txt"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, "/usr/bin/touch", tc.path); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
}

func TestWriteOnlyScopedDirectoryPermissions(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowedDirectory := filepath.Join(root, "allowed")
	siblingDirectory := filepath.Join(root, "sibling")
	siblingFile := filepath.Join(siblingDirectory, "entry.txt")
	if err := os.MkdirAll(allowedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingFile, []byte("sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{allowedDirectory},
		ReadMasks:  []model.FileMask{{Root: root}},
		WriteMasks: []model.FileMask{{Root: root, AllowDirectories: []string{allowedDirectory}}},
	}}
	for _, tc := range []struct {
		name    string
		argv    []string
		allowed bool
	}{
		{"touch", []string{"/usr/bin/touch", filepath.Join(allowedDirectory, "created.txt")}, true},
		{"mkdir", []string{"/bin/mkdir", filepath.Join(allowedDirectory, "created-directory")}, true},
		{"metadata-child", []string{"/usr/bin/stat", "-f", "%z", filepath.Join(allowedDirectory, "created.txt")}, true},
		{"metadata-sibling", []string{"/usr/bin/stat", "-f", "%z", siblingFile}, false},
		{"content-read", []string{"/bin/cat", filepath.Join(allowedDirectory, "created.txt")}, false},
		{"directory-enumeration", []string{"/bin/ls", allowedDirectory}, false},
		{"sibling-write", []string{"/usr/bin/touch", filepath.Join(siblingDirectory, "created.txt")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, tc.argv...); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
}

func TestScopedDirectoryPermissions(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowedDirectory := filepath.Join(root, "allowed")
	siblingDirectory := filepath.Join(root, "sibling")
	allowedFile := filepath.Join(allowedDirectory, "entry.txt")
	blockedFile := filepath.Join(allowedDirectory, "blocked.txt")
	siblingFile := filepath.Join(siblingDirectory, "entry.txt")
	for path, content := range map[string]string{allowedFile: "allowed", blockedFile: "blocked", siblingFile: "sibling"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{allowedDirectory},
		WriteDeny:  []string{blockedFile},
		ReadMasks:  []model.FileMask{{Root: root, AllowDirectories: []string{allowedDirectory}}},
		WriteMasks: []model.FileMask{{Root: root, AllowDirectories: []string{allowedDirectory}}},
	}}
	for _, tc := range []struct {
		name    string
		argv    []string
		allowed bool
	}{
		{"read-directory", []string{"/bin/ls", allowedDirectory}, true},
		{"read-child", []string{"/bin/cat", allowedFile}, true},
		{"read-sibling", []string{"/bin/cat", siblingFile}, false},
		{"write-child", []string{"/bin/sh", "-c", "printf updated > \"$1\"", "sh", allowedFile}, true},
		{"write-hard-deny", []string{"/bin/sh", "-c", "printf updated > \"$1\"", "sh", blockedFile}, false},
		{"create-child", []string{"/usr/bin/touch", filepath.Join(allowedDirectory, "created.txt")}, true},
		{"mkdir-child", []string{"/bin/mkdir", filepath.Join(allowedDirectory, "created-directory")}, true},
		{"write-sibling", []string{"/bin/sh", "-c", "printf updated > \"$1\"", "sh", siblingFile}, false},
		{"create-sibling", []string{"/usr/bin/touch", filepath.Join(siblingDirectory, "created.txt")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, tc.argv...); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}

	profile, err := buildProfile(policy, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(allowedDirectory); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowedDirectory, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(sandboxExecPath, "-p", profile, "/bin/cat", allowedDirectory).Run(); err == nil {
		t.Fatal("directory replacement allowed file content access")
	}
}

func TestCapabilityReportsExactFilePermissions(t *testing.T) {
	report := New().Check(context.Background())
	if !report.Available {
		t.Skipf("Seatbelt is unavailable: %v", report.Missing)
	}
	if !report.ExactFilePermissions {
		t.Fatalf("exact-file capability probe failed: %+v", report)
	}
}

func TestExactFilePermissionsHardDenyAndNestedMasks(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "child")
	outerAllowed := filepath.Join(root, "outer.txt")
	innerAllowed := filepath.Join(child, "inner.txt")
	for _, path := range []string{outerAllowed, innerAllowed} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		ReadDeny: []string{outerAllowed},
		ReadMasks: []model.FileMask{
			{Root: root, AllowFiles: []string{outerAllowed, innerAllowed}},
			{Root: child, AllowFiles: []string{innerAllowed}},
		},
	}}
	for _, tc := range []struct {
		name    string
		path    string
		allowed bool
	}{
		{"hard-deny-wins", outerAllowed, false},
		{"nested-allow-list-intersection", innerAllowed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, "/bin/cat", tc.path); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
}

func TestDeniedExactFileNeedsNoMetadataRules(t *testing.T) {
	file := "/root/sub/file"
	outer := resolvedFileMask{root: "/root", allowFiles: []string{file}}
	inner := resolvedFileMask{root: "/root/sub"}
	var profile strings.Builder
	writeExactFileReadMetadataRules(&profile, nil, []resolvedFileMask{outer, inner})
	writeExactFileWriteReadMetadataRules(&profile, []string{file}, []string{file}, nil, []resolvedFileMask{outer})
	if profile.Len() != 0 {
		t.Fatalf("unexpected metadata permissions for denied file: %s", profile.String())
	}
}

func TestExactFileWriteMetadataWithoutReadContent(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(root, "allowed.txt")
	sibling := filepath.Join(root, "sibling.txt")
	for path, content := range map[string]string{allowed: "allowed", sibling: "sibling"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Filesystem: model.FilesystemPolicy{
		WriteAllow: []string{root},
		ReadMasks:  []model.FileMask{{Root: root}},
		WriteMasks: []model.FileMask{{Root: root, AllowFiles: []string{allowed}}},
	}}
	for _, tc := range []struct {
		name    string
		argv    []string
		allowed bool
	}{
		{"metadata-allowed-file", []string{"/usr/bin/stat", "-f", "%z", allowed}, true},
		{"metadata-sibling", []string{"/usr/bin/stat", "-f", "%z", sibling}, false},
		{"content-allowed-file", []string{"/bin/cat", allowed}, false},
		{"directory-enumeration", []string{"/bin/ls", root}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := runProfile(t, policy, tc.argv...); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}

	policy.Filesystem.ReadDeny = []string{allowed}
	if err := runProfile(t, policy, "/usr/bin/stat", "-f", "%z", allowed); err == nil {
		t.Fatal("hard read deny did not override write metadata access")
	}
}

func TestExactFilePermissionsRejectsNonCanonicalTargets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	allowed := filepath.Join(root, "allowed.txt")
	if err := os.WriteFile(allowed, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "allowed-link.txt")
	if err := os.Symlink(allowed, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	policy := model.Policy{Filesystem: model.FilesystemPolicy{ReadMasks: []model.FileMask{{Root: root, AllowFiles: []string{link}}}}}
	if _, err := buildProfile(policy, root, 0); err == nil {
		t.Fatal("symlink allow file unexpectedly accepted")
	}
}

func TestExactFilePermissionsRejectsTargetReplacement(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "allowed.txt")
	secret := filepath.Join(filepath.Dir(root), "secret.txt")
	for path, content := range map[string]string{target: "allowed", secret: "secret"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := model.Policy{Filesystem: model.FilesystemPolicy{ReadMasks: []model.FileMask{{Root: root, AllowFiles: []string{target}}}}}
	profile, err := buildProfile(policy, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, target); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	output, err := exec.Command(sandboxExecPath, "-p", profile, "/bin/cat", target).CombinedOutput()
	if err == nil || strings.Contains(string(output), "secret") {
		t.Fatalf("replaced symlink escaped exact-file policy: error=%v output=%q", err, output)
	}

	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile, err = buildProfile(policy, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "hidden.txt"), []byte("hidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err = exec.Command(sandboxExecPath, "-p", profile, "/bin/ls", target).CombinedOutput()
	if err == nil || strings.Contains(string(output), "hidden.txt") {
		t.Fatalf("replaced directory escaped exact-file policy: error=%v output=%q", err, output)
	}
}

func TestAllowBaselineNetworkAllowlist(t *testing.T) {
	t.Parallel()
	allowed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer allowed.Close()
	denied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	policy := model.Policy{Seatbelt: model.SeatbeltPolicy{DefaultAction: model.SeatbeltDefaultAllow}, Network: model.NetworkPolicy{Mode: model.NetworkAllowlist}}
	allowedPort := allowed.Addr().(*net.TCPAddr).Port
	profile, err := buildProfile(policy, t.TempDir(), allowedPort)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{allowedPort, denied.Addr().(*net.TCPAddr).Port} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := exec.CommandContext(ctx, sandboxExecPath, "-p", profile, "/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", fmt.Sprint(port)).Run()
		cancel()
		if (err == nil) != (port == allowedPort) {
			t.Fatalf("port=%d error=%v", port, err)
		}
	}
}
