package sandbox

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestManagerCheckPropagatesBackendSelectionError(t *testing.T) {
	manager, err := NewManager(Options{BackendPreference: BackendPreference("invalid")})
	if err != nil {
		t.Fatal(err)
	}
	report, err := manager.Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unsupported backend preference") {
		t.Fatalf("Check() error = %v", err)
	}
	if report == nil {
		t.Fatal("Check() report is nil; capability details must survive selection errors")
	}
}

func TestNoopManagerRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	manager, err := NewManager(Options{BackendPreference: BackendNoop})
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Run(context.Background(), Request{
		Command: []string{exe, "-test.run=TestHelperProcess", "--"},
		Env:     map[string]string{"SANDBOX_LOCAL_HELPER_PROCESS": "1"},
		Policy:  Policy{Network: NetworkPolicy{Mode: NetworkOpen}},
		Stdio:   Stdio{Stdout: &out, Stderr: &out},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d", result.ExitCode)
	}
	if out.String() != "helper ok\n" {
		t.Fatalf("output = %q", out.String())
	}
}

func TestNoopManagerPrepare(t *testing.T) {
	manager, err := NewManager(Options{BackendPreference: BackendNoop})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manager.Prepare(context.Background(), Request{
		Command: []string{"echo", "hi"},
		Policy:  Policy{Network: NetworkPolicy{Mode: NetworkOpen}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Backend != "noop" {
		t.Fatalf("backend = %q", plan.Backend)
	}
}

func TestNoopManagerRejectsExactFilePermissionsBeforeAllowlistSetup(t *testing.T) {
	manager, err := NewManager(Options{BackendPreference: BackendNoop, Enforcement: EnforcementBestEffort})
	if err != nil {
		t.Fatal(err)
	}
	request := Request{
		Command: []string{"echo", "hi"},
		Policy: Policy{Filesystem: FilesystemPolicy{
			ReadMasks: []FileMask{{Root: "/synthetic", AllowFiles: []string{"/synthetic/allowed"}}},
		}, Network: NetworkPolicy{Mode: NetworkAllowlist}},
	}
	plan, err := manager.Prepare(context.Background(), request)
	if err == nil || !strings.Contains(err.Error(), "does not support exact file permissions") {
		t.Fatalf("Prepare() error = %v", err)
	}
	if plan == nil || plan.CapabilityReport.ExactFilePermissions {
		t.Fatalf("unexpected plan capability report: %+v", plan)
	}
	if _, err := manager.Run(context.Background(), request); err == nil || !strings.Contains(err.Error(), "does not support exact file permissions") {
		t.Fatalf("Run() error = %v", err)
	}
}

func TestNoopManagerSetup(t *testing.T) {
	manager, err := NewManager(Options{BackendPreference: BackendNoop})
	if err != nil {
		t.Fatal(err)
	}
	report, err := manager.Setup(context.Background(), SetupRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Backend != "noop" || !report.Ready {
		t.Fatalf("unexpected setup report: %+v", report)
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("SANDBOX_LOCAL_HELPER_PROCESS") != "1" {
		return
	}
	t.Log("helper process")
	os.Stdout.WriteString("helper ok\n")
	os.Exit(0)
}
