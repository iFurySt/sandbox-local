package windows

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iFurySt/sandbox-local/internal/model"
	syswindows "golang.org/x/sys/windows"
)

func TestInvocationACLCleanupPreservesOtherInvocation(t *testing.T) {
	for _, name := range []string{"first-finishes-first", "second-finishes-first"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			readACL := func() string {
				t.Helper()
				sd, err := syswindows.GetNamedSecurityInfo(root, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
				if err != nil {
					t.Fatal(err)
				}
				return sd.String()
			}
			initial, err := syswindows.GetNamedSecurityInfo(root, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			dacl, _, err := initial.DACL()
			if err != nil {
				t.Fatal(err)
			}
			// Normalize the fixture through the same Win32 setter before
			// recording the baseline. The setter marks the DACL auto-inherited.
			if err := setPathDACL(root, dacl, false); err != nil {
				t.Fatal(err)
			}
			baseline := readACL()
			states := []*sandboxState{{}, {}}
			sids := []string{"S-1-5-21-123-234-345-456", "S-1-5-21-123-234-345-567"}
			for i, value := range sids {
				sid, err := syswindows.StringToSid(value)
				if err != nil {
					t.Fatal(err)
				}
				mode := syswindows.ACCESS_MODE(syswindows.GRANT_ACCESS)
				if i == 1 {
					mode = syswindows.DENY_ACCESS
				}
				entry := syswindows.EXPLICIT_ACCESS{AccessPermissions: syswindows.FILE_WRITE_DATA, AccessMode: mode,
					Trustee: syswindows.TRUSTEE{TrusteeForm: syswindows.TRUSTEE_IS_SID, TrusteeValue: syswindows.TrusteeValueFromSID(sid)}}
				if err := applyPathACL(root, entry, sid, states[i], map[string]struct{}{}, false); err != nil {
					t.Fatal(err)
				}
			}
			first, second := 0, 1
			if name == "second-finishes-first" {
				first, second = second, first
			}
			if err := states[first].Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := readACL(); strings.Contains(got, sids[first]) || !strings.Contains(got, sids[second]) {
				t.Fatalf("cleanup changed the other invocation's ACE: %s", got)
			}
			if err := states[second].Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := readACL(); got != baseline {
				t.Fatalf("final ACL differs from baseline: %s, want %s", got, baseline)
			}
		})
	}
}

func TestInvocationNullDACLRestoresAfterMultipleEntries(t *testing.T) {
	root := t.TempDir()
	if err := setPathDACL(root, nil, false); err != nil {
		t.Fatal(err)
	}
	state := &sandboxState{}
	snapshots := map[string]struct{}{}
	for _, value := range []string{"S-1-5-21-123-234-345-789", "S-1-15-3-123-234-345"} {
		sid, err := syswindows.StringToSid(value)
		if err != nil {
			t.Fatal(err)
		}
		entry := syswindows.EXPLICIT_ACCESS{AccessPermissions: syswindows.FILE_WRITE_DATA, AccessMode: syswindows.GRANT_ACCESS,
			Trustee: syswindows.TRUSTEE{TrusteeForm: syswindows.TRUSTEE_IS_SID, TrusteeValue: syswindows.TrusteeValueFromSID(sid)}}
		if err := applyPathACL(root, entry, sid, state, snapshots, false); err != nil {
			t.Fatal(err)
		}
	}
	if !state.keepLock || len(state.acls) != 1 || state.acls[0].sid != nil {
		t.Fatalf("null-DACL rollback lost exclusive ownership: %+v", state)
	}
	if err := state.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	sd, err := syswindows.GetNamedSecurityInfo(root, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if dacl != nil || (err != nil && !errors.Is(err, syswindows.ERROR_OBJECT_NOT_FOUND)) {
		t.Fatalf("null DACL not restored: %s err=%v", sd.String(), err)
	}
}

func TestInvocationCleanupWaitsForAppContainerACLWriter(t *testing.T) {
	root := t.TempDir()
	value := "S-1-5-21-123-234-345-890"
	sid, err := syswindows.StringToSid(value)
	if err != nil {
		t.Fatal(err)
	}
	state := &sandboxState{}
	entry := syswindows.EXPLICIT_ACCESS{AccessPermissions: syswindows.FILE_WRITE_DATA, AccessMode: syswindows.GRANT_ACCESS,
		Trustee: syswindows.TRUSTEE{TrusteeForm: syswindows.TRUSTEE_IS_SID, TrusteeValue: syswindows.TrusteeValueFromSID(sid)}}
	if err := applyPathACL(root, entry, sid, state, map[string]struct{}{}, false); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockAppContainerACL(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			if err := unlock(); err != nil {
				t.Error(err)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := state.Cleanup(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cleanup did not wait for other ACL writer: %v", err)
	}
	sd, err := syswindows.GetNamedSecurityInfo(root, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sd.String(), value) {
		t.Fatalf("cleanup changed ACL outside its lock: %s", sd.String())
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	unlock = nil
	if err := state.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestInvocationFileACLTracksOriginal(t *testing.T) {
	for _, action := range []string{"delete", "move", "replace", "recreate", "write", "cmd", "parent", "symlink"} {
		t.Run(action, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "target.txt")
			write := func() {
				t.Helper()
				if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			acl := func(path string) string {
				t.Helper()
				sd, err := syswindows.GetNamedSecurityInfo(path, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
				if err != nil {
					t.Fatal(err)
				}
				return sd.String()
			}
			write()
			var target, targetACL string
			if action == "symlink" {
				target = file
				targetACL = acl(target)
				file = filepath.Join(root, "link.txt")
				if err := os.Symlink(target, file); err != nil {
					if errors.Is(err, syswindows.ERROR_PRIVILEGE_NOT_HELD) {
						t.Skip(err)
					}
					t.Fatal(err)
				}
			}
			before := acl(file)
			sid, err := syswindows.StringToSid("S-1-5-21-123-234-345-789")
			if err != nil {
				t.Fatal(err)
			}
			capability, err := newCapabilitySID()
			if err != nil {
				t.Fatal(err)
			}
			state := &sandboxState{}
			defer func() {
				if state != nil {
					if err := state.Cleanup(t.Context()); err != nil {
						t.Error(err)
					}
				}
			}()
			if action == "symlink" {
				// Simulate a link substituted after filesystemPlans resolved the path.
				entries := aclEntries(aclPlan{mode: syswindows.GRANT_ACCESS, mask: syswindows.FILE_GENERIC_WRITE}, 0, sid, capability)
				for i, principal := range []*syswindows.SID{sid, capability} {
					if err := (aclSnapshot{path: file, sid: principal}).applyByID(entries[i], state, map[string]struct{}{}); err != nil {
						t.Fatal(err)
					}
				}
			} else if _, err := applyFilesystemPolicy(model.FilesystemPolicy{WriteAllow: []string{file}}, t.TempDir(), sid, capability, state); err != nil {
				t.Fatal(err)
			}
			if got := acl(file); !strings.Contains(got, sid.String()) || !strings.Contains(got, capability.String()) {
				t.Fatalf("missing temporary grants: %s", got)
			}
			original := file
			var replacement string
			switch action {
			case "delete", "recreate":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				original = ""
			case "move", "replace":
				original = filepath.Join(t.TempDir(), "moved.txt")
				if err := os.Rename(file, original); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if acl(target) != targetACL {
					t.Error("link grant changed target permissions")
				}
			case "cmd":
				cmd := exec.Command("cmd.exe", "/d", "/c", "del target.txt && echo replacement>target.txt")
				cmd.Dir = root
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				if data, err := os.ReadFile(file); err != nil || strings.TrimSpace(string(data)) != "replacement" {
					t.Fatalf("replacement: %q %v", data, err)
				}
				original = ""
				replacement = acl(file)
			case "parent":
				dst := filepath.Join(t.TempDir(), "renamed")
				if err := os.Rename(root, dst); err != nil {
					t.Fatal(err)
				}
				original = filepath.Join(dst, "target.txt")
			case "write":
				write()
			}
			if action == "replace" || action == "recreate" {
				write()
				replacement = acl(file)
			}
			err = state.Cleanup(t.Context())
			state = nil
			if err != nil {
				t.Fatal(err)
			}
			if action == "write" && acl(file) != before {
				t.Errorf("changed existing permissions: %s -> %s", before, acl(file))
			}
			if action == "delete" {
				if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("deleted file stat: %v", err)
				}
			}
			if original != "" {
				if got := acl(original); strings.Contains(got, sid.String()) || strings.Contains(got, capability.String()) {
					t.Errorf("temporary grants remain: %s", got)
				}
			}
			if replacement != "" && acl(file) != replacement {
				t.Errorf("replacement ACL changed: %s -> %s", replacement, acl(file))
			}
		})
	}
}

func TestInvocationFileACLRetry(t *testing.T) {
	file := filepath.Join(t.TempDir(), "retry.txt")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	sid, err := newCapabilitySID()
	if err != nil {
		t.Fatal(err)
	}
	state := &sandboxState{}
	entry := aclEntries(aclPlan{mode: syswindows.DENY_ACCESS, mask: syswindows.FILE_WRITE_DATA}, 0, sid, nil)
	if err := (aclSnapshot{path: file, sid: sid}).applyByID(entry[0], state, map[string]struct{}{}); err != nil {
		t.Fatal(err)
	}
	snapshot := state.acls[0]
	sd, err := syswindows.GetNamedSecurityInfo(file, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an external DACL change that prevents incremental cleanup.
	if err := setPathDACL(file, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := state.Cleanup(t.Context()); err == nil || len(state.acls) != 1 {
		t.Fatalf("lost failed cleanup: %v", err)
	}
	if err := setPathDACL(file, dacl, false); err != nil {
		t.Fatal(err)
	}
	if err := state.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(state.acls) != 0 || (snapshot.volume != nil && snapshot.volume.Fd() != ^uintptr(0)) {
		t.Fatal("retry did not release the snapshot")
	}
	after, err := syswindows.GetNamedSecurityInfo(file, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(after.String(), sid.String()) {
		t.Fatal("deny ACE remains after retry")
	}
}

func TestReadOnlyRuntimeACL(t *testing.T) {
	root := t.TempDir()
	user, err := syswindows.StringToSid("S-1-5-21-123-234-345-456")
	if err != nil {
		t.Fatal(err)
	}
	capSID, err := syswindows.StringToSid("S-1-5-21-123-234-345-789")
	if err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		sd, err := syswindows.GetNamedSecurityInfo(root, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	var live, restored string
	for _, tc := range []struct {
		hint  string
		count int
	}{{"", 3}, {root, 1}, {root + "-other", 3}} {
		state := &sandboxState{}
		policy := model.FilesystemPolicy{ReadOnlyRuntime: tc.hint, ReadAllow: []string{root}, WriteDeny: []string{root}}
		_, err := applyFilesystemPolicy(policy, root, user, capSID, state)
		current := read()
		count := 0
		for _, a := range state.acls {
			if a.path == root {
				count++
			}
		}
		if cleanupErr := state.Cleanup(t.Context()); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		if count != tc.count {
			t.Fatalf("hint %q: %d runtime snapshots, want %d", tc.hint, count, tc.count)
		}
		if tc.hint == "" {
			live, restored = current, read()
		} else if current != live || read() != restored {
			t.Fatal("runtime ACL differs from unbatched policy")
		}
	}
}
