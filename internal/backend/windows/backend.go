//go:build windows

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/iFurySt/sandbox-local/internal/fsx"
	"github.com/iFurySt/sandbox-local/internal/helper"
	"github.com/iFurySt/sandbox-local/internal/helperprotocol"
	"github.com/iFurySt/sandbox-local/internal/model"
	"github.com/iFurySt/sandbox-local/internal/winrunner"
	syswindows "golang.org/x/sys/windows"
)

const (
	backendName = "windows-local-user"

	envWindowsUser               = "SANDBOX_LOCAL_WINDOWS_USER"
	envWindowsPassword           = "SANDBOX_LOCAL_WINDOWS_PASSWORD"
	envWindowsDomain             = "SANDBOX_LOCAL_WINDOWS_DOMAIN"
	envWindowsRequest            = "SANDBOX_LOCAL_WINDOWS_REQUEST_ENV"
	envWindowsWriteCapabilitySID = "SANDBOX_LOCAL_WINDOWS_WRITE_CAPABILITY_SID"

	fileDeleteChild syswindows.ACCESS_MASK = 0x40

	policyCreateAccount = 0x00000010
	policyLookupNames   = 0x00000800

	seBatchLogonRight = "SeBatchLogonRight"
	sandboxUsername   = "sandboxlocal"
)

type Backend struct{ standardUser bool }

func New() Backend {
	return Backend{standardUser: !hasAdministratorGroup()}
}

func (b Backend) Name() string {
	if b.standardUser {
		return appContainerBackendName
	}
	return backendName
}

func (Backend) Platform() string {
	return runtime.GOOS
}

func (b Backend) Check(ctx context.Context) model.CapabilityReport {
	if b.standardUser {
		return appContainerCheck()
	}
	report := model.CapabilityReport{
		Backend:      b.Name(),
		Platform:     b.Platform(),
		Available:    true,
		Sandboxed:    true,
		NetworkModes: []string{string(model.NetworkOffline), string(model.NetworkAllowlist), string(model.NetworkOpen)},
		Warnings:     []string{"Windows network allowlist uses a host-managed proxy plus per-user outbound firewall blocking; loopback remains available for the managed proxy"},
		Notes:        []string{"Windows uses a temporary local account, a private desktop, a per-run capability SID, a write-restricted token, filesystem ACLs, and per-user outbound firewall rules"},
	}
	for _, name := range []string{"net.exe", "powershell.exe"} {
		if _, err := exec.LookPath(name); err != nil {
			report.Available = false
			report.Sandboxed = false
			report.Missing = append(report.Missing, name)
		}
	}
	if err := exec.CommandContext(ctx, "net", "session").Run(); err != nil {
		report.Available = false
		report.Sandboxed = false
		report.Missing = append(report.Missing, "elevated administrator token")
		report.Warnings = append(report.Warnings, "Windows sandbox needs elevation to manage local accounts, edit ACLs, and manage firewall rules")
	}
	return report
}

func (b Backend) Setup(ctx context.Context) (model.SetupReport, error) {
	if b.standardUser {
		return setupAppContainer()
	}
	report := model.SetupReport{
		Backend:  b.Name(),
		Platform: b.Platform(),
		Ready:    true,
		Notes: []string{
			"setup leaves the sandboxlocal account disabled after provisioning",
			"OpenSSH Server is only required for remote validation, not for local SDK usage",
		},
	}
	check := b.Check(ctx)
	report.Missing = append(report.Missing, check.Missing...)
	report.Warnings = append(report.Warnings, check.Warnings...)
	report.Notes = append(report.Notes, check.Notes...)
	if !check.Available {
		report.Ready = false
		return report, fmt.Errorf("backend %q is unavailable: %s", b.Name(), strings.Join(check.Missing, ", "))
	}
	if status, err := windowsServiceStatus(ctx, "MpsSvc"); err != nil {
		report.Ready = false
		report.Missing = append(report.Missing, "Windows Firewall service")
		return report, err
	} else if !strings.EqualFold(status, "Running") {
		report.Ready = false
		report.Missing = append(report.Missing, "Windows Firewall service running")
		return report, fmt.Errorf("Windows Firewall service is %s", status)
	}
	if _, err := powerShellOutput(ctx, "Get-Command New-NetFirewallRule -ErrorAction Stop | Out-Null; 'ok'"); err != nil {
		report.Ready = false
		report.Missing = append(report.Missing, "New-NetFirewallRule")
		return report, err
	}
	if status, err := windowsServiceStatus(ctx, "sshd"); err != nil {
		report.Warnings = append(report.Warnings, "OpenSSH Server service is not installed or not readable")
	} else if !strings.EqualFold(status, "Running") {
		report.Warnings = append(report.Warnings, fmt.Sprintf("OpenSSH Server service is %s", status))
	}

	lock, err := acquireSetupLock(ctx)
	if err != nil {
		report.Ready = false
		return report, err
	}
	state := &sandboxState{lock: lock}
	defer state.releaseLockOnly()

	username, password, err := newLocalCredential()
	if err != nil {
		report.Ready = false
		return report, err
	}
	existed := localUserExists(ctx, username)
	if err := createLocalUser(ctx, username, password); err != nil {
		report.Ready = false
		return report, err
	}
	report.Changed = true
	if existed {
		report.Actions = append(report.Actions, "reset sandboxlocal password")
	} else {
		report.Actions = append(report.Actions, "created sandboxlocal user")
	}
	sid, _, err := lookupSID(username)
	if err != nil {
		report.Ready = false
		return report, err
	}
	if err := grantAccountRight(sid, seBatchLogonRight); err != nil {
		report.Ready = false
		return report, fmt.Errorf("grant batch logon right to sandbox Windows user: %w", err)
	}
	report.Actions = append(report.Actions, "granted SeBatchLogonRight to sandboxlocal")
	if err := disableLocalUser(ctx, username); err != nil {
		report.Ready = false
		return report, err
	}
	report.Actions = append(report.Actions, "disabled sandboxlocal user")
	report.Ready = true
	return report, nil
}

func (b Backend) Prepare(ctx context.Context, req model.Request) (model.PreparedCommand, model.Cleanup, error) {
	if b.standardUser {
		return prepareAppContainer(ctx, req)
	}
	if len(req.Command) == 0 {
		return model.PreparedCommand{}, nil, fmt.Errorf("command is required")
	}
	cwd := req.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return model.PreparedCommand{}, nil, err
		}
	}
	absCwd, err := fsx.Abs(cwd, "")
	if err != nil {
		return model.PreparedCommand{}, nil, err
	}
	report := b.Check(ctx)
	if !report.Available {
		return model.PreparedCommand{}, nil, fmt.Errorf("backend %q is unavailable: %s", b.Name(), strings.Join(report.Missing, ", "))
	}
	state, warnings, err := setup(ctx, req.Policy, absCwd, req.ManagedProxyPort)
	if err != nil {
		return model.PreparedCommand{}, nil, err
	}
	exe, err := helper.Resolve(req.HelperPath)
	if err != nil {
		return model.PreparedCommand{}, nil, errors.Join(err, state.Cleanup(context.WithoutCancel(ctx)))
	}
	requestEnv, err := json.Marshal(req.Env)
	if err != nil {
		return model.PreparedCommand{}, nil, errors.Join(err, state.Cleanup(context.WithoutCancel(ctx)))
	}
	env := map[string]string{}
	env[envWindowsUser] = state.username
	env[envWindowsPassword] = state.password
	env[envWindowsDomain] = "."
	env[envWindowsRequest] = string(requestEnv)
	env[envWindowsWriteCapabilitySID] = state.writeCapabilitySID
	state.transport, err = winrunner.NewTaskTransport(state.username, ".", state.writeCapabilitySID)
	if err != nil {
		return model.PreparedCommand{}, nil, errors.Join(err, state.Cleanup(context.WithoutCancel(ctx)))
	}
	env[winrunner.TaskDirectoryEnvironment] = state.transport.Directory
	command := []string{exe, helperprotocol.DispatchCommand, helperprotocol.WindowsRunnerCommand, "--"}
	command = append(command, req.Command...)
	return model.PreparedCommand{
		Backend:   b.Name(),
		Platform:  b.Platform(),
		Command:   command,
		Cwd:       absCwd,
		Env:       env,
		Warnings:  append(warnings, report.Warnings...),
		Cancel:    state.transport.Cancel,
		WaitDelay: 10 * time.Second,
	}, state.Cleanup, nil
}

type sandboxState struct {
	transport          *winrunner.TaskTransport
	username           string
	password           string
	accountCreated     bool
	sidString          string
	writeCapabilitySID string
	ruleName           string
	acls               []aclSnapshot
	lock               *setupLock
	keepLock           bool
	aclUnlock          func() error
}

type aclSnapshot struct {
	volume    *os.File
	fileID    uint64
	path      string
	sddl      string // Only populated when the original DACL was null.
	sid       *syswindows.SID
	localOnly bool
	pairedSID *syswindows.SID
}

func setup(ctx context.Context, policy model.Policy, cwd string, managedProxyPort int) (_ *sandboxState, _ []string, resultErr error) {
	lock, err := acquireSetupLock(ctx)
	if err != nil {
		return nil, nil, err
	}
	username, password, err := newInvocationLocalCredential()
	if err != nil {
		return nil, nil, errors.Join(err, lock.Close())
	}
	state := &sandboxState{username: username, password: password, lock: lock}
	cleanupOnError := true
	defer func() {
		if cleanupOnError {
			resultErr = errors.Join(resultErr, state.Cleanup(context.WithoutCancel(ctx)))
		}
	}()

	if err := createInvocationLocalUser(username, password); err != nil {
		return nil, nil, err
	}
	state.accountCreated = true
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	sid, sidString, err := lookupSID(username)
	if err != nil {
		return nil, nil, err
	}
	state.sidString = sidString
	writeCapabilitySID, err := newCapabilitySID()
	if err != nil {
		return nil, nil, err
	}
	state.writeCapabilitySID = writeCapabilitySID.String()
	// Coordinate with AppContainer edits by the same desktop user. A null
	// DACL replacement retains both locks until its full rollback.
	state.aclUnlock, err = lockAppContainerACL(ctx)
	if err != nil {
		return nil, nil, err
	}
	warnings, err := applyFilesystemPolicy(policy.Filesystem, cwd, sid, writeCapabilitySID, state)
	if err != nil {
		return nil, nil, err
	}
	switch policy.Network.Mode {
	case "", model.NetworkOffline:
		ruleName := "sandbox-local-" + username
		if err := addOfflineFirewallRule(ctx, ruleName, sidString); err != nil {
			return nil, nil, err
		}
		state.ruleName = ruleName
	case model.NetworkAllowlist:
		if managedProxyPort <= 0 {
			return nil, nil, fmt.Errorf("network allowlist requires a managed proxy port")
		}
		ruleName := "sandbox-local-" + username
		if err := addOfflineFirewallRule(ctx, ruleName, sidString); err != nil {
			return nil, nil, err
		}
		state.ruleName = ruleName
		warnings = append(warnings, fmt.Sprintf("Windows allowlist is enforced through HTTP_PROXY/HTTPS_PROXY on 127.0.0.1:%d and a per-user outbound firewall block", managedProxyPort))
	case model.NetworkOpen:
	default:
		return nil, nil, fmt.Errorf("unsupported network mode %q", policy.Network.Mode)
	}

	if !state.keepLock {
		if err := state.aclUnlock(); err != nil {
			state.aclUnlock = nil
			return nil, nil, err
		}
		state.aclUnlock = nil
		if err := state.lock.Close(); err != nil {
			state.lock = nil
			return nil, nil, err
		}
		state.lock = nil
	}
	cleanupOnError = false
	return state, warnings, nil
}

func (s *sandboxState) Cleanup(ctx context.Context) error {
	var errs []error
	if s.transport != nil {
		if err := s.transport.Cleanup(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if s.ruleName != "" {
		if err := removeFirewallRule(ctx, s.ruleName); err != nil {
			errs = append(errs, err)
		}
	}
	if len(s.acls) != 0 {
		if s.lock == nil {
			lock, err := acquireSetupLock(ctx)
			errs = append(errs, err)
			s.lock = lock
		}
		if s.lock != nil && s.aclUnlock == nil {
			unlock, err := lockAppContainerACL(ctx)
			errs = append(errs, err)
			s.aclUnlock = unlock
		}
		if s.lock != nil && s.aclUnlock != nil {
			// Keep failed snapshots for a retry, never reuse a closed handle.
			pending := len(s.acls)
			for i := len(s.acls) - 1; i >= 0; i-- {
				snapshot := s.acls[i]
				if err := restoreACL(snapshot); err != nil {
					errs = append(errs, err)
					pending--
					s.acls[pending] = snapshot
				} else if snapshot.volume != nil {
					errs = append(errs, snapshot.volume.Close())
				}
			}
			s.acls = s.acls[pending:]
		}
	}
	if s.aclUnlock != nil {
		errs = append(errs, s.aclUnlock())
		s.aclUnlock = nil
	}
	if s.accountCreated {
		if s.sidString != "" {
			errs = append(errs, deleteInvocationProfile(s.sidString))
		}
		if err := deleteInvocationLocalUser(ctx, s.username); err != nil {
			errs = append(errs, err, disableLocalUser(ctx, s.username))
		} else {
			s.accountCreated = false
		}
	}
	if s.lock != nil {
		if err := s.lock.Close(); err != nil {
			errs = append(errs, err)
		}
		s.lock = nil
	}
	return errors.Join(errs...)
}

func (s *sandboxState) releaseLockOnly() {
	if s.lock == nil {
		return
	}
	_ = s.lock.Close()
	s.lock = nil
}

func applyFilesystemPolicy(policy model.FilesystemPolicy, cwd string, sid, writeCapabilitySID *syswindows.SID, state *sandboxState) ([]string, error) {
	plans, warnings, err := filesystemPlans(policy, cwd)
	if err != nil {
		return nil, err
	}
	snapshots := map[string]struct{}{}
	for _, path := range metadataAncestors(plans) {
		entry := syswindows.EXPLICIT_ACCESS{
			AccessPermissions: syswindows.FILE_READ_ATTRIBUTES | syswindows.FILE_TRAVERSE | syswindows.SYNCHRONIZE,
			AccessMode:        syswindows.GRANT_ACCESS,
			Trustee: syswindows.TRUSTEE{TrusteeForm: syswindows.TRUSTEE_IS_SID,
				TrusteeType: syswindows.TRUSTEE_IS_USER, TrusteeValue: syswindows.TrusteeValueFromSID(sid)},
		}
		if err := applyPathACL(path, entry, sid, state, snapshots, true); err != nil {
			// System-owned ancestors can already expose metadata to the runner.
			// Do not take ownership or change their inherited permissions.
			if errors.Is(err, syswindows.ERROR_ACCESS_DENIED) {
				warnings = append(warnings, fmt.Sprintf("using existing ancestor metadata permissions for %q", path))
				continue
			}
			return nil, fmt.Errorf("allow ancestor metadata for %q: %w", path, err)
		}
	}
	deny := runtimeWriteDeny(plans, policy.ReadOnlyRuntime)
	var batched string
	for _, plan := range plans {
		if plan.path == batched {
			continue
		}
		info, err := os.Stat(plan.path)
		if err != nil {
			if plan.required {
				return nil, fmt.Errorf("%s path %q is not available: %w", plan.label, plan.path, err)
			}
			warnings = append(warnings, fmt.Sprintf("%s path %q does not exist and was not applied", plan.label, plan.path))
			continue
		}
		inheritance := uint32(0)
		if info.IsDir() && plan.inherit {
			inheritance = syswindows.OBJECT_INHERIT_ACE | syswindows.CONTAINER_INHERIT_ACE
		}
		apply := func(entry syswindows.EXPLICIT_ACCESS, principal *syswindows.SID) error {
			if info.IsDir() {
				return applyPathACL(plan.path, entry, principal, state, snapshots, false)
			}
			file := aclSnapshot{path: plan.path, sid: principal}
			return file.applyByID(entry, state, snapshots)
		}
		entries := aclEntries(plan, inheritance, sid, writeCapabilitySID)
		if deny != nil && plan.path == deny.path && plan.mode == syswindows.GRANT_ACCESS && info.IsDir() {
			// Apply the same ordered edits but propagate inheritance only once.
			entries = append(entries, aclEntries(*deny, inheritance, sid, writeCapabilitySID)...)
			snapshot := aclSnapshot{path: plan.path, sid: sid, pairedSID: writeCapabilitySID}
			if err := snapshot.apply(entries[0], state, snapshots, 0, entries[1:]...); err != nil {
				return nil, fmt.Errorf("apply runtime ACL to %q: %w", plan.path, err)
			}
			batched = plan.path
			continue
		}
		if err := apply(entries[0], sid); err != nil {
			return nil, fmt.Errorf("apply %s ACL to %q: %w", plan.label, plan.path, err)
		}
		if len(entries) == 2 {
			if err := apply(entries[1], writeCapabilitySID); err != nil {
				return nil, fmt.Errorf("apply %s capability ACL to %q: %w", plan.label, plan.path, err)
			}
		}
	}
	return warnings, nil
}

// Only batch an exact read grant + write denial. Never derive permissions from the hint.
func runtimeWriteDeny(plans []aclPlan, root string) *aclPlan {
	if root == "" {
		return nil
	}
	var deny *aclPlan
	read := false
	for i := range plans {
		p := &plans[i]
		if p.path != root {
			continue
		}
		switch p.label {
		case "read grant":
			read = true
		case "write deny":
			deny = p
		default:
			return nil
		}
	}
	if !read {
		return nil
	}
	return deny
}

func aclEntries(plan aclPlan, inheritance uint32, sid, writeCapabilitySID *syswindows.SID) []syswindows.EXPLICIT_ACCESS {
	entry := syswindows.EXPLICIT_ACCESS{
		AccessPermissions: plan.mask,
		AccessMode:        plan.mode,
		Inheritance:       inheritance,
		Trustee: syswindows.TRUSTEE{
			TrusteeForm:  syswindows.TRUSTEE_IS_SID,
			TrusteeType:  syswindows.TRUSTEE_IS_USER,
			TrusteeValue: syswindows.TrusteeValueFromSID(sid),
		},
	}
	entries := []syswindows.EXPLICIT_ACCESS{entry}
	if plan.mode == syswindows.GRANT_ACCESS {
		entry.Trustee.TrusteeValue = syswindows.TrusteeValueFromSID(writeCapabilitySID)
		entries = append(entries, entry)
	}
	return entries
}

type aclPlan struct {
	path     string
	label    string
	mode     syswindows.ACCESS_MODE
	mask     syswindows.ACCESS_MASK
	inherit  bool
	required bool
}

func filesystemPlans(policy model.FilesystemPolicy, cwd string) ([]aclPlan, []string, error) {
	var plans []aclPlan
	readAllow, err := fsx.AbsList(append([]string{cwd}, policy.ReadAllow...), cwd)
	if err != nil {
		return nil, nil, err
	}
	writeAllow, err := fsx.AbsList(policy.WriteAllow, cwd)
	if err != nil {
		return nil, nil, err
	}
	writeDeny, err := fsx.AbsList(policy.WriteDeny, cwd)
	if err != nil {
		return nil, nil, err
	}
	readDeny, err := fsx.AbsList(policy.ReadDeny, cwd)
	if err != nil {
		return nil, nil, err
	}

	for _, path := range readAllow {
		plans = append(plans, aclPlan{
			path:     path,
			label:    "read grant",
			mode:     syswindows.GRANT_ACCESS,
			mask:     syswindows.ACCESS_MASK(syswindows.FILE_GENERIC_READ | syswindows.FILE_GENERIC_EXECUTE),
			inherit:  true,
			required: true,
		})
	}
	for _, path := range writeAllow {
		plans = append(plans, aclPlan{
			path:     path,
			label:    "write grant",
			mode:     syswindows.GRANT_ACCESS,
			mask:     syswindows.ACCESS_MASK(syswindows.FILE_GENERIC_READ|syswindows.FILE_GENERIC_WRITE|syswindows.FILE_GENERIC_EXECUTE) | syswindows.DELETE | fileDeleteChild,
			inherit:  true,
			required: true,
		})
	}
	for _, path := range writeDeny {
		plans = append(plans, aclPlan{
			path:  path,
			label: "write deny",
			mode:  syswindows.DENY_ACCESS,
			// Deny only data-mutation rights. FILE_GENERIC_WRITE must not be
			// used here: its STANDARD_RIGHTS_WRITE component is READ_CONTROL,
			// and the generic mapping also pulls in SYNCHRONIZE. A read-only
			// open requests GENERIC_READ, which maps to FILE_READ_DATA plus
			// READ_CONTROL and SYNCHRONIZE, so denying those standard rights
			// would block every read ("Access is denied"), not just writes.
			mask: syswindows.ACCESS_MASK(
				syswindows.FILE_WRITE_DATA |
					syswindows.FILE_APPEND_DATA |
					syswindows.FILE_WRITE_EA |
					syswindows.FILE_WRITE_ATTRIBUTES |
					syswindows.DELETE |
					fileDeleteChild |
					syswindows.WRITE_DAC |
					syswindows.WRITE_OWNER),
			inherit: true,
		})
	}
	for _, path := range readDeny {
		plans = append(plans, aclPlan{
			path:    path,
			label:   "read deny",
			mode:    syswindows.DENY_ACCESS,
			mask:    syswindows.ACCESS_MASK(syswindows.FILE_GENERIC_READ|syswindows.FILE_GENERIC_EXECUTE|syswindows.FILE_GENERIC_WRITE) | syswindows.DELETE | fileDeleteChild,
			inherit: true,
		})
	}
	return plans, nil, nil
}

// A file handle held across execution prevents cmd.exe from recreating a
// deleted file and can block renaming its parent. Keep only the volume open.
func (s *aclSnapshot) bindNTFS() error {
	name, err := syswindows.UTF16PtrFromString(s.path)
	if err != nil {
		return err
	}
	// Match GetNamedSecurityInfo: grant the link itself, never its target.
	h, err := syswindows.CreateFile(name, 0,
		syswindows.FILE_SHARE_READ|syswindows.FILE_SHARE_WRITE|syswindows.FILE_SHARE_DELETE,
		nil, syswindows.OPEN_EXISTING, syswindows.FILE_FLAG_BACKUP_SEMANTICS|syswindows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer syswindows.CloseHandle(h)
	var fs [32]uint16
	if err := syswindows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil {
		return err
	}
	if syswindows.UTF16ToString(fs[:]) != "NTFS" {
		return nil
	}
	// GUID paths bind to the actual volume, including mounted folders.
	buf := make([]uint16, 32768)
	const volumeNameGUID = 1
	n, err := syswindows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameGUID)
	if errors.Is(err, syswindows.ERROR_PATH_NOT_FOUND) || errors.Is(err, syswindows.ERROR_NOT_SUPPORTED) {
		// Network shares have no local volume GUID.
		return nil
	}
	if err != nil {
		return err
	}
	if n >= uint32(len(buf)) {
		return syswindows.ERROR_INSUFFICIENT_BUFFER
	}
	root, _, ok := strings.Cut(syswindows.UTF16ToString(buf[:n]), `}\`)
	if !ok || !strings.HasPrefix(root, `\\?\Volume{`) {
		return nil
	}
	var info syswindows.ByHandleFileInformation
	if err := syswindows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	rootName, err := syswindows.UTF16PtrFromString(root + `}\`)
	if err != nil {
		return err
	}
	volume, err := syswindows.CreateFile(rootName, 0,
		syswindows.FILE_SHARE_READ|syswindows.FILE_SHARE_WRITE|syswindows.FILE_SHARE_DELETE,
		nil, syswindows.OPEN_EXISTING, syswindows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	s.volume = os.NewFile(uintptr(volume), root+`}\`)
	s.fileID = uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	return nil
}

func (s aclSnapshot) openFile() (syswindows.Handle, error) {
	defer runtime.KeepAlive(s.volume)
	// FILE_OPEN_BY_FILE_ID takes an 8-byte binary NTFS reference as the name.
	name := syswindows.NTUnicodeString{Length: 8, MaximumLength: 8, Buffer: (*uint16)(unsafe.Pointer(&s.fileID))}
	attrs := syswindows.OBJECT_ATTRIBUTES{RootDirectory: syswindows.Handle(s.volume.Fd()), ObjectName: &name}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h syswindows.Handle
	var status syswindows.IO_STATUS_BLOCK
	err := syswindows.NtCreateFile(&h, syswindows.READ_CONTROL|syswindows.WRITE_DAC, &attrs, &status, nil, 0,
		syswindows.FILE_SHARE_READ|syswindows.FILE_SHARE_WRITE|syswindows.FILE_SHARE_DELETE, syswindows.FILE_OPEN,
		syswindows.FILE_OPEN_BY_FILE_ID|syswindows.FILE_OPEN_REPARSE_POINT, 0, 0)
	// Preserve the existing Win32 access-denied handling for system ancestors.
	if err == syswindows.STATUS_ACCESS_DENIED {
		return 0, syswindows.ERROR_ACCESS_DENIED
	}
	return h, err
}

func applyPathACL(path string, entry syswindows.EXPLICIT_ACCESS, sid *syswindows.SID, state *sandboxState, snapshots map[string]struct{}, localOnly bool) error {
	snapshot := aclSnapshot{path: path, sid: sid, localOnly: localOnly}
	if localOnly {
		return snapshot.applyByID(entry, state, snapshots)
	}
	// Directory grants can replace a null DACL and prevent a second identity lookup.
	return snapshot.apply(entry, state, snapshots, 0)
}

func (snapshot aclSnapshot) applyByID(entry syswindows.EXPLICIT_ACCESS, state *sandboxState, snapshots map[string]struct{}) error {
	if err := snapshot.bindNTFS(); err != nil {
		return err
	}
	if snapshot.volume == nil {
		return snapshot.apply(entry, state, snapshots, 0)
	}
	h, err := snapshot.openFile()
	if err != nil {
		return errors.Join(err, snapshot.volume.Close())
	}
	defer syswindows.CloseHandle(h)
	before := len(state.acls)
	err = snapshot.apply(entry, state, snapshots, h)
	if len(state.acls) == before {
		return errors.Join(err, snapshot.volume.Close())
	}
	return err
}

func (s aclSnapshot) securityInfo(h syswindows.Handle) (*syswindows.SECURITY_DESCRIPTOR, error) {
	if h != 0 {
		// A handle opened by ID lacks the parent path used to reconstruct inheritance.
		return syswindows.GetSecurityInfo(h, syswindows.SE_KERNEL_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
	}
	return syswindows.GetNamedSecurityInfo(s.path, syswindows.SE_FILE_OBJECT, syswindows.DACL_SECURITY_INFORMATION)
}

func (s aclSnapshot) setDACL(h syswindows.Handle, acl *syswindows.ACL) error {
	if h != 0 {
		// SetSecurityInfo can recompute inheritance from the volume root
		// when the handle was opened by ID, changing unrelated ACEs.
		return setLocalDACL(h, acl, syswindows.SE_KERNEL_OBJECT)
	}
	return setPathDACL(s.path, acl, s.localOnly)
}

func (s aclSnapshot) apply(entry syswindows.EXPLICIT_ACCESS, state *sandboxState, snapshots map[string]struct{}, h syswindows.Handle, extra ...syswindows.EXPLICIT_ACCESS) error {
	sd, err := s.securityInfo(h)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, syswindows.ERROR_OBJECT_NOT_FOUND) {
		return err
	}
	// A null DACL already permits metadata access. Replacing it with a
	// narrow grant would unexpectedly remove other users' existing access.
	if s.localOnly && dacl == nil {
		return nil
	}
	newACL, err := syswindows.ACLFromEntries([]syswindows.EXPLICIT_ACCESS{entry}, dacl)
	if err != nil {
		return err
	}
	for _, next := range extra {
		newACL, err = syswindows.ACLFromEntries([]syswindows.EXPLICIT_ACCESS{next}, newACL)
		if err != nil {
			return err
		}
	}
	if err := s.setDACL(h, newACL); err != nil {
		return err
	}
	key := strings.ToLower(s.path)
	if _, ok := snapshots[key]; ok {
		return nil
	}
	if dacl == nil {
		snapshots[key] = struct{}{}
		// A null DACL requires exclusive, full rollback.
		s.sddl = sd.String()
		s.sid = nil
		state.keepLock = true
	}
	state.acls = append(state.acls, s)
	return nil
}

func restoreACL(snapshot aclSnapshot) error {
	var h syswindows.Handle
	if snapshot.volume != nil {
		var err error
		h, err = snapshot.openFile()
		// NTFS also reports INVALID_PARAMETER for a deleted file reference.
		// The same ID was opened at setup. Verify the name is gone or reused
		// before treating this ambiguous status as a completed deletion.
		if err == syswindows.STATUS_INVALID_PARAMETER || err == syswindows.STATUS_OBJECT_NAME_NOT_FOUND || err == syswindows.STATUS_NO_SUCH_FILE {
			current := aclSnapshot{path: snapshot.path}
			if probeErr := current.bindNTFS(); probeErr != nil {
				if errors.Is(probeErr, os.ErrNotExist) {
					return nil
				}
				return errors.Join(err, probeErr)
			}
			if current.volume != nil {
				defer current.volume.Close()
				if current.fileID != snapshot.fileID || current.volume.Name() != snapshot.volume.Name() {
					return nil
				}
			}
		}
		if err != nil {
			return err
		}
		defer syswindows.CloseHandle(h)
	}
	if snapshot.sid != nil {
		sd, err := snapshot.securityInfo(h)
		if err != nil {
			return err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		updated, err := removeInvocationACE(dacl, snapshot.sid, snapshot.pairedSID)
		if err != nil {
			return err
		}
		return snapshot.setDACL(h, updated)
	}
	sd, err := syswindows.SecurityDescriptorFromString(snapshot.sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, syswindows.ERROR_OBJECT_NOT_FOUND) {
		return err
	}
	return snapshot.setDACL(h, dacl)
}
