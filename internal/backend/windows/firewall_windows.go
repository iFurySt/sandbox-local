//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

func addOfflineFirewallRule(ctx context.Context, ruleName, sid string) error {
	localUserSDDL := "D:(A;;CC;;;" + sid + ")"
	return firewallWithFallback(ctx, func() error {
		return withFirewallRules(func(rules *ole.IDispatch) error { return addNativeFirewallRule(rules, ruleName, localUserSDDL) })
	}, func() error {
		script := fmt.Sprintf(
			"New-NetFirewallRule -DisplayName '%s' -Direction Outbound -Action Block -LocalUser '%s' -ErrorAction Stop | Out-Null",
			escapePowerShellSingleQuoted(ruleName), escapePowerShellSingleQuoted(localUserSDDL),
		)
		if out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput(); err != nil {
			return fmt.Errorf("create offline firewall rule: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

func removeFirewallRule(ctx context.Context, ruleName string) error {
	return firewallWithFallback(ctx, func() error {
		return withFirewallRules(func(rules *ole.IDispatch) error {
			_, err := oleutil.CallMethod(rules, "Remove", ruleName)
			return err
		})
	}, func() error {
		// Cleanup is idempotent, but access and service failures must be reported.
		script := fmt.Sprintf(`try {
  Remove-NetFirewallRule -DisplayName '%s' -ErrorAction Stop
} catch {
  if ($_.FullyQualifiedErrorId -ne 'CmdletizationQuery_NotFound_DisplayName,Remove-NetFirewallRule') { throw }
  exit 0
}`, escapePowerShellSingleQuoted(ruleName))
		if out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput(); err != nil {
			return fmt.Errorf("remove offline firewall rule: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

func firewallWithFallback(ctx context.Context, native, powershell func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := native()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if fallbackErr := powershell(); fallbackErr != nil {
		return errors.Join(fmt.Errorf("Windows Firewall COM: %w", err), fallbackErr)
	}
	return nil
}

func firewallDispatch(name string) (*ole.IDispatch, error) {
	obj, err := oleutil.CreateObject(name)
	if err != nil {
		return nil, err
	}
	defer obj.Release()
	return obj.QueryInterface(ole.IID_IDispatch)
}

func withFirewallRules(fn func(*ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
		// S_FALSE means the thread was already initialized and still needs a matching uninitialize.
		var hr *ole.OleError
		if !errors.As(err, &hr) || hr.Code() != 1 {
			return err
		}
	}
	defer ole.CoUninitialize()
	policy, err := firewallDispatch("HNetCfg.FwPolicy2")
	if err != nil {
		return err
	}
	defer policy.Release()
	value, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return err
	}
	defer value.Clear()
	rules := value.ToIDispatch()
	if rules == nil {
		return errors.New("missing Windows Firewall Rules collection")
	}
	return fn(rules)
}

func addNativeFirewallRule(rules *ole.IDispatch, name, sddl string) error {
	rule, err := firewallDispatch("HNetCfg.FWRule")
	if err != nil {
		return err
	}
	defer rule.Release()
	// Configure the account filter before publishing the rule. Never install a host-wide block.
	for _, p := range []struct {
		name  string
		value any
	}{
		{"Name", name}, {"Direction", int32(2)}, // NET_FW_RULE_DIR_OUT
		{"Action", int32(0)}, // NET_FW_ACTION_BLOCK
		{"LocalUserAuthorizedList", sddl}, {"Enabled", true},
	} {
		if _, err := oleutil.PutProperty(rule, p.name, p.value); err != nil {
			return fmt.Errorf("set %s: %w", p.name, err)
		}
	}
	_, err = oleutil.CallMethod(rules, "Add", rule)
	return err
}
