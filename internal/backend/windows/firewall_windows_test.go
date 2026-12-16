package windows

import (
	"context"
	"errors"
	"testing"
)

func TestFirewallWithFallback(t *testing.T) {
	nativeErr, psErr := errors.New("COM unavailable"), errors.New("PowerShell failed")
	for _, tc := range []struct {
		name         string
		native, ps   error
		cancel       bool
		wantFallback bool
	}{
		{"native", nil, psErr, false, false},
		{"compatibility", nativeErr, nil, false, true},
		{"both fail", nativeErr, psErr, false, true},
		{"cancelled", nativeErr, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			called := false
			err := firewallWithFallback(ctx, func() error {
				if tc.cancel {
					cancel()
				}
				return tc.native
			}, func() error { called = true; return tc.ps })
			if called != tc.wantFallback {
				t.Fatalf("fallback called = %v", called)
			}
			switch {
			case tc.cancel:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case tc.wantFallback && tc.ps != nil:
				if !errors.Is(err, nativeErr) || !errors.Is(err, psErr) {
					t.Fatal(err)
				}
			case err != nil:
				t.Fatal(err)
			}
		})
	}
}
