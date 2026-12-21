package privilege

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestPamHasTouchID(t *testing.T) {
	cases := []struct {
		name     string
		contents []string
		want     bool
	}{
		{
			name:     "empty",
			contents: []string{""},
			want:     false,
		},
		{
			name:     "commented out",
			contents: []string{"# auth sufficient pam_tid.so\nauth required pam_opendirectory.so\n"},
			want:     false,
		},
		{
			name:     "enabled in sudo_local",
			contents: []string{"# sudo_local\nauth       sufficient     pam_tid.so\n", "auth include sudo_local\n"},
			want:     true,
		},
		{
			name:     "enabled in main sudo",
			contents: []string{"", "auth sufficient pam_tid.so\n"},
			want:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pamHasTouchID(tc.contents...); got != tc.want {
				t.Fatalf("pamHasTouchID() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsNonInteractive(t *testing.T) {
	t.Setenv("VANGUARD_NONINTERACTIVE", "")
	t.Setenv("CI", "")
	if IsNonInteractive() {
		t.Fatalf("expected interactive when env vars unset")
	}

	t.Setenv("VANGUARD_NONINTERACTIVE", "1")
	if !IsNonInteractive() {
		t.Fatalf("expected non-interactive when VANGUARD_NONINTERACTIVE=1")
	}

	t.Setenv("VANGUARD_NONINTERACTIVE", "")
	t.Setenv("CI", "true")
	if !IsNonInteractive() {
		t.Fatalf("expected non-interactive when CI=true")
	}
}

func TestWrapCommandForPrivilegeNonInteractiveFailsFast(t *testing.T) {
	if IsSudoActive() {
		t.Skip("sudo credentials are already active on this host")
	}
	t.Setenv("VANGUARD_NONINTERACTIVE", "1")

	cmd := exec.CommandContext(context.Background(), "echo", "hi")
	wrapped, err := WrapCommandForPrivilege(context.Background(), cmd)
	if err == nil || wrapped != nil {
		t.Fatalf("expected non-interactive fail-fast error, got wrapped=%v err=%v", wrapped, err)
	}
	if !strings.Contains(err.Error(), "non-interactive") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
