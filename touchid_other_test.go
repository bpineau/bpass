//go:build !darwin

package main

import (
	"strings"
	"testing"
)

func TestTouchIDUnsupportedOnNonDarwin(t *testing.T) {
	te := newTestEnv(t)
	for _, action := range []string{"enable", "disable"} {
		code, _, stderr := te.run("touchid", action)
		if code == 0 || !strings.Contains(stderr, "only supported on macOS") {
			t.Fatalf("touchid %s = (%d, %q), want macOS-only error", action, code, stderr)
		}
	}
}
