//go:build !linux

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

func hardenProcess() {
	var rl unix.Rlimit
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &rl)
}

func isTmpfs(string) bool {
	return false
}

func defaultTempBase() (string, bool, error) {
	return "", false, errors.New(`no verified tmpfs available on this OS; set BPASS_TMPDIR to a private directory (on macOS with FileVault: export BPASS_TMPDIR="$TMPDIR" in your shell profile)`)
}
