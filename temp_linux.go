//go:build linux

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const linuxShmDir = "/dev/shm"

func hardenProcess() {
	var rl unix.Rlimit
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &rl)
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

func isTmpfs(path string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false
	}
	return st.Type == unix.TMPFS_MAGIC
}

func defaultTempBase() (string, bool, error) {
	fi, err := os.Stat(linuxShmDir)
	if err != nil || !fi.IsDir() {
		return "", false, errors.New("/dev/shm is not a writable tmpfs; set BPASS_TMPDIR to override")
	}
	if err := unix.Access(linuxShmDir, unix.W_OK); err != nil {
		return "", false, errors.New("/dev/shm is not a writable tmpfs; set BPASS_TMPDIR to override")
	}
	if !isTmpfs(linuxShmDir) {
		return "", false, errors.New("/dev/shm is not a writable tmpfs; set BPASS_TMPDIR to override")
	}
	return linuxShmDir, true, nil
}
