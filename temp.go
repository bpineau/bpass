package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type secretTemp struct {
	dir       string
	path      string
	ramBacked bool
}

func resolveTempBase(getenv func(string) string) (string, bool, error) {
	if override := getenv("BPASS_TMPDIR"); override != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", false, fmt.Errorf("invalid BPASS_TMPDIR: %w", err)
		}
		fi, err := os.Stat(abs)
		if err != nil || !fi.IsDir() {
			return "", false, fmt.Errorf("BPASS_TMPDIR %s is not an accessible directory", abs)
		}
		if err = unix.Access(abs, unix.W_OK); err != nil {
			return "", false, fmt.Errorf("BPASS_TMPDIR %s is not writable", abs)
		}
		return abs, isTmpfs(abs), nil
	}
	return defaultTempBase()
}

func checkTempBaseSafe(base string) error {
	fi, err := os.Stat(base)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("temporary directory %s is not an accessible directory", base)
	}
	if fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("temporary directory %s is world-writable without the sticky bit (mode %04o); refusing to store plaintext there", base, fi.Mode().Perm())
	}
	return nil
}

func newSecretTemp(base string, ramBacked bool, initial []byte, stderr io.Writer) (*secretTemp, error) {
	if err := checkTempBaseSafe(base); err != nil {
		return nil, err
	}
	if !ramBacked {
		_, _ = fmt.Fprintf(stderr, "bpass: warning: temporary directory %s is not tmpfs; plaintext will be zero-filled before removal\n", base)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("failed to generate random temp name: %w", err)
	}
	dir := filepath.Join(base, fmt.Sprintf("bpass-%d-%s", os.Getpid(), hex.EncodeToString(rnd[:])))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("failed to set temp directory permissions: %w", err)
	}

	absPath, err := filepath.Abs(filepath.Join(dir, "secret"))
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("failed to create temp file: %w", err)
	}
	if len(initial) > 0 {
		if _, err = f.Write(initial); err != nil {
			_ = f.Close()
			t := &secretTemp{dir: dir, path: absPath, ramBacked: ramBacked}
			_ = t.remove()
			return nil, fmt.Errorf("failed to write temp file: %w", err)
		}
	}
	if err = f.Close(); err != nil {
		t := &secretTemp{dir: dir, path: absPath, ramBacked: ramBacked}
		_ = t.remove()
		return nil, fmt.Errorf("failed to close temp file: %w", err)
	}

	return &secretTemp{dir: dir, path: absPath, ramBacked: ramBacked}, nil
}

func (t *secretTemp) remove() error {
	if t == nil || t.dir == "" {
		return nil
	}
	if !t.ramBacked {
		_ = filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.Type().IsRegular() {
				zeroFile(p)
			}
			return nil
		})
	}
	err := os.RemoveAll(t.dir)
	if err == nil {
		t.dir = ""
	}
	return err
}

func zeroFile(path string) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil && errors.Is(err, os.ErrPermission) {
		if os.Chmod(path, 0o600) == nil {
			f, err = os.OpenFile(path, os.O_WRONLY, 0o600)
		}
	}
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	const chunkSize = 4096
	zeros := make([]byte, min(int64(chunkSize), fi.Size()))
	remaining := fi.Size()
	for remaining > 0 {
		n := min(remaining, int64(len(zeros)))
		if _, writeErr := f.Write(zeros[:n]); writeErr != nil {
			break
		}
		remaining -= n
	}
	_ = f.Sync()
}

func parseLeftoverDirName(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "bpass-")
	if !ok {
		return 0, false
	}
	pidStr, suffix, ok := strings.Cut(rest, "-")
	if !ok || pidStr == "" || suffix == "" {
		return 0, false
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func scanLeftoverTempDirs(getenv func(string) string, stderr io.Writer) {
	base, _, err := resolveTempBase(getenv)
	if err != nil {
		return
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	myUID := uint32(os.Getuid())
	myPID := os.Getpid()

	for _, e := range entries {
		pid, ok := parseLeftoverDirName(e.Name())
		if !ok || pid == myPID {
			continue
		}
		fullPath := filepath.Join(base, e.Name())
		fi, statErr := os.Lstat(fullPath)
		if statErr != nil || !fi.IsDir() {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != myUID {
			continue
		}
		if killErr := syscall.Kill(pid, 0); errors.Is(killErr, syscall.ESRCH) || errors.Is(killErr, syscall.EPERM) {
			_, _ = fmt.Fprintf(stderr, "bpass: WARNING: leftover temporary directory from exited process (pid %d): %s\n", pid, fullPath)
			_, _ = fmt.Fprintln(stderr, "bpass: WARNING: inspect for unrecovered edits and remove it manually when done.")
		}
	}
}
