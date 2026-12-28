package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestResolveTempBase(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		_, _, err := resolveTempBase(mapGetenv(nil))
		if err == nil || !strings.Contains(err.Error(), "BPASS_TMPDIR") || !strings.Contains(err.Error(), `export BPASS_TMPDIR="$TMPDIR"`) {
			t.Fatalf("expected fail-closed error mentioning BPASS_TMPDIR and macOS export hint on %s, got: %v", runtime.GOOS, err)
		}
	} else if isTmpfs("/dev/shm") {
		base, ramBacked, err := resolveTempBase(mapGetenv(nil))
		if err != nil || base != "/dev/shm" || !ramBacked {
			t.Fatalf("linux defaultTempBase = (%q, %v, %v), want (/dev/shm, true, nil)", base, ramBacked, err)
		}
	}

	override := t.TempDir()
	base, ramBacked, err := resolveTempBase(mapGetenv(map[string]string{"BPASS_TMPDIR": override}))
	if err != nil {
		t.Fatalf("resolveTempBase(BPASS_TMPDIR) failed: %v", err)
	}
	if base != override {
		t.Fatalf("base = %q, want %q", base, override)
	}
	if runtime.GOOS != "linux" && ramBacked {
		t.Fatal("expected ramBacked=false on non-linux")
	}
}

func TestSecretTempPermissionsAndZeroFill(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	var stderr bytes.Buffer

	tmp, err := newSecretTemp(base, false, []byte("sensitive plaintext"), &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "not tmpfs") {
		t.Fatalf("expected non-tmpfs warning on stderr, got %q", stderr.String())
	}
	if !filepath.IsAbs(tmp.path) || !strings.HasPrefix(tmp.path, "/") {
		t.Fatalf("temp path must be absolute: %q", tmp.path)
	}

	dirInfo, err := os.Lstat(tmp.dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("temp dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Lstat(tmp.path)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("temp file mode = %04o, want 0600", fileInfo.Mode().Perm())
	}

	// Verify secretTemp.remove() recursively walks subdirectories, handles 0400 files,
	// and zero-fills inodes before unlinking (observed via hardlinks outside tmp.dir).
	nestedDir := filepath.Join(tmp.dir, "sub")
	if err = os.Mkdir(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(nestedDir, "readonly.bak")
	if err = os.WriteFile(roFile, []byte("nested-ro-secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	probeBase := t.TempDir()
	secretLink := filepath.Join(probeBase, "secret.link")
	roLink := filepath.Join(probeBase, "ro.link")
	if err = os.Link(tmp.path, secretLink); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(roFile, roLink); err != nil {
		t.Fatal(err)
	}

	dirPath := tmp.dir
	if err = tmp.remove(); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(dirPath); !os.IsNotExist(statErr) {
		t.Fatalf("temp dir should be deleted, stat err=%v", statErr)
	}
	if data, readErr := os.ReadFile(secretLink); readErr != nil || !bytes.Equal(data, make([]byte, len("sensitive plaintext"))) {
		t.Fatalf("remove() did not zero-fill secret file: data=%x err=%v", data, readErr)
	}
	if roData, readErr := os.ReadFile(roLink); readErr != nil || !bytes.Equal(roData, make([]byte, len("nested-ro-secret"))) {
		t.Fatalf("remove() did not recursively zero-fill 0400 nested file: data=%x err=%v", roData, readErr)
	}
}

func TestScanLeftoverTempDirs(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	// Spawn a short-lived process and wait for it to exit so we have a guaranteed dead PID.
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := cmd.Process.Pid

	deadDir := filepath.Join(base, fmt.Sprintf("bpass-%d-deadbeef", deadPID))
	liveDir := filepath.Join(base, fmt.Sprintf("bpass-%d-liveproc", os.Getpid()))
	otherDir := filepath.Join(base, "unrelated-dir")
	dirs := []string{deadDir, liveDir, otherDir}
	var epermDir string
	if errors.Is(syscall.Kill(1, 0), syscall.EPERM) {
		// PID 1 is owned by another user (typically root), so kill(1, 0) returns EPERM,
		// proving our leftover directory's old PID was recycled by another user.
		epermDir = filepath.Join(base, "bpass-1-reusedpid")
		dirs = append(dirs, epermDir)
	}
	for _, d := range dirs {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var stderr bytes.Buffer
	scanLeftoverTempDirs(mapGetenv(map[string]string{"BPASS_TMPDIR": base}), &stderr)
	out := stderr.String()
	if !strings.Contains(out, deadDir) {
		t.Fatalf("expected warning for dead PID dir %q, got %q", deadDir, out)
	}
	if epermDir != "" && !strings.Contains(out, epermDir) {
		t.Fatalf("expected warning for EPERM recycled-PID dir %q, got %q", epermDir, out)
	}
	if strings.Contains(out, liveDir) {
		t.Fatalf("must not warn for live PID dir %q, got %q", liveDir, out)
	}
	if strings.Contains(out, otherDir) {
		t.Fatalf("must not warn for unrelated dir %q, got %q", otherDir, out)
	}
}

func TestTempBaseWorldWritableStickyAndLeftoverScan(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) })

	// World-writable without sticky bit must be refused for new temp files.
	if err := checkTempBaseSafe(base); err == nil || !strings.Contains(err.Error(), "world-writable without the sticky bit") {
		t.Fatalf("checkTempBaseSafe(0777) = %v, want sticky-bit refusal", err)
	}
	var stderr bytes.Buffer
	if _, err := newSecretTemp(base, false, []byte("x"), &stderr); err == nil || !strings.Contains(err.Error(), "world-writable without the sticky bit") {
		t.Fatalf("newSecretTemp(0777) = %v, want sticky-bit refusal", err)
	}

	// Leftover scanning must NOT be silenced by a 0777 base directory.
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadDir := filepath.Join(base, fmt.Sprintf("bpass-%d-leftover", cmd.Process.Pid))
	if err := os.Mkdir(deadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	scanLeftoverTempDirs(mapGetenv(map[string]string{"BPASS_TMPDIR": base}), &stderr)
	if !strings.Contains(stderr.String(), deadDir) {
		t.Fatalf("scanLeftoverTempDirs must still warn inside 0777 base, got %q", stderr.String())
	}

	// 1777 (world-writable WITH sticky bit) and 0775 (group-writable, not world-writable) must pass.
	if err := os.Chmod(base, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := checkTempBaseSafe(base); err != nil {
		t.Fatalf("checkTempBaseSafe(1777) failed: %v", err)
	}
	if err := os.Chmod(base, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := checkTempBaseSafe(base); err != nil {
		t.Fatalf("checkTempBaseSafe(0775) failed: %v", err)
	}
}
