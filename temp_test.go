package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveTempBase(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		if _, _, err := resolveTempBase(mapGetenv(nil)); err == nil || !strings.Contains(err.Error(), "BPASS_TMPDIR") {
			t.Fatalf("expected fail-closed error mentioning BPASS_TMPDIR on %s, got: %v", runtime.GOOS, err)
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

	// Directly verify zeroFile overwrites bytes with zeroes.
	zeroFile(tmp.path)
	data, err := os.ReadFile(tmp.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, make([]byte, len("sensitive plaintext"))) {
		t.Fatalf("zeroFile did not overwrite content with zeros: %x", data)
	}

	dirPath := tmp.dir
	if err := tmp.remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dirPath); !os.IsNotExist(err) {
		t.Fatalf("temp dir should be deleted, stat err=%v", err)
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
	for _, d := range []string{deadDir, liveDir, otherDir} {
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
	if strings.Contains(out, liveDir) {
		t.Fatalf("must not warn for live PID dir %q, got %q", liveDir, out)
	}
	if strings.Contains(out, otherDir) {
		t.Fatalf("must not warn for unrelated dir %q, got %q", otherDir, out)
	}
}
