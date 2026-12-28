//go:build darwin

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"golang.org/x/sys/unix"
)

// TestMockAgePluginSE is invoked as a subprocess by mock `age-plugin-se` wrapper
// scripts in Touch ID tests so we exercise the real filippo.io/age/plugin protocol
// without requiring hardware Touch ID interaction or an installed binary.
func TestMockAgePluginSE(_ *testing.T) {
	if os.Getenv("BPASS_MOCK_SE_HELPER") != "1" {
		return
	}
	idx := slices.Index(os.Args, "--")
	if idx < 0 || idx+1 >= len(os.Args) {
		os.Exit(2)
	}
	args := os.Args[idx+1:]

	if args[0] == "keygen" {
		if msg := os.Getenv("BPASS_MOCK_SE_KEYGEN_STDOUT_ERR"); msg != "" {
			// Match real age-plugin-se v0.3.0, which reports errors via Swift print (stdout).
			_, _ = fmt.Fprintln(os.Stdout, msg)
			os.Exit(255)
		}
		if !slices.Contains(args, "--pq") || !slices.Contains(args, "--access-control=current-biometry") {
			_, _ = fmt.Fprintf(os.Stderr, "unexpected keygen args: %v\n", args)
			os.Exit(3)
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			os.Exit(4)
		}
		idStr := plugin.EncodeIdentity("se", key)
		_, _ = fmt.Fprintf(os.Stdout, "# created: 2026-12-28T00:00:00Z\n# public key: age1tagpq1mock\n%s\n", idStr)
		os.Exit(0)
	}

	p, err := plugin.New("se")
	if err != nil {
		os.Exit(5)
	}
	stanzaType := os.Getenv("BPASS_MOCK_SE_STANZA")
	if stanzaType == "" {
		stanzaType = touchIDPQStanzaType
	}
	p.HandleIdentityAsRecipient(func(data []byte) (age.Recipient, error) {
		return mockSERecipient{key: data, stanzaType: stanzaType}, nil
	})
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		return mockSEIdentity{key: data, p: p}, nil
	})

	switch args[0] {
	case "--age-plugin=recipient-v1":
		os.Exit(p.RecipientV1())
	case "--age-plugin=identity-v1":
		os.Exit(p.IdentityV1())
	default:
		os.Exit(6)
	}
}

type mockSERecipient struct {
	key        []byte
	stanzaType string
}

func (r mockSERecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	body := make([]byte, len(fileKey))
	for i, b := range fileKey {
		body[i] = b ^ r.key[i%len(r.key)]
	}
	return []*age.Stanza{{
		Type: r.stanzaType,
		Args: []string{"mocktag"},
		Body: body,
	}}, nil
}

type mockSEIdentity struct {
	key []byte
	p   *plugin.Plugin
}

func (id mockSEIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if msStr := os.Getenv("BPASS_MOCK_SE_SLEEP_MS"); msStr != "" {
		if ms, err := strconv.Atoi(msStr); err == nil && ms > 0 {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
	}
	if os.Getenv("BPASS_MOCK_SE_TEST_UI") == "1" {
		_ = id.p.DisplayMessage("hello\x1b[31m\tworld\u202e!")
		if _, err := id.p.RequestValue("secret?", true); err == nil {
			return nil, errors.New("RequestValue should have been rejected by bpass ClientUI")
		}
		if _, err := id.p.Confirm("confirm?", "yes", "no"); err == nil {
			return nil, errors.New("Confirm should have been rejected by bpass ClientUI")
		}
	}
	if os.Getenv("BPASS_MOCK_SE_FAIL") == "1" {
		return nil, errors.New("biometry cancelled")
	}
	for _, s := range stanzas {
		if s.Type != touchIDPQStanzaType {
			continue
		}
		out := make([]byte, len(s.Body))
		for i, b := range s.Body {
			out[i] = b ^ id.key[i%len(id.key)]
		}
		return out, nil
	}
	return nil, age.ErrIncorrectIdentity
}

func installMockAgePluginSE(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := fmt.Sprintf("#!/bin/sh\nBPASS_MOCK_SE_HELPER=1 exec %s -test.run=^TestMockAgePluginSE$ -- \"$@\"\n", shellQuote(testBin))
	p := filepath.Join(binDir, touchIDPluginBin)
	if err = os.WriteFile(p, []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
}

// newTouchIDTestEnv creates a testEnv using the default XDG identity location
// (without BPASS_IDENTITY_FILE set) so Touch ID is active.
func newTouchIDTestEnv(t *testing.T) *testEnv {
	t.Helper()
	te := newTestEnv(t)
	delete(te.env, "BPASS_IDENTITY_FILE")
	te.idFile = filepath.Join(te.env["HOME"], ".config", "gopass", "age", "identities")
	return te
}

func (te *testEnv) runWithPromptCounter(args ...string) (code int, stdout, stderr string, prompts int) {
	te.t.Helper()
	var outBuf, errBuf bytes.Buffer
	a := &app{
		stdin:      strings.NewReader(""),
		stdout:     &outBuf,
		stderr:     &errBuf,
		getenv:     mapGetenv(te.env),
		isTerminal: func() bool { return true },
		prompter: func(string) ([]byte, error) {
			prompts++
			return []byte(te.pass), nil
		},
		scryptWork: 10,
	}
	code = a.run(args)
	return code, outBuf.String(), errBuf.String(), prompts
}

func TestTouchIDEnableShowEditDisable(t *testing.T) {
	installMockAgePluginSE(t)
	te := newTouchIDTestEnv(t)

	te.mustRun("init")
	te.setEditorScript(`printf 'top-secret\n' > "$1"`)
	te.mustRun("edit", "alpha")

	// Enable Touch ID: prompts once for the passphrase, verifies round-trip, writes 0700/0600 files.
	code, _, stderr, prompts := te.runWithPromptCounter("touchid", "enable")
	if code != 0 {
		t.Fatalf("touchid enable failed (code=%d): %q", code, stderr)
	}
	if prompts != 1 {
		t.Fatalf("touchid enable prompts = %d, want 1", prompts)
	}
	if !strings.Contains(stderr, "Touch ID unlock enabled") || !strings.Contains(stderr, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("expected enable confirmation and offline key reminder, got: %q", stderr)
	}

	bpassDir := filepath.Join(te.env["HOME"], ".config", "bpass")
	dirInfo, err := os.Lstat(bpassDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("touchid dir perm = %v err=%v, want 0700", dirInfo, err)
	}
	for _, fn := range []string{touchIDKeyFilename, touchIDPassFilename} {
		fi, statErr := os.Lstat(filepath.Join(bpassDir, fn))
		if statErr != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %v err=%v, want 0600", fn, fi, statErr)
		}
	}

	// Second enable must refuse without overwriting.
	code, _, stderr, prompts = te.runWithPromptCounter("touchid", "enable")
	if code == 0 || !strings.Contains(stderr, "already configured") || prompts != 0 {
		t.Fatalf("second touchid enable = (%d, %q, prompts=%d), want refusal before prompt", code, stderr, prompts)
	}

	// Show unlocks via Touch ID with ZERO passphrase prompts.
	code, stdout, stderr, prompts := te.runWithPromptCounter("show", "alpha")
	if code != 0 || stdout != "top-secret\n" || prompts != 0 {
		t.Fatalf("show with Touch ID = (code=%d, out=%q, err=%q, prompts=%d), want (0, top-secret\\n, 0)", code, stdout, stderr, prompts)
	}

	// ClientUI rejects RequestValue/Confirm and sanitizes DisplayMessage control/bidi chars.
	t.Setenv("BPASS_MOCK_SE_TEST_UI", "1")
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "alpha")
	if code != 0 || stdout != "top-secret\n" || prompts != 0 {
		t.Fatalf("show with ClientUI checks = (code=%d, out=%q, err=%q, prompts=%d)", code, stdout, stderr, prompts)
	}
	if strings.Contains(stderr, "\x1b") || strings.Contains(stderr, "\u202e") || !strings.Contains(stderr, "hello[31m world!") {
		t.Fatalf("DisplayMessage was not sanitized properly: %q", stderr)
	}
	t.Setenv("BPASS_MOCK_SE_TEST_UI", "")

	// AGEDEBUG=plugin must be unset before plugin calls so file-key is never leaked to stderr.
	t.Setenv("AGEDEBUG", "plugin")
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "alpha")
	if code != 0 || stdout != "top-secret\n" || prompts != 0 {
		t.Fatalf("show with AGEDEBUG=plugin = (code=%d, out=%q, err=%q, prompts=%d)", code, stdout, stderr, prompts)
	}
	if os.Getenv("AGEDEBUG") != "" {
		t.Fatalf("AGEDEBUG was not unset, got %q", os.Getenv("AGEDEBUG"))
	}
	if strings.Contains(stderr, "file-key") || strings.Contains(stderr, "add-identity") {
		t.Fatalf("AGEDEBUG=plugin leaked plugin transcript to stderr: %q", stderr)
	}

	// Skip conditions: SSH_*, BPASS_NO_TOUCHID, and BPASS_IDENTITY_FILE must all bypass Touch ID.
	for _, skip := range []struct{ k, v string }{
		{"SSH_CONNECTION", "1.2.3.4 5 6.7.8.9 22"},
		{"SSH_CLIENT", "1.2.3.4 5 22"},
		{"SSH_TTY", "/dev/ttys001"},
		{"BPASS_NO_TOUCHID", "1"},
		{"BPASS_IDENTITY_FILE", te.idFile},
	} {
		te.env[skip.k] = skip.v
		code, stdout, stderr, prompts = te.runWithPromptCounter("show", "alpha")
		delete(te.env, skip.k)
		if code != 0 || stdout != "top-secret\n" || prompts != 1 {
			t.Fatalf("show with %s=%q = (code=%d, out=%q, err=%q, prompts=%d), want fallback to prompt (1)", skip.k, skip.v, code, stdout, stderr, prompts)
		}
	}

	// Touch ID cancel / plugin failure falls back cleanly to passphrase prompt.
	t.Setenv("BPASS_MOCK_SE_FAIL", "1")
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "alpha")
	t.Setenv("BPASS_MOCK_SE_FAIL", "")
	if code != 0 || stdout != "top-secret\n" || prompts != 1 || !strings.Contains(stderr, "falling back to passphrase prompt") {
		t.Fatalf("show after Touch ID cancel = (code=%d, out=%q, err=%q, prompts=%d)", code, stdout, stderr, prompts)
	}

	// Stale wrapped passphrase after rotation falls back cleanly to passphrase prompt.
	idCT, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}
	idPT, err := decryptIdentityBytes(idCT, []byte(te.pass))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := parsePQIdentities(idPT)
	if err != nil {
		t.Fatal(err)
	}
	te.pass = "rotated-new-passphrase"
	newIDCT, err := encryptIdentity(ids, []byte(te.pass), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeFileAtomic(te.idFile, newIDCT); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "alpha")
	if code != 0 || stdout != "top-secret\n" || prompts != 1 || !strings.Contains(stderr, "did not unlock identity") || !strings.Contains(stderr, "bpass touchid disable") {
		t.Fatalf("show with stale Touch ID passphrase = (code=%d, out=%q, err=%q, prompts=%d)", code, stdout, stderr, prompts)
	}

	// Disable removes both files and is idempotent.
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "disable")
	if code != 0 || !strings.Contains(stderr, "Touch ID unlock disabled") {
		t.Fatalf("touchid disable = (%d, %q)", code, stderr)
	}
	for _, fn := range []string{touchIDKeyFilename, touchIDPassFilename} {
		if _, statErr := os.Lstat(filepath.Join(bpassDir, fn)); !os.IsNotExist(statErr) {
			t.Fatalf("%s should be removed after disable, statErr=%v", fn, statErr)
		}
	}
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "disable")
	if code != 0 || !strings.Contains(stderr, "not enabled") {
		t.Fatalf("second touchid disable = (%d, %q)", code, stderr)
	}
}

func TestTouchIDSecurityGuards(t *testing.T) {
	installMockAgePluginSE(t)
	te := newTouchIDTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'secret-val\n' > "$1"`)
	te.mustRun("edit", "beta")

	bpassDir := filepath.Join(te.env["HOME"], ".config", "bpass")
	keyPath := filepath.Join(bpassDir, touchIDKeyFilename)
	passPath := filepath.Join(bpassDir, touchIDPassFilename)

	// 1. Refuse enable over SSH or when BPASS_IDENTITY_FILE is set.
	te.env["SSH_CONNECTION"] = "1.2.3.4 5 6.7.8.9 22"
	code, _, stderr, prompts := te.runWithPromptCounter("touchid", "enable")
	delete(te.env, "SSH_CONNECTION")
	if code == 0 || !strings.Contains(stderr, "over SSH") || prompts != 0 {
		t.Fatalf("enable over SSH = (%d, %q, prompts=%d)", code, stderr, prompts)
	}

	te.env["BPASS_IDENTITY_FILE"] = te.idFile
	code, _, stderr, prompts = te.runWithPromptCounter("touchid", "enable")
	delete(te.env, "BPASS_IDENTITY_FILE")
	if code == 0 || !strings.Contains(stderr, "BPASS_IDENTITY_FILE") || prompts != 0 {
		t.Fatalf("enable with BPASS_IDENTITY_FILE = (%d, %q, prompts=%d)", code, stderr, prompts)
	}

	// 2. Non-PQ stanza from old age-plugin-se v0.2.x must be refused and write NO files.
	t.Setenv("BPASS_MOCK_SE_STANZA", "p256tagv2")
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "enable")
	t.Setenv("BPASS_MOCK_SE_STANZA", "")
	if code == 0 || !strings.Contains(stderr, "non-post-quantum stanza") {
		t.Fatalf("enable with p256tagv2 = (%d, %q), want non-PQ refusal", code, stderr)
	}
	if _, statErr := os.Lstat(bpassDir); !os.IsNotExist(statErr) {
		t.Fatalf("failed enable must not create %s, statErr=%v", bpassDir, statErr)
	}

	// 3. Cancelled Touch ID during in-memory round-trip verification writes NO files.
	t.Setenv("BPASS_MOCK_SE_FAIL", "1")
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "enable")
	t.Setenv("BPASS_MOCK_SE_FAIL", "")
	if code == 0 || !strings.Contains(stderr, "no files written") {
		t.Fatalf("enable with cancelled round-trip = (%d, %q)", code, stderr)
	}
	if _, statErr := os.Lstat(bpassDir); !os.IsNotExist(statErr) {
		t.Fatalf("cancelled enable must not create %s, statErr=%v", bpassDir, statErr)
	}

	// 3b. keygen failure printed to stdout (like Swift print in age-plugin-se v0.3.0) is surfaced.
	t.Setenv("BPASS_MOCK_SE_KEYGEN_STDOUT_ERR", "Secure Enclave is not available on this device")
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "enable")
	t.Setenv("BPASS_MOCK_SE_KEYGEN_STDOUT_ERR", "")
	if code == 0 || !strings.Contains(stderr, "Secure Enclave is not available on this device") {
		t.Fatalf("enable with stdout keygen error = (%d, %q), want stdout error surfaced", code, stderr)
	}

	// Enable cleanly, then tamper with files to verify fail-closed runtime guards + prompt fallback.
	code, _, stderr, _ = te.runWithPromptCounter("touchid", "enable")
	if code != 0 {
		t.Fatalf("clean touchid enable failed: %q", stderr)
	}

	// 4. Loose permissions on touchid.key (0644) -> refused, falls back to prompt.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr, prompts := te.runWithPromptCounter("show", "beta")
	if code != 0 || stdout != "secret-val\n" || prompts != 1 || !strings.Contains(stderr, "overly permissive") {
		t.Fatalf("show with 0644 key = (%d, %q, %q, prompts=%d)", code, stdout, stderr, prompts)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Non-"se" plugin identity (AGE-PLUGIN-EVIL-1...) -> refused without executing plugin.
	origKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	evilID := plugin.EncodeIdentity("evil", []byte("0123456789abcdef"))
	if err = os.WriteFile(keyPath, []byte(evilID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "beta")
	if code != 0 || stdout != "secret-val\n" || prompts != 1 || !strings.Contains(stderr, `unsupported plugin "evil"`) {
		t.Fatalf("show with evil plugin = (%d, %q, %q, prompts=%d)", code, stdout, stderr, prompts)
	}
	if err = os.WriteFile(keyPath, origKey, 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. Non-PQ stanza in touchid.pass.age (scrypt) -> refused, falls back to prompt.
	origPass, err := os.ReadFile(passPath)
	if err != nil {
		t.Fatal(err)
	}
	scryptRec, err := age.NewScryptRecipient("other")
	if err != nil {
		t.Fatal(err)
	}
	scryptRec.SetWorkFactor(10)
	scryptCT, err := encryptBytes([]byte(te.pass), scryptRec)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(passPath, scryptCT, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "beta")
	if code != 0 || stdout != "secret-val\n" || prompts != 1 || !strings.Contains(stderr, "unsupported stanza") {
		t.Fatalf("show with scrypt touchid.pass.age = (%d, %q, %q, prompts=%d)", code, stdout, stderr, prompts)
	}
	if err = os.WriteFile(passPath, origPass, 0o600); err != nil {
		t.Fatal(err)
	}

	// 7. Symlink for touchid.pass.age -> refused, falls back to prompt.
	realTarget := filepath.Join(t.TempDir(), "real.age")
	if err = os.WriteFile(realTarget, origPass, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(passPath); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(realTarget, passPath); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr, prompts = te.runWithPromptCounter("show", "beta")
	if code != 0 || stdout != "secret-val\n" || prompts != 1 || !strings.Contains(stderr, "refusing symlink") {
		t.Fatalf("show with symlinked touchid.pass.age = (%d, %q, %q, prompts=%d)", code, stdout, stderr, prompts)
	}
}

func openDarwinPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	if err = unix.IoctlSetInt(int(master.Fd()), unix.TIOCPTYGRANT, 0); err != nil {
		_ = master.Close()
		t.Fatalf("TIOCPTYGRANT: %v", err)
	}
	if err = unix.IoctlSetInt(int(master.Fd()), unix.TIOCPTYUNLK, 0); err != nil {
		_ = master.Close()
		t.Fatalf("TIOCPTYUNLK: %v", err)
	}
	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		_ = master.Close()
		t.Fatalf("TIOCPTYGNAME: %v", errno)
	}
	slaveName := unix.ByteSliceToString(nameBuf[:])
	slave, err := os.OpenFile(slaveName, os.O_RDWR, 0)
	if err != nil {
		_ = master.Close()
		t.Fatalf("open PTY slave %s: %v", slaveName, err)
	}
	t.Cleanup(func() {
		_ = slave.Close()
		_ = master.Close()
	})
	return master, slave
}

func readPTYUntil(t *testing.T, master *os.File, substr string, timeout time.Duration) string {
	t.Helper()
	if err := unix.SetNonblock(int(master.Fd()), true); err != nil {
		t.Fatalf("SetNonblock master: %v", err)
	}
	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	deadline := time.Now().Add(timeout)
	_ = master.SetReadDeadline(deadline)
	for time.Now().Before(deadline) {
		n, err := master.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if substr != "" && strings.Contains(buf.String(), substr) {
				return buf.String()
			}
		}
		if err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, os.ErrDeadlineExceeded) {
			if errors.Is(err, io.EOF) || errors.Is(err, syscall.EIO) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return buf.String()
}

func waitCmdWithTimeout(t *testing.T, cmd *exec.Cmd, master *os.File, timeout time.Duration) (string, error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	deadline := time.After(timeout)
	for {
		_ = master.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, _ := master.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		select {
		case err := <-done:
			// Drain any remaining output briefly.
			for range 10 {
				rn, _ := master.Read(tmp)
				if rn > 0 {
					buf.Write(tmp[:rn])
				} else {
					time.Sleep(10 * time.Millisecond)
				}
			}
			return buf.String(), err
		case <-deadline:
			_ = cmd.Process.Kill()
			waitErr := <-done
			return buf.String(), fmt.Errorf("timed out after %v (after kill: %w); pty output so far: %q", timeout, waitErr, buf.String())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestTouchIDPTYMutesAndFlushesInputAndRestoresEchoOnCtrlC(t *testing.T) {
	installMockAgePluginSE(t)
	te := newTouchIDTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'pty-secret-value\n' > "$1"`)
	te.mustRun("edit", "alpha")

	// Enable Touch ID with mock plugin.
	code, _, stderr, _ := te.runWithPromptCounter("touchid", "enable")
	if code != 0 {
		t.Fatalf("touchid enable failed: %q", stderr)
	}

	// Build the real bpass binary so we exercise real TTY/signal handling end to end.
	binDir := t.TempDir()
	bpassBin := filepath.Join(binDir, "bpass")
	if out, err := exec.Command("go", "build", "-o", bpassBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	baseEnv := []string{
		"PATH=" + binDir + ":" + os.Getenv("PATH"),
		"HOME=" + te.env["HOME"],
		"BPASS_STORE_DIR=" + te.storeDir,
		"BPASS_TMPDIR=" + te.tmpDir,
		"PS1=RDY> ",
	}

	// Case 1: Typing a passphrase out of habit during Touch ID wait must neither echo
	// nor reach the parent interactive shell after bpass exits.
	t.Run("habit_typed_passphrase_not_echoed_or_leaked_to_shell", func(t *testing.T) {
		master, slave := openDarwinPTY(t)
		cmd := exec.Command("/bin/bash", "--norc", "--noprofile", "-i")
		cmd.Env = append(slices.Clone(baseEnv), "BPASS_MOCK_SE_SLEEP_MS=400")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start bash: %v", err)
		}

		out := readPTYUntil(t, master, "RDY> ", 3*time.Second)
		if _, err := master.Write([]byte("bpass show alpha\n")); err != nil {
			t.Fatalf("write command: %v", err)
		}
		out += readPTYUntil(t, master, "waiting for Touch ID", 3*time.Second)
		if !strings.Contains(out, "waiting for Touch ID") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("expected waiting notice, got %q", out)
		}
		if _, err := master.Write([]byte("my-typed-passphrase\n")); err != nil {
			t.Fatalf("write habit passphrase: %v", err)
		}
		out += readPTYUntil(t, master, "RDY> ", 5*time.Second)
		if _, err := master.Write([]byte("echo AFTER_OK\nexit\n")); err != nil {
			t.Fatalf("write follow-up: %v", err)
		}
		rest, waitErr := waitCmdWithTimeout(t, cmd, master, 5*time.Second)
		out += rest
		if waitErr != nil {
			t.Fatalf("bash exited with error: %v\noutput=%q", waitErr, out)
		}

		if !strings.Contains(out, "pty-secret-value") {
			t.Fatalf("expected secret in PTY output, got %q", out)
		}
		if strings.Contains(out, "my-typed-passphrase") {
			t.Fatalf("habit-typed passphrase echoed or reached shell: %q", out)
		}
		if strings.Contains(out, "command not found") {
			t.Fatalf("shell executed leaked input: %q", out)
		}
		if !strings.Contains(out, "echo AFTER_OK") || !strings.Contains(out, "AFTER_OK") {
			t.Fatalf("terminal ECHO was not restored after Touch ID unlock: %q", out)
		}
	})

	// Case 2: Ctrl-C during Touch ID wait must discard typed bytes and restore ECHO.
	t.Run("ctrl_c_during_wait_restores_echo_and_flushes_input", func(t *testing.T) {
		master, slave := openDarwinPTY(t)
		cmd := exec.Command("/bin/bash", "--norc", "--noprofile", "-i")
		cmd.Env = append(slices.Clone(baseEnv), "BPASS_MOCK_SE_SLEEP_MS=5000")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start bash: %v", err)
		}

		out := readPTYUntil(t, master, "RDY> ", 3*time.Second)
		if _, err := master.Write([]byte("bpass show alpha\n")); err != nil {
			t.Fatalf("write command: %v", err)
		}
		out += readPTYUntil(t, master, "waiting for Touch ID", 3*time.Second)
		if !strings.Contains(out, "waiting for Touch ID") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("expected waiting notice, got %q", out)
		}
		if _, err := master.Write([]byte("partial-secret-typed\x03")); err != nil {
			t.Fatalf("write Ctrl-C: %v", err)
		}
		out += readPTYUntil(t, master, "RDY> ", 5*time.Second)
		if _, err := master.Write([]byte("echo ECHO_OK\nexit\n")); err != nil {
			t.Fatalf("write follow-up: %v", err)
		}
		rest, waitErr := waitCmdWithTimeout(t, cmd, master, 5*time.Second)
		out += rest
		if waitErr != nil {
			t.Fatalf("bash exited with error: %v\noutput=%q", waitErr, out)
		}
		if strings.Contains(out, "partial-secret-typed") {
			t.Fatalf("partial passphrase echoed or reached shell after Ctrl-C: %q", out)
		}
		if !strings.Contains(out, "echo ECHO_OK") || !strings.Contains(out, "ECHO_OK") {
			t.Fatalf("terminal ECHO was not restored after Ctrl-C: %q", out)
		}
	})

	// Case 3: Cancelled Touch ID flushes habit-typed bytes before falling back to passphrase prompt.
	t.Run("cancelled_touchid_flushes_before_fallback_prompt", func(t *testing.T) {
		master, slave := openDarwinPTY(t)
		cmd := exec.Command(bpassBin, "show", "alpha")
		cmd.Env = append(slices.Clone(baseEnv), "BPASS_MOCK_SE_SLEEP_MS=400", "BPASS_MOCK_SE_FAIL=1")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start bpass: %v", err)
		}

		out := readPTYUntil(t, master, "waiting for Touch ID", 3*time.Second)
		if !strings.Contains(out, "waiting for Touch ID") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("expected waiting notice, got %q", out)
		}
		if _, err := master.Write([]byte("habit-typed-before-cancel\n")); err != nil {
			t.Fatalf("write habit bytes: %v", err)
		}
		out += readPTYUntil(t, master, "Enter passphrase for identity:", 3*time.Second)
		if !strings.Contains(out, "Enter passphrase for identity:") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("expected fallback prompt, got %q", out)
		}
		if strings.Contains(out, "wrong passphrase") {
			t.Fatalf("habit-typed bytes leaked into fallback passphrase prompt: %q", out)
		}
		if _, err := master.Write([]byte(te.pass + "\n")); err != nil {
			t.Fatalf("write real passphrase: %v", err)
		}
		rest, waitErr := waitCmdWithTimeout(t, cmd, master, 5*time.Second)
		out += rest
		if waitErr != nil {
			t.Fatalf("bpass show fallback exited with error: %v", waitErr)
		}
		if !strings.Contains(out, "pty-secret-value") {
			t.Fatalf("expected secret after fallback prompt, got %q", out)
		}
		if strings.Contains(out, "habit-typed-before-cancel") {
			t.Fatalf("habit-typed bytes echoed: %q", out)
		}
	})
}
