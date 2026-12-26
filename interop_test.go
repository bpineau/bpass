package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func findTestBin(envKey, defaultName string) string {
	if p := os.Getenv(envKey); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath(defaultName); err == nil {
		return p
	}
	return ""
}

func TestInteropAgeV140(t *testing.T) {
	ageBin := findTestBin("BPASS_TEST_AGE_BIN", "age")
	if ageBin == "" {
		t.Skip("age binary not available (set BPASS_TEST_AGE_BIN or install age v1.4.0 in PATH)")
	}
	verOut, err := exec.Command(ageBin, "--version").CombinedOutput()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(verOut)), "v1.4.") {
		t.Skipf("age binary %s is not v1.4.x (%q)", ageBin, strings.TrimSpace(string(verOut)))
	}

	te := newTestEnv(t)
	te.mustRun("init")

	secretVal := "interop-from-bpass\nline2 without final newline"
	te.setEditorScript(`printf 'interop-from-bpass\nline2 without final newline' > "$1"`)
	te.mustRun("edit", "shared/from-bpass")

	// 1. Decrypt identity with bpass's crypto (just to write a temp plaintext identity for `age -d -i`),
	//    and verify real `age -d -i` decrypts the bpass-created .age file byte-exact.
	idCT, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}
	idPT, err := decryptIdentityBytes(idCT, []byte(te.pass))
	if err != nil {
		t.Fatal(err)
	}
	plainID := filepath.Join(t.TempDir(), "plain.key")
	if err := os.WriteFile(plainID, idPT, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(ageBin, "-d", "-i", plainID, filepath.Join(te.storeDir, "shared", "from-bpass.age")).Output()
	if err != nil {
		t.Fatalf("age -d failed on bpass secret: %v", err)
	}
	if string(out) != secretVal {
		t.Fatalf("age -d output = %q, want %q", string(out), secretVal)
	}

	// 2. Encrypt a new secret with real `age -e -R .age-recipients` (verifies .age-recipients syntax)
	//    and verify `bpass show` decrypts it byte-exact.
	fromAgeVal := "encrypted-by-age-cli\r\nexact-bytes"
	fromAgePath := filepath.Join(te.storeDir, "shared", "from-age.age")
	cmd := exec.Command(ageBin, "-e", "-R", filepath.Join(te.storeDir, ".age-recipients"), "-o", fromAgePath)
	cmd.Stdin = strings.NewReader(fromAgeVal)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("age -e -R .age-recipients failed: %v\n%s", err, string(out))
	}

	got, _ := te.mustRun("show", "shared/from-age")
	if got != fromAgeVal {
		t.Fatalf("bpass show on age-encrypted secret = %q, want %q", got, fromAgeVal)
	}
}

func TestInteropGopass(t *testing.T) {
	gopassBin := findTestBin("BPASS_TEST_GOPASS_BIN", "gopass")
	if gopassBin == "" {
		t.Skip("gopass binary not available (set BPASS_TEST_GOPASS_BIN or install gopass in PATH)")
	}

	t.Setenv("GIT_AUTHOR_NAME", "Test User")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Test User")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")

	home := t.TempDir()
	tmpDir := filepath.Join(home, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pass := "interop-passphrase-1234"
	storeDir := filepath.Join(home, ".local", "share", "gopass", "stores", "root")
	idFile := filepath.Join(home, ".config", "gopass", "age", "identities")

	te := &testEnv{
		t:        t,
		storeDir: storeDir,
		idFile:   idFile,
		tmpDir:   tmpDir,
		pass:     pass,
		env: map[string]string{
			"HOME":         home,
			"BPASS_TMPDIR": tmpDir,
		},
	}

	// 1. Initialize store and create a secret using bpass's default XDG paths (shared with gopass).
	te.mustRun("init")
	te.setEditorScript(`printf 'from-bpass-secret\n' > "$1"`)
	te.mustRun("edit", "interop/bpass-entry")

	// Write minimal gopass config pointing at the same store (matches gopass init output).
	gpCfgDir := filepath.Join(home, ".config", "gopass")
	if err := os.MkdirAll(gpCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gpCfg := "[mounts]\n\tpath = " + storeDir + "\n"
	if err := os.WriteFile(filepath.Join(gpCfgDir, "config"), []byte(gpCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	runGopass := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gopassBin, args...)
		cmd.Env = append(stripEnv(os.Environ(), "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "GOPASS_CONFIG", "PASSWORD_STORE_DIR", "AGEDEBUG"),
			"HOME="+home,
			"GOPASS_HOMEDIR="+home,
			"GOPASS_AGE_PASSWORD="+pass,
			"GOPASS_NO_NOTIFY=true",
		)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			t.Fatalf("gopass %v failed: %v\nstdout: %s\nstderr: %s", args, err, outBuf.String(), errBuf.String())
		}
		return outBuf.String()
	}

	// 2. gopass lists and decrypts the bpass-created secret.
	lsOut := runGopass("", "ls", "--flat")
	if !strings.Contains(lsOut, "interop/bpass-entry") {
		t.Fatalf("gopass ls --flat did not find bpass secret: %q", lsOut)
	}
	showOut := runGopass("", "show", "-o", "interop/bpass-entry")
	if strings.TrimRight(showOut, "\n") != "from-bpass-secret" {
		t.Fatalf("gopass show -o = %q, want from-bpass-secret", showOut)
	}

	// 3. gopass writes a secret -> bpass lists and decrypts byte-exact.
	runGopass("from-gopass-line1\nfrom-gopass-line2\n", "insert", "-m", "-f", "interop/gopass-entry")
	bpassLs, _ := te.mustRun("ls")
	if !strings.Contains(bpassLs, "interop/gopass-entry") {
		t.Fatalf("bpass ls did not list gopass secret: %q", bpassLs)
	}
	bpassShow, _ := te.mustRun("show", "interop/gopass-entry")
	if bpassShow != "from-gopass-line1\nfrom-gopass-line2\n" {
		t.Fatalf("bpass show on gopass secret = %q", bpassShow)
	}

	// 4. Reverse direction: gopass initializes its own PQ store (scrypt-18 identity) -> bpass reads & edits it.
	home2 := t.TempDir()
	tmpDir2 := filepath.Join(home2, "tmp")
	if err := os.MkdirAll(tmpDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	runGopass2 := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gopassBin, args...)
		cmd.Env = append(stripEnv(os.Environ(), "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "GOPASS_CONFIG", "PASSWORD_STORE_DIR", "AGEDEBUG"),
			"HOME="+home2,
			"GOPASS_HOMEDIR="+home2,
			"GOPASS_AGE_PASSWORD="+pass,
			"GOPASS_NO_NOTIFY=true",
		)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			t.Fatalf("gopass2 %v failed: %v\nstdout: %s\nstderr: %s", args, err, outBuf.String(), errBuf.String())
		}
		return outBuf.String()
	}
	runGopass2("", "setup", "--crypto", "age", "--storage", "gitfs", "--name", "Test User", "--email", "test@example.com")
	runGopass2("gp-created-secret\n", "insert", "-f", "gp/one")

	te2 := &testEnv{
		t:        t,
		storeDir: filepath.Join(home2, ".local", "share", "gopass", "stores", "root"),
		idFile:   filepath.Join(home2, ".config", "gopass", "age", "identities"),
		tmpDir:   tmpDir2,
		pass:     pass,
		env: map[string]string{
			"HOME":         home2,
			"BPASS_TMPDIR": tmpDir2,
		},
	}
	if got, _ := te2.mustRun("show", "gp/one"); got != "gp-created-secret\n" {
		t.Fatalf("bpass show on gopass-setup store = %q, want %q", got, "gp-created-secret\n")
	}
	te2.setEditorScript(`printf 'bpass-added-in-gp-store\n' > "$1"`)
	te2.mustRun("edit", "gp/two")
	if got := runGopass2("", "show", "-o", "gp/two"); strings.TrimRight(got, "\n") != "bpass-added-in-gp-store" {
		t.Fatalf("gopass show on bpass-edited entry = %q", got)
	}
}
