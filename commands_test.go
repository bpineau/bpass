package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
)

type testEnv struct {
	t        *testing.T
	storeDir string
	idFile   string
	tmpDir   string
	env      map[string]string
	pass     string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	t.Setenv("GIT_AUTHOR_NAME", "Test User")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Test User")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")

	root := t.TempDir()
	te := &testEnv{
		t:        t,
		storeDir: filepath.Join(root, "store"),
		idFile:   filepath.Join(root, "config", "identities"),
		tmpDir:   filepath.Join(root, "tmp"),
		pass:     "correct-horse-battery-staple",
	}
	if err := os.MkdirAll(te.tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	te.env = map[string]string{
		"HOME":                root,
		"BPASS_STORE_DIR":     te.storeDir,
		"BPASS_IDENTITY_FILE": te.idFile,
		"BPASS_TMPDIR":        te.tmpDir,
	}
	return te
}

func (te *testEnv) run(args ...string) (code int, stdout, stderr string) {
	te.t.Helper()
	var outBuf, errBuf bytes.Buffer
	a := &app{
		stdin:      strings.NewReader(""),
		stdout:     &outBuf,
		stderr:     &errBuf,
		getenv:     mapGetenv(te.env),
		isTerminal: func() bool { return true },
		prompter:   func(string) ([]byte, error) { return []byte(te.pass), nil },
		scryptWork: 10, // fast for unit tests; real 19/20 tested in crypto_test.go
	}
	code = a.run(args)
	return code, outBuf.String(), errBuf.String()
}

func (te *testEnv) mustRun(args ...string) (stdout, stderr string) {
	te.t.Helper()
	code, out, errOut := te.run(args...)
	if code != 0 {
		te.t.Fatalf("bpass %v failed (code=%d)\nstdout: %s\nstderr: %s", args, code, out, errOut)
	}
	return out, errOut
}

func (te *testEnv) setEditorScript(body string) {
	te.t.Helper()
	p := writeFakeBin(te.t, te.t.TempDir(), "test-editor", body)
	te.env["BPASS_EDITOR"] = p
}

func TestInitReuseAndRefuse(t *testing.T) {
	te := newTestEnv(t)
	_, stderr := te.mustRun("init")
	if !strings.Contains(stderr, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("expected backup reminder on stderr, got: %q", stderr)
	}

	// Verify permissions on identity file (0600) and .age-recipients (0600).
	for _, p := range []string{te.idFile, filepath.Join(te.storeDir, ".age-recipients")} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %04o, want 0600", p, fi.Mode().Perm())
		}
	}

	// Second init in same store must refuse and change nothing.
	recBefore, _ := os.ReadFile(filepath.Join(te.storeDir, ".age-recipients"))
	code, _, stderr := te.run("init")
	if code == 0 || !strings.Contains(stderr, "already initialized") {
		t.Fatalf("second init should fail: code=%d stderr=%q", code, stderr)
	}
	recAfter, _ := os.ReadFile(filepath.Join(te.storeDir, ".age-recipients"))
	if !bytes.Equal(recBefore, recAfter) {
		t.Fatal("second init modified .age-recipients")
	}

	// Init a brand new store reusing the existing identity file must NOT overwrite it.
	idBefore, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}
	te.storeDir = filepath.Join(t.TempDir(), "store2")
	te.env["BPASS_STORE_DIR"] = te.storeDir
	te.mustRun("init")

	idAfter, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(idBefore, idAfter) {
		t.Fatal("init overwrote existing identity file")
	}
	rec2, _ := os.ReadFile(filepath.Join(te.storeDir, ".age-recipients"))
	if !bytes.Equal(recBefore, rec2) {
		t.Fatal("reused identity produced different .age-recipients")
	}
}

func TestInitMissingGitIdentityGuidance(t *testing.T) {
	te := newTestEnv(t)
	// Force git commit to reject missing user.name/user.email regardless of host gitconfig.
	cfgPath := filepath.Join(t.TempDir(), "empty.gitconfig")
	if err := os.WriteFile(cfgPath, []byte("[user]\n\tuseConfigOnly = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", cfgPath)
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	code, _, stderr := te.run("init")
	if code == 0 {
		t.Fatalf("expected init commit failure without git identity, got code=0 stderr=%q", stderr)
	}
	for _, want := range []string{
		"WERE created",
		"AGE-SECRET-KEY-PQ-1",
		"bpass git commit -m \"Initialize bpass store\"",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("init failure stderr missing %q:\n%s", want, stderr)
		}
	}

	// Verify following the printed remedy succeeds because .age-recipients is already staged.
	_, _, err := gitRun(te.storeDir, "config", "user.name", "Recovered User")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = gitRun(te.storeDir, "config", "user.email", "recovered@example.com")
	if err != nil {
		t.Fatal(err)
	}
	te.mustRun("git", "commit", "-m", "Initialize bpass store")
}

func TestUnlockPassphraseRetriesAndNonScrypt(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// Wrong twice, right on 3rd attempt.
	attempts := 0
	var errBuf bytes.Buffer
	a := &app{
		stderr: &errBuf,
		prompter: func(string) ([]byte, error) {
			attempts++
			if attempts < 3 {
				return []byte("wrong-pass"), nil
			}
			return []byte(te.pass), nil
		},
	}
	if ids, err := a.unlockIdentities(te.idFile); err != nil || len(ids) != 1 {
		t.Fatalf("expected unlock on 3rd attempt, got ids=%d err=%v", len(ids), err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	// Non-scrypt identity file must fail BEFORE prompting even once.
	pqID, _ := age.GenerateHybridIdentity()
	nonScrypt, _ := encryptSecret([]byte(pqID.String()+"\n"), []*age.HybridRecipient{pqID.Recipient()})
	badIDFile := filepath.Join(t.TempDir(), "non-scrypt-id")
	if err := os.WriteFile(badIDFile, nonScrypt, 0o600); err != nil {
		t.Fatal(err)
	}
	prompts := 0
	a.prompter = func(string) ([]byte, error) {
		prompts++
		return []byte("pw"), nil
	}
	if _, err := a.unlockIdentities(badIDFile); err == nil || !strings.Contains(err.Error(), "not passphrase-encrypted") {
		t.Fatalf("expected non-scrypt error, got %v", err)
	}
	if prompts != 0 {
		t.Fatalf("prompted %d times on non-scrypt identity file, want 0", prompts)
	}
}

func TestEditShowLsScopedCommitAndLeftoverWarning(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// Stage an unrelated file in git to prove bpass edit commits ONLY its own path.
	unrelated := filepath.Join(te.storeDir, "unrelated.txt")
	if err := os.WriteFile(unrelated, []byte("keep-staged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "add", "--", "unrelated.txt"); err != nil {
		t.Fatal(err)
	}

	// Create secret with no trailing newline + CRLF to prove show outputs verbatim bytes.
	te.setEditorScript(`printf 'user: alice\r\npass: s3cr3t' > "$1"`)
	_, stderr := te.mustRun("edit", "work/email")
	if !strings.Contains(stderr, "pending git changes") {
		t.Fatalf("expected pending git warning before edit, got %q", stderr)
	}
	if !strings.Contains(stderr, "bpass: saved work/email (") {
		t.Fatalf("expected saved confirmation, got %q", stderr)
	}

	// Unrelated file must still be staged, not swept into commit.
	st, err := gitStatusPorcelain(te.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st, "A  unrelated.txt") {
		t.Fatalf("unrelated staged file was swept or lost; status=%q", st)
	}

	// Create a leftover dead-PID directory and verify show prints warning ONLY to stderr
	// while stdout stays verbatim.
	deadCmd := exec.Command("true")
	if err = deadCmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadDir := filepath.Join(te.tmpDir, fmt.Sprintf("bpass-%d-dead1234", deadCmd.Process.Pid))
	if err = os.Mkdir(deadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := te.mustRun("show", "work/email")
	if stdout != "user: alice\r\npass: s3cr3t" {
		t.Fatalf("show stdout = %q, want verbatim bytes", stdout)
	}
	if !strings.Contains(stderr, deadDir) {
		t.Fatalf("expected leftover warning on stderr, got %q", stderr)
	}
	_ = os.RemoveAll(deadDir)

	// Unchanged edit leaves no new commit and prints unchanged.
	te.setEditorScript(`true`)
	_, stderr = te.mustRun("edit", "work/email")
	if !strings.Contains(stderr, "work/email unchanged") {
		t.Fatalf("expected unchanged message, got %q", stderr)
	}

	// Nonzero exit without signal (:cq) discards edits.
	te.setEditorScript(`printf 'discard-me' > "$1"; exit 1`)
	code, _, _ := te.run("edit", "work/email")
	if code == 0 {
		t.Fatal("expected nonzero exit when editor exits 1")
	}
	stdout, _ = te.mustRun("show", "work/email")
	if stdout != "user: alice\r\npass: s3cr3t" {
		t.Fatalf("discarded edit modified secret: %q", stdout)
	}

	// Empty new secret does not create file.
	te.setEditorScript(`true`)
	_, stderr = te.mustRun("edit", "empty/new")
	if !strings.Contains(stderr, "empty/new unchanged") {
		t.Fatalf("expected unchanged for empty new secret, got %q", stderr)
	}
	if _, statErr := os.Stat(filepath.Join(te.storeDir, "empty", "new.age")); !os.IsNotExist(statErr) {
		t.Fatal("empty new secret should not be written")
	}

	// Test ls and ls [prefix] including symlinked store root.
	te.setEditorScript(`printf 'val2\n' > "$1"`)
	te.mustRun("edit", "workshop/item")
	te.mustRun("edit", "work")

	stdout, _ = te.mustRun("ls")
	if stdout != "work\nwork/email\nworkshop/item\n" {
		t.Fatalf("ls stdout = %q", stdout)
	}
	stdout, _ = te.mustRun("ls", "work")
	if stdout != "work\nwork/email\n" {
		t.Fatalf("ls work stdout = %q, must not include workshop/item", stdout)
	}
	stdout, _ = te.mustRun("ls", "work/")
	if stdout != "work\nwork/email\n" {
		t.Fatalf("ls work/ stdout = %q", stdout)
	}

	// Symlinked store root must still list everything.
	storeLink := filepath.Join(t.TempDir(), "linked-store")
	if err = os.Symlink(te.storeDir, storeLink); err != nil {
		t.Fatal(err)
	}
	te.env["BPASS_STORE_DIR"] = storeLink
	stdout, _ = te.mustRun("ls")
	if stdout != "work\nwork/email\nworkshop/item\n" {
		t.Fatalf("ls via symlinked store root = %q", stdout)
	}
}

func TestEditRecipientMismatchConcurrencyAndGitFailure(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// Create initial secret.
	te.setEditorScript(`printf 'v1\n' > "$1"`)
	te.mustRun("edit", "app/db")

	// 1. Optimistic concurrency check: target changes on disk during edit -> KEEP temp file!
	secretPath := filepath.Join(te.storeDir, "app", "db.age")
	te.setEditorScript(fmt.Sprintf(`
printf 'edited-by-user\n' > "$1"
printf 'x' >> %q
`, secretPath))
	code, _, stderr := te.run("edit", "app/db")
	if code == 0 || !strings.Contains(stderr, "concurrent modification") {
		t.Fatalf("expected concurrent modification error: code=%d stderr=%q", code, stderr)
	}
	// Extract recovery path from stderr and verify plaintext is preserved intact.
	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	if recoveryPath == "" {
		t.Fatalf("missing recovery path in stderr: %q", stderr)
	}
	recovered, err := os.ReadFile(recoveryPath)
	if err != nil || string(recovered) != "edited-by-user\n" {
		t.Fatalf("recovered plaintext = (%q, %v), want %q", string(recovered), err, "edited-by-user\n")
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))
	// Restore clean secret from git.
	if _, _, err = gitRun(te.storeDir, "checkout", "--", "app/db.age"); err != nil {
		t.Fatal(err)
	}

	// 2. Git commit failure after atomic rename: secret IS saved on disk, temp dir IS deleted.
	hookDir := t.TempDir()
	hookPath := filepath.Join(hookDir, "pre-commit")
	if err = os.WriteFile(hookPath, []byte("#!/bin/sh\necho hook-rejected >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err = gitRun(te.storeDir, "config", "core.hooksPath", hookDir); err != nil {
		t.Fatal(err)
	}
	te.setEditorScript(`printf 'v2-saved-despite-git\n' > "$1"`)
	code, _, stderr = te.run("edit", "app/db")
	if code == 0 || !strings.Contains(stderr, "WAS saved on disk") || !strings.Contains(stderr, "bpass git status") {
		t.Fatalf("expected loud post-save git failure error: code=%d stderr=%q", code, stderr)
	}
	// Verify secret WAS saved on disk and decrypts to v2.
	stdout, _ := te.mustRun("show", "app/db")
	if stdout != "v2-saved-despite-git\n" {
		t.Fatalf("secret on disk = %q, want v2-saved-despite-git", stdout)
	}
	// Temp dir should have been removed because atomic rename succeeded.
	entries, _ := os.ReadDir(te.tmpDir)
	if len(entries) != 0 {
		t.Fatalf("temp dir should be deleted after successful rename, found: %v", entries)
	}
	_, _, _ = gitRun(te.storeDir, "config", "--unset", "core.hooksPath")
	_, _, _ = gitRun(te.storeDir, "commit", "-am", "commit v2")

	// 3. Exact .age-recipients mismatch refuses edit.
	otherID, _ := age.GenerateHybridIdentity()
	recPath := filepath.Join(te.storeDir, ".age-recipients")
	origRec, _ := os.ReadFile(recPath)
	if err = os.WriteFile(recPath, append(origRec, []byte(otherID.Recipient().String()+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	te.setEditorScript(`printf 'should-not-run\n' > "$1"`)
	code, _, stderr = te.run("edit", "app/db")
	if code == 0 || !strings.Contains(stderr, "does not match local identity") {
		t.Fatalf("expected recipient mismatch error: code=%d stderr=%q", code, stderr)
	}
	_ = os.WriteFile(recPath, origRec, 0o600)

	// 4. Subdirectory .age-recipients refuses edit.
	subRec := filepath.Join(te.storeDir, "app", ".age-recipients")
	if err = os.WriteFile(subRec, origRec, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = te.run("edit", "app/db")
	if code == 0 || !strings.Contains(stderr, "subdirectory recipients") {
		t.Fatalf("expected subdir recipients refusal: code=%d stderr=%q", code, stderr)
	}
	_ = os.Remove(subRec)

	// 5. Active git merge (MERGE_HEAD) or cherry-pick (CHERRY_PICK_HEAD) refuses edit.
	headSHA, _, _ := gitRun(te.storeDir, "rev-parse", "HEAD")
	for _, ref := range []string{"MERGE_HEAD", "CHERRY_PICK_HEAD"} {
		refPath := filepath.Join(te.storeDir, ".git", ref)
		if err = os.WriteFile(refPath, []byte(headSHA), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = te.run("edit", "app/db")
		if code == 0 || !strings.Contains(stderr, "in progress") {
			t.Fatalf("expected %s refusal: code=%d stderr=%q", ref, code, stderr)
		}
		_ = os.Remove(refPath)
	}
}

func TestRmGuardsAndPrune(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	te.setEditorScript(`printf 'secret-a\n' > "$1"`)
	te.mustRun("edit", "a/b/s1")
	te.mustRun("edit", "other")

	// 1. Untracked secret refused.
	untracked := filepath.Join(te.storeDir, "untracked.age")
	if err := os.WriteFile(untracked, []byte("age-encryption.org/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := te.run("rm", "untracked"); code == 0 {
		t.Fatal("rm must refuse untracked secret")
	}
	_ = os.Remove(untracked)

	// 2. Ignored (*.age in .git/info/exclude) untracked secret refused (Amendment 1).
	excludePath := filepath.Join(te.storeDir, ".git", "info", "exclude")
	if err := os.WriteFile(excludePath, []byte("ignored.age\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ignoredFile := filepath.Join(te.storeDir, "ignored.age")
	if err := os.WriteFile(ignoredFile, []byte("age-encryption.org/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := te.run("rm", "ignored"); code == 0 {
		t.Fatal("rm must refuse git-ignored untracked secret")
	}
	_ = os.Remove(ignoredFile)
	_ = os.WriteFile(excludePath, nil, 0o600)

	// 3. Staged-but-uncommitted secret refused.
	stagedFile := filepath.Join(te.storeDir, "staged.age")
	if err := os.WriteFile(stagedFile, []byte("age-encryption.org/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "add", "--", "staged.age"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := te.run("rm", "staged"); code == 0 {
		t.Fatal("rm must refuse staged-but-uncommitted secret")
	}
	_, _, _ = gitRun(te.storeDir, "rm", "-f", "--", "staged.age")

	// 4. Case-insensitive FS check (macOS): untracked foo.age via rm FOO refused (Amendment 1).
	if runtime.GOOS == "darwin" {
		if err := os.WriteFile(filepath.Join(te.storeDir, "lower.age"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := te.run("rm", "LOWER"); code == 0 {
			t.Fatal("rm must refuse case-mismatched untracked secret")
		}
		_ = os.Remove(filepath.Join(te.storeDir, "lower.age"))
	}

	// 5. Store located inside a subdirectory of a parent git repo: untracked secret refused (Amendment 1).
	parentRepo := t.TempDir()
	if err := gitInit(parentRepo); err != nil {
		t.Fatal(err)
	}
	subStore := filepath.Join(parentRepo, "substore")
	if err := os.MkdirAll(subStore, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subStore, "foo.age"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	origStore := te.env["BPASS_STORE_DIR"]
	te.env["BPASS_STORE_DIR"] = subStore
	if code, _, _ := te.run("rm", "foo"); code == 0 {
		t.Fatal("rm must refuse untracked secret in subdirectory store")
	}
	te.env["BPASS_STORE_DIR"] = origStore

	// 6. Committed secret removed cleanly even when an unrelated file is staged (warning + scoped commit).
	unrel := filepath.Join(te.storeDir, "keep.txt")
	if err := os.WriteFile(unrel, []byte("staged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _ = gitRun(te.storeDir, "add", "--", "keep.txt")

	_, stderr := te.mustRun("rm", "a/b/s1")
	if !strings.Contains(stderr, "unrelated pending git changes") {
		t.Fatalf("expected unrelated pending warning, got %q", stderr)
	}
	if _, err := os.Stat(filepath.Join(te.storeDir, "a")); !os.IsNotExist(err) {
		t.Fatal("empty parent dirs a/b should be pruned after rm")
	}
	st, _ := gitStatusPorcelain(te.storeDir)
	if !strings.Contains(st, "A  keep.txt") {
		t.Fatalf("rm swept unrelated staged file; status=%q", st)
	}
}

func TestMvTrackedStagedAndUntracked(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	te.setEditorScript(`printf 'mv-secret\n' > "$1"`)
	te.mustRun("edit", "old/dir/s1")

	// Unrelated staged file must remain untouched across mv.
	unrel := filepath.Join(te.storeDir, "keep.txt")
	if err := os.WriteFile(unrel, []byte("staged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _ = gitRun(te.storeDir, "add", "--", "keep.txt")

	// 1. Tracked mv + prune empty source dirs.
	te.mustRun("mv", "old/dir/s1", "new/dir/s2")
	if _, err := os.Stat(filepath.Join(te.storeDir, "old")); !os.IsNotExist(err) {
		t.Fatal("old empty parent dirs should be pruned")
	}
	stdout, _ := te.mustRun("show", "new/dir/s2")
	if stdout != "mv-secret\n" {
		t.Fatalf("moved secret content = %q", stdout)
	}
	st, _ := gitStatusPorcelain(te.storeDir)
	if !strings.Contains(st, "A  keep.txt") {
		t.Fatalf("mv swept unrelated staged file; status=%q", st)
	}

	// 2. Staged-but-never-committed secret mv (Amendment 2).
	srcBytes, _ := os.ReadFile(filepath.Join(te.storeDir, "new", "dir", "s2.age"))
	if err := os.WriteFile(filepath.Join(te.storeDir, "staged-src.age"), srcBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "add", "--", "staged-src.age"); err != nil {
		t.Fatal(err)
	}
	te.mustRun("mv", "staged-src", "staged-dst")
	st, _ = gitStatusPorcelain(te.storeDir)
	if strings.Contains(st, "staged-src") || strings.Contains(st, "staged-dst") || !strings.Contains(st, "A  keep.txt") {
		t.Fatalf("unexpected git status after staged mv: %q", st)
	}

	// 3. Untracked secret mv.
	if err := os.WriteFile(filepath.Join(te.storeDir, "untracked-src.age"), srcBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	te.mustRun("mv", "untracked-src", "untracked-dst")
	st, _ = gitStatusPorcelain(te.storeDir)
	if strings.Contains(st, "untracked-dst") || !strings.Contains(st, "A  keep.txt") {
		t.Fatalf("unexpected git status after untracked mv: %q", st)
	}

	// 4. Destination already exists refused.
	if code, _, _ := te.run("mv", "new/dir/s2", "untracked-dst"); code == 0 {
		t.Fatal("mv should refuse existing destination")
	}
}

func TestGitPassthroughAndInheritedGitEnvStripped(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// Create a second unrelated git repo and export GIT_DIR/GIT_WORK_TREE pointing to it (Amendment 3).
	otherRepo := t.TempDir()
	if err := gitInit(otherRepo); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_DIR", filepath.Join(otherRepo, ".git"))
	t.Setenv("GIT_WORK_TREE", otherRepo)
	t.Setenv("AGEDEBUG", "plugin")

	te.setEditorScript(`printf 'isolated\n' > "$1"`)
	te.mustRun("edit", "isolated-secret")

	// Commit must land in storeDir, NOT otherRepo.
	out, _ := te.mustRun("git", "log", "--oneline")
	if !strings.Contains(out, "Save secret: isolated-secret") {
		t.Fatalf("commit did not land in storeDir: %q", out)
	}
	if _, _, err := gitRun(otherRepo, "rev-parse", "HEAD"); err == nil {
		t.Fatal("otherRepo unexpectedly received a commit despite GIT_DIR stripping")
	}

	// bpass git must return child exit code.
	code, _, _ := te.run("git", "rev-parse", "--verify", "refs/heads/does-not-exist")
	if code == 0 {
		t.Fatal("expected nonzero exit code from failing git passthrough")
	}
}

func TestEditSurvivesSecondSIGHUPDuringSave(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// Install a pre-commit hook that sends a second SIGHUP directly to this process
	// during git commit (after the editor has already exited). With signal handling
	// active for the full temp-file/save lifetime, bpass must survive and finish committing.
	hookDir := t.TempDir()
	hookPath := filepath.Join(hookDir, "pre-commit")
	hookScript := fmt.Sprintf("#!/bin/sh\nkill -HUP %d\nexit 0\n", os.Getpid())
	if err := os.WriteFile(hookPath, []byte(hookScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "config", "core.hooksPath", hookDir); err != nil {
		t.Fatal(err)
	}

	te.setEditorScript(`
printf 'saved-across-double-hup\n' > "$1"
kill -HUP "$PPID"
exit 1
`)
	te.mustRun("edit", "hup/entry")

	got, _ := te.mustRun("show", "hup/entry")
	if got != "saved-across-double-hup\n" {
		t.Fatalf("saved secret = %q, want %q", got, "saved-across-double-hup\n")
	}
	entries, _ := os.ReadDir(te.tmpDir)
	if len(entries) != 0 {
		t.Fatalf("temp dir should be removed after save, found %v", entries)
	}
}

func TestEditNoTempFileDuringEditorProbeOrBadEditor(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// 1. Missing editor fails before prompting passphrase or creating any temp dir.
	te.env["BPASS_EDITOR"] = "nonexistent-bpass-editor-bin-xyz"
	prompts := 0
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
	if code := a.run([]string{"edit", "probe/test"}); code == 0 {
		t.Fatal("expected failure for missing editor")
	}
	if prompts != 0 {
		t.Fatalf("prompted %d times for missing editor, want 0", prompts)
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("temp dir should be empty on missing editor, found %v", entries)
	}

	// 2. Fake vim whose --version probe asserts NO temp file exists yet in BPASS_TMPDIR.
	binDir := t.TempDir()
	vimProbe := writeFakeBin(t, binDir, "vim", fmt.Sprintf(`
if [ "$1" = "--version" ]; then
  if [ -n "$(ls -A %q)" ]; then
    echo "TEMP_EXISTS_DURING_PROBE" >&2
    exit 1
  fi
  echo "VIM - Vi IMproved 9.2"
  exit 0
fi
# Last argument is the temp file path.
eval "target=\${$#}"
printf 'probed-cleanly\n' > "$target"
`, te.tmpDir))
	te.env["BPASS_EDITOR"] = vimProbe
	te.mustRun("edit", "probe/test")
	if got, _ := te.mustRun("show", "probe/test"); got != "probed-cleanly\n" {
		t.Fatalf("show = %q, want probed-cleanly", got)
	}
}

func TestEditEditorCrashPreservesModifiedTemp(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'initial\n' > "$1"`)
	te.mustRun("edit", "crash/test")

	// 1. Editor crashes (SIGKILL) AFTER modifying temp file -> preserve temp file with loud recovery error.
	te.setEditorScript(`
printf 'unsaved-crash-work\n' > "$1"
kill -KILL $$
`)
	code, _, stderr := te.run("edit", "crash/test")
	if code == 0 || !strings.Contains(stderr, "terminated unexpectedly by signal") {
		t.Fatalf("expected crash preservation error: code=%d stderr=%q", code, stderr)
	}
	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	if recoveryPath == "" {
		t.Fatalf("missing recovery path in stderr: %q", stderr)
	}
	data, err := os.ReadFile(recoveryPath)
	if err != nil || string(data) != "unsaved-crash-work\n" {
		t.Fatalf("preserved crash work = (%q, %v), want %q", string(data), err, "unsaved-crash-work\n")
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))
	// Original secret must remain untouched.
	if got, _ := te.mustRun("show", "crash/test"); got != "initial\n" {
		t.Fatalf("original secret altered on crash: %q", got)
	}

	// 2. Editor crashes (SIGKILL) WITHOUT modifying temp file -> temp dir removed cleanly.
	te.setEditorScript(`kill -KILL $$`)
	code, _, _ = te.run("edit", "crash/test")
	if code == 0 {
		t.Fatal("expected nonzero exit on unmodified crash")
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("temp dir should be removed on unmodified crash, found %v", entries)
	}
}

func TestCaseMismatchOnCaseInsensitiveFS(t *testing.T) {
	probeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(probeDir, "caseprobe"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(probeDir, "CASEPROBE")); err != nil {
		t.Skip("filesystem is case-sensitive")
	}

	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'original-email\n' > "$1"`)
	te.mustRun("edit", "email")

	// edit EMAIL must fail BEFORE touching email.age or opening editor.
	te.setEditorScript(`printf 'corrupted\n' > "$1"`)
	if code, _, stderr := te.run("edit", "EMAIL"); code == 0 || !strings.Contains(stderr, "differs only in case") {
		t.Fatalf("edit EMAIL should fail on case mismatch: code=%d stderr=%q", code, stderr)
	}
	if got, _ := te.mustRun("show", "email"); got != "original-email\n" {
		t.Fatalf("email was overwritten: %q", got)
	}
	if st, _ := gitStatusPorcelain(te.storeDir); st != "" {
		t.Fatalf("git status should remain clean, got %q", st)
	}

	// show EMAIL, rm EMAIL, mv email Email must all fail cleanly on case mismatch.
	for _, cmd := range [][]string{{"show", "EMAIL"}, {"rm", "EMAIL"}, {"mv", "email", "Email"}} {
		if code, _, stderr := te.run(cmd...); code == 0 || !strings.Contains(stderr, "differs only in case") {
			t.Fatalf("%v should fail on case mismatch: code=%d stderr=%q", cmd, code, stderr)
		}
	}

	// Case-mismatched BPASS_STORE_DIR (e.g. .../STORE pointing to .../store) must still work
	// because checkStoreGitRoot uses git rev-parse --show-prefix rather than comparing path case.
	te.env["BPASS_STORE_DIR"] = filepath.Join(filepath.Dir(te.storeDir), "STORE")
	te.mustRun("git", "status")
	te.setEditorScript(`printf 'updated-via-upper-store\n' > "$1"`)
	te.mustRun("edit", "email")
	if got, _ := te.mustRun("show", "email"); got != "updated-via-upper-store\n" {
		t.Fatalf("show via case-mismatched store dir = %q", got)
	}

	// Unicode NFC vs NFD aliasing (macOS APFS matches NFD against NFC via Lstat).
	te.env["BPASS_STORE_DIR"] = te.storeDir
	nfc := "caf\u00e9"
	nfd := "cafe\u0301"
	if err := os.WriteFile(filepath.Join(probeDir, nfc), []byte("x"), 0o600); err == nil {
		if _, statErr := os.Lstat(filepath.Join(probeDir, nfd)); statErr == nil {
			te.setEditorScript(`printf 'nfc-secret\n' > "$1"`)
			te.mustRun("edit", nfc)
			for _, cmd := range [][]string{{"show", nfd}, {"edit", nfd}, {"rm", nfd}, {"mv", nfd, "moved"}} {
				if code, _, stderr := te.run(cmd...); code == 0 || !strings.Contains(stderr, "aliases existing") {
					t.Fatalf("%v should fail on NFC/NFD normalization mismatch: code=%d stderr=%q", cmd, code, stderr)
				}
			}
		}
	}
}

func TestStoreMustBeGitRoot(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'secret-data\n' > "$1"`)
	te.mustRun("edit", "entry")

	recBytes, _ := os.ReadFile(filepath.Join(te.storeDir, ".age-recipients"))
	ctBytes, _ := os.ReadFile(filepath.Join(te.storeDir, "entry.age"))

	// 1. Store inside a parent git repo (no .git in store itself).
	parentRepo := t.TempDir()
	if err := gitInit(parentRepo); err != nil {
		t.Fatal(err)
	}
	subStore := filepath.Join(parentRepo, "nested-store")
	if err := os.MkdirAll(subStore, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subStore, ".age-recipients"), recBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subStore, "entry.age"), ctBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	te.env["BPASS_STORE_DIR"] = subStore
	te.setEditorScript(`printf 'changed\n' > "$1"`)
	for _, args := range [][]string{
		{"edit", "entry"},
		{"rm", "entry"},
		{"mv", "entry", "moved"},
		{"git", "status"},
	} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "not a git repository root") {
			t.Fatalf("%v in nested store should fail: code=%d stderr=%q", args, code, stderr)
		}
	}
	// Verify parent repo got zero commits and mv did not move the file.
	if _, _, err := gitRun(parentRepo, "rev-parse", "HEAD"); err == nil {
		t.Fatal("parent repo unexpectedly received a commit")
	}
	if _, err := os.Stat(filepath.Join(subStore, "entry.age")); err != nil {
		t.Fatalf("entry.age should remain untouched: %v", err)
	}

	// 2. Store with NO git repo anywhere above it: mutations refused, ls/show still work.
	plainStore := t.TempDir()
	if err := os.WriteFile(filepath.Join(plainStore, ".age-recipients"), recBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plainStore, "entry.age"), ctBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	te.env["BPASS_STORE_DIR"] = plainStore
	for _, args := range [][]string{{"edit", "entry"}, {"rm", "entry"}, {"mv", "entry", "moved"}, {"git", "status"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "not a git repository") || !strings.Contains(stderr, "git -C ") {
			t.Fatalf("%v in non-git store should fail with git -C hint: code=%d stderr=%q", args, code, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(plainStore, "entry.age")); err != nil {
		t.Fatalf("mv should not have moved file before git root check: %v", err)
	}
	if out, _ := te.mustRun("show", "entry"); out != "secret-data\n" {
		t.Fatalf("read-only show without .git failed: %q", out)
	}

	// 3. Missing git binary in PATH reports the exec error rather than claiming not a git repo.
	te.env["BPASS_STORE_DIR"] = te.storeDir
	t.Setenv("PATH", t.TempDir())
	if code, _, stderr := te.run("git", "status"); code == 0 || strings.Contains(stderr, "not a git repository") || !strings.Contains(stderr, "failed to inspect git repository") {
		t.Fatalf("missing git binary should report inspect/exec error: code=%d stderr=%q", code, stderr)
	}
}

func TestGitInProgressOpsBlockMutations(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'v1\n' > "$1"`)
	te.mustRun("edit", "s1")

	headSHA, _, _ := gitRun(te.storeDir, "rev-parse", "HEAD")
	gitDir := filepath.Join(te.storeDir, ".git")

	cases := []struct {
		name  string
		isDir bool
		want  string
	}{
		{"MERGE_HEAD", false, "merge"},
		{"CHERRY_PICK_HEAD", false, "cherry-pick"},
		{"REVERT_HEAD", false, "revert"},
		{"rebase-merge", true, "rebase"},
		{"rebase-apply", true, "rebase"},
		{"BISECT_LOG", false, "bisect"},
		{"sequencer", true, "sequencer"},
	}

	for _, tc := range cases {
		p := filepath.Join(gitDir, tc.name)
		if tc.isDir {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(p, []byte(headSHA), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"edit", "s1"}, {"rm", "s1"}, {"mv", "s1", "s2"}} {
			if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("%v during %s: expected %q refusal, got code=%d stderr=%q", args, tc.name, tc.want, code, stderr)
			}
		}
		_ = os.RemoveAll(p)
	}

	// Unmerged index conflict without MERGE_HEAD (e.g., git stash pop conflict).
	blobOut, _, err := gitRun(te.storeDir, "rev-parse", "HEAD:s1.age")
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.TrimSpace(blobOut)
	idxCmd := exec.Command("git", "-C", te.storeDir, "update-index", "--index-info")
	idxCmd.Env = gitEnv()
	idxCmd.Stdin = strings.NewReader(fmt.Sprintf("100644 %s 1\ts1.age\n100644 %s 2\ts1.age\n100644 %s 3\ts1.age\n", blob, blob, blob))
	if out, idxErr := idxCmd.CombinedOutput(); idxErr != nil {
		t.Fatalf("update-index failed: %v\n%s", idxErr, string(out))
	}
	for _, args := range [][]string{{"edit", "s1"}, {"rm", "s1"}, {"mv", "s1", "s2"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "unmerged conflict") {
			t.Fatalf("%v during unmerged index: expected unmerged conflict refusal, got code=%d stderr=%q", args, code, stderr)
		}
	}

	// Reset unmerged index and verify detached HEAD blocks pre-editor edit/rm/mv,
	// allows bpass git, and detaching mid-edit preserves edited plaintext.
	if _, _, err = gitRun(te.storeDir, "reset", "--hard", "HEAD"); err != nil {
		t.Fatal(err)
	}
	origBranchOut, _, err := gitRun(te.storeDir, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	origBranch := strings.TrimSpace(origBranchOut)
	if _, _, err = gitRun(te.storeDir, "checkout", "-q", "--detach", "HEAD"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"edit", "s1"}, {"rm", "s1"}, {"mv", "s1", "s2"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "detached HEAD") || !strings.Contains(stderr, "switch -c") {
			t.Fatalf("%v on detached HEAD: expected detached HEAD refusal with switch -c hint, got code=%d stderr=%q", args, code, stderr)
		}
	}
	te.mustRun("git", "status")
	if _, _, err = gitRun(te.storeDir, "checkout", "-q", origBranch); err != nil {
		t.Fatal(err)
	}

	te.setEditorScript(fmt.Sprintf("printf 'edited-before-detach\\n' > \"$1\"\ngit -C %q checkout -q --detach HEAD\n", te.storeDir))
	code, _, stderr := te.run("edit", "s1")
	if code == 0 || !strings.Contains(stderr, "detached HEAD") || !strings.Contains(stderr, "preserved for recovery at:") {
		t.Fatalf("expected post-editor detached HEAD refusal with preserved plaintext: code=%d stderr=%q", code, stderr)
	}
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			p := strings.TrimSpace(after)
			if b, readErr := os.ReadFile(p); readErr != nil || string(b) != "edited-before-detach\n" {
				t.Fatalf("recovery file = (%q, %v)", string(b), readErr)
			}
			_ = os.RemoveAll(filepath.Dir(p))
		}
	}
	if _, _, err = gitRun(te.storeDir, "checkout", "-q", origBranch); err != nil {
		t.Fatal(err)
	}
	if got, _ := te.mustRun("show", "s1"); got != "v1\n" {
		t.Fatalf("s1 should remain v1 after post-editor detached HEAD refusal, got %q", got)
	}
}

func TestEditFailedTempCleanupWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0500 directory permission checks")
	}
	te := newTestEnv(t)
	te.mustRun("init")

	// Make the per-edit temp directory read-only inside the editor so tmp.remove() fails
	// after atomic save succeeds.
	var lockedDir string
	dirRecord := filepath.Join(t.TempDir(), "locked.txt")
	te.setEditorScript(fmt.Sprintf(`
printf 'saved-with-locked-tmp\n' > "$1"
d=$(dirname "$1")
printf '%%s' "$d" > %q
chmod 500 "$d"
`, dirRecord))
	t.Cleanup(func() {
		if lockedDir != "" {
			_ = os.Chmod(lockedDir, 0o700)
			_ = os.RemoveAll(lockedDir)
		}
	})

	_, stderr := te.mustRun("edit", "cleanup/test")
	if b, err := os.ReadFile(dirRecord); err == nil {
		lockedDir = string(b)
	}
	if !strings.Contains(stderr, "WARNING: failed to remove temporary plaintext directory") {
		t.Fatalf("expected loud temp cleanup warning on stderr, got: %q", stderr)
	}
}

func TestFriendlyNotFoundErrorsAndGitSIGINT(t *testing.T) {
	te := newTestEnv(t)
	// Missing store gives friendly message (not raw lstat).
	if code, _, stderr := te.run("ls"); code == 0 || !strings.Contains(stderr, "store not found") {
		t.Fatalf("missing store error = (code=%d, %q), want friendly store not found", code, stderr)
	}

	te.mustRun("init")
	// Missing secret gives friendly message on show, rm, mv.
	for _, args := range [][]string{{"show", "nope"}, {"rm", "nope"}, {"mv", "nope", "dest"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, `secret "nope" not found`) {
			t.Fatalf("%v missing secret error = (code=%d, %q)", args, code, stderr)
		}
	}

	// SIGINT during bpass git: child traps SIGINT, sends SIGINT to bpass, prints marker, exits 0.
	script := fmt.Sprintf(`!sh -c 'trap "" INT; kill -INT %d; sleep 0.05; echo git-survived-sigint'`, os.Getpid())
	stdout, _ := te.mustRun("git", "-c", "alias.sigtest="+script, "sigtest")
	if !strings.Contains(stdout, "git-survived-sigint") {
		t.Fatalf("bpass git did not wait cleanly through SIGINT: stdout=%q", stdout)
	}

	// When git itself is killed by SIGINT, bpass git returns 130 (128 + SIGINT), not 255.
	code, _, _ := te.run("git", "-c", "alias.dieint=!sh -c 'kill -INT $$'", "dieint")
	if code != 130 {
		t.Fatalf("bpass git killed by SIGINT returned %d, want 130", code)
	}
}

func TestEditHandlesSIGQUIT(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// 1. SIGQUIT after writing to temp file saves cleanly and removes temp dir without crashing.
	te.setEditorScript(`
printf 'saved-on-sigquit\n' > "$1"
kill -QUIT "$PPID"
exit 1
`)
	te.mustRun("edit", "quit/modified")
	if got, _ := te.mustRun("show", "quit/modified"); got != "saved-on-sigquit\n" {
		t.Fatalf("show after SIGQUIT = %q, want saved-on-sigquit", got)
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("temp dir leaked after modified SIGQUIT: %v", entries)
	}

	// 2. Editor itself killed by SIGQUIT (simulating foreground pgrp Ctrl-\ where editor exits first).
	te.setEditorScript(`
printf 'saved-on-child-sigquit\n' > "$1"
kill -QUIT $$
`)
	te.mustRun("edit", "quit/child-killed")
	if got, _ := te.mustRun("show", "quit/child-killed"); got != "saved-on-child-sigquit\n" {
		t.Fatalf("show after child SIGQUIT = %q, want saved-on-child-sigquit", got)
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("temp dir leaked after child SIGQUIT: %v", entries)
	}

	// 3. SIGQUIT without modifying temp file removes temp dir cleanly and exits nonzero.
	te.setEditorScript(`
kill -QUIT "$PPID"
exit 1
`)
	if code, _, _ := te.run("edit", "quit/unmodified"); code == 0 {
		t.Fatal("expected nonzero exit on unmodified SIGQUIT")
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("temp dir leaked after unmodified SIGQUIT: %v", entries)
	}
}

func TestGitPathspecEnvAndLocalizedGit(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	t.Setenv("GIT_ICASE_PATHSPECS", "1")
	t.Setenv("GIT_GLOB_PATHSPECS", "1")
	t.Setenv("GIT_NOGLOB_PATHSPECS", "1")
	t.Setenv("GIT_LITERAL_PATHSPECS", "1")
	t.Setenv("GIT_SUPER_PREFIX", "sub/")
	t.Setenv("GIT_QUARANTINE_PATH", "/nonexistent-quarantine")
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANGUAGE", "fr")

	te.setEditorScript(`printf 'pathspec-ok\n' > "$1"`)
	te.mustRun("edit", "ps/one")
	te.mustRun("mv", "ps/one", "ps/two")
	te.mustRun("rm", "ps/two")
	te.mustRun("git", "status")

	// Non-git store under French locale must still detect "not a git repository" and show hint.
	plain := t.TempDir()
	te.env["BPASS_STORE_DIR"] = plain
	if code, _, stderr := te.run("git", "status"); code == 0 || !strings.Contains(stderr, "not a git repository") || !strings.Contains(stderr, "git -C ") {
		t.Fatalf("localized non-git error = (code=%d, %q)", code, stderr)
	}
}

func TestEditRechecksRecipientsAndGitOpAfterEditor(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'orig\n' > "$1"`)
	te.mustRun("edit", "recheck/s1")

	recPath := filepath.Join(te.storeDir, ".age-recipients")
	origRec, _ := os.ReadFile(recPath)

	// 1. .age-recipients changes while editor is open -> refuse and preserve temp file.
	te.setEditorScript(fmt.Sprintf(`
printf 'edited-before-rec-change\n' > "$1"
printf '# changed during edit\n' >> %q
`, recPath))
	code, _, stderr := te.run("edit", "recheck/s1")
	if code == 0 || !strings.Contains(stderr, ".age-recipients changed") {
		t.Fatalf("expected post-edit .age-recipients refusal: code=%d stderr=%q", code, stderr)
	}
	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	if b, err := os.ReadFile(recoveryPath); err != nil || string(b) != "edited-before-rec-change\n" {
		t.Fatalf("recovery file = (%q, %v)", string(b), err)
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))
	_ = os.WriteFile(recPath, origRec, 0o600)

	// 2. Git rebase starts while editor is open -> refuse and preserve temp file.
	rebaseDir := filepath.Join(te.storeDir, ".git", "rebase-merge")
	te.setEditorScript(fmt.Sprintf(`
printf 'edited-before-rebase\n' > "$1"
mkdir -p %q
`, rebaseDir))
	code, _, stderr = te.run("edit", "recheck/s1")
	if code == 0 || !strings.Contains(stderr, "git rebase in progress") {
		t.Fatalf("expected post-edit rebase refusal: code=%d stderr=%q", code, stderr)
	}
	recoveryPath = ""
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	if b, err := os.ReadFile(recoveryPath); err != nil || string(b) != "edited-before-rebase\n" {
		t.Fatalf("recovery file = (%q, %v)", string(b), err)
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))
	_ = os.RemoveAll(rebaseDir)
}

func TestInitTightensExistingStoreDirAndLsSkipsFIFO(t *testing.T) {
	te := newTestEnv(t)
	if err := os.MkdirAll(te.storeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(te.storeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	te.mustRun("init")

	fi, err := os.Lstat(te.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("existing store dir perm = %04o, want 0700", fi.Mode().Perm())
	}

	// FIFO with .age suffix must not appear in bpass ls.
	fifo := filepath.Join(te.storeDir, "pipe.age")
	if err = syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := te.mustRun("ls")
	if strings.Contains(out, "pipe") {
		t.Fatalf("ls should skip FIFO .age entry, got %q", out)
	}
}

func TestGitAttributesAutocrlfCloneAndCommit(t *testing.T) {
	t.Run("autocrlf_true_clone", func(t *testing.T) {
		// (a) Store created by init then cloned with core.autocrlf=true remains completely decryptable.
		te := newTestEnv(t)
		te.mustRun("init")

		for i := 1; i <= 12; i++ {
			name := fmt.Sprintf("s%02d", i)
			te.setEditorScript(fmt.Sprintf(`printf 'secret-value-%02d\n' > "$1"`, i))
			te.mustRun("edit", name)
		}

		cloneDir := filepath.Join(t.TempDir(), "clone")
		cmd := exec.Command("git", "-c", "core.autocrlf=true", "clone", "--template=", te.storeDir, cloneDir)
		cmd.Env = gitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git clone failed: %v\n%s", err, string(out))
		}

		teClone := *te
		teClone.env = map[string]string{
			"HOME":                te.env["HOME"],
			"BPASS_STORE_DIR":     cloneDir,
			"BPASS_IDENTITY_FILE": te.idFile,
			"BPASS_TMPDIR":        te.tmpDir,
		}
		for i := 1; i <= 12; i++ {
			name := fmt.Sprintf("s%02d", i)
			want := fmt.Sprintf("secret-value-%02d\n", i)
			if got, _ := teClone.mustRun("show", name); got != want {
				t.Fatalf("cloned secret %s = %q, want %q", name, got, want)
			}
		}
	})

	t.Run("autocrlf_input_crlf_blob", func(t *testing.T) {
		// (b) A .age file containing CRLF with no NUL and no other CR committed with
		// core.autocrlf=input produces a Git blob byte-identical to the on-disk file.
		te := newTestEnv(t)
		te.mustRun("init")
		if _, _, err := gitRun(te.storeDir, "config", "core.autocrlf", "input"); err != nil {
			t.Fatal(err)
		}
		crlfBytes := []byte("age-encryption.org/v1\n-> mlkem768x25519 fake\nbody\n--- mac\npayload\r\nend")
		crlfPath := filepath.Join(te.storeDir, "crlf.age")
		if err := os.WriteFile(crlfPath, crlfBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := gitCommitPaths(te.storeDir, "Commit CRLF binary", []string{"crlf.age"}, []string{"crlf.age"}); err != nil {
			t.Fatal(err)
		}
		blobCmd := exec.Command("git", "-C", te.storeDir, "cat-file", "blob", "HEAD:crlf.age")
		blobCmd.Env = gitEnv()
		blobBytes, err := blobCmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(blobBytes, crlfBytes) {
			t.Fatalf("committed blob differs from file under core.autocrlf=input: len(blob)=%d len(file)=%d", len(blobBytes), len(crlfBytes))
		}
	})
}

func TestEditRoundTripDecryptSelfCheckFailure(t *testing.T) {
	// (e) With a defective encryption function injected, edit fails, the old .age is
	// byte-for-byte unchanged, no commit is created, and edited plaintext is preserved.
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'original-good-secret\n' > "$1"`)
	te.mustRun("edit", "important/key")

	secretPath := filepath.Join(te.storeDir, "important", "key.age")
	origCT, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	headBefore, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	wrongKey, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		encryptFn func([]byte, []*age.HybridRecipient) ([]byte, error)
	}{
		{
			name: "encrypted to wrong key",
			encryptFn: func(pt []byte, _ []*age.HybridRecipient) ([]byte, error) {
				return encryptSecret(pt, []*age.HybridRecipient{wrongKey.Recipient()})
			},
		},
		{
			name: "encrypted corrupted plaintext",
			encryptFn: func(_ []byte, recs []*age.HybridRecipient) ([]byte, error) {
				return encryptSecret([]byte("wrong-plaintext\n"), recs)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			te.setEditorScript(`printf 'new-edited-value\n' > "$1"`)
			var outBuf, errBuf bytes.Buffer
			a := &app{
				stdin:      strings.NewReader(""),
				stdout:     &outBuf,
				stderr:     &errBuf,
				getenv:     mapGetenv(te.env),
				isTerminal: func() bool { return true },
				prompter:   func(string) ([]byte, error) { return []byte(te.pass), nil },
				scryptWork: 10,
				encryptFn:  tc.encryptFn,
			}
			code := a.run([]string{"edit", "important/key"})
			stderr := errBuf.String()
			if code == 0 {
				t.Fatalf("expected edit to fail on defective encryption, got code=0 stderr=%q", stderr)
			}

			// Old .age on disk must be byte-for-byte identical.
			afterCT, readErr := os.ReadFile(secretPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(afterCT, origCT) {
				t.Fatal("old .age file was modified despite defective encryption")
			}

			// No new commit created.
			headAfter, _, headErr := gitRun(te.storeDir, "rev-parse", "HEAD")
			if headErr != nil {
				t.Fatal(headErr)
			}
			if headAfter != headBefore {
				t.Fatalf("unexpected commit created: before=%s after=%s", strings.TrimSpace(headBefore), strings.TrimSpace(headAfter))
			}

			// Edited plaintext preserved for recovery.
			var recoveryPath string
			for line := range strings.SplitSeq(stderr, "\n") {
				if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
					recoveryPath = strings.TrimSpace(after)
				}
			}
			if recoveryPath == "" {
				t.Fatalf("missing recovery path in stderr: %q", stderr)
			}
			recovered, recErr := os.ReadFile(recoveryPath)
			if recErr != nil || string(recovered) != "new-edited-value\n" {
				t.Fatalf("recovered plaintext = (%q, %v), want %q", string(recovered), recErr, "new-edited-value\n")
			}
			_ = os.RemoveAll(filepath.Dir(recoveryPath))
		})
	}

	// Also verify multi-identity self-check: with 2 local PQ identities, if encryption
	// omits the 2nd identity, edit fails and preserves both old .age and edited plaintext.
	t.Run("multi_identity_missing_second_recipient", func(t *testing.T) {
		te2 := newTestEnv(t)
		id1, idErr := age.GenerateHybridIdentity()
		if idErr != nil {
			t.Fatal(idErr)
		}
		id2, idErr := age.GenerateHybridIdentity()
		if idErr != nil {
			t.Fatal(idErr)
		}
		if idErr = os.MkdirAll(filepath.Dir(te2.idFile), 0o700); idErr != nil {
			t.Fatal(idErr)
		}
		ctID, idErr := encryptIdentity([]*age.HybridIdentity{id1, id2}, []byte(te2.pass), 10)
		if idErr != nil {
			t.Fatal(idErr)
		}
		if idErr = writeFileAtomic(te2.idFile, ctID); idErr != nil {
			t.Fatal(idErr)
		}
		te2.mustRun("init")

		te2.setEditorScript(`printf 'multi-id-edit\n' > "$1"`)
		var outBuf, errBuf bytes.Buffer
		a := &app{
			stdin:      strings.NewReader(""),
			stdout:     &outBuf,
			stderr:     &errBuf,
			getenv:     mapGetenv(te2.env),
			isTerminal: func() bool { return true },
			prompter:   func(string) ([]byte, error) { return []byte(te2.pass), nil },
			scryptWork: 10,
			encryptFn: func(pt []byte, _ []*age.HybridRecipient) ([]byte, error) {
				// Encrypt to id1 ONLY (omitting id2).
				return encryptSecret(pt, []*age.HybridRecipient{id1.Recipient()})
			},
		}
		if code := a.run([]string{"edit", "multi/key"}); code == 0 {
			t.Fatalf("expected multi-identity self-check failure, got code=0 stderr=%q", errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "post-encryption self-check failed") {
			t.Fatalf("expected self-check error in stderr, got %q", errBuf.String())
		}
		if _, statErr := os.Stat(filepath.Join(te2.storeDir, "multi", "key.age")); !os.IsNotExist(statErr) {
			t.Fatal("undecryptable multi-id secret should not have been written")
		}
		for line := range strings.SplitSeq(errBuf.String(), "\n") {
			if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
				_ = os.RemoveAll(filepath.Dir(strings.TrimSpace(after)))
			}
		}
	})
}

func TestInitPreservesExistingGitAttributes(t *testing.T) {
	// (c) init preserves existing .gitattributes content and appends *.age binary only if needed.
	t.Run("appends_to_existing_without_age_rule", func(t *testing.T) {
		te := newTestEnv(t)
		if err := os.MkdirAll(te.storeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		attrPath := filepath.Join(te.storeDir, ".gitattributes")
		existing := "*.txt text\n# custom comment without trailing newline"
		if err := os.WriteFile(attrPath, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
		te.mustRun("init")

		got, err := os.ReadFile(attrPath)
		if err != nil {
			t.Fatal(err)
		}
		want := existing + "\n*.age binary\n"
		if string(got) != want {
			t.Fatalf(".gitattributes = %q, want %q", string(got), want)
		}
		if st, _ := gitStatusPorcelain(te.storeDir); st != "" {
			t.Fatalf("expected clean git status after init, got %q", st)
		}
	})

	t.Run("keeps_existing_minus_text_rule_untouched", func(t *testing.T) {
		te := newTestEnv(t)
		if err := os.MkdirAll(te.storeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		attrPath := filepath.Join(te.storeDir, ".gitattributes")
		existing := "# existing rule\n*.age -text\n"
		if err := os.WriteFile(attrPath, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
		te.mustRun("init")

		got, err := os.ReadFile(attrPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != existing {
			t.Fatalf(".gitattributes modified unnecessarily: got %q, want %q", string(got), existing)
		}
	})
}

func TestGitAttributesGuardRefusesMissingAttribute(t *testing.T) {
	// (d) edit/rm/mv refuse when text attribute is not unset (including passage's *.age diff=age)
	// and succeed silently when *.age -text or *.age binary is set.
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'v1\n' > "$1"`)
	te.mustRun("edit", "guarded/entry")

	attrPath := filepath.Join(te.storeDir, ".gitattributes")

	// Missing .gitattributes (removed from both worktree and index) -> refused on edit, rm, mv.
	_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
	if _, _, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"edit", "guarded/entry"}, {"rm", "guarded/entry"}, {"mv", "guarded/entry", "guarded/moved"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "git text conversion is not disabled") || !strings.Contains(stderr, "*.age binary") || strings.Contains(stderr, "--renormalize") {
			t.Fatalf("%v without .gitattributes: expected refusal with safe attribute-only fix hint (no bare --renormalize), got code=%d stderr=%q", args, code, stderr)
		}
	}

	// passage-style "*.age diff=age" does NOT unset text -> still refused.
	if err := os.WriteFile(attrPath, []byte("*.age diff=age\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := te.run("edit", "guarded/entry"); code == 0 || !strings.Contains(stderr, "git text conversion is not disabled") {
		t.Fatalf("edit with only '*.age diff=age' should refuse, got code=%d stderr=%q", code, stderr)
	}

	// "*.age -text" unsets text -> edit/mv/rm succeed silently (no attribute warning/error).
	if err := os.WriteFile(attrPath, []byte("*.age -text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	te.setEditorScript(`printf 'v2\n' > "$1"`)
	_, stderr := te.mustRun("edit", "guarded/entry")
	if strings.Contains(stderr, "text conversion") {
		t.Fatalf("unexpected attribute message when '*.age -text' is set: %q", stderr)
	}

	// Replacing .gitattributes mid-edit so *.age is no longer -text fails post-editor check and preserves plaintext.
	te.setEditorScript(fmt.Sprintf(`
printf 'edited-before-attr-removed\n' > "$1"
printf '*.age diff=age\n' > %q
`, attrPath))
	code, _, stderr := te.run("edit", "guarded/entry")
	if code == 0 || !strings.Contains(stderr, "git attributes changed during edit") {
		t.Fatalf("expected post-editor attr failure: code=%d stderr=%q", code, stderr)
	}
	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	if b, err := os.ReadFile(recoveryPath); err != nil || string(b) != "edited-before-attr-removed\n" {
		t.Fatalf("recovery file = (%q, %v)", string(b), err)
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))
}

func TestRmRefusesStaleAlteredBlobUntilRenormalized(t *testing.T) {
	// Reproduce legacy store damage: core.autocrlf=input with no .gitattributes alters
	// a committed .age blob while leaving the working copy intact and git status clean.
	// Adding .gitattributes without --renormalize must NOT unlock rm; after --renormalize
	// and commit, the blob is repaired and rm succeeds.
	te := newTestEnv(t)
	te.mustRun("init")

	_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
	if _, _, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "commit", "-m", "drop gitattributes"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "config", "core.autocrlf", "input"); err != nil {
		t.Fatal(err)
	}
	// Isolate test from any host-global core.attributesFile setting *.age binary.
	if _, _, err := gitRun(te.storeDir, "config", "core.attributesFile", "/dev/null"); err != nil {
		t.Fatal(err)
	}

	crlfBytes := []byte("age-encryption.org/v1\n-> mlkem768x25519 fake\nbody\n--- mac\npayload\r\nend")
	damagedPath := filepath.Join(te.storeDir, "damaged.age")
	if err := os.WriteFile(damagedPath, crlfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Backdate mtime so git does not trigger racy-git re-hashing after .gitattributes changes.
	past := time.Now().Add(-5 * time.Second)
	if err := os.Chtimes(damagedPath, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := gitCommitPaths(te.storeDir, "Commit altered blob", []string{"damaged.age"}, []string{"damaged.age"}); err != nil {
		t.Fatal(err)
	}
	// Sanity check: git status is clean, yet HEAD blob lost the CR byte.
	if st, err := gitStatusPorcelain(te.storeDir); err != nil || st != "" {
		t.Fatalf("expected clean git status after altered commit, got (%q, %v)", st, err)
	}

	// Add *.age binary and commit WITHOUT --renormalize: git status stays clean because
	// git trusts its cached stat entry, yet rm must STILL refuse via gitBlobMatchesHEAD!
	attrPath := filepath.Join(te.storeDir, ".gitattributes")
	if err := os.WriteFile(attrPath, []byte("*.age binary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := gitCommitPaths(te.storeDir, "Add binary attr without renormalize", []string{".gitattributes"}, []string{".gitattributes"}); err != nil {
		t.Fatal(err)
	}
	if st, err := gitStatusPorcelain(te.storeDir); err != nil || st != "" {
		t.Fatalf("expected clean git status after adding .gitattributes without renormalize, got (%q, %v)", st, err)
	}
	if code, _, stderr := te.run("rm", "damaged"); code == 0 || !strings.Contains(stderr, "committed git blob does not match on-disk file") {
		t.Fatalf("rm should refuse stale altered blob before renormalize: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(damagedPath); err != nil {
		t.Fatalf("working copy should still exist after rm refusal: %v", err)
	}

	// Renormalizing and committing the intact working copy repairs the commit-damaged blob; rm now succeeds.
	if _, stderr, err := gitRun(te.storeDir, "add", "--renormalize", "--", "damaged.age"); err != nil {
		t.Fatalf("git add --renormalize failed: %v (%s)", err, stderr)
	}
	if _, stderr, err := gitRun(te.storeDir, "commit", "-q", "--only", "-m", "Repair altered blob", "--", "damaged.age"); err != nil {
		t.Fatalf("git commit repaired blob failed: %v (%s)", err, stderr)
	}

	blobCmd := exec.Command("git", "-C", te.storeDir, "cat-file", "blob", "HEAD:damaged.age")
	blobCmd.Env = gitEnv()
	repaired, err := blobCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(repaired, crlfBytes) {
		t.Fatalf("blob was not repaired: len=%d want=%d", len(repaired), len(crlfBytes))
	}

	te.mustRun("rm", "damaged")
}

func TestCheckoutAutocrlfFixPreservesHead(t *testing.T) {
	// Reproduce checkout-direction damage: 20 real secrets committed without .gitattributes
	// (including a directory containing a space), cloned with core.autocrlf=true.
	// Applying the attribute-only Fix command must leave ALL HEAD blobs intact (0 damaged).
	te := newTestEnv(t)
	te.mustRun("init")

	// Simulate legacy store without .gitattributes.
	_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
	if _, _, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitRun(te.storeDir, "commit", "-q", "-m", "drop gitattributes"); err != nil {
		t.Fatal(err)
	}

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
	rec := ids[0].Recipient()

	type entry struct {
		name string
		val  string
	}
	var entries []entry
	for i := 1; i <= 20; i++ {
		name := fmt.Sprintf("my dir/s%02d", i)
		val := fmt.Sprintf("checkout-secret-%02d\n", i)
		entries = append(entries, entry{name, val})
		ct, encErr := encryptSecret([]byte(val), []*age.HybridRecipient{rec})
		if encErr != nil {
			t.Fatal(encErr)
		}
		p := filepath.Join(te.storeDir, filepath.FromSlash(name+".age"))
		if mkErr := os.MkdirAll(filepath.Dir(p), 0o700); mkErr != nil {
			t.Fatal(mkErr)
		}
		if wrErr := os.WriteFile(p, ct, 0o600); wrErr != nil {
			t.Fatal(wrErr)
		}
	}
	if _, _, err = gitRun(te.storeDir, "add", "--", "."); err != nil {
		t.Fatal(err)
	}
	if _, _, err = gitRun(te.storeDir, "commit", "-q", "-m", "add 20 secrets without gitattributes"); err != nil {
		t.Fatal(err)
	}

	cloneDir := filepath.Join(t.TempDir(), "clone")
	cloneCmd := exec.Command("git", "-c", "core.autocrlf=true", "-c", "core.attributesFile=/dev/null", "clone", "--template=", te.storeDir, cloneDir)
	cloneCmd.Env = gitEnv()
	if out, cloneErr := cloneCmd.CombinedOutput(); cloneErr != nil {
		t.Fatalf("git clone failed: %v\n%s", cloneErr, string(out))
	}
	if _, _, err = gitRun(cloneDir, "config", "core.autocrlf", "true"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = gitRun(cloneDir, "config", "core.attributesFile", "/dev/null"); err != nil {
		t.Fatal(err)
	}
	damagedOnDisk := 0
	for _, e := range entries {
		diskBytes, readErr := os.ReadFile(filepath.Join(cloneDir, filepath.FromSlash(e.name+".age")))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, decErr := decryptSecret(diskBytes, ids); decErr != nil {
			damagedOnDisk++
		}
	}
	if damagedOnDisk == 0 {
		t.Fatal("expected at least one secret to be CRLF-damaged on checkout with core.autocrlf=true")
	}

	// Attribute-only Fix leaves all HEAD blobs intact.
	if err = os.WriteFile(filepath.Join(cloneDir, ".gitattributes"), []byte("\n*.age binary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	teClone := *te
	teClone.storeDir = cloneDir
	teClone.env = map[string]string{
		"HOME":                te.env["HOME"],
		"BPASS_STORE_DIR":     cloneDir,
		"BPASS_IDENTITY_FILE": te.idFile,
		"BPASS_TMPDIR":        te.tmpDir,
	}
	teClone.mustRun("git", "add", "--", ".gitattributes")
	teClone.mustRun("git", "commit", "-q", "-m", "Mark .age files as binary")

	for _, e := range entries {
		blobCmd := exec.Command("git", "-C", cloneDir, "cat-file", "blob", "HEAD:./"+e.name+".age")
		blobCmd.Env = gitEnv()
		blob, blobErr := blobCmd.Output()
		if blobErr != nil {
			t.Fatalf("cat-file %s: %v", e.name, blobErr)
		}
		pt, decErr := decryptSecret(blob, ids)
		if decErr != nil || string(pt) != e.val {
			t.Fatalf("HEAD blob %s damaged: pt=%q err=%v", e.name, string(pt), decErr)
		}
	}
}

func TestGitAttributesIsolatedFromGlobalAndTemplate(t *testing.T) {
	// 1. GIT_TEMPLATE_DIR with info/attributes setting *.age binary must not crash init
	// or skip creating a portable repo .gitattributes.
	t.Run("template_info_attributes", func(t *testing.T) {
		tmplDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmplDir, "info"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmplDir, "info", "attributes"), []byte("*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_TEMPLATE_DIR", tmplDir)

		te := newTestEnv(t)
		te.mustRun("init")

		attrBytes, err := os.ReadFile(filepath.Join(te.storeDir, ".gitattributes"))
		if err != nil {
			t.Fatalf(".gitattributes was not created under GIT_TEMPLATE_DIR: %v", err)
		}
		if !strings.Contains(string(attrBytes), "*.age binary") {
			t.Fatalf(".gitattributes missing '*.age binary': %q", string(attrBytes))
		}
	})

	// 1b. GIT_TEMPLATE_DIR with info/attributes AND an existing .gitattributes without a *.age rule:
	// init must still append *.age binary so clones inherit portable protection.
	t.Run("template_info_attributes_with_existing_gitattributes", func(t *testing.T) {
		tmplDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmplDir, "info"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmplDir, "info", "attributes"), []byte("*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_TEMPLATE_DIR", tmplDir)

		te := newTestEnv(t)
		if err := os.MkdirAll(te.storeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		attrPath := filepath.Join(te.storeDir, ".gitattributes")
		if err := os.WriteFile(attrPath, []byte("*.md text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		te.mustRun("init")

		got, err := os.ReadFile(attrPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "*.md text\n*.age binary\n" {
			t.Fatalf(".gitattributes = %q, want %q", string(got), "*.md text\n*.age binary\n")
		}
	})

	// 2. Pre-existing anchored "/*.age binary" only covers root, not nested secrets:
	// init must still append "*.age binary" so nested edits work.
	t.Run("anchored_root_only_rule", func(t *testing.T) {
		te := newTestEnv(t)
		if err := os.MkdirAll(te.storeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		attrPath := filepath.Join(te.storeDir, ".gitattributes")
		if err := os.WriteFile(attrPath, []byte("/*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		te.mustRun("init")

		te.setEditorScript(`printf 'nested-ok\n' > "$1"`)
		te.mustRun("edit", "sub/nested")
		if got, _ := te.mustRun("show", "sub/nested"); got != "nested-ok\n" {
			t.Fatalf("show sub/nested = %q", got)
		}
	})

	// 3. Host-global core.attributesFile with *.age binary must NOT satisfy checkAgeBinaryAttr
	// when the store repository itself lacks .gitattributes.
	t.Run("global_attributes_do_not_mask_missing_repo_attr", func(t *testing.T) {
		globalAttr := filepath.Join(t.TempDir(), "global.gitattributes")
		if err := os.WriteFile(globalAttr, []byte("*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		if err := os.WriteFile(globalCfg, fmt.Appendf(nil, "[core]\n\tattributesFile = %s\n", globalAttr), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)

		te := newTestEnv(t)
		te.mustRun("init")
		te.setEditorScript(`printf 'v1\n' > "$1"`)
		te.mustRun("edit", "item")

		_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
		if _, _, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := te.run("edit", "item"); code == 0 || !strings.Contains(stderr, "git text conversion is not disabled") {
			t.Fatalf("expected refusal despite global attributesFile, got code=%d stderr=%q", code, stderr)
		}
	})
}

func TestEditDeletedTempFileDoesNotClaimPreserved(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`rm -f "$1"`)
	code, _, stderr := te.run("edit", "deleted/tmp")
	if code == 0 {
		t.Fatal("expected nonzero exit when editor deletes temp file")
	}
	if strings.Contains(stderr, "preserved for recovery") {
		t.Fatalf("must not claim deleted temp file is preserved: %q", stderr)
	}
	if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
		t.Fatalf("empty temp dir should be cleaned up when temp file was deleted, found: %v", entries)
	}
}

func TestReadmePassphraseRecipeKeepsOldIdentityOnFailure(t *testing.T) {
	// (f) Executing the README passphrase-rotation && chain with an invalid new identity
	// fails cleanly and leaves the original identity file byte-for-byte intact.
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'recipe-secret\n' > "$1"`)
	te.mustRun("edit", "recipe/entry")

	origID, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}

	bpassBin := filepath.Join(t.TempDir(), "bpass")
	build := exec.Command("go", "build", "-o", bpassBin, ".")
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("go build failed: %v\n%s", buildErr, string(out))
	}

	// Simulate the README && chain from the verification step onward using an invalid $id.new
	// (no TTY prompt needed since invalid header fails before prompting).
	newID := te.idFile + ".new"
	if err = os.WriteFile(newID, []byte("not-a-valid-age-identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(
		`id=%q; secret="recipe/entry"; (umask 077 && BPASS_IDENTITY_FILE="$id.new" %q show "$secret" > /dev/null && cp -p "$id" "$id.old" && mv "$id.new" "$id")`,
		te.idFile, bpassBin,
	)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(),
		"BPASS_STORE_DIR="+te.storeDir,
		"BPASS_TMPDIR="+te.tmpDir,
	)
	if err = cmd.Run(); err == nil {
		t.Fatal("expected README recipe chain to fail on invalid new identity")
	}

	afterID, err := os.ReadFile(te.idFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterID, origID) {
		t.Fatal("original identity file was modified after failed recipe verification")
	}
	if _, statErr := os.Stat(te.idFile + ".old"); !os.IsNotExist(statErr) {
		t.Fatalf("expected %s.old not to be created on failed verification, stat err=%v", te.idFile, statErr)
	}
	if got, _ := te.mustRun("show", "recipe/entry"); got != "recipe-secret\n" {
		t.Fatalf("secret no longer decrypts with preserved identity: %q", got)
	}
}

func TestGitAttrTextSetsNoSystemEnv(t *testing.T) {
	binDir := t.TempDir()
	envOut := filepath.Join(t.TempDir(), "git-env.txt")
	fakeGit := filepath.Join(binDir, "git")
	script := fmt.Sprintf("#!/bin/sh\nprintf 'GIT_ATTR_NOSYSTEM=%%s\\n' \"$GIT_ATTR_NOSYSTEM\" > %q\nprintf 's.age\\0text\\0unset\\0'\n", envOut)
	if err := os.WriteFile(fakeGit, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GIT_ATTR_NOSYSTEM", "0")

	val, err := gitAttrText(t.TempDir(), "s.age")
	if err != nil || val != "unset" {
		t.Fatalf("gitAttrText = (%q, %v), want (unset, nil)", val, err)
	}
	got, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "GIT_ATTR_NOSYSTEM=1" {
		t.Fatalf("gitAttrText env = %q, want GIT_ATTR_NOSYSTEM=1", string(got))
	}
}

func TestEditCrashSignalAfterSIGHUPPreservesInsteadOfCommitting(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'good-original-value\n' > "$1"`)
	te.mustRun("edit", "crash/after-hup")

	secretPath := filepath.Join(te.storeDir, "crash", "after-hup.age")
	origCT, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	headBefore, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	// Editor writes partial data, sends SIGHUP to bpass, then dies via SIGKILL.
	// bpass must treat the SIGKILL crash as an unsafe exit: preserve the partial
	// temp file for recovery and leave the existing encrypted secret untouched.
	te.setEditorScript(fmt.Sprintf(`
trap '' HUP
printf 'truncated-partial' > "$1"
kill -HUP %d
sleep 0.1
kill -KILL $$
`, os.Getpid()))

	code, _, stderr := te.run("edit", "crash/after-hup")
	if code == 0 {
		t.Fatalf("expected nonzero exit when editor crashes with SIGKILL after SIGHUP; stderr=%q", stderr)
	}
	if !strings.Contains(stderr, "terminated unexpectedly by signal") || !strings.Contains(stderr, "preserved for recovery at:") {
		t.Fatalf("expected crash preservation message, got stderr=%q", stderr)
	}

	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	recovered, err := os.ReadFile(recoveryPath)
	if err != nil || string(recovered) != "truncated-partial" {
		t.Fatalf("recovered plaintext = (%q, %v), want %q", string(recovered), err, "truncated-partial")
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))

	afterCT, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterCT, origCT) {
		t.Fatal("existing secret ciphertext was overwritten after editor SIGKILL following SIGHUP")
	}
	headAfter, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if headAfter != headBefore {
		t.Fatalf("unexpected commit created after editor crash: before=%s after=%s", strings.TrimSpace(headBefore), strings.TrimSpace(headAfter))
	}
	if got, _ := te.mustRun("show", "crash/after-hup"); got != "good-original-value\n" {
		t.Fatalf("secret value after crash = %q, want %q", got, "good-original-value\n")
	}
}

func TestPostCommitBlobMismatchDetectedOnEditAndMv(t *testing.T) {
	t.Run("repo_clean_filter_edit_and_renormalize_repair", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")

		if _, stderr, err := gitRun(te.storeDir, "config", "--local", "filter.corrupt.clean", "cat >/dev/null && printf 'CORRUPTED-LFS-POINTER\\n'"); err != nil {
			t.Fatalf("git config filter failed: %v %s", err, stderr)
		}
		attrPath := filepath.Join(te.storeDir, ".gitattributes")
		if err := os.WriteFile(attrPath, []byte("*.age binary\n*.age filter=corrupt\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := gitCommitPaths(te.storeDir, "Add clean filter", []string{".gitattributes"}, []string{".gitattributes"}); err != nil {
			t.Fatal(err)
		}

		te.setEditorScript(`printf 'secret-under-filter\n' > "$1"`)
		code, _, stderr := te.run("edit", "sub/filtered")
		if code == 0 {
			t.Fatalf("expected nonzero exit when clean filter alters committed blob; stderr=%q", stderr)
		}
		if strings.Contains(stderr, "bpass: saved") {
			t.Fatalf("must not claim saved when committed blob differs: %q", stderr)
		}
		for _, want := range []string{"does not match the on-disk file", "do not push", "--renormalize", "Other .age files"} {
			if !strings.Contains(stderr, want) {
				t.Fatalf("expected %q in stderr, got: %q", want, stderr)
			}
		}

		if got, _ := te.mustRun("show", "sub/filtered"); got != "secret-under-filter\n" {
			t.Fatalf("on-disk secret should remain intact and decryptable, got %q", got)
		}
		matches, err := gitBlobMatchesHEAD(te.storeDir, "sub/filtered.age")
		if err != nil || matches {
			t.Fatalf("expected HEAD blob mismatch before repair, got (%v, %v)", matches, err)
		}

		// Backdate mtime and refresh the index WHILE the filter is still active,
		// simulating a non-racy commit where .git/index caches the file's stat info
		// alongside the filtered blob. After removing the filter, plain 'git add'
		// sees an unchanged stat cache and stages nothing, whereas '--renormalize' repairs HEAD.
		secretPath := filepath.Join(te.storeDir, "sub", "filtered.age")
		past := time.Now().Add(-5 * time.Second)
		if err = os.Chtimes(secretPath, past, past); err != nil {
			t.Fatal(err)
		}
		if _, refErr, err2 := gitRun(te.storeDir, "update-index", "--refresh"); err2 != nil {
			t.Fatalf("git update-index --refresh failed: %v %s", err2, refErr)
		}

		if err = os.WriteFile(attrPath, []byte("*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, cfgErr, err2 := gitRun(te.storeDir, "config", "--local", "--unset", "filter.corrupt.clean"); err2 != nil {
			t.Fatalf("git config unset failed: %v %s", err2, cfgErr)
		}
		if _, err = gitCommitPaths(te.storeDir, "Remove clean filter", []string{".gitattributes"}, []string{".gitattributes"}); err != nil {
			t.Fatal(err)
		}

		if _, addErr, err2 := gitRun(te.storeDir, "add", "--", "sub/filtered.age"); err2 != nil {
			t.Fatalf("plain git add failed: %v %s", err2, addErr)
		}
		if st, stErr := gitStatusPorcelain(te.storeDir, "sub/filtered.age"); stErr != nil || st != "" {
			t.Fatalf("expected plain git add to stage nothing, status=%q err=%v", st, stErr)
		}

		te.mustRun("git", "add", "--renormalize", "--", "sub/filtered.age")
		te.mustRun("git", "commit", "-m", "Repair blob")
		matches, err = gitBlobMatchesHEAD(te.storeDir, "sub/filtered.age")
		if err != nil || !matches {
			t.Fatalf("expected HEAD blob to match after --renormalize repair, got (%v, %v)", matches, err)
		}
	})

	t.Run("global_attributes_filter_edit_and_mv", func(t *testing.T) {
		globalAttr := filepath.Join(t.TempDir(), "global.gitattributes")
		if err := os.WriteFile(globalAttr, []byte("*.age filter=corrupt\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		cfgContent := fmt.Sprintf("[core]\n\tattributesFile = %s\n[filter \"corrupt\"]\n\tclean = cat >/dev/null && printf 'CORRUPTED-GLOBAL-FILTER\\n'\n", globalAttr)
		if err := os.WriteFile(globalCfg, []byte(cfgContent), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)

		te := newTestEnv(t)
		te.mustRun("init")

		te.setEditorScript(`printf 'global-secret\n' > "$1"`)
		code, _, stderr := te.run("edit", "global/item")
		if code == 0 {
			t.Fatalf("expected nonzero exit on edit under global clean filter; stderr=%q", stderr)
		}
		if strings.Contains(stderr, "bpass: saved") || !strings.Contains(stderr, "does not match the on-disk file") {
			t.Fatalf("unexpected edit stderr under global filter: %q", stderr)
		}
		if got, _ := te.mustRun("show", "global/item"); got != "global-secret\n" {
			t.Fatalf("on-disk secret after filtered edit = %q", got)
		}

		code, _, stderr = te.run("mv", "global/item", "global/moved")
		if code == 0 {
			t.Fatalf("expected nonzero exit on mv under global clean filter; stderr=%q", stderr)
		}
		if strings.Contains(stderr, "bpass: moved") {
			t.Fatalf("must not claim moved when committed blob differs: %q", stderr)
		}
		for _, want := range []string{"does not match the on-disk file", "do not push", "bpass show", "--renormalize"} {
			if !strings.Contains(stderr, want) {
				t.Fatalf("expected %q in mv stderr, got: %q", want, stderr)
			}
		}
		if got, _ := te.mustRun("show", "global/moved"); got != "global-secret\n" {
			t.Fatalf("on-disk secret after filtered mv = %q", got)
		}
	})
}

func TestMvRefusesCorruptedAgeHeader(t *testing.T) {
	t.Run("autocrlf_true_damaged_working_copy", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")
		te.setEditorScript(`printf 'keep-me\n' > "$1"`)
		te.mustRun("edit", "crlf/secret")

		_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
		// Force text conversion explicitly so random NUL/CR bytes in the ciphertext
		// cannot make Git heuristically treat the file as binary during clone.
		if err := os.WriteFile(filepath.Join(te.storeDir, ".gitattributes"), []byte("*.age text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := gitCommitPaths(te.storeDir, "Force text conversion", []string{".gitattributes"}, []string{".gitattributes"}); err != nil {
			t.Fatal(err)
		}

		cloneDir := filepath.Join(t.TempDir(), "clone")
		cloneCmd := exec.Command("git", "clone", "--template=", "-c", "core.attributesFile=/dev/null", "-c", "core.autocrlf=true", te.storeDir, cloneDir)
		cloneCmd.Env = append(gitEnv(), "GIT_ATTR_NOSYSTEM=1")
		if out, err := cloneCmd.CombinedOutput(); err != nil {
			t.Fatalf("git clone failed: %v\n%s", err, string(out))
		}

		srcPath := filepath.Join(cloneDir, "crlf", "secret.age")
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\r\n")) {
			t.Fatalf("expected autocrlf=true checkout to corrupt header with CRLF, got prefix %q", raw[:min(len(raw), 32)])
		}

		// Restore .gitattributes so checkAgeBinaryAttr passes while working copy stays damaged.
		if err = os.WriteFile(filepath.Join(cloneDir, ".gitattributes"), []byte("*.age binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		te.storeDir = cloneDir
		te.env["BPASS_STORE_DIR"] = cloneDir
		headBefore, _, err := gitRun(cloneDir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}

		code, _, stderr := te.run("mv", "crlf/secret", "crlf/moved")
		if code == 0 {
			t.Fatalf("expected mv to refuse CRLF-damaged working copy; stderr=%q", stderr)
		}
		if !strings.Contains(stderr, errInvalidAgeFile.Error()) {
			t.Fatalf("expected invalid age file error, got stderr=%q", stderr)
		}
		if _, statErr := os.Stat(srcPath); statErr != nil {
			t.Fatalf("source file should remain untouched: %v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(cloneDir, "crlf", "moved.age")); !os.IsNotExist(statErr) {
			t.Fatalf("destination should not exist after refused mv, stat err=%v", statErr)
		}
		headAfter, _, err := gitRun(cloneDir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		if headAfter != headBefore {
			t.Fatalf("HEAD changed after refused mv: before=%s after=%s", strings.TrimSpace(headBefore), strings.TrimSpace(headAfter))
		}
	})

	t.Run("non_age_file", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")

		srcPath := filepath.Join(te.storeDir, "garbage.age")
		if err := os.WriteFile(srcPath, []byte("not an age file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := te.run("mv", "garbage", "moved")
		if code == 0 || !strings.Contains(stderr, errInvalidAgeFile.Error()) {
			t.Fatalf("expected mv to refuse non-age file, got code=%d stderr=%q", code, stderr)
		}
		if _, statErr := os.Stat(srcPath); statErr != nil {
			t.Fatalf("source file should remain untouched: %v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(te.storeDir, "moved.age")); !os.IsNotExist(statErr) {
			t.Fatalf("destination should not exist, stat err=%v", statErr)
		}
	})
}

func TestEditEmptyAfterSignalRefusesOverwrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		sig  string
	}{
		{"SIGTERM", "TERM"},
		{"SIGHUP", "HUP"},
		{"SIGQUIT", "QUIT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			te := newTestEnv(t)
			te.mustRun("init")
			te.setEditorScript(`printf 'do-not-wipe\n' > "$1"`)
			te.mustRun("edit", "sig/secret")

			secretPath := filepath.Join(te.storeDir, "sig", "secret.age")
			origCT, err := os.ReadFile(secretPath)
			if err != nil {
				t.Fatal(err)
			}
			headBefore, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
			if err != nil {
				t.Fatal(err)
			}

			// Simulate an editor interrupted mid-write right after truncating to 0 bytes.
			te.setEditorScript(fmt.Sprintf(`
trap '' %s
: > "$1"
kill -%s %d
sleep 0.1
exit 1
`, tc.sig, tc.sig, os.Getpid()))

			code, _, stderr := te.run("edit", "sig/secret")
			if code == 0 {
				t.Fatalf("expected nonzero exit when temp file is empty after %s; stderr=%q", tc.name, stderr)
			}
			if !strings.Contains(stderr, "empty after") || !strings.Contains(stderr, "refusing to overwrite") {
				t.Fatalf("unexpected stderr for empty temp file after %s: %q", tc.name, stderr)
			}

			afterCT, err := os.ReadFile(secretPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(afterCT, origCT) {
				t.Fatalf("existing secret ciphertext was overwritten after %s with empty temp file", tc.name)
			}
			headAfter, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			if headAfter != headBefore {
				t.Fatalf("unexpected commit created after %s: before=%s after=%s", tc.name, strings.TrimSpace(headBefore), strings.TrimSpace(headAfter))
			}
			if got, _ := te.mustRun("show", "sig/secret"); got != "do-not-wipe\n" {
				t.Fatalf("secret value after %s = %q, want %q", tc.name, got, "do-not-wipe\n")
			}
			if entries, _ := os.ReadDir(te.tmpDir); len(entries) != 0 {
				t.Fatalf("empty temp dir should be cleaned up after %s, found: %v", tc.name, entries)
			}
		})
	}

	t.Run("intentional_normal_empty_still_allowed", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")
		te.setEditorScript(`printf 'non-empty\n' > "$1"`)
		te.mustRun("edit", "sig/empty-ok")

		te.setEditorScript(`: > "$1"`)
		te.mustRun("edit", "sig/empty-ok")
		if got, _ := te.mustRun("show", "sig/empty-ok"); got != "" {
			t.Fatalf("intentional empty edit = %q, want empty string", got)
		}
	})
}

func TestMvDoesNotOverwriteDestinationCreatedDuringGitChecks(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	te.setEditorScript(`printf 'source-val\n' > "$1"`)
	te.mustRun("edit", "src")
	te.setEditorScript(`printf 'dest-val\n' > "$1"`)
	te.mustRun("edit", "tmpl")

	dstPayload := filepath.Join(t.TempDir(), "dst.age")
	tmplBytes, err := os.ReadFile(filepath.Join(te.storeDir, "tmpl.age"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dstPayload, tmplBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	te.mustRun("rm", "tmpl")

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	dstTarget := filepath.Join(te.storeDir, "dst.age")
	wrapper := fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "ls-tree" ]; then
    cp %q %q
    break
  fi
done
exec %q "$@"
`, dstPayload, dstTarget, realGit)
	if err = os.WriteFile(filepath.Join(binDir, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	code, _, stderr := te.run("mv", "src", "dst")
	if code == 0 || !strings.Contains(stderr, "already exists") {
		t.Fatalf("expected mv to refuse destination created during git checks, got code=%d stderr=%q", code, stderr)
	}
	if got, _ := te.mustRun("show", "dst"); got != "dest-val\n" {
		t.Fatalf("destination secret was overwritten: got %q, want %q", got, "dest-val\n")
	}
	if got, _ := te.mustRun("show", "src"); got != "source-val\n" {
		t.Fatalf("source secret should remain intact: got %q, want %q", got, "source-val\n")
	}
}

func TestNFDUnicodeSecretsPrecomposeAndSymlinkBlobCheck(t *testing.T) {
	t.Run("nfd_edit_mv_rm_with_precomposeunicode", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")

		nfdLeaf := "cafe\u0301"
		nfdNested := "sub/cafe\u0301"
		nfdBoth := "dir_cafe\u0301/leaf_cafe\u0301"
		nfdMoved := "moved_cafe\u0301"

		te.setEditorScript(`printf 'v1\n' > "$1"`)
		te.mustRun("edit", nfdLeaf)
		te.mustRun("edit", nfdNested)
		te.mustRun("edit", nfdBoth)

		// Second edit on an existing NFD secret must also pass post-commit gitBlobMatchesHEAD.
		te.setEditorScript(`printf 'v2\n' > "$1"`)
		te.mustRun("edit", nfdLeaf)
		if got, _ := te.mustRun("show", nfdLeaf); got != "v2\n" {
			t.Fatalf("show NFD leaf = %q, want %q", got, "v2\n")
		}

		te.mustRun("mv", nfdNested, nfdMoved)
		if got, _ := te.mustRun("show", nfdMoved); got != "v1\n" {
			t.Fatalf("show moved NFD = %q, want %q", got, "v1\n")
		}

		te.mustRun("rm", nfdLeaf)
		te.mustRun("rm", nfdMoved)
		te.mustRun("rm", nfdBoth)
	})

	t.Run("symlink_blob_in_head_rejected", func(t *testing.T) {
		te := newTestEnv(t)
		te.mustRun("init")

		target := filepath.Join(te.storeDir, "link.age")
		if err := os.Symlink("other.age", target); err != nil {
			t.Fatal(err)
		}
		if _, err := gitCommitPaths(te.storeDir, "Commit symlink", []string{"link.age"}, []string{"link.age"}); err != nil {
			t.Fatal(err)
		}
		// Replace symlink on disk with a regular file whose content matches the symlink target string
		// ("other.age") so hash-object matches the 120000 symlink blob's SHA, proving mode check catches it.
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("other.age"), 0o600); err != nil {
			t.Fatal(err)
		}
		matches, err := gitBlobMatchesHEAD(te.storeDir, "link.age")
		if err != nil {
			t.Fatalf("gitBlobMatchesHEAD returned unexpected error: %v", err)
		}
		if matches {
			t.Fatal("gitBlobMatchesHEAD must reject 120000 symlink entries in HEAD")
		}
	})
}

func TestGitAttrSourceEnvStripped(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'secret\n' > "$1"`)
	te.mustRun("edit", "item")

	_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
	if _, stderr, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
		t.Fatalf("git rm .gitattributes failed: %v %s", err, stderr)
	}
	if _, stderr, err := gitRun(te.storeDir, "commit", "-m", "Remove .gitattributes"); err != nil {
		t.Fatalf("git commit failed: %v %s", err, stderr)
	}

	// HEAD~1 still has .gitattributes; GIT_ATTR_SOURCE must be stripped so it cannot bypass the guard.
	t.Setenv("GIT_ATTR_SOURCE", "HEAD~1")
	for _, args := range [][]string{{"edit", "item"}, {"rm", "item"}, {"mv", "item", "moved"}} {
		if code, _, stderr := te.run(args...); code == 0 || !strings.Contains(stderr, "git text conversion is not disabled") {
			t.Fatalf("%v should refuse despite GIT_ATTR_SOURCE=HEAD~1, got code=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestEditRefusesIfStoreGitRemovedDuringEdit(t *testing.T) {
	parentRepo := t.TempDir()
	if err := gitInit(parentRepo); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_AUTHOR_NAME", "Test User")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Test User")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")
	if err := os.WriteFile(filepath.Join(parentRepo, "README.txt"), []byte("parent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := gitCommitPaths(parentRepo, "Parent init", []string{"README.txt"}, []string{"README.txt"}); err != nil {
		t.Fatal(err)
	}
	parentHeadBefore, _, err := gitRun(parentRepo, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	te := newTestEnv(t)
	nestedStore := filepath.Join(parentRepo, "nested-store")
	te.storeDir = nestedStore
	te.env["BPASS_STORE_DIR"] = nestedStore
	te.mustRun("init")

	te.setEditorScript(`printf 'v1\n' > "$1"`)
	te.mustRun("edit", "entry")

	// During the edit session, remove nested-store/.git so Git falls back to parentRepo.
	te.setEditorScript(fmt.Sprintf(`
printf 'updated-after-git-removed\n' > "$1"
rm -rf %s
`, shellQuote(filepath.Join(nestedStore, ".git"))))

	code, _, stderr := te.run("edit", "entry")
	if code == 0 {
		t.Fatalf("expected edit to refuse after store .git was removed; stderr=%q", stderr)
	}
	if !strings.Contains(stderr, "not a git repository root") || !strings.Contains(stderr, "preserved for recovery at:") {
		t.Fatalf("expected git root failure and recovery path, got stderr=%q", stderr)
	}

	var recoveryPath string
	for line := range strings.SplitSeq(stderr, "\n") {
		if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
			recoveryPath = strings.TrimSpace(after)
		}
	}
	recovered, err := os.ReadFile(recoveryPath)
	if err != nil || string(recovered) != "updated-after-git-removed\n" {
		t.Fatalf("recovered plaintext = (%q, %v), want %q", string(recovered), err, "updated-after-git-removed\n")
	}
	_ = os.RemoveAll(filepath.Dir(recoveryPath))

	parentHeadAfter, _, err := gitRun(parentRepo, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if parentHeadAfter != parentHeadBefore {
		t.Fatalf("parent repo HEAD changed! before=%s after=%s", strings.TrimSpace(parentHeadBefore), strings.TrimSpace(parentHeadAfter))
	}
}

func TestShellQuoteAndScopedAttrFixHint(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"plain/secret.age", "'plain/secret.age'"},
		{"with spaces/a b.age", "'with spaces/a b.age'"},
		{"$(id)/`whoami`/$HOME.age", "'$(id)/`whoami`/$HOME.age'"},
		{"it's/a'b.age", "'it'\\''s/a'\\''b.age'"},
	} {
		if got := shellQuote(tc.in); got != tc.want {
			t.Fatalf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	te := newTestEnv(t)
	te.mustRun("init")
	te.setEditorScript(`printf 'val\n' > "$1"`)
	te.mustRun("edit", "sub/$(id)")

	_ = os.Remove(filepath.Join(te.storeDir, ".git", "info", "attributes"))
	if _, stderr, err := gitRun(te.storeDir, "rm", "-f", "--", ".gitattributes"); err != nil {
		t.Fatalf("git rm .gitattributes failed: %v %s", err, stderr)
	}
	if _, stderr, err := gitRun(te.storeDir, "commit", "-m", "Drop .gitattributes"); err != nil {
		t.Fatalf("git commit failed: %v %s", err, stderr)
	}

	code, _, stderr := te.run("edit", "sub/$(id)")
	if code == 0 {
		t.Fatalf("expected missing .gitattributes refusal; stderr=%q", stderr)
	}
	wantCommitHint := `bpass git commit --only -m "Mark .age files as binary" -- .gitattributes`
	if !strings.Contains(stderr, wantCommitHint) {
		t.Fatalf("expected scoped commit hint %q in stderr, got: %q", wantCommitHint, stderr)
	}
	realStore, err := canonicalRoot(te.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	wantQuotedAttr := shellQuote(filepath.Join(realStore, ".gitattributes"))
	if !strings.Contains(stderr, wantQuotedAttr) {
		t.Fatalf("expected single-quoted attr path %s in stderr, got: %q", wantQuotedAttr, stderr)
	}

	// Verify a clean-filter mismatch on a secret with $(id) prints a single-quoted path (no double-quote expansion).
	if err = os.WriteFile(filepath.Join(te.storeDir, ".gitattributes"), []byte("*.age binary\n*.age filter=corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, cfgErr, cfgRunErr := gitRun(te.storeDir, "config", "--local", "filter.corrupt.clean", "cat >/dev/null && printf 'BAD\\n'"); cfgRunErr != nil {
		t.Fatalf("git config filter failed: %v %s", cfgRunErr, cfgErr)
	}
	te.setEditorScript(`printf 'val2\n' > "$1"`)
	code, _, stderr = te.run("edit", "sub/$(id)")
	if code == 0 {
		t.Fatalf("expected blob mismatch error; stderr=%q", stderr)
	}
	wantQuotedSecret := "'sub/$(id).age'"
	if !strings.Contains(stderr, wantQuotedSecret) {
		t.Fatalf("expected POSIX single-quoted secret %s in stderr, got: %q", wantQuotedSecret, stderr)
	}
	if strings.Contains(stderr, `"sub/$(id).age"`) {
		t.Fatalf("must not double-quote secret path with shell expansion risk: %q", stderr)
	}
}

func TestAgeSuffixUXAndGuards(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	// 1. Create "foo", then edit via "foo.age": editor must receive existing plaintext,
	// commit must update "foo.age", and no "foo.age.age" may be created.
	te.setEditorScript(`printf 'initial-foo\n' > "$1"`)
	te.mustRun("edit", "foo")

	te.setEditorScript(`
cur=$(cat "$1")
if [ "$cur" != "initial-foo" ]; then
  echo "unexpected initial content: $cur" >&2
  exit 1
fi
printf 'updated-foo\n' > "$1"
`)
	_, stderr := te.mustRun("edit", "foo.age")
	if !strings.Contains(stderr, "saved foo (") {
		t.Fatalf("expected canonical save message for foo, got: %q", stderr)
	}
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "foo.age.age")); !os.IsNotExist(statErr) {
		t.Fatalf("foo.age.age must not be created, statErr=%v", statErr)
	}
	if got, _ := te.mustRun("show", "foo"); got != "updated-foo\n" {
		t.Fatalf("show foo = %q, want updated-foo\\n", got)
	}
	if got, _ := te.mustRun("show", "foo.age"); got != "updated-foo\n" {
		t.Fatalf("show foo.age = %q, want updated-foo\\n", got)
	}
	if got, _ := te.mustRun("ls", "foo.age"); got != "foo\n" {
		t.Fatalf("ls foo.age = %q, want foo\\n", got)
	}

	// 2. "edit new.age" creates "new.age" (not "new.age.age").
	te.setEditorScript(`printf 'brand-new\n' > "$1"`)
	_, stderr = te.mustRun("edit", "new.age")
	if !strings.Contains(stderr, "saved new (") {
		t.Fatalf("expected canonical save message for new, got: %q", stderr)
	}
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "new.age")); statErr != nil {
		t.Fatalf("expected new.age to exist: %v", statErr)
	}
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "new.age.age")); !os.IsNotExist(statErr) {
		t.Fatalf("new.age.age must not exist, statErr=%v", statErr)
	}

	// 3. "edit new.age.age" and "edit new.AGE" are refused BEFORE prepareEditor and passphrase prompt.
	for _, bad := range []string{"fresh.age.age", "fresh.AGE"} {
		var outBuf, errBuf bytes.Buffer
		promptCalled := false
		a := &app{
			stdin:  strings.NewReader(""),
			stdout: &outBuf,
			stderr: &errBuf,
			getenv: mapGetenv(map[string]string{
				"HOME":                te.env["HOME"],
				"BPASS_STORE_DIR":     te.storeDir,
				"BPASS_IDENTITY_FILE": te.idFile,
				"BPASS_TMPDIR":        te.tmpDir,
				"BPASS_EDITOR":        "nonexistent-editor-should-not-be-probed",
			}),
			isTerminal: func() bool { return true },
			prompter: func(string) ([]byte, error) {
				promptCalled = true
				return []byte(te.pass), nil
			},
			scryptWork: 10,
		}
		code := a.run([]string{"edit", bad})
		if code == 0 {
			t.Fatalf("edit %q unexpectedly succeeded", bad)
		}
		if promptCalled {
			t.Fatalf("edit %q prompted for passphrase before refusing .age suffix", bad)
		}
		if !strings.Contains(errBuf.String(), `must not end with ".age"`) {
			t.Fatalf("edit %q stderr = %q, want .age refusal", bad, errBuf.String())
		}
	}

	// 4. mv and rm with .age suffix.
	if code, _, mvErr := te.run("mv", "foo", "foo.age"); code == 0 || !strings.Contains(mvErr, "identical") {
		t.Fatalf("mv foo foo.age = (%d, %q), want identical error", code, mvErr)
	}
	for _, badDest := range []string{"dest.age.age", "dest.AGE"} {
		if code, _, mvErr := te.run("mv", "foo", badDest); code == 0 || !strings.Contains(mvErr, `must not end with ".age"`) {
			t.Fatalf("mv foo %q = (%d, %q), want .age refusal", badDest, code, mvErr)
		}
	}
	te.mustRun("mv", "foo.age", "moved.age")
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "moved.age")); statErr != nil {
		t.Fatalf("expected moved.age to exist: %v", statErr)
	}
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "foo.age")); !os.IsNotExist(statErr) {
		t.Fatalf("expected foo.age to be gone: %v", statErr)
	}
	te.mustRun("rm", "moved.age")
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "moved.age")); !os.IsNotExist(statErr) {
		t.Fatalf("expected moved.age to be removed: %v", statErr)
	}

	// 5. Existing legacy *.age.age and *.AGE.age remain readable, editable, and repairable via mv.
	// Use distinct basenames so case-insensitive filesystems (macOS APFS) do not alias them.
	seedCT, err := os.ReadFile(filepath.Join(te.storeDir, "new.age"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"legacy.age.age", "upper.AGE.age"} {
		if err = os.WriteFile(filepath.Join(te.storeDir, rel), seedCT, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = gitCommitPaths(te.storeDir, "Seed legacy double-age files", []string{"legacy.age.age", "upper.AGE.age"}, []string{"legacy.age.age", "upper.AGE.age"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := te.mustRun("show", "legacy.age"); got != "brand-new\n" {
		t.Fatalf("show legacy.age = %q, want brand-new\\n", got)
	}
	if got, _ := te.mustRun("show", "upper.AGE"); got != "brand-new\n" {
		t.Fatalf("show upper.AGE = %q, want brand-new\\n", got)
	}
	te.setEditorScript(`printf 'edited-upper\n' > "$1"`)
	te.mustRun("edit", "upper.AGE")
	if got, _ := te.mustRun("show", "upper.AGE"); got != "edited-upper\n" {
		t.Fatalf("show upper.AGE after edit = %q, want edited-upper\\n", got)
	}
	te.mustRun("mv", "legacy.age", "legacy")
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "legacy.age")); statErr != nil {
		t.Fatalf("expected repaired legacy.age to exist: %v", statErr)
	}
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "legacy.age.age")); !os.IsNotExist(statErr) {
		t.Fatalf("expected legacy.age.age to be gone after mv: %v", statErr)
	}

	// 6. Ambiguous pair (both dup.age and dup.age.age exist): edit/rm/mv/show on "dup.age"
	// fail closed without modifying disk or git, while "dup" and "dup.age.age" disambiguate.
	te.setEditorScript(`printf 'secret-one\n' > "$1"`)
	te.mustRun("edit", "dup")
	dupOneCT, err := os.ReadFile(filepath.Join(te.storeDir, "dup.age"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(te.storeDir, "dup.age.age"), seedCT, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = gitCommitPaths(te.storeDir, "Seed ambiguous dup.age.age", []string{"dup.age.age"}, []string{"dup.age.age"}); err != nil {
		t.Fatal(err)
	}
	headBefore, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	for _, cmd := range [][]string{
		{"show", "dup.age"},
		{"edit", "dup.age"},
		{"rm", "dup.age"},
		{"mv", "dup.age", "other"},
		{"mv", "new", "dup.age"},
	} {
		code, _, cmdErr := te.run(cmd...)
		if code == 0 || !strings.Contains(cmdErr, `both dup.age and dup.age.age exist; use "dup" or "dup.age.age"`) {
			t.Fatalf("bpass %v = (%d, %q), want ambiguity error with both hints", cmd, code, cmdErr)
		}
	}

	// Verify nothing changed on disk or in git.
	headAfter, _, err := gitRun(te.storeDir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if headBefore != headAfter {
		t.Fatalf("ambiguous commands modified HEAD: %s -> %s", strings.TrimSpace(headBefore), strings.TrimSpace(headAfter))
	}
	if curOne, readErr := os.ReadFile(filepath.Join(te.storeDir, "dup.age")); readErr != nil || !bytes.Equal(curOne, dupOneCT) {
		t.Fatalf("dup.age changed during ambiguous commands: err=%v", readErr)
	}
	if curTwo, readErr := os.ReadFile(filepath.Join(te.storeDir, "dup.age.age")); readErr != nil || !bytes.Equal(curTwo, seedCT) {
		t.Fatalf("dup.age.age changed during ambiguous commands: err=%v", readErr)
	}

	// Disambiguating with "dup" and "dup.age.age" works cleanly.
	if got, _ := te.mustRun("show", "dup"); got != "secret-one\n" {
		t.Fatalf("show dup = %q, want secret-one\\n", got)
	}
	if got, _ := te.mustRun("show", "dup.age.age"); got != "brand-new\n" {
		t.Fatalf("show dup.age.age = %q, want brand-new\\n", got)
	}
	te.mustRun("rm", "dup.age.age")
	if _, statErr := os.Lstat(filepath.Join(te.storeDir, "dup.age.age")); !os.IsNotExist(statErr) {
		t.Fatalf("expected dup.age.age to be removed: %v", statErr)
	}
	if got, _ := te.mustRun("show", "dup.age"); got != "secret-one\n" {
		t.Fatalf("show dup.age after removing duplicate = %q, want secret-one\\n", got)
	}
}

func TestListAlias(t *testing.T) {
	te := newTestEnv(t)
	te.mustRun("init")

	te.setEditorScript(`printf 'val\n' > "$1"`)
	te.mustRun("edit", "alpha")
	te.mustRun("edit", "work/beta")

	lsAll, _ := te.mustRun("ls")
	listAll, _ := te.mustRun("list")
	if listAll != lsAll || listAll != "alpha\nwork/beta\n" {
		t.Fatalf("list = %q, ls = %q, want alpha\\nwork/beta\\n", listAll, lsAll)
	}

	lsSub, _ := te.mustRun("ls", "work")
	listSub, _ := te.mustRun("list", "work")
	if listSub != lsSub || listSub != "work/beta\n" {
		t.Fatalf("list work = %q, ls work = %q, want work/beta\\n", listSub, lsSub)
	}

	lsAge, _ := te.mustRun("ls", "alpha.age")
	listAge, _ := te.mustRun("list", "alpha.age")
	if listAge != lsAge || listAge != "alpha\n" {
		t.Fatalf("list alpha.age = %q, ls alpha.age = %q, want alpha\\n", listAge, lsAge)
	}
}
