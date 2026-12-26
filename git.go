package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

var strippedGitEnvVars = []string{
	"AGEDEBUG",
	"GIT_DIR",
	"GIT_WORK_TREE",
	"GIT_INDEX_FILE",
	"GIT_COMMON_DIR",
	"GIT_OBJECT_DIRECTORY",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES",
	"GIT_NAMESPACE",
	"GIT_PREFIX",
	"GIT_SUPER_PREFIX",
	"GIT_QUARANTINE_PATH",
	"GIT_ICASE_PATHSPECS",
	"GIT_GLOB_PATHSPECS",
	"GIT_NOGLOB_PATHSPECS",
	"GIT_LITERAL_PATHSPECS",
}

func stripEnv(env []string, names ...string) []string {
	drop := make(map[string]struct{}, len(names))
	for _, n := range names {
		drop[n] = struct{}{}
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, skip := drop[k]; skip {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

func gitEnv() []string {
	return stripEnv(os.Environ(), strippedGitEnvVars...)
}

func gitRun(storeDir string, args ...string) (string, string, error) {
	fullArgs := append([]string{"-C", storeDir}, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = append(stripEnv(gitEnv(), "LC_ALL", "LANG", "LANGUAGE"), "LC_ALL=C", "LANGUAGE=C")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func gitInit(storeDir string) error {
	_, stderr, err := gitRun(storeDir, "init")
	if err != nil {
		return fmt.Errorf("git init failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}
	return nil
}

func checkStoreGitRoot(root string) error {
	out, stderr, err := gitRun(root, "rev-parse", "--is-inside-work-tree", "--show-prefix")
	if err != nil {
		detail := firstNonEmpty(strings.TrimSpace(stderr), err.Error())
		if strings.Contains(strings.ToLower(detail), "not a git repository") {
			return fmt.Errorf("store at %s is not a git repository (%s); initialize git with 'git -C %q init'", root, detail, root)
		}
		return fmt.Errorf("failed to inspect git repository at %s: %s", root, detail)
	}
	inWorkTree, prefix, _ := strings.Cut(strings.TrimRight(out, "\r\n"), "\n")
	if inWorkTree != "true" {
		return fmt.Errorf("store at %s is not a git work tree; initialize git with 'git -C %q init'", root, root)
	}
	if strings.TrimSpace(prefix) != "" {
		top, _, _ := gitRun(root, "rev-parse", "--show-toplevel")
		if top = strings.TrimSpace(top); top != "" {
			return fmt.Errorf("store at %s is not a git repository root (found parent repo at %s); initialize git with 'git -C %q init'", root, top, root)
		}
		return fmt.Errorf("store at %s is not a git repository root; initialize git with 'git -C %q init'", root, root)
	}
	return nil
}

func gitInProgressOp(storeDir string) string {
	for _, item := range []struct{ ref, label string }{
		{"MERGE_HEAD", "merge"},
		{"CHERRY_PICK_HEAD", "cherry-pick"},
		{"REVERT_HEAD", "revert"},
	} {
		if _, _, err := gitRun(storeDir, "rev-parse", "-q", "--verify", item.ref); err == nil {
			return item.label
		}
	}
	for _, dir := range []string{"rebase-merge", "rebase-apply"} {
		out, _, err := gitRun(storeDir, "rev-parse", "--git-path", dir)
		if err == nil {
			p := strings.TrimSpace(out)
			if !filepath.IsAbs(p) {
				p = filepath.Join(storeDir, p)
			}
			if _, err := os.Stat(p); err == nil {
				return "rebase"
			}
		}
	}
	if out, _, err := gitRun(storeDir, "ls-files", "--unmerged"); err == nil && strings.TrimSpace(out) != "" {
		return "unmerged conflict"
	}
	return ""
}

func gitAttrText(storeDir, relPath string) (string, error) {
	out, stderr, err := gitRun(
		storeDir,
		"-c", "core.attributesFile=/dev/null",
		"--literal-pathspecs", "check-attr", "-z", "text", "--", relPath,
	)
	if err != nil {
		return "", fmt.Errorf("git check-attr failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}
	parts := strings.Split(out, "\x00")
	if len(parts) < 3 || parts[1] != "text" {
		return "", fmt.Errorf("unexpected git check-attr output for %q", relPath)
	}
	return parts[2], nil
}

func checkAgeBinaryAttr(root, relPath string) error {
	val, err := gitAttrText(root, relPath)
	if err != nil {
		return err
	}
	if val != "unset" {
		attrFile := filepath.Join(root, ".gitattributes")
		return fmt.Errorf(
			"git text conversion is not disabled for .age files (attribute text=%s); this can silently corrupt encrypted secrets under core.autocrlf or text=auto\nFix: printf '\\n*.age binary\\n' >> %q && bpass git add -- .gitattributes && bpass git commit -m \"Mark .age files as binary\"\nIf core.autocrlf or text=auto was previously enabled, see README section \"Repairing converted .age files\"",
			val, attrFile,
		)
	}
	return nil
}

func gitBlobMatchesHEAD(storeDir, relPath string) (bool, error) {
	diskHash, stderr, err := gitRun(storeDir, "hash-object", "--no-filters", "--", relPath)
	if err != nil {
		return false, fmt.Errorf("git hash-object failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}
	headHash, _, err := gitRun(storeDir, "rev-parse", "--verify", "-q", "HEAD:./"+relPath)
	if err != nil {
		return false, nil
	}
	disk := strings.TrimSpace(diskHash)
	return disk != "" && disk == strings.TrimSpace(headHash), nil
}

func hasPortableAgeAttrRule(data []byte) bool {
	for line := range strings.SplitSeq(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "*.age binary" || trimmed == "*.age -text" {
			return true
		}
	}
	return false
}

func ensureAgeBinaryGitAttributes(storeDir string) error {
	attrPath := filepath.Join(storeDir, ".gitattributes")
	existing, err := readRegularNoFollow(attrPath, maxCiphertextSize, false)
	if err == nil {
		if hasPortableAgeAttrRule(existing) {
			rootVal, err1 := gitAttrText(storeDir, "secret.age")
			subVal, err2 := gitAttrText(storeDir, "sub/secret.age")
			if err1 == nil && err2 == nil && rootVal == "unset" && subVal == "unset" {
				return nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to read existing .gitattributes: %w", err)
	}
	var out bytes.Buffer
	out.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString("*.age binary\n")
	if err := writeFileAtomic(attrPath, out.Bytes(), 0o600); err != nil {
		return fmt.Errorf("failed to write .gitattributes: %w", err)
	}
	return nil
}

func gitStatusPorcelain(storeDir string, paths ...string) (string, error) {
	args := []string{"--literal-pathspecs", "status", "--porcelain=v1", "--untracked-files=all"}
	if len(paths) > 0 {
		args = append(args, "--")
		args = append(args, paths...)
	}
	stdout, stderr, err := gitRun(storeDir, args...)
	if err != nil {
		return "", fmt.Errorf("git status failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}
	return stdout, nil
}

func gitInIndex(storeDir, relPath string) bool {
	_, _, err := gitRun(storeDir, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", relPath)
	return err == nil
}

func gitInHEAD(storeDir, relPath string) bool {
	out, _, err := gitRun(storeDir, "--literal-pathspecs", "ls-tree", "--name-only", "HEAD", "--", relPath)
	return err == nil && strings.TrimSpace(out) != ""
}

func gitCommitPaths(storeDir, msg string, addPaths, commitPaths []string) (string, error) {
	addArgs := make([]string, 0, 5+len(addPaths))
	addArgs = append(addArgs, "--literal-pathspecs", "add", "--all", "--force", "--")
	addArgs = append(addArgs, addPaths...)
	if _, stderr, err := gitRun(storeDir, addArgs...); err != nil {
		return "", fmt.Errorf("git add failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}

	commitArgs := make([]string, 0, 6+len(commitPaths))
	commitArgs = append(commitArgs, "--literal-pathspecs", "commit", "--only", "-m", msg, "--")
	commitArgs = append(commitArgs, commitPaths...)
	if _, stderr, err := gitRun(storeDir, commitArgs...); err != nil {
		return "", fmt.Errorf("git commit failed: %s", firstNonEmpty(strings.TrimSpace(stderr), err.Error()))
	}

	sha, _, err := gitRun(storeDir, "rev-parse", "--short", "HEAD")
	if err != nil {
		return "", nil
	}
	return strings.TrimSpace(sha), nil
}

func gitPassthrough(a *app, storeDir string, args []string) int {
	fullArgs := append([]string{"-C", storeDir}, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Stdin = a.stdin
	cmd.Stdout = a.stdout
	cmd.Stderr = a.stderr
	cmd.Env = gitEnv()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	if err := cmd.Run(); err != nil {
		if sig := exitSignal(err); sig != nil {
			if s, ok := sig.(syscall.Signal); ok {
				return 128 + int(s)
			}
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		_, _ = fmt.Fprintf(a.stderr, "bpass: git failed: %v\n", err)
		return 1
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
