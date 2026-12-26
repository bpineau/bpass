package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	cmd.Env = gitEnv()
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

func gitInMerge(storeDir string) bool {
	for _, ref := range []string{"MERGE_HEAD", "CHERRY_PICK_HEAD"} {
		if _, _, err := gitRun(storeDir, "rev-parse", "-q", "--verify", ref); err == nil {
			return true
		}
	}
	return false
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
	if err := cmd.Run(); err != nil {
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
