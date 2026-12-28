package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCompletionCommandCLI(t *testing.T) {
	te := newTestEnv(t)

	// Create a dead-PID leftover temp dir to prove `bpass completion bash` skips
	// leftover temp scanning and emits nothing on stderr.
	deadCmd := exec.Command("true")
	if err := deadCmd.Run(); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(te.tmpDir, fmt.Sprintf("bpass-%d-deadbeef", deadCmd.Process.Pid))
	if err := os.Mkdir(leftover, 0o700); err != nil {
		t.Fatal(err)
	}

	out, errOut := te.mustRun("completion", "bash")
	if errOut != "" {
		t.Fatalf("completion bash emitted unexpected stderr: %q", errOut)
	}
	if out != bashCompletionScript {
		t.Fatalf("completion bash stdout did not match bashCompletionScript")
	}

	for _, bad := range [][]string{
		{"completion"},
		{"completion", "zsh"},
		{"completion", "fish"},
		{"completion", "bash", "extra"},
	} {
		code, stdout, stderr := te.run(bad...)
		if code == 0 {
			t.Fatalf("bpass %v unexpectedly succeeded; stdout=%q", bad, stdout)
		}
		if stdout != "" {
			t.Fatalf("bpass %v wrote to stdout on error: %q", bad, stdout)
		}
		if !strings.Contains(stderr, "usage: bpass completion bash") {
			t.Fatalf("bpass %v stderr = %q, want usage", bad, stderr)
		}
	}
}

func bashBinariesToTest(t *testing.T) []string {
	t.Helper()
	var bins []string
	add := func(p string) {
		if p == "" {
			return
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		if !slices.Contains(bins, p) {
			bins = append(bins, p)
		}
	}
	if _, err := os.Stat("/bin/bash"); err == nil {
		add("/bin/bash")
	}
	if p, err := exec.LookPath("bash"); err == nil {
		add(p)
	}
	if len(bins) == 0 {
		t.Skip("bash not found in PATH or /bin/bash")
	}
	return bins
}

func TestBashCompletionScript(t *testing.T) {
	t.Parallel()

	bashBins := bashBinariesToTest(t)

	// Build a real bpass binary so completion invokes the real `bpass ls`.
	binDir := t.TempDir()
	bpassBin := filepath.Join(binDir, "bpass")
	buildCmd := exec.Command("go", "build", "-o", bpassBin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	scriptFile := filepath.Join(binDir, "bpass.bash")
	if err := os.WriteFile(scriptFile, []byte(bashCompletionScript), 0o600); err != nil {
		t.Fatal(err)
	}

	storeDir := filepath.Join(t.TempDir(), "store")
	secrets := []string{
		"mon compte",
		"mon copain",
		"bob@ex.com",
		"app:prod",
		"key=val",
		"evil$(touch PWN)",
		"bq`touch PWN`",
		"work/email",
		"docs",
		"glob[1]",
	}
	for _, s := range secrets {
		p := filepath.Join(storeDir, filepath.FromSlash(s)+".age")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Default Bash COMP_WORDBREAKS: space, tab, newline, ", ', @, >, <, =, ;, |, &, (, :
	const defaultWordBreaks = " \t\n\"'@><=;|&(:"

	cases := []struct {
		name  string
		line  string
		want  []string
		store string // empty means storeDir
	}{
		{name: "subcommand edit", line: "bpass ed", want: []string{"edit"}},
		{name: "subcommand l unambiguous ls", line: "bpass l", want: []string{"ls"}},
		{name: "subcommand touchid", line: "bpass tou", want: []string{"touchid"}},
		{name: "touchid enable", line: "bpass touchid e", want: []string{"enable"}},
		{name: "touchid disable", line: "bpass touchid d", want: []string{"disable"}},
		{name: "completion shell", line: "bpass completion b", want: []string{"bash"}},
		{name: "init has no completions", line: "bpass init ", want: nil},
		{name: "help has no completions", line: "bpass help ", want: nil},
		{name: "git has no completions", line: "bpass git st", want: nil},
		{name: "show plain subdir", line: "bpass show work/e", want: []string{"work/email"}},
		{name: "show docs no trailing slash", line: "bpass show docs", want: []string{"docs"}},
		{name: "show escaped space partial", line: `bpass show mon\ c`, want: []string{`mon\ compte`, `mon\ copain`}},
		{name: "show escaped space unique", line: `bpass show mon\ com`, want: []string{`mon\ compte`}},
		{name: "show double-quoted space", line: `bpass show "mon com`, want: []string{"mon compte"}},
		{name: "show single-quoted space", line: `bpass show 'mon com`, want: []string{"mon compte"}},
		{name: "show closed double quote", line: `bpass show "mon compte"`, want: []string{`mon\ compte`}},
		{name: "show closed single quote prefix", line: `bpass show 'mon 'com`, want: []string{`mon\ compte`}},
		{name: "show at-sign unquoted", line: "bpass show bob@e", want: []string{"@ex.com"}},
		{name: "show at-sign double-quoted", line: `bpass show "bob@e`, want: []string{"bob@ex.com"}},
		{name: "show colon unquoted", line: "bpass show app:p", want: []string{"prod"}},
		{name: "show equals unquoted", line: "bpass show key=v", want: []string{"val"}},
		{name: "show glob char literal", line: `bpass show glob\[`, want: []string{`glob\[1\]`}},
		{name: "show cmd-sub escaped", line: "bpass show evi", want: []string{`evil\$\(touch\ PWN\)`}},
		{name: "show backtick escaped", line: "bpass show bq", want: []string{"bq\\`touch\\ PWN\\`"}},
		{name: "show cmd-sub skipped in open double quote", line: `bpass show "evi`, want: nil},
		{name: "show backtick skipped in open single quote", line: `bpass show 'bq`, want: nil},
		{name: "edit arg 1", line: "bpass edit work/e", want: []string{"work/email"}},
		{name: "rm arg 1", line: "bpass rm work/e", want: []string{"work/email"}},
		{name: "ls arg 1", line: "bpass ls work/e", want: []string{"work/email"}},
		{name: "list arg 1", line: "bpass list work/e", want: []string{"work/email"}},
		{name: "mv arg 1", line: "bpass mv work/e", want: []string{"work/email"}},
		{name: "mv arg 2", line: "bpass mv work/email bob@e", want: []string{"@ex.com"}},
		{name: "show arg 2 empty", line: "bpass show work/email ", want: nil},
		{name: "leading env assignment", line: "BPASS_TMPDIR=/tmp bpass show work/e", want: []string{"work/email"}},
		{name: "missing store silent", line: "bpass show ", want: nil, store: filepath.Join(binDir, "does-not-exist")},
	}

	for _, bash := range bashBins {
		t.Run(filepath.Base(bash)+"_"+bash, func(t *testing.T) {
			// 1. Syntax check with bash -n.
			syntaxCmd := exec.Command(bash, "-n", scriptFile)
			if out, err := syntaxCmd.CombinedOutput(); err != nil {
				t.Fatalf("%s -n failed: %v\n%s", bash, err, out)
			}

			// 2. Run each completion case with COMP_LINE, COMP_POINT, COMP_WORDBREAKS.
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					targetStore := tc.store
					if targetStore == "" {
						targetStore = storeDir
					}
					harness := `
source "$1"
COMP_LINE=$2
COMP_POINT=${#COMP_LINE}
COMP_WORDBREAKS=$3
_bpass_completions
for item in "${COMPREPLY[@]}"; do
  printf '%s\n' "$item"
done
`
					cmd := exec.Command(bash, "--norc", "--noprofile", "-c", harness, "bash", scriptFile, tc.line, defaultWordBreaks)
					cmd.Env = []string{
						"PATH=" + binDir + ":/usr/bin:/bin",
						"BPASS_STORE_DIR=" + targetStore,
						"HOME=" + binDir,
					}
					var stdout, stderr bytes.Buffer
					cmd.Stdout = &stdout
					cmd.Stderr = &stderr
					if err := cmd.Run(); err != nil {
						t.Fatalf("%s failed: %v\nstderr=%q", bash, err, stderr.String())
					}
					if stderr.Len() != 0 {
						t.Fatalf("expected empty stderr, got %q", stderr.String())
					}
					var got []string
					if out := strings.TrimSuffix(stdout.String(), "\n"); out != "" {
						got = strings.Split(out, "\n")
					}
					if !slices.Equal(got, tc.want) {
						t.Fatalf("COMPREPLY for %q = %q, want %q", tc.line, got, tc.want)
					}
				})
			}
		})
	}
}
