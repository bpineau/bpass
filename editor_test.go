package main

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runEditorForTest(a *app, tmpPath string) (os.Signal, error) {
	if !a.isTerminal() {
		return nil, errors.New("edit requires a terminal")
	}
	ed, err := prepareEditor(a)
	if err != nil {
		return nil, err
	}
	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigCh)
	return ed.run(a, tmpPath, sigCh)
}

func TestResolveEditorString(t *testing.T) {
	t.Parallel()
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"BPASS_EDITOR": "nvim --clean", "VISUAL": "vim", "EDITOR": "nano"}, "nvim --clean"},
		{map[string]string{"VISUAL": "vim -u NONE", "EDITOR": "nano"}, "vim -u NONE"},
		{map[string]string{"EDITOR": "nano"}, "nano"},
		{map[string]string{}, "vi"},
	}
	for _, tc := range cases {
		if got := resolveEditorString(mapGetenv(tc.env)); got != tc.want {
			t.Errorf("resolveEditorString(%v) = %q, want %q", tc.env, got, tc.want)
		}
	}
}

func TestSplitShellWords(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want []string
	}{
		{"vim", []string{"vim"}},
		{"nvim --clean", []string{"nvim", "--clean"}},
		{`nvim -u "/path/with spaces/init.lua"`, []string{"nvim", "-u", "/path/with spaces/init.lua"}},
		{`nvim -c 'set tw=0' -u ''`, []string{"nvim", "-c", "set tw=0", "-u", ""}},
		{`my\ editor -f \"quoted\"`, []string{"my editor", "-f", `"quoted"`}},
		{`"a\nb" "c\"d\\e"`, []string{`a\nb`, `c"d\e`}},
	}
	for _, tc := range cases {
		got, err := splitShellWords(tc.in)
		if err != nil {
			t.Errorf("splitShellWords(%q) error: %v", tc.in, err)
			continue
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("splitShellWords(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"", "   ", "nvim 'unclosed", `nvim "unclosed`, `nvim trailing\`} {
		if _, err := splitShellWords(bad); err == nil {
			t.Errorf("splitShellWords(%q) expected error", bad)
		}
	}
}

func writeFakeBin(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectEditorKindAndHardeningFlags(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()

	nvimBin := writeFakeBin(t, binDir, "nvim", `echo "NVIM v0.13.0"`)
	nvimAppImg := writeFakeBin(t, binDir, "nvim.appimage", `echo "NVIM v0.13.0"`)
	vimBasic := writeFakeBin(t, binDir, "vim.basic", `echo "VIM - Vi IMproved 9.2"`)
	viLink := filepath.Join(binDir, "vi")
	if err := os.Symlink(vimBasic, viLink); err != nil {
		t.Fatal(err)
	}
	vimGtk3 := writeFakeBin(t, binDir, "vim.gtk3", `echo "VIM - Vi IMproved 9.2"`)
	gvimLink := filepath.Join(binDir, "gvim")
	if err := os.Symlink(vimGtk3, gvimLink); err != nil {
		t.Fatal(err)
	}
	vimxBin := writeFakeBin(t, binDir, "vimx", `echo "VIM - Vi IMproved 9.2"`)
	gvimXLink := filepath.Join(t.TempDir(), "gvim")
	if err := os.Symlink(vimxBin, gvimXLink); err != nil {
		t.Fatal(err)
	}
	mvimBin := writeFakeBin(t, binDir, "mvim", `echo "VIM - Vi IMproved 9.2"`)
	nviBin := writeFakeBin(t, binDir, "vi-nvi", `echo "Version 1.81"`)
	nviLink := filepath.Join(t.TempDir(), "vi")
	if err := os.Symlink(nviBin, nviLink); err != nil {
		t.Fatal(err)
	}
	nanoBin := writeFakeBin(t, binDir, "nano", `echo "GNU nano"`)

	for _, nv := range []string{nvimBin, nvimAppImg} {
		kind := detectEditorKind(nv)
		if kind != editorNeovim {
			t.Fatalf("%s: got %v, want editorNeovim", nv, kind)
		}
		flags := vimHardeningArgs(kind)
		if slices.Contains(flags, "-f") || !strings.Contains(strings.Join(flags, " "), "shada=") {
			t.Fatalf("unexpected nvim flags for %s: %#v", nv, flags)
		}
	}

	// All Vim variants (including symlinks like vi -> vim.basic, gvim -> vim.gtk3, gvim -> vimx)
	// receive -f and viminfo=.
	for _, vimEd := range []string{viLink, gvimLink, gvimXLink, mvimBin} {
		kind := detectEditorKind(vimEd)
		if kind != editorVim {
			t.Fatalf("%s: got %v, want editorVim", vimEd, kind)
		}
		flags := vimHardeningArgs(kind)
		if len(flags) == 0 || flags[0] != "-f" || !strings.Contains(strings.Join(flags, " "), "viminfo=") {
			t.Fatalf("unexpected vim flags for %s: %#v", vimEd, flags)
		}
	}

	if kind := detectEditorKind(nviLink); kind != editorUnknown {
		t.Fatalf("non-vim vi clone should be unknown, got %v", kind)
	}
	if kind := detectEditorKind(nanoBin); kind != editorUnknown {
		t.Fatalf("nano should be unknown, got %v", kind)
	}
}

func TestRunEditorWrapperNoDoubleDashAndStripAGEDEBUG(t *testing.T) {
	t.Setenv("AGEDEBUG", "plugin")
	binDir := t.TempDir()
	outLog := filepath.Join(t.TempDir(), "log.txt")
	wrapper := writeFakeBin(t, binDir, "my-wrapper", `
printf 'arg1=%s\nagedebug=%s\n' "$1" "$AGEDEBUG" > `+outLog+`
printf 'edited-value\n' > "$1"
`)

	tmpFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(tmpFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	a := &app{
		stdin:      strings.NewReader(""),
		stdout:     &bytes.Buffer{},
		stderr:     &stderr,
		getenv:     mapGetenv(map[string]string{"BPASS_EDITOR": wrapper}),
		isTerminal: func() bool { return true },
	}

	sig, err := runEditorForTest(a, tmpFile)
	if err != nil || sig != nil {
		t.Fatalf("runEditor failed: sig=%v err=%v", sig, err)
	}
	if !strings.Contains(stderr.String(), "not recognized as vim/nvim") || !strings.Contains(stderr.String(), "block until closed") {
		t.Fatalf("expected unrecognized editor notice on stderr, got %q", stderr.String())
	}
	logBytes, err := os.ReadFile(outLog)
	if err != nil {
		t.Fatal(err)
	}
	wantLog := "arg1=" + tmpFile + "\nagedebug=\n"
	if string(logBytes) != wantLog {
		t.Fatalf("wrapper log = %q, want %q", string(logBytes), wantLog)
	}
}

func TestRunEditorSignals(t *testing.T) {
	origGrace := editorSignalGrace
	editorSignalGrace = 50 * time.Millisecond
	t.Cleanup(func() { editorSignalGrace = origGrace })

	binDir := t.TempDir()

	// 1. SIGINT during edit: editor ignores SIGINT, writes file, exits 0 -> saved cleanly.
	sigintEd := writeFakeBin(t, binDir, "ed-sigint", `
trap '' INT
kill -INT "$PPID"
sleep 0.05
printf 'after-sigint\n' > "$1"
`)
	tmp1 := filepath.Join(t.TempDir(), "secret")
	a := &app{
		stdin:      strings.NewReader(""),
		stdout:     &bytes.Buffer{},
		stderr:     &bytes.Buffer{},
		getenv:     mapGetenv(map[string]string{"BPASS_EDITOR": sigintEd}),
		isTerminal: func() bool { return true },
	}
	sig, err := runEditorForTest(a, tmp1)
	if err != nil || sig != nil {
		t.Fatalf("SIGINT edit should complete normally: sig=%v err=%v", sig, err)
	}
	if b, _ := os.ReadFile(tmp1); string(b) != "after-sigint\n" {
		t.Fatalf("unexpected content after SIGINT: %q", string(b))
	}

	// 2. SIGHUP during edit: editor writes file (:w), signals parent with SIGHUP, exits.
	sighupEd := writeFakeBin(t, binDir, "ed-sighup", `
printf 'saved-before-hup\n' > "$1"
kill -HUP "$PPID"
exit 1
`)
	tmp2 := filepath.Join(t.TempDir(), "secret")
	a.getenv = mapGetenv(map[string]string{"BPASS_EDITOR": sighupEd})
	sig, _ = runEditorForTest(a, tmp2)
	if sig != syscall.SIGHUP {
		t.Fatalf("expected SIGHUP, got %v", sig)
	}
	if b, _ := os.ReadFile(tmp2); string(b) != "saved-before-hup\n" {
		t.Fatalf("unexpected content after SIGHUP: %q", string(b))
	}

	// 3. Direct SIGTERM to bpass: child traps TERM and exits only when bpass forwards SIGTERM after grace.
	sigtermEd := writeFakeBin(t, binDir, "ed-sigterm", `
sleep 5 >/dev/null 2>&1 &
spid=$!
trap 'kill "$spid" 2>/dev/null; printf "saved-on-forwarded-term\n" > "$1"; exit 0' TERM
kill -TERM "$PPID"
wait "$spid"
`)
	tmp3 := filepath.Join(t.TempDir(), "secret")
	a.getenv = mapGetenv(map[string]string{"BPASS_EDITOR": sigtermEd})
	sig, _ = runEditorForTest(a, tmp3)
	if sig != syscall.SIGTERM {
		t.Fatalf("expected SIGTERM, got %v", sig)
	}
	if b, _ := os.ReadFile(tmp3); string(b) != "saved-on-forwarded-term\n" {
		t.Fatalf("unexpected content after forwarded SIGTERM: %q", string(b))
	}
}
