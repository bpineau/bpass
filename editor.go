package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type editorKind int

const (
	editorUnknown editorKind = iota
	editorVim
	editorNeovim
)

var (
	vimProbeTimeout       = 5 * time.Second
	editorSignalGrace     = 2 * time.Second
	editorExitSignalGrace = 250 * time.Millisecond
)

func resolveEditorString(getenv func(string) string) string {
	for _, key := range []string{"BPASS_EDITOR", "VISUAL", "EDITOR"} {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
	}
	return "vi"
}

// splitShellWords splits a command string using POSIX shell quoting rules
// (single quotes, double quotes, and backslash escapes) without invoking a shell.
func splitShellWords(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' {
				if i+1 >= len(s) {
					return nil, errors.New("unterminated escape in double-quoted editor command")
				}
				next := s[i+1]
				switch next {
				case '"', '\\', '$', '`':
					cur.WriteByte(next)
					i++
				case '\n':
					i++
				default:
					cur.WriteByte('\\')
				}
				continue
			}
			cur.WriteByte(c)
			continue
		}

		switch c {
		case ' ', '\t', '\n', '\r':
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			if i+1 >= len(s) {
				return nil, errors.New("trailing backslash in editor command")
			}
			i++
			if s[i] != '\n' {
				cur.WriteByte(s[i])
				inToken = true
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}

	if inSingle {
		return nil, errors.New("unterminated single quote in editor command")
	}
	if inDouble {
		return nil, errors.New("unterminated double quote in editor command")
	}
	if inToken {
		words = append(words, cur.String())
	}
	if len(words) == 0 {
		return nil, errors.New("empty editor command")
	}
	return words, nil
}

func resolveEditorPath(bin string) string {
	path, err := exec.LookPath(bin)
	if err != nil {
		return bin
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}
	return resolved
}

func isVimLikeName(base string) bool {
	switch base {
	case "nvim", "neovim", "vi", "vim", "vimx", "gvim", "mvim":
		return true
	default:
		return strings.HasPrefix(base, "vim.") || strings.HasPrefix(base, "nvim.")
	}
}

func detectEditorKind(bin string) editorKind {
	resolved := resolveEditorPath(bin)
	base := strings.ToLower(filepath.Base(resolved))
	if !isVimLikeName(base) {
		return editorUnknown
	}

	ctx, cancel := context.WithTimeout(context.Background(), vimProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, resolved, "--version")
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = stripEnv(os.Environ(), "AGEDEBUG")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return editorUnknown
	}
	version := string(out)
	if strings.Contains(version, "NVIM ") {
		return editorNeovim
	}
	if strings.Contains(version, "VIM - Vi IMproved") {
		return editorVim
	}
	return editorUnknown
}

func vimHardeningArgs(kind editorKind) []string {
	if kind == editorUnknown {
		return nil
	}
	stateOpt := "viminfo="
	if kind == editorNeovim {
		stateOpt = "shada="
	}
	setCmd := fmt.Sprintf(
		"silent! set noswapfile nobackup nowritebackup nomodeline | silent! set nomodelineexpr | silent! set noundofile | silent! set %s",
		stateOpt,
	)
	var args []string
	if kind == editorVim {
		args = append(args, "-f")
	}
	return append(args, "-n", "-i", "NONE", "--cmd", setCmd, "-c", setCmd)
}

type preparedEditor struct {
	bin       string
	args      []string
	hardening []string
	kind      editorKind
}

func prepareEditor(a *app) (*preparedEditor, error) {
	words, err := splitShellWords(resolveEditorString(a.getenv))
	if err != nil {
		return nil, err
	}
	edBin, edArgs := words[0], words[1:]
	if _, err = exec.LookPath(edBin); err != nil {
		return nil, fmt.Errorf("editor %q not found in PATH: %w", edBin, err)
	}
	kind := detectEditorKind(edBin)
	return &preparedEditor{
		bin:       edBin,
		args:      edArgs,
		hardening: vimHardeningArgs(kind),
		kind:      kind,
	}, nil
}

func exitSignal(err error) os.Signal {
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		if ws, isWS := ee.Sys().(syscall.WaitStatus); isWS && ws.Signaled() {
			return ws.Signal()
		}
	}
	return nil
}

func (ed *preparedEditor) run(a *app, tmpPath string, sigCh <-chan os.Signal) (os.Signal, error) {
	if ed.kind == editorUnknown {
		_, _ = fmt.Fprintf(a.stderr, "bpass: note: editor %s not recognized as vim/nvim; no hardening flags added (editor must block until closed, e.g. \"code --wait\")\n", ed.bin)
	}

	args := make([]string, 0, len(ed.hardening)+len(ed.args)+1)
	args = append(args, ed.hardening...)
	args = append(args, ed.args...)
	args = append(args, tmpPath)

	cmd := exec.Command(ed.bin, args...)
	cmd.Stdin = a.stdin
	cmd.Stdout = a.stdout
	cmd.Stderr = a.stderr
	cmd.Env = stripEnv(os.Environ(), "AGEDEBUG")

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start editor %q: %w", ed.bin, err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var termSig os.Signal
	var forwardTimer *time.Timer
	var forwardCh <-chan time.Time
	defer func() {
		if forwardTimer != nil {
			forwardTimer.Stop()
		}
	}()

	for {
		select {
		case err := <-waitCh:
			for {
				select {
				case sig := <-sigCh:
					if sig != os.Interrupt && termSig == nil {
						termSig = sig
					}
				default:
					if termSig == nil {
						if sig := exitSignal(err); sig == syscall.SIGHUP || sig == syscall.SIGTERM || sig == syscall.SIGQUIT {
							termSig = sig
						}
					}
					// If the editor exited non-zero without a signal (e.g. trapped SIGHUP
					// and exited 1), wait briefly for an in-flight signal to arrive on sigCh
					// so single-CPU scheduling cannot misclassify a hangup as :cq.
					if termSig == nil && err != nil && exitSignal(err) == nil && editorExitSignalGrace > 0 {
						timer := time.NewTimer(editorExitSignalGrace)
					waitSig:
						for {
							select {
							case sig := <-sigCh:
								if sig != os.Interrupt {
									termSig = sig
									break waitSig
								}
							case <-timer.C:
								break waitSig
							}
						}
						timer.Stop()
					}
					return termSig, err
				}
			}
		case sig := <-sigCh:
			if sig == os.Interrupt {
				continue
			}
			if termSig == nil {
				termSig = sig
				forwardTimer = time.NewTimer(editorSignalGrace)
				forwardCh = forwardTimer.C
			}
		case <-forwardCh:
			forwardCh = nil
			if cmd.Process != nil && termSig != nil {
				_ = cmd.Process.Signal(termSig)
			}
		}
	}
}
