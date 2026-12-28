package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
	"golang.org/x/term"
)

var errSilent = errors.New("already reported")

type app struct {
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
	getenv     func(string) string
	isTerminal func() bool
	prompter   func(prompt string) ([]byte, error)
	scryptWork int
	encryptFn  func([]byte, []*age.HybridRecipient) ([]byte, error)
}

func defaultApp() *app {
	a := &app{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		getenv: os.Getenv,
		isTerminal: func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
		},
		scryptWork: scryptWorkFactor,
	}
	a.prompter = func(prompt string) ([]byte, error) {
		return readPassphraseTTY(prompt, a.stderr)
	}
	return a
}

func main() {
	hardenProcess()
	os.Exit(defaultApp().run(os.Args[1:]))
}

func (a *app) run(args []string) int {
	if len(args) == 0 {
		a.printUsage(a.stderr)
		return 1
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		a.printUsage(a.stdout)
		return 0
	}
	if args[0] == "completion" {
		if err := a.cmdCompletion(args[1:]); err != nil {
			_, _ = fmt.Fprintf(a.stderr, "bpass: %v\n", err)
			return 1
		}
		return 0
	}

	scanLeftoverTempDirs(a.getenv, a.stderr)

	var err error
	switch args[0] {
	case "init":
		err = a.cmdInit(args[1:])
	case "ls", "list":
		err = a.cmdLs(args[1:])
	case "show":
		err = a.cmdShow(args[1:])
	case "edit":
		err = a.cmdEdit(args[1:])
	case "rm":
		err = a.cmdRm(args[1:])
	case "mv":
		err = a.cmdMv(args[1:])
	case "git":
		return a.cmdGit(args[1:])
	case "touchid":
		err = a.cmdTouchID(args[1:])
	default:
		_, _ = fmt.Fprintf(a.stderr, "bpass: unknown command %q\n", args[0])
		a.printUsage(a.stderr)
		return 1
	}

	if err != nil {
		if !errors.Is(err, errSilent) {
			_, _ = fmt.Fprintf(a.stderr, "bpass: %v\n", err)
		}
		return 1
	}
	return 0
}

func (a *app) printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage: bpass <command> [args]

commands:
  init              initialize a new secret store
  ls [prefix]       list secrets sorted lexicographically (alias: list)
  show <name>       decrypt and print a secret verbatim to stdout
  edit <name>       create or edit a secret in $BPASS_EDITOR / $VISUAL / $EDITOR
  rm <name>         remove a committed secret and commit the deletion
  mv <old> <new>    move/rename a secret and commit the change
  git <args...>     run git in the secret store directory
  touchid <action>  enable or disable macOS Touch ID unlock (enable|disable)
  completion bash   print bash completion script to stdout
`)
}
