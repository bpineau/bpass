package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"

	"filippo.io/age"
	"golang.org/x/term"
)

const maxPassphraseAttempts = 3

func readPassphraseTTY(prompt string, stderr io.Writer) ([]byte, error) {
	var tty *os.File
	var fd int
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fd = int(os.Stdin.Fd())
	} else {
		f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil || !term.IsTerminal(int(f.Fd())) {
			if f != nil {
				_ = f.Close()
			}
			return nil, errors.New("passphrase prompt requires a terminal")
		}
		tty = f
		fd = int(f.Fd())
		defer func() { _ = tty.Close() }()
	}

	oldState, err := term.GetState(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to read terminal state: %w", err)
	}

	var mu sync.Mutex
	finished := false
	restore := func() {
		_ = term.Restore(fd, oldState)
	}

	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		select {
		case sig := <-sigCh:
			mu.Lock()
			if finished {
				mu.Unlock()
				return
			}
			restore()
			_, _ = fmt.Fprintln(stderr)
			mu.Unlock()
			if s, ok := sig.(syscall.Signal); ok {
				os.Exit(128 + int(s))
			}
			os.Exit(1)
		case <-done:
		}
	}()
	defer func() {
		mu.Lock()
		finished = true
		signal.Stop(sigCh)
		restore()
		mu.Unlock()
		close(done)
	}()

	_, _ = fmt.Fprint(stderr, prompt)
	pw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(stderr)
	if err != nil {
		clear(pw)
		return nil, fmt.Errorf("failed to read passphrase: %w", err)
	}
	return pw, nil
}

func (a *app) promptNewPassphrase() ([]byte, error) {
	pw1, err := a.prompter("Enter passphrase for new identity: ")
	if err != nil {
		return nil, err
	}
	if len(pw1) == 0 {
		return nil, errors.New("passphrase cannot be empty")
	}
	pw2, err := a.prompter("Confirm passphrase: ")
	if err != nil {
		clear(pw1)
		return nil, err
	}
	defer clear(pw2)
	if !bytes.Equal(pw1, pw2) {
		clear(pw1)
		return nil, errors.New("passphrases do not match")
	}
	return pw1, nil
}

func (a *app) unlockIdentities(identityPath string) ([]*age.HybridIdentity, error) {
	if err := checkIdentityFile(identityPath); err != nil {
		return nil, err
	}
	ct, err := readFileLimited(identityPath, maxCiphertextSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read identity file: %w", err)
	}

	stanzas, err := probeStanzaTypes(ct)
	if err != nil {
		return nil, fmt.Errorf("identity file %s: %w", identityPath, err)
	}
	if !slices.Equal(stanzas, []string{"scrypt"}) {
		return nil, fmt.Errorf("identity file %s is not passphrase-encrypted (scrypt)", identityPath)
	}

	for attempt := 1; attempt <= maxPassphraseAttempts; attempt++ {
		pw, err := a.prompter("Enter passphrase for identity: ")
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			if attempt < maxPassphraseAttempts {
				_, _ = fmt.Fprintln(a.stderr, "bpass: passphrase cannot be empty, try again")
				continue
			}
			return nil, errors.New("passphrase cannot be empty")
		}
		pt, err := decryptIdentityBytes(ct, pw)
		clear(pw)
		if err == nil {
			defer clear(pt)
			return parsePQIdentities(pt)
		}

		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) && slices.Equal(noMatch.StanzaTypes, []string{"scrypt"}) {
			if attempt < maxPassphraseAttempts {
				_, _ = fmt.Fprintln(a.stderr, "bpass: wrong passphrase, try again")
				continue
			}
			return nil, fmt.Errorf("wrong passphrase (%d attempts failed)", maxPassphraseAttempts)
		}
		return nil, err
	}
	return nil, errors.New("failed to unlock identity")
}
