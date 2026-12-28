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

func openTTY() (int, func(), error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return int(os.Stdin.Fd()), func() {}, nil
	}
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil || !term.IsTerminal(int(f.Fd())) {
		if f != nil {
			_ = f.Close()
		}
		return -1, nil, errors.New("passphrase prompt requires a terminal")
	}
	return int(f.Fd()), func() { _ = f.Close() }, nil
}

func withTTYSignalGuard(fd int, stderr io.Writer, onRestore func(int), fn func(int) error) error {
	oldState, err := term.GetState(fd)
	if err != nil {
		return fmt.Errorf("failed to read terminal state: %w", err)
	}

	var mu sync.Mutex
	finished := false
	restore := func() {
		if onRestore != nil {
			onRestore(fd)
		}
		_ = term.Restore(fd, oldState)
	}

	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGCONT)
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

	return fn(fd)
}

func readPassphraseTTY(prompt string, stderr io.Writer) ([]byte, error) {
	fd, closeTTY, err := openTTY()
	if err != nil {
		return nil, err
	}
	defer closeTTY()

	var pw []byte
	err = withTTYSignalGuard(fd, stderr, nil, func(ttyFD int) error {
		_, _ = fmt.Fprint(stderr, prompt)
		readPW, readErr := term.ReadPassword(ttyFD)
		_, _ = fmt.Fprintln(stderr)
		if readErr != nil {
			clear(readPW)
			return fmt.Errorf("failed to read passphrase: %w", readErr)
		}
		pw = readPW
		return nil
	})
	return pw, err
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
	ct, err := readRegularNoFollow(identityPath, maxCiphertextSize, true)
	if err != nil {
		return nil, fmt.Errorf("invalid identity file: %w", err)
	}

	stanzas, err := probeStanzaTypes(ct)
	if err != nil {
		return nil, fmt.Errorf("identity file %s: %w", identityPath, err)
	}
	if !slices.Equal(stanzas, []string{"scrypt"}) {
		return nil, fmt.Errorf("identity file %s is not passphrase-encrypted (scrypt)", identityPath)
	}

	if pw, tried, tidErr := a.tryTouchIDPassphrase(); tried {
		if tidErr != nil {
			_, _ = fmt.Fprintf(a.stderr, "bpass: %v; falling back to passphrase prompt\n", tidErr)
		} else {
			pt, decErr := decryptIdentityBytes(ct, pw)
			clear(pw)
			if decErr == nil {
				defer clear(pt)
				return parsePQIdentities(pt)
			}
			if noMatch, ok := errors.AsType[*age.NoIdentityMatchError](decErr); ok && slices.Equal(noMatch.StanzaTypes, []string{"scrypt"}) {
				_, _ = fmt.Fprintln(a.stderr, "bpass: Touch ID passphrase did not unlock identity (passphrase changed? run 'bpass touchid disable' then 'bpass touchid enable'); falling back to passphrase prompt")
			} else {
				return nil, decErr
			}
		}
	}

	for attempt := 1; attempt <= maxPassphraseAttempts; attempt++ {
		pw, promptErr := a.prompter("Enter passphrase for identity: ")
		if promptErr != nil {
			return nil, promptErr
		}
		if len(pw) == 0 {
			if attempt < maxPassphraseAttempts {
				_, _ = fmt.Fprintln(a.stderr, "bpass: passphrase cannot be empty, try again")
				continue
			}
			return nil, errors.New("passphrase cannot be empty")
		}
		pt, decErr := decryptIdentityBytes(ct, pw)
		clear(pw)
		if decErr == nil {
			defer clear(pt)
			return parsePQIdentities(pt)
		}

		if noMatch, ok := errors.AsType[*age.NoIdentityMatchError](decErr); ok && slices.Equal(noMatch.StanzaTypes, []string{"scrypt"}) {
			if attempt < maxPassphraseAttempts {
				_, _ = fmt.Fprintln(a.stderr, "bpass: wrong passphrase, try again")
				continue
			}
			return nil, fmt.Errorf("wrong passphrase (%d attempts failed)", maxPassphraseAttempts)
		}
		return nil, decErr
	}
	return nil, errors.New("failed to unlock identity")
}
