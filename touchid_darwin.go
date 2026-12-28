//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	touchIDPluginName    = "se"
	touchIDPluginBin     = "age-plugin-se"
	touchIDPQStanzaType  = "mlkem768p256tagv2"
	touchIDKeyFilename   = "touchid.key"
	touchIDPassFilename  = "touchid.pass.age"
	maxTouchIDKeySize    = 64 << 10
	maxTouchIDPassSize   = 4 << 10
	touchIDKeygenTimeout = 30 * time.Second
)

func (a *app) env(key string) string {
	if a.getenv == nil {
		return ""
	}
	return a.getenv(key)
}

func (a *app) touchIDPaths() (string, string, string, error) {
	var base string
	if xdg := a.env("XDG_CONFIG_HOME"); filepath.IsAbs(xdg) {
		base = filepath.Join(filepath.Clean(xdg), "bpass")
	} else {
		home, err := a.homeDir()
		if err != nil {
			return "", "", "", err
		}
		base = filepath.Join(home, ".config", "bpass")
	}
	return base, filepath.Join(base, touchIDKeyFilename), filepath.Join(base, touchIDPassFilename), nil
}

func (a *app) isSSHSession() bool {
	return a.env("SSH_CONNECTION") != "" || a.env("SSH_CLIENT") != "" || a.env("SSH_TTY") != ""
}

func (a *app) hasControllingTTY() bool {
	if a.isTerminal != nil && a.isTerminal() {
		return true
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return true
	}
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	isTerm := term.IsTerminal(int(f.Fd()))
	_ = f.Close()
	return isTerm
}

func sanitizePluginMessage(msg string) string {
	var b strings.Builder
	b.Grow(min(len(msg), 256))
	for _, r := range msg {
		if b.Len() >= 256 {
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func (a *app) touchIDUI() *plugin.ClientUI {
	return &plugin.ClientUI{
		DisplayMessage: func(_ string, message string) error {
			if clean := sanitizePluginMessage(message); clean != "" {
				_, _ = fmt.Fprintf(a.stderr, "bpass: touchid: %s\n", clean)
			}
			return nil
		},
		// RequestValue and Confirm are intentionally nil so the plugin can never
		// prompt for a secret or interactive confirmation through bpass.
	}
}

func parseTouchIDIdentity(data []byte) (string, error) {
	var found string
	for raw := range bytes.SplitSeq(data, []byte{'\n'}) {
		line := strings.TrimSpace(string(bytes.TrimSuffix(raw, []byte{'\r'})))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if found != "" {
			return "", errors.New("touchid key file must contain a single identity")
		}
		found = line
	}
	if found == "" {
		return "", errors.New("touchid key file contains no identity")
	}
	name, _, err := plugin.ParseIdentity(found)
	if err != nil {
		return "", errors.New("touchid key file contains a malformed plugin identity")
	}
	if name != touchIDPluginName {
		return "", fmt.Errorf("touchid key file uses unsupported plugin %q (expected %q)", name, touchIDPluginName)
	}
	return found, nil
}

func decryptTouchIDPassphrase(seID *plugin.Identity, passCT []byte) ([]byte, error) {
	stanzas, err := probeStanzaTypes(passCT)
	if err != nil {
		return nil, fmt.Errorf("touchid passphrase file: %w", err)
	}
	if !slices.Equal(stanzas, []string{touchIDPQStanzaType}) {
		return nil, fmt.Errorf("touchid passphrase file has unsupported stanza %v (expected [%s])", stanzas, touchIDPQStanzaType)
	}

	// filippo.io/age/plugin dumps the entire plugin transcript (including the file
	// key) to os.Stderr when AGEDEBUG=plugin is set.
	_ = os.Unsetenv("AGEDEBUG")

	r, err := age.Decrypt(bytes.NewReader(passCT), seID)
	if err != nil {
		if _, ok := errors.AsType[*plugin.NotFoundError](err); ok {
			return nil, fmt.Errorf("%s not found in PATH (install v0.3.0+ with: brew install %s)", touchIDPluginBin, touchIDPluginBin)
		}
		return nil, errors.New("touchid unlock failed or was cancelled")
	}
	pw, err := io.ReadAll(io.LimitReader(r, maxTouchIDPassSize+1))
	if err != nil {
		clear(pw)
		return nil, errors.New("touchid unlock failed")
	}
	if len(pw) > maxTouchIDPassSize {
		clear(pw)
		return nil, errors.New("touchid passphrase exceeds maximum allowed length")
	}
	if len(pw) == 0 {
		return nil, errors.New("touchid passphrase file is empty")
	}
	return pw, nil
}

func (a *app) decryptTouchIDPassphraseWithTTY(seID *plugin.Identity, passCT []byte) ([]byte, error) {
	fd, closeTTY, err := openTTY()
	if err != nil {
		_, _ = fmt.Fprintln(a.stderr, "bpass: waiting for Touch ID (Ctrl-C to cancel)")
		return decryptTouchIDPassphrase(seID, passCT)
	}
	defer closeTTY()

	var pw []byte
	flushInput := func(ttyFD int) {
		// FREAD (0x1) discards unread input queued while waiting for Touch ID
		// so a passphrase typed out of habit never reaches the shell or fallback prompt.
		_ = unix.IoctlSetPointerInt(ttyFD, unix.TIOCFLUSH, 1)
	}
	err = withTTYSignalGuard(fd, a.stderr, flushInput, func(ttyFD int) error {
		if termios, tErr := unix.IoctlGetTermios(ttyFD, unix.TIOCGETA); tErr == nil {
			termios.Lflag &^= unix.ECHO | unix.ECHONL
			_ = unix.IoctlSetTermios(ttyFD, unix.TIOCSETA, termios)
		}
		_, _ = fmt.Fprintln(a.stderr, "bpass: waiting for Touch ID (Ctrl-C to cancel)")
		decrypted, decErr := decryptTouchIDPassphrase(seID, passCT)
		if decErr != nil {
			// Ctrl-C also kills the plugin: let an in-flight signal reach the guard
			// before treating the failure as a fallback to the prompt.
			time.Sleep(editorExitSignalGrace)
			return decErr
		}
		pw = decrypted
		return nil
	})
	return pw, err
}

func (a *app) tryTouchIDPassphrase() ([]byte, bool, error) {
	if a.getenv == nil {
		return nil, false, nil
	}
	if a.env("BPASS_NO_TOUCHID") != "" {
		return nil, false, nil
	}
	if a.env("BPASS_IDENTITY_FILE") != "" {
		return nil, false, nil
	}
	if a.isSSHSession() {
		return nil, false, nil
	}
	if !a.hasControllingTTY() {
		return nil, false, nil
	}

	_, keyPath, passPath, err := a.touchIDPaths()
	if err != nil {
		return nil, false, nil
	}

	_, keyStatErr := os.Lstat(keyPath)
	_, passStatErr := os.Lstat(passPath)
	if errors.Is(keyStatErr, os.ErrNotExist) && errors.Is(passStatErr, os.ErrNotExist) {
		return nil, false, nil
	}

	keyData, err := readRegularNoFollow(keyPath, maxTouchIDKeySize, true)
	if err != nil {
		return nil, true, fmt.Errorf("invalid Touch ID key file: %w", err)
	}
	defer clear(keyData)

	idStr, err := parseTouchIDIdentity(keyData)
	if err != nil {
		return nil, true, err
	}

	passCT, err := readRegularNoFollow(passPath, maxCiphertextSize, true)
	if err != nil {
		return nil, true, fmt.Errorf("invalid Touch ID passphrase file: %w", err)
	}

	seID, err := plugin.NewIdentity(idStr, a.touchIDUI())
	if err != nil {
		return nil, true, errors.New("invalid Touch ID identity")
	}

	pw, err := a.decryptTouchIDPassphraseWithTTY(seID, passCT)
	if err != nil {
		return nil, true, err
	}
	return pw, true, nil
}

func (a *app) cmdTouchID(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass touchid <enable|disable>")
	}
	switch args[0] {
	case "enable":
		return a.cmdTouchIDEnable()
	case "disable":
		return a.cmdTouchIDDisable()
	default:
		return errors.New("usage: bpass touchid <enable|disable>")
	}
}

func (a *app) cmdTouchIDEnable() error {
	if !a.isTerminal() {
		return errors.New("touchid enable requires a terminal")
	}
	if a.isSSHSession() {
		return errors.New("refusing to enable Touch ID over SSH")
	}
	if a.env("BPASS_IDENTITY_FILE") != "" {
		return errors.New("refusing to enable Touch ID while BPASS_IDENTITY_FILE is set (Touch ID is skipped for explicit BPASS_IDENTITY_FILE so backup and rotation checks always verify your typed passphrase)")
	}

	dir, keyPath, passPath, err := a.touchIDPaths()
	if err != nil {
		return err
	}
	for _, p := range []string{keyPath, passPath} {
		if _, statErr := os.Lstat(p); statErr == nil {
			return fmt.Errorf("touchid is already configured (%s exists); run 'bpass touchid disable' first", p)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}

	if _, err = exec.LookPath(touchIDPluginBin); err != nil {
		return fmt.Errorf("%s not found in PATH (install v0.3.0+ with: brew install %s)", touchIDPluginBin, touchIDPluginBin)
	}

	idFile, err := a.identityFile()
	if err != nil {
		return err
	}
	idCT, err := readRegularNoFollow(idFile, maxCiphertextSize, true)
	if err != nil {
		return fmt.Errorf("invalid identity file: %w", err)
	}
	idStanzas, err := probeStanzaTypes(idCT)
	if err != nil {
		return fmt.Errorf("identity file %s: %w", idFile, err)
	}
	if !slices.Equal(idStanzas, []string{"scrypt"}) {
		return fmt.Errorf("identity file %s is not passphrase-encrypted (scrypt)", idFile)
	}

	pw, err := a.prompter("Enter passphrase for identity: ")
	if err != nil {
		return err
	}
	defer clear(pw)
	if len(pw) == 0 {
		return errors.New("passphrase cannot be empty")
	}
	if len(pw) > maxTouchIDPassSize {
		return errors.New("passphrase exceeds maximum allowed length for Touch ID")
	}
	pt, err := decryptIdentityBytes(idCT, pw)
	if err != nil {
		if noMatch, ok := errors.AsType[*age.NoIdentityMatchError](err); ok && slices.Equal(noMatch.StanzaTypes, []string{"scrypt"}) {
			return errors.New("wrong passphrase")
		}
		return err
	}
	_, err = parsePQIdentities(pt)
	clear(pt)
	if err != nil {
		return err
	}

	_ = os.Unsetenv("AGEDEBUG")

	ctx, cancel := context.WithTimeout(context.Background(), touchIDKeygenTimeout)
	defer cancel()
	keygenCmd := exec.CommandContext(ctx, touchIDPluginBin, "keygen", "--pq", "--access-control=current-biometry")
	keygenCmd.Env = stripEnv(os.Environ(), "AGEDEBUG")
	var keyOut, keyErr bytes.Buffer
	keygenCmd.Stdout = &keyOut
	keygenCmd.Stderr = &keyErr
	if err = keygenCmd.Run(); err != nil {
		detail := firstNonEmpty(sanitizePluginMessage(keyErr.String()), sanitizePluginMessage(keyOut.String()), err.Error())
		return fmt.Errorf("%s keygen failed: %s", touchIDPluginBin, detail)
	}
	keyData := keyOut.Bytes()
	defer clear(keyData)

	idStr, err := parseTouchIDIdentity(keyData)
	if err != nil {
		return err
	}

	seID, err := plugin.NewIdentity(idStr, a.touchIDUI())
	if err != nil {
		return errors.New("failed to initialize Touch ID identity")
	}
	passCT, err := encryptBytes(pw, seID.Recipient())
	if err != nil {
		return errors.New("failed to encrypt passphrase for Touch ID (ensure age-plugin-se v0.3.0 or later is installed)")
	}
	passStanzas, err := probeStanzaTypes(passCT)
	if err != nil {
		return fmt.Errorf("failed to inspect encrypted Touch ID passphrase: %w", err)
	}
	if !slices.Equal(passStanzas, []string{touchIDPQStanzaType}) {
		return fmt.Errorf("%s produced non-post-quantum stanza %v (expected [%s]); upgrade %s to v0.3.0 or later", touchIDPluginBin, passStanzas, touchIDPQStanzaType, touchIDPluginBin)
	}

	// Verify round-trip Touch ID unlock in memory before writing anything to disk.
	verifiedPW, err := a.decryptTouchIDPassphraseWithTTY(seID, passCT)
	if err != nil {
		return fmt.Errorf("touchid verification failed (no files written): %w", err)
	}
	match := bytes.Equal(verifiedPW, pw)
	clear(verifiedPW)
	if !match {
		return errors.New("touchid verification mismatch (no files written)")
	}

	if err = os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create Touch ID config directory: %w", err)
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("failed to set Touch ID config directory permissions: %w", err)
	}
	if err = writeFileAtomic(keyPath, keyData); err != nil {
		return fmt.Errorf("failed to write Touch ID key: %w", err)
	}
	if err = writeFileAtomic(passPath, passCT); err != nil {
		_ = os.Remove(keyPath)
		return fmt.Errorf("failed to write Touch ID passphrase file: %w", err)
	}

	_, _ = fmt.Fprintf(a.stderr, "bpass: Touch ID unlock enabled (%s)\n", dir)
	_, _ = fmt.Fprintln(a.stderr, "bpass: IMPORTANT: keep your offline printed AGE-SECRET-KEY-PQ-1... key (and remember your passphrase); the Touch ID key is tied to this Mac and cannot be recovered if lost or wiped.")
	_, _ = fmt.Fprintf(a.stderr, "bpass: TIP: exclude %s from backups, and set BPASS_NO_TOUCHID=1 if you attach a local tmux session over SSH.\n", dir)
	return nil
}

func (a *app) cmdTouchIDDisable() error {
	dir, keyPath, passPath, err := a.touchIDPaths()
	if err != nil {
		return err
	}
	removed := false
	for _, p := range []string{keyPath, passPath} {
		if rmErr := os.Remove(p); rmErr == nil {
			removed = true
		} else if !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("failed to remove %s: %w", p, rmErr)
		}
	}
	_ = os.Remove(dir) // remove if empty; ignore non-empty or missing
	if !removed {
		_, _ = fmt.Fprintln(a.stderr, "bpass: Touch ID unlock is not enabled")
		return nil
	}
	_, _ = fmt.Fprintln(a.stderr, "bpass: Touch ID unlock disabled")
	return nil
}
