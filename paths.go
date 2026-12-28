package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

var reservedComponents = map[string]struct{}{
	"_fossil_":        {},
	"config":          {},
	"config.worktree": {},
}

var windowsReservedDevices = map[string]struct{}{
	"con": {}, "prn": {}, "aux": {}, "nul": {},
	"com1": {}, "com2": {}, "com3": {}, "com4": {}, "com5": {},
	"com6": {}, "com7": {}, "com8": {}, "com9": {},
	"lpt1": {}, "lpt2": {}, "lpt3": {}, "lpt4": {}, "lpt5": {},
	"lpt6": {}, "lpt7": {}, "lpt8": {}, "lpt9": {},
}

func (a *app) homeDir() (string, error) {
	if h := a.getenv("HOME"); filepath.IsAbs(h) {
		return filepath.Clean(h), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	if !filepath.IsAbs(h) {
		return "", fmt.Errorf("home directory is not an absolute path")
	}
	return filepath.Clean(h), nil
}

func (a *app) storeDir() (string, error) {
	if d := a.getenv("BPASS_STORE_DIR"); d != "" {
		return filepath.Clean(d), nil
	}
	if d := a.getenv("PASSWORD_STORE_DIR"); d != "" {
		return filepath.Clean(d), nil
	}
	if xdg := a.getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "gopass", "stores", "root"), nil
	}
	home, err := a.homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "gopass", "stores", "root"), nil
}

func (a *app) identityFile() (string, error) {
	if f := a.getenv("BPASS_IDENTITY_FILE"); f != "" {
		return filepath.Clean(f), nil
	}
	if xdg := a.getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "gopass", "age", "identities"), nil
	}
	home, err := a.homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "gopass", "age", "identities"), nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isReservedShortVCSName(lower string) bool {
	n := len(lower)
	if n < 4 || lower[n-2] != '~' || lower[n-1] < '1' || lower[n-1] > '9' {
		return false
	}
	if lower[:n-2] == "git" || lower[:n-2] == "jj" {
		return true
	}
	if n >= 5 && n <= 8 && strings.HasPrefix(lower, "gi") {
		for i := 2; i < n-2; i++ {
			if !isASCIIHex(lower[i]) {
				return false
			}
		}
		return true
	}
	return false
}

func isWindowsReservedDevice(base string) bool {
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	_, ok := windowsReservedDevices[base]
	return ok
}

func validateSecretName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid secret name: must not be empty")
	}
	if strings.ContainsRune(name, '\\') {
		return fmt.Errorf("invalid secret name %q: must not contain backslashes", name)
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return fmt.Errorf("invalid secret name %q: must not contain control or formatting characters", name)
		}
	}
	if strings.Contains(name, "//") {
		return fmt.Errorf("invalid secret name %q: must not contain consecutive slashes", name)
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("invalid secret name %q: must not start with '/'", name)
	}
	if filepath.IsAbs(name) || (len(name) >= 2 && isASCIIAlpha(name[0]) && name[1] == ':') {
		return fmt.Errorf("invalid secret name %q: must not be an absolute or drive-relative path", name)
	}
	if strings.HasSuffix(name, "/") {
		return fmt.Errorf("invalid secret name %q: must not end with '/'", name)
	}

	for part := range strings.SplitSeq(name, "/") {
		if part == "" {
			return fmt.Errorf("invalid secret name %q: empty path component", name)
		}
		if strings.HasPrefix(part, ".") {
			return fmt.Errorf("invalid secret name %q: path component %q must not start with '.'", name, part)
		}
		if strings.HasPrefix(part, "-") {
			return fmt.Errorf("invalid secret name %q: path component %q must not start with '-'", name, part)
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("invalid secret name %q: path component %q must not end with a dot or space", name, part)
		}

		norm := part
		if i := strings.IndexByte(norm, ':'); i >= 0 {
			norm = norm[:i]
		}
		norm = strings.ToLower(strings.TrimRight(norm, ". "))
		if _, ok := reservedComponents[norm]; ok || isReservedShortVCSName(norm) {
			return fmt.Errorf("invalid secret name %q: path component %q is reserved", name, part)
		}
		if isWindowsReservedDevice(norm) {
			return fmt.Errorf("invalid secret name %q: path component %q is a reserved device name", name, part)
		}
	}
	return nil
}

func validatePrefix(prefix string) (string, error) {
	if prefix == "" {
		return "", nil
	}
	if strings.Contains(prefix, "//") {
		return "", fmt.Errorf("invalid prefix %q: must not contain consecutive slashes", prefix)
	}
	trimmed := strings.TrimSuffix(prefix, "/")
	if trimmed == "" {
		return "", fmt.Errorf("invalid prefix %q", prefix)
	}
	if err := validateSecretName(trimmed); err != nil {
		return "", err
	}
	return trimmed, nil
}

func canonicalRoot(storeDir string) (string, error) {
	abs, err := filepath.Abs(storeDir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("store path %s is not a directory", storeDir)
	}
	return filepath.Clean(resolved), nil
}

func resolveSecretPath(storeDir, name string) (string, string, error) {
	if err := validateSecretName(name); err != nil {
		return "", "", err
	}
	root, err := canonicalRoot(storeDir)
	if err != nil {
		return "", "", err
	}

	relPath := name + ".age"
	target := filepath.Join(root, filepath.FromSlash(relPath))
	if !strings.HasPrefix(target, root+string(filepath.Separator)) {
		return "", "", fmt.Errorf("secret path %q escapes store root", name)
	}

	parts := strings.Split(relPath, "/")
	cur := root
	longestExisting := root
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		fi, statErr := os.Lstat(cur)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				if caseErr := checkNoCaseCollision(filepath.Dir(cur), part); caseErr != nil {
					return "", "", fmt.Errorf("invalid secret name %q: %w", name, caseErr)
				}
				break
			}
			return "", "", statErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("refusing symlink in secret path: %s", part)
		}
		if caseErr := checkExactCase(filepath.Dir(cur), part, fi); caseErr != nil {
			return "", "", fmt.Errorf("invalid secret name %q: %w", name, caseErr)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return "", "", fmt.Errorf("parent path %q is not a directory", part)
		}
		if i == len(parts)-1 && fi.IsDir() {
			return "", "", fmt.Errorf("secret path %q is a directory", name)
		}
		longestExisting = cur
	}

	realPrefix, err := filepath.EvalSymlinks(longestExisting)
	if err != nil {
		return "", "", err
	}
	if realPrefix != root && !strings.HasPrefix(realPrefix, root+string(filepath.Separator)) {
		return "", "", fmt.Errorf("secret path %q resolves outside store root", name)
	}
	return target, relPath, nil
}

func hasAgeSuffixFold(name string) bool {
	return len(name) >= 4 && strings.EqualFold(name[len(name)-4:], ".age")
}

// resolveSecretArg resolves a CLI secret argument, allowing a trailing ".age"
// filename suffix when unambiguous while keeping any pre-existing "<arg>.age"
// secret accessible.
func resolveSecretArg(storeDir, arg string) (string, string, string, error) {
	abs, rel, err := resolveSecretPath(storeDir, arg)
	stripped, ok := strings.CutSuffix(arg, ".age")
	if err != nil || !ok {
		return arg, abs, rel, err
	}

	_, statErr := os.Lstat(abs)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", "", "", statErr
	}

	sAbs, sRel, sErr := resolveSecretPath(storeDir, stripped)
	if statErr == nil {
		if sErr == nil {
			if _, sStatErr := os.Lstat(sAbs); sStatErr == nil {
				return "", "", "", fmt.Errorf("ambiguous secret name %q: both %s and %s exist; use %q or %q", arg, sRel, rel, stripped, rel)
			} else if !errors.Is(sStatErr, os.ErrNotExist) {
				return "", "", "", sStatErr
			}
		}
		return arg, abs, rel, nil
	}
	return stripped, sAbs, sRel, sErr
}

func checkNoCaseCollision(parentDir, wantName string) error {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != wantName && strings.EqualFold(e.Name(), wantName) {
			return fmt.Errorf("path component %q differs only in case from existing %q", wantName, e.Name())
		}
	}
	return nil
}

func checkExactCase(parentDir, wantName string, fi os.FileInfo) error {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == wantName {
			return nil
		}
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), wantName) {
			return fmt.Errorf("path component %q differs only in case from existing %q", wantName, e.Name())
		}
	}
	for _, e := range entries {
		if info, infoErr := e.Info(); infoErr == nil && os.SameFile(fi, info) {
			return fmt.Errorf("path component %q aliases existing %q (Unicode normalization or case mismatch)", wantName, e.Name())
		}
	}
	return fmt.Errorf("path component %q does not match exact on-disk name", wantName)
}

func checkNoSubdirRecipients(storeDir, name string) error {
	root, err := canonicalRoot(storeDir)
	if err != nil {
		return err
	}
	parts := strings.Split(name, "/")
	if len(parts) <= 1 {
		return nil
	}
	cur := root
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		cand := filepath.Join(cur, ".age-recipients")
		if _, statErr := os.Lstat(cand); statErr == nil {
			rel, _ := filepath.Rel(root, cand)
			return fmt.Errorf("subdirectory recipients file %q is not supported", filepath.ToSlash(rel))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}
	return nil
}

func checkNoSymlinkFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink: %s", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	return nil
}

func readRegularNoFollow(path string, limit int64, requirePrivate bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("refusing symlink: %s", path)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if requirePrivate && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("file %s has overly permissive mode %04o (expected 0600)", path, fi.Mode().Perm())
	}
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		clear(buf)
		return nil, err
	}
	if int64(len(buf)) > limit {
		clear(buf)
		return nil, fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", path, limit)
	}
	return buf, nil
}

func writeFileAtomic(path string, data []byte) error {
	if fi, statErr := os.Lstat(path); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink: %s", path)
		}
		if fi.IsDir() {
			return fmt.Errorf("refusing to overwrite directory: %s", path)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".bpass-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false

	if d, openErr := os.Open(dir); openErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func pruneEmptyDirs(storeDir, filePath string) {
	root, err := canonicalRoot(storeDir)
	if err != nil {
		return
	}
	dir := filepath.Dir(filePath)
	if abs, absErr := filepath.Abs(dir); absErr == nil {
		dir = abs
	}
	if resolved, symErr := filepath.EvalSymlinks(dir); symErr == nil {
		dir = filepath.Clean(resolved)
	}
	for dir != root && strings.HasPrefix(dir, root+string(filepath.Separator)) {
		if rmErr := os.Remove(dir); rmErr != nil {
			break
		}
		dir = filepath.Dir(dir)
	}
}
