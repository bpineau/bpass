package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"filippo.io/age"
)

func (a *app) openStore() (string, error) {
	storeDir, err := a.storeDir()
	if err != nil {
		return "", err
	}
	root, err := canonicalRoot(storeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("store not found at %s (run 'bpass init' to create one)", storeDir)
		}
		return "", err
	}
	return root, nil
}

func (a *app) removeTempOrWarn(tmp *secretTemp) {
	if tmp == nil || tmp.dir == "" {
		return
	}
	dir := tmp.dir
	if err := tmp.remove(); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: WARNING: failed to remove temporary plaintext directory %s: %v (remove manually)\n", dir, err)
	}
}

func (a *app) cmdInit(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: bpass init")
	}
	storeDir, err := a.storeDir()
	if err != nil {
		return err
	}
	idFile, err := a.identityFile()
	if err != nil {
		return err
	}

	if fi, err := os.Stat(storeDir); err == nil && !fi.IsDir() {
		return fmt.Errorf("store path %s exists and is not a directory", storeDir)
	}
	for _, marker := range []string{".age-recipients", ".git"} {
		p := filepath.Join(storeDir, marker)
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("store is already initialized at %s (%s exists)", storeDir, marker)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	var recs []*age.HybridRecipient
	createdIdentity := false
	if _, err := os.Lstat(idFile); errors.Is(err, os.ErrNotExist) {
		pw, err := a.promptNewPassphrase()
		if err != nil {
			return err
		}
		defer clear(pw)

		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return fmt.Errorf("failed to generate post-quantum identity: %w", err)
		}
		ct, err := encryptIdentity([]*age.HybridIdentity{id}, pw, a.scryptWork)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(idFile), 0o700); err != nil {
			return fmt.Errorf("failed to create identity directory: %w", err)
		}
		if _, err := os.Lstat(idFile); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("identity file %s appeared while prompting; refusing to overwrite", idFile)
		}
		if err := writeFileAtomic(idFile, ct, 0o600); err != nil {
			return fmt.Errorf("failed to write identity file: %w", err)
		}
		createdIdentity = true
		recs = []*age.HybridRecipient{id.Recipient()}
	} else if err == nil {
		ids, err := a.unlockIdentities(idFile)
		if err != nil {
			return err
		}
		for _, id := range ids {
			recs = append(recs, id.Recipient())
		}
	} else {
		return err
	}

	backupReminder := func() {
		_, _ = fmt.Fprintf(a.stderr, "bpass: IMPORTANT: back up your AGE-SECRET-KEY-PQ-1... key (or %s and its passphrase) offline.\n", idFile)
		_, _ = fmt.Fprintln(a.stderr, "bpass: losing the identity or passphrase permanently loses access to all secrets.")
	}
	failAfterIdentity := func(err error) error {
		if createdIdentity {
			_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: new identity WAS created at %s, but store setup failed: %v\n", idFile, err)
			backupReminder()
			return errSilent
		}
		return err
	}

	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to create store directory: %w", err))
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to restrict store directory permissions: %w", err))
	}
	recFile := filepath.Join(storeDir, ".age-recipients")
	if err := writeFileAtomic(recFile, formatRecipientsFile(recs), 0o600); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to write .age-recipients: %w", err))
	}

	if err := gitInit(storeDir); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: identity (%s) and store (%s/.age-recipients) WERE created, but git init failed: %v\n", idFile, storeDir, err)
		backupReminder()
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: fix git setup, then run 'git -C %q init', ensure '*.age binary' is in .gitattributes, configure user.name/user.email, and commit .age-recipients and .gitattributes.\n", storeDir)
		return errSilent
	}
	if err := ensureAgeBinaryGitAttributes(storeDir); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: identity (%s) and store (%s/.age-recipients) WERE created, but writing .gitattributes failed: %v\n", idFile, storeDir, err)
		backupReminder()
		return errSilent
	}
	sha, err := gitCommitPaths(storeDir, "Initialize bpass store", []string{".age-recipients", ".gitattributes"}, []string{".age-recipients", ".gitattributes"})
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: identity (%s) and store (%s/.age-recipients, .gitattributes) WERE created, but git commit failed: %v\n", idFile, storeDir, err)
		backupReminder()
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: configure your git identity (user.name / user.email), then run 'bpass git commit -m \"Initialize bpass store\"'.")
		return errSilent
	}

	_, _ = fmt.Fprintf(a.stderr, "bpass: initialized store at %s (%s)\n", storeDir, sha)
	backupReminder()
	return nil
}

func (a *app) cmdLs(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: bpass ls [prefix]")
	}
	var prefix string
	if len(args) == 1 {
		var err error
		prefix, err = validatePrefix(args[0])
		if err != nil {
			return err
		}
	}

	root, err := a.openStore()
	if err != nil {
		return err
	}

	var names []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".age") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(filepath.ToSlash(rel), ".age")
		if prefix == "" || name == prefix || strings.HasPrefix(name, prefix+"/") {
			names = append(names, name)
		}
		return nil
	})
	if err != nil {
		return err
	}

	slices.Sort(names)
	for _, n := range names {
		if _, err := fmt.Fprintln(a.stdout, n); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) cmdShow(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass show <name>")
	}
	root, err := a.openStore()
	if err != nil {
		return err
	}
	idFile, err := a.identityFile()
	if err != nil {
		return err
	}
	absPath, _, err := resolveSecretPath(root, args[0])
	if err != nil {
		return err
	}
	ct, err := readRegularNoFollow(absPath, maxCiphertextSize, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", args[0])
		}
		return err
	}
	if !bytes.HasPrefix(ct, []byte(ageHeaderPrefix)) {
		return errInvalidAgeFile
	}

	ids, err := a.unlockIdentities(idFile)
	if err != nil {
		return err
	}
	pt, err := decryptSecret(ct, ids)
	if err != nil {
		return err
	}
	defer clear(pt)

	_, err = a.stdout.Write(pt)
	return err
}

func (a *app) cmdEdit(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass edit <name>")
	}
	name := args[0]
	if !a.isTerminal() {
		return errors.New("edit requires a terminal")
	}

	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err := checkStoreGitRoot(root); err != nil {
		return err
	}
	idFile, err := a.identityFile()
	if err != nil {
		return err
	}
	absPath, relPath, err := resolveSecretPath(root, name)
	if err != nil {
		return err
	}
	if err := checkNoSubdirRecipients(root, name); err != nil {
		return err
	}
	if err := checkAgeBinaryAttr(root, relPath); err != nil {
		return err
	}
	if op := gitInProgressOp(root); op != "" {
		return fmt.Errorf("git %s in progress in store; resolve it before editing", op)
	}

	ed, err := prepareEditor(a)
	if err != nil {
		return err
	}

	tempBase, ramBacked, err := resolveTempBase(a.getenv)
	if err != nil {
		return err
	}

	recPath := filepath.Join(root, ".age-recipients")
	recData, err := readRegularNoFollow(recPath, maxCiphertextSize, false)
	if err != nil {
		return fmt.Errorf("missing or invalid .age-recipients: %w", err)
	}
	fileRecs, err := parseRecipientsFile(recData)
	if err != nil {
		return err
	}

	if st, err := gitStatusPorcelain(root); err == nil && st != "" {
		_, _ = fmt.Fprintln(a.stderr, "bpass: warning: store has pending git changes (run 'bpass git status')")
	}

	ids, err := a.unlockIdentities(idFile)
	if err != nil {
		return err
	}
	idRecs := make([]*age.HybridRecipient, len(ids))
	for i, id := range ids {
		idRecs[i] = id.Recipient()
	}
	if err := verifyExactRecipients(fileRecs, idRecs); err != nil {
		return err
	}

	var origCT, origPT []byte
	origCT, err = readRegularNoFollow(absPath, maxCiphertextSize, false)
	if err == nil {
		origPT, err = decryptSecret(origCT, ids)
		if err != nil {
			return err
		}
		defer clear(origPT)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		origCT = nil
	}

	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigCh)

	tmp, err := newSecretTemp(tempBase, ramBacked, origPT, a.stderr)
	if err != nil {
		return err
	}

	select {
	case sig := <-sigCh:
		a.removeTempOrWarn(tmp)
		return fmt.Errorf("interrupted by %v before opening editor", sig)
	default:
	}

	preserveErr := func(reason string, cause error) error {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: %s: %v\n", reason, cause)
		if _, statErr := os.Lstat(tmp.path); statErr == nil {
			_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: edited plaintext preserved for recovery at: %s\n", tmp.path)
		} else if errors.Is(statErr, os.ErrNotExist) {
			a.removeTempOrWarn(tmp)
		}
		return errSilent
	}

	termSig, editErr := ed.run(a, tmp.path, sigCh)
	if editErr != nil && termSig == nil {
		if crashSig := exitSignal(editErr); crashSig != nil {
			edited, readErr := readRegularNoFollow(tmp.path, maxSecretSize, false)
			unchanged := readErr == nil && ((origCT == nil && len(edited) == 0) || (origCT != nil && bytes.Equal(edited, origPT)))
			clear(edited)
			if unchanged {
				a.removeTempOrWarn(tmp)
				return fmt.Errorf("editor terminated by signal %v; no changes", crashSig)
			}
			return preserveErr(fmt.Sprintf("editor terminated unexpectedly by signal %v", crashSig), editErr)
		}
		a.removeTempOrWarn(tmp)
		return fmt.Errorf("editor exited with error (%v); edits discarded", editErr)
	}

	edited, err := readRegularNoFollow(tmp.path, maxSecretSize, false)
	if err != nil {
		return preserveErr("failed to read edited temporary file", err)
	}
	defer clear(edited)

	if (origCT == nil && len(edited) == 0) || (origCT != nil && bytes.Equal(edited, origPT)) {
		a.removeTempOrWarn(tmp)
		if termSig != nil {
			_, _ = fmt.Fprintf(a.stderr, "bpass: %s unchanged (interrupted by %v)\n", name, termSig)
			return errSilent
		}
		_, _ = fmt.Fprintf(a.stderr, "bpass: %s unchanged\n", name)
		return nil
	}

	if _, _, err := resolveSecretPath(root, name); err != nil {
		return preserveErr("secret path changed unsafely during edit", err)
	}
	if err := checkNoSubdirRecipients(root, name); err != nil {
		return preserveErr("subdirectory recipients appeared during edit", err)
	}
	curRecData, err := readRegularNoFollow(recPath, maxCiphertextSize, false)
	if err != nil || !bytes.Equal(curRecData, recData) {
		return preserveErr("concurrent modification detected", errors.New(".age-recipients changed on disk while editing"))
	}
	if op := gitInProgressOp(root); op != "" {
		return preserveErr("git state changed during edit", fmt.Errorf("git %s in progress in store", op))
	}
	if err := checkAgeBinaryAttr(root, relPath); err != nil {
		return preserveErr("git attributes changed during edit", err)
	}
	if origCT == nil {
		if _, err := os.Lstat(absPath); !errors.Is(err, os.ErrNotExist) {
			return preserveErr("concurrent modification detected", errors.New("secret was created while editing"))
		}
	} else {
		curCT, err := readRegularNoFollow(absPath, maxCiphertextSize, false)
		if err != nil || !bytes.Equal(curCT, origCT) {
			return preserveErr("concurrent modification detected", errors.New("secret changed on disk while editing"))
		}
	}

	enc := a.encryptFn
	if enc == nil {
		enc = encryptSecret
	}
	newCT, err := enc(edited, fileRecs)
	if err != nil {
		return preserveErr("encryption failed", err)
	}
	for i, id := range ids {
		verified, err := decryptSecret(newCT, []*age.HybridIdentity{id})
		if err != nil {
			return preserveErr(fmt.Sprintf("post-encryption self-check failed for identity #%d", i+1), err)
		}
		ok := bytes.Equal(verified, edited)
		clear(verified)
		if !ok {
			return preserveErr(fmt.Sprintf("post-encryption self-check mismatch for identity #%d", i+1), errors.New("decrypted bytes differ from edited plaintext"))
		}
	}
	ids = nil
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return preserveErr("failed to create secret directory", err)
	}
	if err := writeFileAtomic(absPath, newCT, 0o600); err != nil {
		return preserveErr("failed to save encrypted secret", err)
	}

	a.removeTempOrWarn(tmp)

	sha, err := gitCommitPaths(root, "Save secret: "+name, []string{relPath}, []string{relPath})
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: encrypted secret WAS saved on disk (%s), but git commit failed: %v\n", relPath, err)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: run 'bpass git status' to inspect and commit manually.")
		return errSilent
	}
	_, _ = fmt.Fprintf(a.stderr, "bpass: saved %s (%s)\n", name, sha)
	return nil
}

func (a *app) cmdRm(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass rm <name>")
	}
	name := args[0]
	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err := checkStoreGitRoot(root); err != nil {
		return err
	}
	absPath, relPath, err := resolveSecretPath(root, name)
	if err != nil {
		return err
	}
	if _, err := checkNoSymlinkFile(absPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", name)
		}
		return err
	}
	if err := checkAgeBinaryAttr(root, relPath); err != nil {
		return err
	}
	if op := gitInProgressOp(root); op != "" {
		return fmt.Errorf("git %s in progress in store; resolve it before removing", op)
	}

	if !gitInIndex(root, relPath) {
		return fmt.Errorf("refusing to remove %s: secret is not tracked in git", name)
	}
	targetStatus, err := gitStatusPorcelain(root, relPath)
	if err != nil {
		return err
	}
	if targetStatus != "" {
		return fmt.Errorf("refusing to remove %s: secret has uncommitted changes in git", name)
	}
	blobMatches, err := gitBlobMatchesHEAD(root, relPath)
	if err != nil {
		return err
	}
	if !blobMatches {
		return fmt.Errorf("refusing to remove %s: committed git blob does not match on-disk file (possible EOL conversion; if bpass show %q succeeds, run bpass git add --renormalize -- %q and commit before removing)", name, name, relPath)
	}
	if st, err := gitStatusPorcelain(root); err == nil && st != "" {
		_, _ = fmt.Fprintln(a.stderr, "bpass: warning: store has unrelated pending git changes")
	}

	if err := os.Remove(absPath); err != nil {
		return err
	}
	pruneEmptyDirs(root, absPath)

	sha, err := gitCommitPaths(root, "Remove secret: "+name, []string{relPath}, []string{relPath})
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: secret %s WAS deleted from disk, but git commit failed: %v\n", relPath, err)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: run 'bpass git status' to inspect and commit manually.")
		return errSilent
	}
	_, _ = fmt.Fprintf(a.stderr, "bpass: removed %s (%s)\n", name, sha)
	return nil
}

func (a *app) cmdMv(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: bpass mv <old> <new>")
	}
	oldName, newName := args[0], args[1]
	if oldName == newName {
		return errors.New("source and destination secret names are identical")
	}
	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err := checkStoreGitRoot(root); err != nil {
		return err
	}
	oldAbs, oldRel, err := resolveSecretPath(root, oldName)
	if err != nil {
		return err
	}
	newAbs, newRel, err := resolveSecretPath(root, newName)
	if err != nil {
		return err
	}
	if err := checkNoSubdirRecipients(root, oldName); err != nil {
		return err
	}
	if err := checkNoSubdirRecipients(root, newName); err != nil {
		return err
	}
	if err := checkAgeBinaryAttr(root, oldRel); err != nil {
		return err
	}
	if err := checkAgeBinaryAttr(root, newRel); err != nil {
		return err
	}
	if op := gitInProgressOp(root); op != "" {
		return fmt.Errorf("git %s in progress in store; resolve it before moving", op)
	}

	if _, err := checkNoSymlinkFile(oldAbs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", oldName)
		}
		return err
	}
	if _, err := os.Lstat(newAbs); err == nil {
		return fmt.Errorf("destination secret %s already exists", newName)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if st, err := gitStatusPorcelain(root); err == nil && st != "" {
		_, _ = fmt.Fprintln(a.stderr, "bpass: warning: store has pending git changes")
	}

	inIndex := gitInIndex(root, oldRel)
	inHEAD := gitInHEAD(root, oldRel)

	if err := os.MkdirAll(filepath.Dir(newAbs), 0o700); err != nil {
		return err
	}
	if err := os.Rename(oldAbs, newAbs); err != nil {
		return err
	}
	pruneEmptyDirs(root, oldAbs)

	addPaths := []string{newRel}
	if inIndex {
		addPaths = []string{oldRel, newRel}
	}
	commitPaths := []string{newRel}
	if inHEAD {
		commitPaths = []string{oldRel, newRel}
	}

	sha, err := gitCommitPaths(root, fmt.Sprintf("Move secret: %s -> %s", oldName, newName), addPaths, commitPaths)
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: secret WAS moved on disk (%s -> %s), but git commit failed: %v\n", oldRel, newRel, err)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: run 'bpass git status' to inspect and commit manually.")
		return errSilent
	}
	_, _ = fmt.Fprintf(a.stderr, "bpass: moved %s -> %s (%s)\n", oldName, newName, sha)
	return nil
}

func (a *app) cmdGit(args []string) int {
	root, err := a.openStore()
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: %v\n", err)
		return 1
	}
	if err := checkStoreGitRoot(root); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: %v\n", err)
		return 1
	}
	return gitPassthrough(a, root, args)
}
