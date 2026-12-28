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

	if fi, statErr := os.Stat(storeDir); statErr == nil && !fi.IsDir() {
		return fmt.Errorf("store path %s exists and is not a directory", storeDir)
	}
	for _, marker := range []string{".age-recipients", ".git"} {
		p := filepath.Join(storeDir, marker)
		if _, statErr := os.Lstat(p); statErr == nil {
			return fmt.Errorf("store is already initialized at %s (%s exists)", storeDir, marker)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}

	var recs []*age.HybridRecipient
	createdIdentity := false
	_, idStatErr := os.Lstat(idFile)
	switch {
	case errors.Is(idStatErr, os.ErrNotExist):
		var pw []byte
		pw, err = a.promptNewPassphrase()
		if err != nil {
			return err
		}
		defer clear(pw)

		var id *age.HybridIdentity
		id, err = age.GenerateHybridIdentity()
		if err != nil {
			return fmt.Errorf("failed to generate post-quantum identity: %w", err)
		}
		var ct []byte
		ct, err = encryptIdentity([]*age.HybridIdentity{id}, pw, a.scryptWork)
		if err != nil {
			return err
		}
		if err = os.MkdirAll(filepath.Dir(idFile), 0o700); err != nil {
			return fmt.Errorf("failed to create identity directory: %w", err)
		}
		if _, statErr := os.Lstat(idFile); !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("identity file %s appeared while prompting; refusing to overwrite", idFile)
		}
		if err = writeFileAtomic(idFile, ct); err != nil {
			return fmt.Errorf("failed to write identity file: %w", err)
		}
		createdIdentity = true
		recs = []*age.HybridRecipient{id.Recipient()}
	case idStatErr == nil:
		var ids []*age.HybridIdentity
		ids, err = a.unlockIdentities(idFile)
		if err != nil {
			return err
		}
		for _, id := range ids {
			recs = append(recs, id.Recipient())
		}
	default:
		return idStatErr
	}

	backupReminder := func() {
		_, _ = fmt.Fprintf(a.stderr, "bpass: IMPORTANT: back up your AGE-SECRET-KEY-PQ-1... key (or %s and its passphrase) offline.\n", idFile)
		_, _ = fmt.Fprintln(a.stderr, "bpass: losing the identity or passphrase permanently loses access to all secrets.")
	}
	failAfterIdentity := func(cause error) error {
		if createdIdentity {
			_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: new identity WAS created at %s, but store setup failed: %v\n", idFile, cause)
			backupReminder()
			return errSilent
		}
		return cause
	}

	if err = os.MkdirAll(storeDir, 0o700); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to create store directory: %w", err))
	}
	if err = os.Chmod(storeDir, 0o700); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to restrict store directory permissions: %w", err))
	}
	recFile := filepath.Join(storeDir, ".age-recipients")
	if err = writeFileAtomic(recFile, formatRecipientsFile(recs)); err != nil {
		return failAfterIdentity(fmt.Errorf("failed to write .age-recipients: %w", err))
	}

	if err = gitInit(storeDir); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: identity (%s) and store (%s/.age-recipients) WERE created, but git init failed: %v\n", idFile, storeDir, err)
		backupReminder()
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: fix git setup, then run: git -C %s init, ensure '*.age binary' is in .gitattributes, configure user.name/user.email, and commit .age-recipients and .gitattributes.\n", shellQuote(storeDir))
		return errSilent
	}
	if err = ensureAgeBinaryGitAttributes(storeDir); err != nil {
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
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		name := strings.TrimSuffix(relSlash, ".age")
		if prefix == "" || name == prefix || relSlash == prefix || strings.HasPrefix(name, prefix+"/") {
			names = append(names, name)
		}
		return nil
	})
	if err != nil {
		return err
	}

	slices.Sort(names)
	for _, n := range names {
		if _, err = fmt.Fprintln(a.stdout, n); err != nil {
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
	name, absPath, _, err := resolveSecretArg(root, args[0])
	if err != nil {
		return err
	}
	ct, err := readRegularNoFollow(absPath, maxCiphertextSize, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", name)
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

func checkCreateNameAllowed(name, absPath string) error {
	if !hasAgeSuffixFold(name) {
		return nil
	}
	_, err := os.Lstat(absPath)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("refusing to create secret %q: secret names must not end with \".age\" (omit the extension)", name)
	}
	return err
}

func (a *app) cmdEdit(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass edit <name>")
	}
	if !a.isTerminal() {
		return errors.New("edit requires a terminal")
	}

	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err = checkStoreGitRoot(root); err != nil {
		return err
	}
	idFile, err := a.identityFile()
	if err != nil {
		return err
	}
	name, absPath, relPath, err := resolveSecretArg(root, args[0])
	if err != nil {
		return err
	}
	if err = checkCreateNameAllowed(name, absPath); err != nil {
		return err
	}
	if err = checkNoSubdirRecipients(root, name); err != nil {
		return err
	}
	if err = checkAgeBinaryAttr(root, relPath); err != nil {
		return err
	}
	if err = checkGitMutationState(root); err != nil {
		return err
	}

	ed, err := prepareEditor(a)
	if err != nil {
		return err
	}

	tempBase, ramBacked, err := resolveTempBase(a.getenv)
	if err != nil {
		return err
	}
	if err = checkTempBaseSafe(tempBase); err != nil {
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

	if st, stErr := gitStatusPorcelain(root); stErr == nil && st != "" {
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
	if err = verifyExactRecipients(fileRecs, idRecs); err != nil {
		return err
	}

	var origCT, origPT []byte
	origCT, err = readRegularNoFollow(absPath, maxCiphertextSize, false)
	switch {
	case err == nil:
		origPT, err = decryptSecret(origCT, ids)
		if err != nil {
			return err
		}
		defer clear(origPT)
	case !errors.Is(err, os.ErrNotExist):
		return err
	default:
		if err = checkCreateNameAllowed(name, absPath); err != nil {
			return err
		}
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
	if editErr != nil {
		if crashSig := exitSignal(editErr); crashSig != nil && crashSig != syscall.SIGHUP && crashSig != syscall.SIGTERM && crashSig != syscall.SIGQUIT {
			edited, readErr := readRegularNoFollow(tmp.path, maxSecretSize, false)
			unchanged := readErr == nil && ((origCT == nil && len(edited) == 0) || (origCT != nil && bytes.Equal(edited, origPT)))
			clear(edited)
			if unchanged {
				a.removeTempOrWarn(tmp)
				return fmt.Errorf("editor terminated by signal %v; no changes", crashSig)
			}
			return preserveErr(fmt.Sprintf("editor terminated unexpectedly by signal %v", crashSig), editErr)
		}
		if termSig == nil {
			a.removeTempOrWarn(tmp)
			return fmt.Errorf("editor exited with error (%w); edits discarded", editErr)
		}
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
	if termSig != nil && len(edited) == 0 {
		a.removeTempOrWarn(tmp)
		return fmt.Errorf("edited temporary file is empty after %v (possible interrupted write); refusing to overwrite %s", termSig, name)
	}

	if _, _, err = resolveSecretPath(root, name); err != nil {
		return preserveErr("secret path changed unsafely during edit", err)
	}
	if err = checkNoSubdirRecipients(root, name); err != nil {
		return preserveErr("subdirectory recipients appeared during edit", err)
	}
	curRecData, err := readRegularNoFollow(recPath, maxCiphertextSize, false)
	if err != nil || !bytes.Equal(curRecData, recData) {
		return preserveErr("concurrent modification detected", errors.New(".age-recipients changed on disk while editing"))
	}
	if err = checkStoreGitRoot(root); err != nil {
		return preserveErr("git repository state changed during edit", err)
	}
	if err = checkGitMutationState(root); err != nil {
		return preserveErr("git state changed during edit", err)
	}
	if err = checkAgeBinaryAttr(root, relPath); err != nil {
		return preserveErr("git attributes changed during edit", err)
	}
	if origCT == nil {
		if _, statErr := os.Lstat(absPath); !errors.Is(statErr, os.ErrNotExist) {
			return preserveErr("concurrent modification detected", errors.New("secret was created while editing"))
		}
	} else {
		curCT, curErr := readRegularNoFollow(absPath, maxCiphertextSize, false)
		if curErr != nil || !bytes.Equal(curCT, origCT) {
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
		verified, decErr := decryptSecret(newCT, []*age.HybridIdentity{id})
		if decErr != nil {
			return preserveErr(fmt.Sprintf("post-encryption self-check failed for identity #%d", i+1), decErr)
		}
		ok := bytes.Equal(verified, edited)
		clear(verified)
		if !ok {
			return preserveErr(fmt.Sprintf("post-encryption self-check mismatch for identity #%d", i+1), errors.New("decrypted bytes differ from edited plaintext"))
		}
	}
	clear(ids)
	if err = os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return preserveErr("failed to create secret directory", err)
	}
	if err = writeFileAtomic(absPath, newCT); err != nil {
		return preserveErr("failed to save encrypted secret", err)
	}

	a.removeTempOrWarn(tmp)

	sha, err := gitCommitPaths(root, "Save secret: "+name, []string{relPath}, []string{relPath})
	if err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: encrypted secret WAS saved on disk (%s), but git commit failed: %v\n", relPath, err)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: run 'bpass git status' to inspect and commit manually.")
		return errSilent
	}
	blobMatches, blobErr := gitBlobMatchesHEAD(root, relPath)
	if blobErr != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: encrypted secret WAS saved on disk (%s) and committed (%s), but verifying the committed git blob failed: %v\n", relPath, sha, blobErr)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: do not push until you verify the committed blob in HEAD matches the on-disk file.")
		return errSilent
	}
	if !blobMatches {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: encrypted secret WAS saved on disk (%s), but the committed git blob (%s) does not match the on-disk file\n", relPath, sha)
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: do not push; remove any git filter/attribute altering .age files (for example filter=, git-lfs, or core.attributesFile), then run:\n  bpass git add --renormalize -- %s && bpass git commit --only -m \"Repair blob\" -- %s\nOther .age files committed under the same filter may also be affected.\n", shellQuote(relPath), shellQuote(relPath))
		return errSilent
	}
	_, _ = fmt.Fprintf(a.stderr, "bpass: saved %s (%s)\n", name, sha)
	return nil
}

func (a *app) cmdRm(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bpass rm <name>")
	}
	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err = checkStoreGitRoot(root); err != nil {
		return err
	}
	name, absPath, relPath, err := resolveSecretArg(root, args[0])
	if err != nil {
		return err
	}
	if err = checkNoSymlinkFile(absPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", name)
		}
		return err
	}
	if err = checkAgeBinaryAttr(root, relPath); err != nil {
		return err
	}
	if err = checkGitMutationState(root); err != nil {
		return err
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
		return fmt.Errorf("refusing to remove %s: committed git blob does not match on-disk file (possible EOL conversion; if bpass show %s succeeds, run bpass git add --renormalize -- %s and commit before removing)", name, shellQuote(name), shellQuote(relPath))
	}
	if st, stErr := gitStatusPorcelain(root); stErr == nil && st != "" {
		_, _ = fmt.Fprintln(a.stderr, "bpass: warning: store has unrelated pending git changes")
	}

	if err = os.Remove(absPath); err != nil {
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
	root, err := a.openStore()
	if err != nil {
		return err
	}
	if err = checkStoreGitRoot(root); err != nil {
		return err
	}
	oldName, oldAbs, oldRel, err := resolveSecretArg(root, args[0])
	if err != nil {
		return err
	}
	newName, newAbs, newRel, err := resolveSecretArg(root, args[1])
	if err != nil {
		return err
	}
	if oldName == newName {
		return errors.New("source and destination secret names are identical")
	}
	if hasAgeSuffixFold(newName) {
		return fmt.Errorf("refusing to move to %q: secret names must not end with \".age\" (omit the extension)", newName)
	}
	if err = checkNoSubdirRecipients(root, oldName); err != nil {
		return err
	}
	if err = checkNoSubdirRecipients(root, newName); err != nil {
		return err
	}
	if err = checkAgeBinaryAttr(root, oldRel); err != nil {
		return err
	}
	if err = checkAgeBinaryAttr(root, newRel); err != nil {
		return err
	}
	if err = checkGitMutationState(root); err != nil {
		return err
	}

	oldCT, err := readRegularNoFollow(oldAbs, maxCiphertextSize, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret %q not found", oldName)
		}
		return err
	}
	if !bytes.HasPrefix(oldCT, []byte(ageHeaderPrefix)) {
		return errInvalidAgeFile
	}
	if st, stErr := gitStatusPorcelain(root); stErr == nil && st != "" {
		_, _ = fmt.Fprintln(a.stderr, "bpass: warning: store has pending git changes")
	}

	inIndex := gitInIndex(root, oldRel)
	inHEAD := gitInHEAD(root, oldRel)

	if _, statErr := os.Lstat(newAbs); statErr == nil {
		return fmt.Errorf("destination secret %s already exists", newName)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err = os.MkdirAll(filepath.Dir(newAbs), 0o700); err != nil {
		return err
	}
	if err = os.Rename(oldAbs, newAbs); err != nil {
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
	blobMatches, blobErr := gitBlobMatchesHEAD(root, newRel)
	if blobErr != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: secret WAS moved on disk (%s -> %s) and committed (%s), but verifying the committed git blob failed: %v\n", oldRel, newRel, sha, blobErr)
		_, _ = fmt.Fprintln(a.stderr, "bpass: ERROR: do not push until you verify the committed blob in HEAD matches the on-disk file.")
		return errSilent
	}
	if !blobMatches {
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: secret WAS moved on disk (%s -> %s), but the committed git blob (%s) does not match the on-disk file\n", oldRel, newRel, sha)
		_, _ = fmt.Fprintf(a.stderr, "bpass: ERROR: do not push; if bpass show %s succeeds, remove any git filter/attribute altering .age files (for example filter=, git-lfs, or core.attributesFile), then run:\n  bpass git add --renormalize -- %s && bpass git commit --only -m \"Repair blob\" -- %s\nOther .age files committed under the same filter may also be affected.\n", shellQuote(newName), shellQuote(newRel), shellQuote(newRel))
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
	if err = checkStoreGitRoot(root); err != nil {
		_, _ = fmt.Fprintf(a.stderr, "bpass: %v\n", err)
		return 1
	}
	return gitPassthrough(a, root, args)
}
