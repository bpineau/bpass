# AGENTS.md

Guidelines for agents and contributors modifying `bpass`.

## Priority Order and Constraints

When trade-offs arise, follow this priority order:
1. **Data integrity and recoverability**: never lose or silently corrupt a secret or identity file; every stored secret must remain decryptable as long as the user holds the identity file and passphrase.
2. **Cryptographic and operational security**: fail closed; never leak plaintext, passphrases, or private keys.
3. **Interoperability**: stay on-disk compatible with `gopass`, `passage`, and `age` v1.4.0.
4. **Simplicity and auditability**: keep the codebase small, readable, and easy to verify.

Hard constraints:
- **Pure Go, minimal dependencies**: do not add dependencies beyond `filippo.io/age` v1.4.0 and its transitives (`filippo.io/hpke`, `golang.org/x/{crypto,sys,term}`).
- **Public repository**: never commit personal hostnames, domains, IPs, private local paths, or infrastructure details anywhere in code, tests, docs, or commit messages.
- **Plain ASCII punctuation**: use `-`, `'`, `"` in all repository files (no em-dashes, en-dashes, or curly quotes).
- **Stable CLI and format**: preserve the CLI surface (`init`, `ls`/`list`, `show`, `edit`, `rm`, `mv`, `git`, `touchid`, `completion bash`) and raw-byte binary `.age` files unless explicitly asked to change them.

## Codebase Map

- `main.go`: CLI dispatch, `app` dependency-injection struct, startup `hardenProcess()`, leftover temp scan.
- `commands.go`: core subcommands (`cmdInit`, `cmdLs`, `cmdShow`, `cmdEdit`, `cmdRm`, `cmdMv`, `cmdGit`).
- `completion.go`: `bpass completion bash` self-contained Bash 3.2/5.x completion script (zero decryption, `%q`-escaped candidates).
- `crypto.go`: PQ-only identity generation/parsing, scrypt cap (`scryptMaxWorkFactor = 20`), `.age-recipients` parsing/matching, encrypt/decrypt, error scrubbing.
- `paths.go`: store/identity path resolution, secret name validation, symlink/non-regular rejection (`readRegularNoFollow`), exact-case/NFC-NFD checks (`checkExactCase`), atomic writes (`writeFileAtomic`), empty-dir pruning.
- `git.go`: `gitRun` (isolated env + `LC_ALL=C`), store-root check, in-progress/unmerged op check, `.gitattributes` guards, scoped `--literal-pathspecs` + `--only` commits, `gitPassthrough`.
- `editor.go`: POSIX shell-word parsing, Vim/Neovim detection and hardening flags, signal/exit handling (`editorExitSignalGrace`).
- `temp.go`, `temp_linux.go`, `temp_other.go`: fail-closed RAM temp dir (`/dev/shm` `tmpfs` on Linux; explicit `BPASS_TMPDIR` elsewhere), recursive zero-fill, leftover PID scanning, `hardenProcess()`.
- `touchid_darwin.go`, `touchid_other.go`: optional macOS Touch ID passphrase wrapper via `filippo.io/age/plugin` (`age-plugin-se` v0.3.0+ `mlkem768p256tagv2` only); `!darwin` stub.
- `tty.go`: `/dev/tty` passphrase prompt with termios echo restoration on signals and optional macOS Touch ID unlock hook.

## Subtle Pitfalls and Non-Negotiable Invariants

### Cryptography and Identity Safety
- **PQ hybrid only**: only accept `age.HybridIdentity` (`AGE-SECRET-KEY-PQ-1...`) and `age.HybridRecipient` (`age1pq1...`). Never silently accept classic X25519, SSH keys, or plugins for secrets or `.age-recipients`.
- **macOS Touch ID passphrase wrapper (`touchid_darwin.go`)**: uses only `filippo.io/age/plugin` (never `filippo.io/age/tag`, which would pull `filippo.io/nistec` into `go.mod`). Must restrict plugin name to `se`, require stanza `["mlkem768p256tagv2"]` (refusing non-PQ `p256tagv2`), call `os.Unsetenv("AGEDEBUG")` before any plugin call (`AGEDEBUG=plugin` leaks the file key to stderr), pass a non-nil `ClientUI` with `RequestValue: nil` and `Confirm: nil` plus sanitized `DisplayMessage`, use `a.getenv` everywhere (never `os.Getenv`), skip Touch ID when `BPASS_IDENTITY_FILE`, `BPASS_NO_TOUCHID`, or `SSH_*` is set, and fall back cleanly to `/dev/tty` on failure/cancel/stale passphrase.
- **`.age-recipients` syntax**: root `.age-recipients` must contain bare `age1pq1...` lines (no inline `#` comments; `gopass` and `age -R` diverge on comments) and must match the exact set of local identity public keys. Refuse subdirectory `.age-recipients`.
- **Error scrubbing and memory hygiene**: never include decrypted plaintext, passphrases, or raw identity/key bytes in error messages or logs; `clear(...)` sensitive byte slices after use. Keep `scryptWorkFactor = 19` for `init` and `scryptMaxWorkFactor = 20` on decrypt (so scrypt-18 identities from `gopass`/`age -p` work while DoS work factors are rejected).
- **Round-trip decrypt check on `edit`**: in `cmdEdit`, after encrypting `newCT`, decrypt `newCT` with **each** local identity individually and verify `bytes.Equal(verified, edited)` BEFORE calling `writeFileAtomic`. Only `clear(ids)` after this check succeeds; on any failure, route through `preserveErr` without touching the existing `.age` file.
- **Frozen golden fixtures (`testdata/golden/`)**: **never regenerate golden fixtures to make a failing test pass.** A failure indicates potential backward-compatibility breakage on existing user stores; if a future format change is intentional, add new fixture files alongside the existing ones. Keep `*.age binary` and `testdata/golden/** -text` in root `.gitattributes` so Git never alters committed fixtures on checkout.
- **Never overwrite identity on `init`**: check existence before prompting and again before writing; tighten existing store directory permissions to `0o700` so `.git/` is never left world-readable.

### Git Isolation, EOL Corruption, and Scoped Commits
- **Strip interfering env vars**: `gitEnv()` must strip `AGEDEBUG`, repo-targeting vars (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`, `GIT_PREFIX`, `GIT_SUPER_PREFIX`, `GIT_QUARANTINE_PATH`), global pathspec overrides (`GIT_ICASE_PATHSPECS`, `GIT_GLOB_PATHSPECS`, `GIT_NOGLOB_PATHSPECS`, `GIT_LITERAL_PATHSPECS`), and `GIT_ATTR_SOURCE`. Passing `GIT_ICASE_PATHSPECS=1` otherwise crashes every `git --literal-pathspecs` call, and `GIT_ATTR_SOURCE` can bypass `.gitattributes` checks from an old commit.
- **Force `LC_ALL=C` / `LANGUAGE=C` in `gitRun`**: localized Git breaks English stderr checks (such as `"not a git repository"` in `checkStoreGitRoot`). Keep user locale in `gitPassthrough`.
- **Always scope commits**: pass `--literal-pathspecs` and `git commit --only -- <paths>` so unrelated staged files are never swept and glob characters in secret names are treated literally.
- **Store root check**: use `git rev-parse --is-inside-work-tree --show-prefix` rather than comparing `EvalSymlinks` against `--show-toplevel` (which breaks on case-mismatched paths on macOS).
- **In-progress Git operations and detached `HEAD`**: `checkGitMutationState` calls `gitInProgressOp` (`MERGE_HEAD`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, `rebase-merge`, `rebase-apply`, `BISECT_LOG`, `sequencer`, and `git ls-files --unmerged`) and then checks `git symbolic-ref -q HEAD` (refusing detached `HEAD` with exit code 1 and any other Git error). Call `checkGitMutationState` at all 4 mutation sites (`cmdEdit` pre/post-editor, `cmdRm`, `cmdMv`), and keep `bpass git` allowed so the user can resolve state or create a branch (`bpass git switch -c <branch>`).
- **`.gitattributes` EOL corruption trap**:
  - Small binary `.age` files can lack NUL bytes and look like text to Git. Without `*.age binary` (`text=unset`), `core.autocrlf=input` corrupts blobs in `HEAD` while leaving the working copy intact and `git status` clean; `core.autocrlf=true` corrupts working copies on checkout while leaving `HEAD` intact.
  - **Never recommend bare `git add --renormalize`** as a generic fix: on a checkout-damaged clone it commits damaged working copies over intact `HEAD` blobs.
  - Always query `gitAttrText` with `GIT_ATTR_NOSYSTEM=1` and `-c core.attributesFile=/dev/null` so host-system (`/etc/gitattributes`) and host-global attributes never mask a missing repo `.gitattributes`.
  - In `ensureAgeBinaryGitAttributes`, never rely on `git check-attr` alone (`GIT_TEMPLATE_DIR` `info/attributes` or anchored `/*.age binary` rules can mask missing portable rules): check `.gitattributes` on disk (`hasPortableAgeAttrRule`) AND verify `gitAttrText` returns `"unset"` for both `"secret.age"` and `"sub/secret.age"`.
  - Remember Git's index fallback: deleting `.gitattributes` from disk without `git rm` still allows `git check-attr` to read the indexed file.
  - On `cmdRm`, clean `git status` is insufficient: also verify `gitBlobMatchesHEAD` (`git hash-object --no-filters` vs `git --literal-pathspecs ls-tree -z HEAD -- <rel>`, requiring a single regular `100644`/`100755` blob so NFD names precomposed to NFC under macOS `core.precomposeunicode` match cleanly while symlinks/trees are rejected). On `cmdEdit` and `cmdMv`, call `gitBlobMatchesHEAD` after `gitCommitPaths` so clean filters (such as `filter=lfs` or global `core.attributesFile` filters) cannot silently commit altered blobs while reporting success; print POSIX single-quoted (`shellQuote`) path-scoped `bpass git add --renormalize -- <rel>` repair guidance (never bare `--renormalize`).
  - On `cmdMv`, validate the source via `readRegularNoFollow` + `ageHeaderPrefix` (matching `cmdShow`) before moving so `core.autocrlf=true`-damaged working copies or non-age files are not committed, and check `os.Lstat(newAbs)` after `gitInIndex`/`gitInHEAD` right before `os.MkdirAll`/`os.Rename`.

### Paths, Symlinks, and Filesystem Aliasing
- **No symlinks or special files**: validate every path component and open files via `readRegularNoFollow` (`O_NOFOLLOW|O_NONBLOCK` + `f.Stat()` on the open fd) to prevent TOCTOU and FIFO hangs. Skip non-regular entries in `cmdLs`.
- **Case and Unicode NFC/NFD aliasing (macOS APFS and Linux)**: `os.Lstat` succeeds for wrong case (`EMAIL` vs `email`) and precomposed vs decomposed Unicode equivalents (NFC/NFD) on macOS APFS, while returning `ErrNotExist` on case-sensitive Linux. `checkExactCase` must match `os.ReadDir` names verbatim (identifying aliases via `strings.EqualFold` or `os.SameFile(fi, entryInfo)`), and `checkNoCaseCollision` must check `os.ReadDir` on `ErrNotExist` so Linux also rejects new case-colliding names while keeping pre-existing files readable (NFC/NFD aliasing is detected on normalizing filesystems like APFS; Linux does not normalize NFC/NFD without `x/text`).
- **Symlinked temp/system roots**: canonicalize paths with `EvalSymlinks` before walking parent directories (for example `/var` -> `/private/var` on macOS in `pruneEmptyDirs`).
- **Secret name validation**: reject path traversal, leading `.` segments, control characters, `unicode.Bidi_Control`, and cross-platform/VCS reserved names.
- **Trailing `.age` lookup order (`resolveSecretArg`)**: `resolveSecretArg` must check `<arg>.age` before validating the stripped name, so every name printed by `bpass ls` stays reachable (or fails closed with an ambiguity error naming both `<stripped>` and `<arg>.age` if both exist); only creating/moving to new canonical names ending in `.age` (case-insensitive) is refused.

### Temp Files, Editors, and POSIX Signals
- **Prepare editor before temp files**: call `prepareEditor` (including `vim --version` probing) BEFORE prompting for the passphrase or creating the temp file, so `Ctrl-C` before the editor opens never leaves plaintext behind.
- **Full-lifetime signal handling in `cmdEdit`**: catch `SIGINT`, `SIGHUP`, `SIGTERM`, and `SIGQUIT` across the **entire** temp-file lifetime, including saving and committing after the editor exits (a second `SIGHUP` on terminal drop otherwise kills `bpass` mid-save).
- **Single-CPU signal race**: under `GOMAXPROCS=1`, a child process can exit non-zero before Go delivers `SIGINT`/`SIGHUP`/`SIGTERM`/`SIGQUIT` to `bpass`. Keep the `editorExitSignalGrace` (250ms) wait in `preparedEditor.run` and on plugin errors inside `decryptTouchIDPassphraseWithTTY` (so `Ctrl-C` during a Touch ID wait cancels instead of falling through to the passphrase prompt).
- **Crash vs deliberate abort**: discard edits on normal non-zero exit (such as `:cq`), but preserve modified plaintext on crash signals (`SIGKILL`/`SIGSEGV`, even if `bpass` already received `SIGHUP`/`SIGTERM`/`SIGQUIT`) or save failures. Before claiming a file is preserved, verify with `os.Lstat` that the editor did not delete it; if deleted, clean up the empty temp dir. If `SIGHUP`/`SIGTERM`/`SIGQUIT` leaves an empty 0-byte temp file when editing an existing non-empty secret (`termSig != nil && len(edited) == 0` after the unchanged check), clean up the empty temp dir and refuse to overwrite (intentional non-signal emptying with `termSig == nil` stays allowed).
- **Post-editor re-verification**: an edit session can stay open for hours. After the editor exits, re-verify `resolveSecretPath`, `checkNoSubdirRecipients`, `.age-recipients` byte equality, `checkStoreGitRoot`, `checkGitMutationState`, `checkAgeBinaryAttr`, and optimistic-concurrency ciphertext bytes.
- **Passphrase TTY hygiene**: `readPassphraseTTY` must catch `SIGINT`, `SIGHUP`, `SIGTERM`, `SIGQUIT`, and `SIGCONT` (never `signal.Ignore(SIGTSTP)` + `signal.Reset`, which leaves `SIGTSTP` ignored in Go and breaks `Ctrl-Z` in child `vim`) and always restore terminal echo (never dump a Go stack trace on `Ctrl-\` leaving echo disabled or echo the passphrase after `Ctrl-Z` + `fg`).
- **Temp base safety, leftover scanning, and cleanup**: `checkTempBaseSafe` rejects world-writable temp bases lacking the sticky bit (`0o002` without `os.ModeSticky`, while allowing `1777` sticky and `0775` user dirs) on `cmdEdit`/`newSecretTemp` ONLY (never inside `resolveTempBase`, so `scanLeftoverTempDirs` still warns about leftover recovery files in a `0777` dir). `scanLeftoverTempDirs` must treat both `ESRCH` and `EPERM` from `kill(pid, 0)` as "owner process gone" (`EPERM` means the PID was reused by another UID). `secretTemp.remove()` must zero-fill recursively before `os.RemoveAll`, and cleanup failures must warn (`removeTempOrWarn`).
- **OS hardening**: keep `hardenProcess()` setting `RLIMIT_CORE = 0` on Unix and `PR_SET_DUMPABLE = 0` on Linux (needed when `/proc/sys/kernel/core_pattern` pipes to `apport`/`systemd-coredump` and to block same-UID `ptrace`/`/proc/<pid>/mem`). Keep build tags clean for `darwin`, `linux`, `freebsd`, and `openbsd`.

## Testing and Verification

### Standard Verification Gate
Run `make check` before every commit. It enforces:
- `make fmt`: `gofmt -l .` must be empty.
- `make ascii`: plain ASCII punctuation across all repo text files (`*.go`, `README.md`, `AGENTS.md`, `LICENSE`, `go.mod`, `Makefile`, `.golangci.yml`, `.gitignore`, `.gitattributes`, `.github/workflows/ci.yml`, `testdata/golden/README.md`, and golden text dotfiles).
- `make mod`: `go mod tidy -diff`.
- `make vet`: `go vet ./...` across `darwin`, `linux`, `freebsd`, and `openbsd`.
- `make lint`: `golangci-lint run ./...` (`darwin` + `linux`, configured via `.golangci.yml` with `govet` `enable-all` including strict `shadow`, `unusedwrite`, `nilness`, plus `modernize`, `staticcheck`, `errorlint`, `gocritic`, `predeclared`, `unparam`, `ineffassign`, etc.), standalone `staticcheck ./...` (`darwin` + `linux`), and `gopls check -severity=hint *.go` (must produce zero diagnostics).
- `make vuln`: `govulncheck ./...`.
- `make test`: `go test -race -gcflags=golang.org/x/crypto/scrypt=-race=false -timeout 5m ./...`.
- `make build-check`: `darwin/arm64` and `linux/amd64` cross-builds (without leaving build artifacts in the working tree).

GitHub Actions (`.github/workflows/ci.yml`) runs these same checks on pull requests and pushes to `master`, plus the full `-race` test suite with live `age` v1.4.0 and `gopass` interop, hostile Git config tests, and `-test.cpu 1` signal tests on both `ubuntu-latest` and `macos-latest`.

### Subtle Testing Traps
- **Silent interop skips**: `TestInteropAgeV140`, `TestInteropGopass`, and `TestGoldenCrossToolInterop` skip silently when `age` v1.4.x or `gopass` is not in `PATH` (in CI or when `BPASS_TEST_*_BIN` is set, `TestGoldenCrossToolInterop` fails closed). Pass `BPASS_TEST_AGE_BIN` and `BPASS_TEST_GOPASS_BIN` whenever changing crypto, paths, `.age-recipients`, `.gitattributes`, or Git behavior, and explicitly report whether interop tests ran or were skipped.
- **Host Git config leakage**: host `core.hooksPath`, `core.attributesFile`, `GIT_TEMPLATE_DIR`, or non-English `LC_ALL` can silently mask bugs or break tests.
  - Pass `--template=` to `git clone` and set local `core.attributesFile /dev/null` / remove `.git/info/attributes` in negative attribute tests.
  - Override local `core.hooksPath` in hook failure tests.
  - Validate `.gitattributes` and `init` tests under a hostile environment where both `GIT_TEMPLATE_DIR/info/attributes` and `GIT_CONFIG_GLOBAL` (`core.attributesFile`) set `*.age binary`:
    ```sh
    d=$(mktemp -d)
    printf '*.age binary\n' > "$d/gattr"
    printf '[core]\n\tattributesFile = %s\n' "$d/gattr" > "$d/gcfg"
    mkdir -p "$d/tmpl/info" && printf '*.age binary\n' > "$d/tmpl/info/attributes"
    GIT_TEMPLATE_DIR="$d/tmpl" GIT_CONFIG_GLOBAL="$d/gcfg" go test -race -v -run 'TestGitAttributes|TestInitReuseAndRefuse|TestRmRefusesStaleAlteredBlobUntilRenormalized|TestCheckoutAutocrlfFixPreservesHead' ./...
    rm -rf "$d"
    ```
- **Racy-git timestamps**: writing and committing a file within the same second triggers Git's racy-git re-hashing on later `git status` calls. Backdate mtime (`os.Chtimes` by `-5s`) when reproducing stale cached-stat blob mismatches.
- **Single-CPU signal races**: after touching `editor.go` or `cmdEdit` signal handling, stress-test with `-test.cpu 1`:
  ```sh
  go test -race -test.cpu 1 -count=10 -run 'TestEditSurvivesSecondSIGHUPDuringSave|TestEditHandlesSIGQUIT|TestRunEditorSignals|TestEditCrashSignalAfterSIGHUPPreservesInsteadOfCommitting|TestEditEmptyAfterSignalRefusesOverwrite' ./...
  ```
- **Platform-specific coverage**: `/dev/shm` `tmpfs` checks (`temp_linux.go`) and `PR_SET_DUMPABLE = 0` only execute on Linux; case/NFC-NFD tests behave differently on case-sensitive Linux vs APFS macOS. Always state which OSes were actually executed.
