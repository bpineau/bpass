# bpass

`bpass` is a minimal, single-user, standalone Go CLI secret manager built directly on `filippo.io/age` v1.4.0 using hybrid post-quantum encryption (`mlkem768x25519`).

It stores one binary `.age` file per secret (raw UTF-8 bytes) in a standard Git repository, keeping the on-disk format and identity file interoperable side-by-side with `gopass`, `passage`, and raw `age` v1.4.0.

## Install

Requires Go 1.26 or newer and `git`:

```sh
go install github.com/bpineau/bpass@latest
```

## Commands

- `bpass init` - Initialize a new store (refuses if `.age-recipients` or `.git` already exists). Creates a new passphrase-encrypted post-quantum identity file (scrypt work factor 19) if missing, or reuses an existing one without overwriting it.
- `bpass ls [prefix]` - List secrets sorted lexicographically (`.`-prefixed files/directories and symlinks are skipped).
- `bpass show <name>` - Decrypt `<name>.age` and write its exact bytes verbatim to `stdout`.
- `bpass edit <name>` - Edit or create `<name>.age` in a RAM-backed temporary file (`$BPASS_EDITOR`, `$VISUAL`, `$EDITOR`, or `vi`), verify recipients and optimistic concurrency, write atomically (`0600`), and commit strictly that path in Git.
- `bpass rm <name>` - Remove a committed secret (refuses if untracked or modified in Git), prune empty parent directories, and commit the removal.
- `bpass mv <old> <new>` - Move/rename a secret, prune empty parent directories, and commit the change.
- `bpass git <args...>` - Run `git` inside the store directory with `AGEDEBUG` and inherited repo-targeting `GIT_*` variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, etc.) stripped.

## Environment Variables

- **Store directory** (checked in order; `~/.password-store` is never probed):
  1. `BPASS_STORE_DIR`
  2. `PASSWORD_STORE_DIR`
  3. `$XDG_DATA_HOME/gopass/stores/root` (default `~/.local/share/gopass/stores/root`)
- **Identity file** (binary `age` scrypt-encrypted file, mode `0600`):
  1. `BPASS_IDENTITY_FILE`
  2. `$XDG_CONFIG_HOME/gopass/age/identities` (default `~/.config/gopass/age/identities`)
- **Editor**: `BPASS_EDITOR` -> `VISUAL` -> `EDITOR` -> `vi` (parsed with POSIX shell-word quoting, without invoking `/bin/sh -c`).
- **Temporary directory**: Linux requires `/dev/shm` to be a writable `tmpfs` (fail closed otherwise). Non-Linux platforms fail closed unless `BPASS_TMPDIR` is explicitly set. When `BPASS_TMPDIR` is not `tmpfs`, `bpass` warns on `stderr` and best-effort zero-fills temporary files before unlinking.

## Editor Hardening and Signals

When the editor binary resolves (via `LookPath` + `EvalSymlinks` and a `--version` check) to Vim or Neovim (`nvim`, `neovim`, `nvim.*`, `vi`, `vim`, `vimx`, `gvim`, `mvim`, `vim.*`), `bpass` prepends:

```text
-n -i NONE --cmd "<disable swap/backup/modeline/undo/shada-or-viminfo>" -c "<same>"
```

(`vim` variants also receive `-f` so GUI builds such as `gvim`, `mvim`, or `vim -g` stay in the foreground instead of forking.)

Important notes:
- These flags do **not** prevent Neovim/Vim plugins (LSPs, AI assistants, fuzzy pickers) from reading open buffers, nor prevent an `init.vim`/`.vimrc` that explicitly sets `modeline` from running a file modeline on load. Prefer `BPASS_EDITOR="nvim --clean"` or `BPASS_EDITOR="nvim -u $HOME/.config/nvim/secrets.lua"`.
- In quoted strings, expand `$HOME` in your shell rather than embedding a literal `~`.
- If the first word of your editor command is not recognized as Vim/Neovim (for example `env ... nvim`, `nano`, or a wrapper script), `bpass` prints a notice on `stderr` and adds no hardening flags. Any custom editor or wrapper script must block in the foreground until closed (for example `code --wait`).
- On `SIGHUP`, `SIGTERM`, or `SIGQUIT` during `edit` (such as an SSH disconnect or `Ctrl-\`), `bpass` waits for the editor to exit and saves/commits changes only if they were already written to the temporary file (for example via `:w`). If the editor crashes via another signal (such as `SIGKILL` or `SIGSEGV`) after `:w`, `bpass` preserves the modified temporary file and prints its recovery path instead of deleting it (note: if Neovim alone is killed with `SIGTERM`, it exits with status 1, which is indistinguishable from `:cq` and discards edits; a terminal hangup or `SIGTERM` sent to `bpass` saves `:w` edits). If a crash or `SIGKILL` leaves a `bpass-<pid>-*` directory behind, subsequent `bpass` commands warn on `stderr` with the exact recovery path. On Linux, `systemd-logind` defaults to `RemoveIPC=yes`, which can clean `/dev/shm` when you completely log out of all sessions: copy any preserved recovery file out of `/dev/shm` before logging out.

## Interoperability (`gopass`, `passage`, `age` v1.4.0)

`bpass` uses the exact same default store directory and encrypted identity file path as `gopass`, binary `.age` files with raw UTF-8 plaintext, and bare `age1pq1...` lines in root `.age-recipients` (never inline `#` comments).

- **`passage`**: works on the same store and identity file by setting:
  ```sh
  export PASSAGE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/gopass/stores/root"
  export PASSAGE_IDENTITIES_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/gopass/age/identities"
  # If your distribution's age is older than v1.3/v1.4, point to age v1.4.0:
  export PASSAGE_AGE=/usr/local/bin/age
  ```
- **Git binary attribute (`.gitattributes`)**: `bpass init` writes `*.age binary` in `.gitattributes` (matching `gopass`), and `edit`, `rm`, and `mv` refuse to operate unless `git check-attr text` reports `unset` for `.age` files. Without it, Git settings such as `core.autocrlf` or `* text=auto` can silently rewrite CRLF/LF bytes in small `.age` files and make them undecryptable. This also applies to existing `passage` stores, because `*.age diff=age` does not disable text conversion; add `*.age binary` (or `*.age -text`) to `.gitattributes` and commit it, then follow "Repairing converted `.age` files" below if `core.autocrlf` or `text=auto` was ever active.
- **Do NOT run `passage git init`** on a shared store: it writes `*.age diff=age` into `.gitattributes` and configures a decrypting `diff.age.textconv` filter in `.git/config`.
- **Prefer `bpass` or `gopass` for edits over `passage`**: `passage` writes ciphertext in place (`age -o`), whereas `bpass` and `gopass` write atomically via temp file + rename.
- **`gopass` notes**:
  - `gopass edit` normalizes CRLF/CR to LF and ensures a trailing newline; `bpass` preserves bytes verbatim.
  - `gopass` runs an unscoped `git commit` (sweeping other staged files); `bpass` always commits strictly with `git commit --only -- <paths>`.
  - `gopass` pins a TOFU hash of `.age-recipients`: if `.age-recipients` changes outside `gopass`, `gopass` prompts once for `gopass recipients ack`.
  - If `gopass` rewrites `~/.config/gopass/age/identities`, it uses scrypt work factor 18, which `bpass` reads cleanly (`scryptMaxWorkFactor = 20`).

## Security Model and Trade-Offs

- **Post-quantum hybrid only**: `bpass` only generates, parses, and encrypts to `mlkem768x25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) keys. Classic X25519, SSH, and `age` plugins are never used.
- **Exact `.age-recipients` match**: before saving on `edit`, `bpass` requires root `.age-recipients` to match the exact set of post-quantum public keys in the local identity file (single-user store; blocks silent third-party recipient injection). Subdirectory `.age-recipients` files are not supported and are refused on `edit` and `mv`.
- **No custom inner envelope**: to stay compatible with `gopass`, `passage`, and raw `age -d`, `bpass` stores raw UTF-8 plaintext inside standard `age` v1 files. As a consequence, plaintext byte length is visible (`age-inspect`), the symmetric `fileKey` is 128-bit (`age` v1 format), and protection against file-swapping, forgery, or Git rollback relies on single-user store integrity (no commit-signature or rollback-pin verification in v1).
- **Git work-tree and case safety**: `edit`, `rm`, `mv`, and `git` require the store directory to be a Git work-tree root (so mutations never commit into a parent repository). In addition, `edit`, `rm`, and `mv` refuse while a Git merge, cherry-pick, revert, or rebase is in progress (use `bpass git` to inspect or resolve it). On case-insensitive or normalization-insensitive filesystems, secret names differing only in letter case or Unicode normalization (NFC/NFD) from an existing entry are refused.
- **Deletion**: `bpass rm` commits a file removal; it does **not** scrub Git history or backups.
- **Temporary files**: Linux uses `/dev/shm` (`tmpfs`), which avoids normal disk writes, but `tmpfs` pages can still be swapped out if the host has unencrypted swap enabled.
- **Core dumps and process tracing**: `bpass` sets `RLIMIT_CORE = 0` at startup on Unix and also sets `PR_SET_DUMPABLE = 0` on Linux (skipping kernel core dumps even when `core_pattern` pipes to crash handlers like `apport` or `systemd-coredump`, and blocking same-UID `ptrace`/`/proc/<pid>/mem` reads while `bpass` runs). This protects `bpass` only: the editor is a separate process that also holds the plaintext, inherits `RLIMIT_CORE = 0` (ignored when `core_pattern` pipes to a program), and does not inherit `PR_SET_DUMPABLE`.

## Operational Recipes

### Change identity passphrase without writing the private key in clear to disk

Verify `age` is v1.4.0 first (`age --version`), and set `secret` to an existing secret name in your store:

```sh
id="${XDG_CONFIG_HOME:-$HOME/.config}/gopass/age/identities"
secret="example/entry"
(umask 077 &&
 key=$(age -d "$id") &&
 printf '%s\n' "$key" | age -p -o "$id.new" &&
 BPASS_IDENTITY_FILE="$id.new" bpass show "$secret" > /dev/null &&
 cp -p "$id" "$id.old" &&
 mv "$id.new" "$id")
```

Notes:
- Every step is chained with `&&`: if decryption, re-encryption, or verification on a real secret fails, `"$id"` is never replaced.
- The decrypted key stays in shell memory (`printf` is a builtin in POSIX shells) and is never written in clear to disk.
- Pressing Enter with an empty passphrase at `age -p` autogenerates a secure passphrase instead of leaving the key unencrypted.
- `age -p` encrypts with scrypt work factor 18, which `bpass` reads cleanly.
- Existing copies (including `"$id.old"` and prior offline backups) still open with the old passphrase. Once you confirm everything works, remove `"$id.old"` and refresh all offline backups.

### Offline backup

The passphrase alone is **not** enough to recover your secrets, and the identity file is **not** stored inside the Git repository. Back up the identity file (or raw key) offline:

1. Copy `~/.config/gopass/age/identities` to at least two separate locations off the machine (for example, two offline USB drives or encrypted backups).
2. Print or write down the 77-character `AGE-SECRET-KEY-PQ-1...` line obtained via `age -d ~/.config/gopass/age/identities` and store it in a physically secure location. Warning: this raw key decrypts every secret **without** a passphrase.
3. Verify at least one backup copy by decrypting a real secret:
   ```sh
   secret="example/entry"
   BPASS_IDENTITY_FILE=/path/to/backup/identities bpass show "$secret" > /dev/null
   ```

Notes:
- You only need to refresh your backups if you rotate the identity key or change its passphrase (not when adding or editing secrets).
- Prefer an ASCII passphrase: non-ASCII accented characters can be encoded differently (NFC vs NFD) across keyboards or operating systems and cause decryption to fail.
- Losing both the identity file/key and its passphrase permanently loses access to all encrypted secrets.

### Repairing converted `.age` files

If an existing store lacked `*.age binary` in `.gitattributes` while `core.autocrlf` or `* text=auto` was enabled, never run a bare `git add --renormalize`: on a checkout damaged by `core.autocrlf=true`, a bare renormalize commits the damaged working-tree files over the good blobs in `HEAD`.

Instead, run this from the store root directory. It first commits `*.age binary`, restores any working-tree `.age` file whose `age` header line was converted to CRLF from `HEAD`, and only then renormalizes any commit-damaged blobs (where the working copy is intact and `HEAD` was altered by `core.autocrlf=input`):

```sh
(umask 077 &&
 printf '\n*.age binary\n' >> .gitattributes &&
 git add -- .gitattributes &&
 git commit -q --only -m "Mark .age files as binary" -- .gitattributes &&
 find . -path ./.git -prune -o -type f -name '*.age' -exec sh -c '
   for f do
     head -n 1 "$f" | grep -q "$(printf "\r")" || continue
     git cat-file blob "HEAD:$f" > "$f.tmp" && mv "$f.tmp" "$f" || { rm -f "$f.tmp"; exit 1; }
   done' _ {} + &&
 git add --renormalize -- '*.age' &&
 { git diff --cached --quiet -- '*.age' || git commit -q --only -m "Repair converted .age files" -- '*.age'; })
```

Note: if a secret was damaged in **both** `HEAD` and the working tree (for example committed under `core.autocrlf=input` and then checked out elsewhere under `core.autocrlf=true`), restore the good blob from an earlier commit in Git history or from an unaffected clone.
