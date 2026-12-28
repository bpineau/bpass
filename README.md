# bpass

`bpass` is a minimal, single-user Go CLI secret manager built on `filippo.io/age` v1.4.0 with hybrid post-quantum encryption (`mlkem768x25519`).

It stores one binary `.age` file per secret (raw UTF-8 bytes) in a standard Git repository, interoperable side-by-side with `gopass`, `passage`, and `age` v1.4.0.

## Install

Requires Go 1.26+, `git`, and a Unix-like OS (Linux, macOS, or BSD):

```sh
go install github.com/bpineau/bpass@latest
```

### Bash Completion

Add to `~/.bashrc` (works on both Bash 3.2 and Bash 5.x):

```sh
eval "$(bpass completion bash)"
```

Or, if you use the `bash-completion` package, save to its completions directory:

```sh
mkdir -p ~/.local/share/bash-completion/completions
bpass completion bash > ~/.local/share/bash-completion/completions/bpass
```

## Commands

| Command | Description |
| --- | --- |
| `bpass init` | Initialize a new store (`.age-recipients`, `.gitattributes`, `.git`). Creates a passphrase-encrypted PQ identity (scrypt work factor 19) if missing, or reuses an existing one without overwriting. |
| `bpass ls [prefix]` | List secrets sorted lexicographically (alias: `bpass list`; skips `.`-prefixed entries, symlinks, and non-regular files). |
| `bpass show <name>` | Decrypt `<name>.age` and write its exact bytes to `stdout`. |
| `bpass edit <name>` | Create or edit `<name>.age` in a RAM-backed temp file, verify recipients/concurrency/decryption, write atomically (`0600`), and commit only that path. |
| `bpass rm <name>` | Remove a clean, tracked secret, prune empty parent directories, and commit only that removal. |
| `bpass mv <old> <new>` | Move/rename a secret, prune empty parent directories, and commit only the move. |
| `bpass git <args...>` | Run `git` in the store directory with `AGEDEBUG` and repo-targeting/pathspec `GIT_*` variables stripped. |
| `bpass touchid enable\|disable` | macOS only: enable or disable Touch ID unlock (wraps only the passphrase in the Secure Enclave via `age-plugin-se` v0.3.0+). |
| `bpass completion bash` | Print a self-contained Bash completion script for subcommands and secret names to `stdout`. |

Secret names omit `.age`, though a trailing `.age` filename suffix is accepted when unambiguous (if both `<name>.age` and `<name>.age.age` exist, `bpass` fails closed and asks you to disambiguate). New secrets whose canonical name ends in `.age` (case-insensitive) are refused.

## Environment Variables

- **Store directory** (first set wins; `~/.password-store` is never probed):
  `BPASS_STORE_DIR` -> `PASSWORD_STORE_DIR` -> `$XDG_DATA_HOME/gopass/stores/root` (default `~/.local/share/gopass/stores/root`).
- **Identity file** (binary `age` scrypt-encrypted file, mode `0600`):
  `BPASS_IDENTITY_FILE` -> `$XDG_CONFIG_HOME/gopass/age/identities` (default `~/.config/gopass/age/identities`).
- **Editor**: `BPASS_EDITOR` -> `VISUAL` -> `EDITOR` -> `vi` (POSIX shell-word quoting, no `/bin/sh -c`; expand `$HOME` in your shell rather than embedding literal `~`).
- **Temp directory**: Linux requires `/dev/shm` (`tmpfs`); other OSes require `BPASS_TMPDIR` (fail closed otherwise; on macOS with FileVault, add `export BPASS_TMPDIR="$TMPDIR"` to your shell profile so leftover recovery warnings also work). Non-`tmpfs` `BPASS_TMPDIR` warns on `stderr` and best-effort zero-fills temp files before removal.
- **macOS Touch ID**: optional local passphrase wrapper stored in `$XDG_CONFIG_HOME/bpass/` (default `~/.config/bpass/`, mode `0700`/`0600`). Requires `age-plugin-se` v0.3.0+ (`brew install age-plugin-se`). Automatically skipped over SSH (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`), when `BPASS_IDENTITY_FILE` is set (so backup and rotation checks always exercise your typed passphrase), or when `BPASS_NO_TOUCHID=1` (use this if you attach a local `tmux` session over SSH). Your store and `~/.config/gopass/age/identities` remain untouched and post-quantum; exclude `~/.config/bpass/` from backups and keep your printed `AGE-SECRET-KEY-PQ-1...` offline backup.

## Editor and Signals

- **Vim / Neovim hardening**: recognized Vim/Neovim binaries (`nvim`, `neovim`, `nvim.*`, `vi`, `vim`, `vimx`, `gvim`, `mvim`, `vim.*`) receive `-n -i NONE --cmd ... -c ...` to disable swap, backup, undo, modeline, and viminfo/shada (`vim` builds also get `-f` to stay in the foreground). These flags do **not** stop editor plugins or an explicit `set modeline` in your `init.vim`/`.vimrc`; prefer `BPASS_EDITOR="nvim --clean"` or a dedicated minimal config.
- **Other editors**: unrecognized commands print a notice on `stderr` without hardening flags and must block in the foreground until closed (for example `code --wait`).
- **Signals and crash recovery**: during `edit`, `SIGHUP`, `SIGTERM`, and `SIGQUIT` save and commit edits already written to the temp file (`:w`), unless the temp file is empty on an existing non-empty secret (possible interrupted in-place write; partial non-empty writes cannot be distinguished from deliberate edits). If the editor crashes (`SIGKILL`/`SIGSEGV`, even after `SIGHUP`/`SIGTERM`) or saving fails, modified plaintext is preserved in the temp dir with its recovery path printed, and subsequent runs warn about leftovers. On Linux, `systemd-logind` (`RemoveIPC=yes`) can clear `/dev/shm` on full logout, so copy preserved files out before logging out.

## Interoperability (`gopass`, `passage`, `age` v1.4.0)

`bpass` uses the same default store and identity paths as `gopass`, binary `.age` files, bare `age1pq1...` lines in root `.age-recipients`, and `*.age binary` in `.gitattributes`.

To point `passage` at the same store:

```sh
export PASSAGE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/gopass/stores/root"
export PASSAGE_IDENTITIES_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/gopass/age/identities"
export PASSAGE_AGE=/usr/local/bin/age # must be age v1.4.x
```

Notes:
- Do **not** run `passage git init` on a shared store (it writes `*.age diff=age` and a decrypting `diff.age.textconv`). `edit`, `rm`, and `mv` require `*.age binary` (or `*.age -text`) in `.gitattributes` so Git never applies CRLF/LF conversion to `.age` files.
- Prefer `bpass` or `gopass` for edits: `passage` writes ciphertext in place, whereas `bpass` and `gopass` write atomically. `bpass` preserves bytes verbatim and commits strictly with `git commit --only`.
- If `.age-recipients` changes outside `gopass`, `gopass` prompts once for `gopass recipients ack`. `bpass` reads scrypt work factors up to 20 (including work factor 18 written by `gopass` and `age -p`).

## Security Model

- **Post-quantum hybrid only**: `mlkem768x25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) only; classic X25519, SSH, and `age` plugins are never accepted.
- **Single-user exact recipients**: `edit` requires root `.age-recipients` to match the local identity keys, refuses subdirectory `.age-recipients`, and verifies round-trip decryption with every local identity before replacing the `.age` file.
- **Standard `age` v1 format**: raw UTF-8 plaintext without a custom envelope; plaintext byte length is visible (`age-inspect`), there is no signature or rollback check against swapped/forged files, and `bpass rm` commits a removal without scrubbing Git history.
- **Git and path guards**: `edit`, `rm`, `mv`, and `git` require a Git work-tree root. Mutations refuse during an active merge, rebase, cherry-pick, revert, bisect, sequencer, unmerged conflict, or detached `HEAD`, on symlinks/non-regular files, on case collisions across both case-insensitive and case-sensitive filesystems, and on Unicode (NFC/NFD) aliasing on normalizing filesystems such as macOS APFS. `mv` checks the `age` header before moving, and `edit` and `mv` verify that the committed `HEAD` blob matches on-disk ciphertext bytes after committing.
- **Process hardening**: `RLIMIT_CORE = 0` on Unix and `PR_SET_DUMPABLE = 0` on Linux (protects `bpass`, not the external editor); `tmpfs` pages can still hit unencrypted swap.

## Passphrase Rotation and Offline Backup

### Change identity passphrase

Verify `age --version` is `v1.4.x`, set `secret` to an existing entry, and run:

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

- Every step is chained with `&&`: if anything fails, `"$id"` is untouched. The decrypted key stays in shell memory (`printf` is a POSIX builtin) and never hits disk in clear.
- Pressing Enter at `age -p` autogenerates a passphrase rather than leaving the key unencrypted.
- Existing copies (including `"$id.old"` and old backups) still open with the old passphrase; delete `"$id.old"` and refresh offline backups after verifying.
- If macOS Touch ID unlock is enabled, re-wrap the new passphrase with `bpass touchid disable && bpass touchid enable`.

### Offline backup

The passphrase alone cannot recover your secrets (the identity file is **not** in Git), and a backup of the identity file is unusable if you forget the passphrase (only the printed raw key covers that case).

1. Copy `~/.config/gopass/age/identities` to at least two offline locations.
2. Print or write down the 77-character `AGE-SECRET-KEY-PQ-1...` line from `age -d ~/.config/gopass/age/identities` and store it securely (warning: it decrypts every secret **without** a passphrase).
3. Test a backup copy against a real secret:
   ```sh
   secret="example/entry"
   BPASS_IDENTITY_FILE=/path/to/backup/identities bpass show "$secret" > /dev/null
   ```

Prefer an ASCII passphrase (accented characters can differ between NFC and NFD across keyboards/OSes). Refresh backups only when the key or passphrase changes.
