# bpass

`bpass` is a minimal, single-user Go CLI secret manager built on `filippo.io/age` v1.4.0 with hybrid post-quantum encryption (`mlkem768x25519`).

It stores one binary `.age` file per secret in a standard Git repository, interoperable side-by-side with `gopass`, `passage`, and `age` v1.4.0.

## Install

Requires Go 1.26+, `git`, and Linux, macOS, or BSD:

```sh
go install github.com/bpineau/bpass@latest
```

Optional Bash completion (add to `~/.bashrc`):

```sh
eval "$(bpass completion bash)"
```

## Quick Start

```sh
# macOS/BSD: directory for plaintext during edits; use an encrypted disk (FileVault)
# and add this to your shell profile (Linux uses /dev/shm automatically)
export BPASS_TMPDIR="$TMPDIR"

# Create the store and a passphrase-encrypted post-quantum identity
# (then back it up: see "Offline backup" below)
bpass init

# Create or edit a secret (opens $EDITOR, commits on save)
bpass edit work/api-token

# List and read secrets
bpass ls
bpass show work/api-token

# Rename and sync with a Git remote
bpass mv work/api-token work/api-key
bpass git remote add origin git@example.com:user/secrets.git
bpass git push -u origin HEAD

# Delete a secret
bpass rm work/api-key
```

## macOS Touch ID

Unlock locally with Touch ID instead of typing your passphrase. Your store and identity file stay unchanged; only the passphrase is wrapped in the Secure Enclave under `~/.config/bpass/` via `age-plugin-se` v0.3.0+.

```sh
brew install age-plugin-se

# Prompts for your passphrase once and verifies Touch ID unlock
bpass touchid enable

# Use bpass normally (falls back to passphrase prompt on cancel or over SSH)
bpass show work/api-key

# Bypass Touch ID for one command (for example inside tmux attached over SSH)
BPASS_NO_TOUCHID=1 bpass show work/api-key

# Remove local Touch ID files
bpass touchid disable
```

Exclude `~/.config/bpass/` from backups and keep an offline backup of your identity and recovery key.

## Commands

| Command | Description |
| --- | --- |
| `bpass init` | Initialize the store and post-quantum identity |
| `bpass ls\|list [prefix]` | List secrets |
| `bpass show <name>` | Print decrypted secret to `stdout` |
| `bpass edit <name>` | Create or edit a secret and commit |
| `bpass rm <name>` | Remove a secret and commit |
| `bpass mv <old> <new>` | Move or rename a secret and commit |
| `bpass git <args...>` | Run `git` in the store directory |
| `bpass touchid enable\|disable` | Enable or disable Touch ID unlock (macOS) |
| `bpass completion bash` | Print Bash completion script |

## Environment Variables

| Variable | Default / Fallback | Purpose |
| --- | --- | --- |
| `BPASS_STORE_DIR` | `PASSWORD_STORE_DIR`, then `~/.local/share/gopass/stores/root` | Secret store directory |
| `BPASS_IDENTITY_FILE` | `~/.config/gopass/age/identities` | Encrypted PQ identity file (`0600`) |
| `BPASS_EDITOR` | `VISUAL`, `EDITOR`, `vi` | Editor command (e.g. `nvim --clean`, `code --wait`) |
| `BPASS_TMPDIR` | `/dev/shm` on Linux (required on macOS/BSD) | Temp directory for `edit` |
| `BPASS_NO_TOUCHID` | unset | Set to `1` to skip macOS Touch ID |

`XDG_DATA_HOME` and `XDG_CONFIG_HOME` override `~/.local/share` and `~/.config`.

## Interoperability (`gopass`, `passage`, `age` v1.4.0)

`bpass` shares `gopass`'s default store and identity paths, bare `age1pq1...` lines in root `.age-recipients`, and `*.age binary` in `.gitattributes`.

To point `passage` at the same store:

```sh
export PASSAGE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/gopass/stores/root"
export PASSAGE_IDENTITIES_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/gopass/age/identities"
export PASSAGE_AGE=/usr/local/bin/age # must be age v1.4.x
```

- Do **not** run `passage git init` on a shared store (it replaces `*.age binary` with `*.age diff=age`).
- Prefer `bpass` or `gopass` for edits (atomic writes); if `.age-recipients` changes outside `gopass`, run `gopass recipients ack`.

## Security Model

- **Post-quantum hybrid only**: `mlkem768x25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) only; classic X25519, SSH, and plugin keys are refused for secrets.
- **Single-user store**: root `.age-recipients` must match your local identity keys; `edit` verifies round-trip decryption before replacing the `.age` file and commits only that path.
- **Standard `age` v1 format**: raw bytes with no custom envelope; plaintext size is visible, there is no signature or rollback check, and `bpass rm` does not rewrite Git history.
- **Local hardening**: refuses symlinks, loose identity permissions, and in-progress Git merges/rebases; disables core dumps (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` on Linux) and uses `/dev/shm` on Linux (or explicit `BPASS_TMPDIR` elsewhere).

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

- Every step is chained with `&&`: if anything fails, `"$id"` is untouched and the raw key never hits disk.
- Delete `"$id.old"` and refresh offline backups after verifying. If macOS Touch ID is enabled, re-wrap the new passphrase with `bpass touchid disable && bpass touchid enable`.

### Offline backup

The passphrase alone cannot recover your secrets (the identity file is not in Git), and an encrypted identity backup is unusable if you forget the passphrase.

1. Copy `~/.config/gopass/age/identities` to at least two offline locations.
2. Print or write down the 77-character `AGE-SECRET-KEY-PQ-1...` line from `age -d ~/.config/gopass/age/identities` and store it securely (it decrypts every secret **without** a passphrase).
3. Test a backup against a real secret:
   ```sh
   secret="example/entry"
   BPASS_IDENTITY_FILE=/path/to/backup/identities bpass show "$secret" > /dev/null
   ```

Prefer an ASCII passphrase (accented characters can differ between NFC and NFD across keyboards and OSes).
