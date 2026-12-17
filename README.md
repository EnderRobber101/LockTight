# LockTight

Post-quantum encrypted, zero-metadata storage on your own Google Drive, for macOS.

Your files are packed into identically sized 256 MiB encrypted blobs with random names. Google
sees a folder of same-size random-looking files: no file names, sizes, counts, folders or
contents. Keys use ML-KEM-1024 + X25519 (hybrid, quantum-resistant), the catalog is signed with
ML-DSA-87 + Ed25519, and data is encrypted with AES-256-GCM.

**Status: Phases 1–2 of 4.** The Rust core engine and a command-line client are done and
heavily tested against a local stand-in for Drive and a fault-injecting fake of the Drive API.
Still to come: the Finder mount (Phase 3) and the menu-bar app (Phase 4). It has **not yet been
run against live Google Drive**, and the post-quantum libraries are not independently audited
(see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#deltas-from-the-plan)). Don't make it the only
copy of anything yet.

## Build

Requires Rust 1.88+ (developed with 1.100) on macOS.

```bash
cargo build --release
cp target/release/locktight /usr/local/bin/    # optional
```

## Quick start without Google (local folder stands in for Drive)

```bash
locktight init --backend local:$HOME/LockTightTestDrive
locktight put ~/Documents/Taxes --to /
locktight ls -l /Taxes
locktight get /Taxes ~/Desktop/restored
locktight status
```

## With Google Drive

Follow [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) (about 10 minutes, free). It
comes down to:

```bash
locktight drive login --client-secret ~/Downloads/client_secret_*.json
locktight init                     # prints your 24-word recovery kit: write it down
```

On another Mac: `locktight drive login` with the **same** client file, then `locktight recover`.

## Commands

Every command that changes the vault first prints a **Pre-Flight Diff** and asks before doing
anything. `--yes` skips the question (the diff is still printed); `--dry-run` only shows it.

| Command | What it does |
|---|---|
| `init [--backend drive\|local:PATH]` | Create a vault and print the 24-word recovery kit |
| `recover [--backend …] [--vault-id HEX]` | Set up this Mac from the recovery kit |
| `drive login \| status` | Connect your own Google OAuth client |
| `vaults` / `status` | Vaults on this Mac / statistics for one |
| `ls [PATH] [-l] [--deleted]` | List a folder |
| `put SRC… [--to DIR]` | Copy files/folders in (unchanged files are skipped, changed ones overwritten) |
| `get PATH DEST [--force]` | Copy out, verifying the SHA-512 of every file |
| `rm PATH… [-r]` / `undelete PATH` | Soft delete / restore (until `gc`) |
| `mkdir PATH` / `mv SRC DST` | Folders and renames (catalog only, instant) |
| `gc [--older-than 30d]` | Purge deleted files and free Drive space |
| `defrag [--threshold 0.2] [--path DIR]` | Repack fragmented blobs, verified before commit |
| `verify [--full]` | Check every blob exists (`--full`: download and hash every file) |
| `passwd` | Change this Mac's passphrase |

Global options: `--vault ID`, `--home DIR`, `--upload-concurrency N` (default 3),
`--download-concurrency N` (default 8), `--zstd-level N` (default 6), `--force-unlock`.

Environment variables for scripting: `LOCKTIGHT_PASSPHRASE`, `LOCKTIGHT_NEW_PASSPHRASE`,
`LOCKTIGHT_RECOVERY_WORDS`, `LOCKTIGHT_HOME`, `LOCKTIGHT_LOG=debug`. Environment variables are
visible to other processes of your user, so prefer the prompts for real use.

## Tests

```bash
cargo test --workspace                                      # everything, ~25 s
CHAOS_OPS=500 cargo test -p locktight-core --test chaos     # longer chaos run
CHAOS_SEED=1234 CHAOS_OPS=300 cargo test -p locktight-core --test chaos -- --nocapture
cargo test --release -p locktight-core --test large -- --ignored --nocapture   # 650 MB, 256 MiB blobs
cargo test --release -p locktight-core --lib -- --ignored --nocapture          # AES-GCM benchmark
```

What each suite proves is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#tests).

## Layout

```
crates/locktight-core   engine: crypto, blob format, packer, reader, catalog, Drive client, GC/defrag
crates/locktight-cli    the `locktight` command
docs/                   architecture + Google OAuth setup
```

Local data lives in `~/Library/Application Support/LockTight/` (key file, catalog, tail cache;
folder mode 0700). The Drive refresh token is kept in the macOS Keychain.
