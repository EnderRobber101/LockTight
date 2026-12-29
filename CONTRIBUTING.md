# Contributing to LockTight

Thanks for your interest in LockTight. Because LockTight handles encrypted user data and connects
directly to users' Google Drive accounts, changes must follow strict data-safety, compatibility,
and security standards.

## 1. Backward Compatibility & Migration Policy

Every change that ships in a release (from `v1` / `1.0.0 build 1` onward) **must** keep existing
users' data safe:

- **No silent breakage or data loss across upgrades:** Newer builds must cleanly open existing
  vaults, backups, 24-word recovery kits, local keyfiles, SQLite catalogs (`catalog.db`), caches,
  app preferences, and uncommitted staged Finder edits (`stage/`) created by earlier releases—or
  provide a tested, lossless automatic migration.
- **Keep v1 protocol constants immutable:** Never alter existing KDF labels, AAD strings, magic
  bytes, or `SUITE_V1` definitions in `crates/locktight-core/src/consts.rs`. New formats require a
  new suite/schema version and must never break reading older vaults.
- **Preserve frozen compatibility fixtures:** Do not overwrite `crates/locktight-core/tests/fixtures/v1`
  or `fixtures/dc6ac3c`. Any new format version gets its own fixture folder alongside existing ones,
  and both Rust (`format_v1.rs`) and Swift (`FormatTests.swift`) compatibility tests must pass.
- **Document upgrade behavior:** Any user-visible upgrade step must be documented in
  [docs/SETUP.md](docs/SETUP.md) (**Updating**) and in release notes.

## 2. Security Invariants

Do not weaken or bypass any of these core boundaries:

- **Google API allowlist:** Release builds must only send OAuth credentials and Bearer tokens to
  Google's official HTTPS hosts (`www.googleapis.com`, `oauth2.googleapis.com`,
  `accounts.google.com`) with HTTP redirects disabled (`crates/locktight-core/src/backend/drive.rs`)
  and least-privilege `drive.file` scope only.
- **No `test-tools` in release builds:** Endpoint/token-file overrides and `test-damage` /
  `test-stage` commands must stay strictly gated behind `#[cfg(feature = "test-tools")]` and
  verified absent by `scripts/build-app.sh`.
- **No telemetry or hidden network calls:** LockTight must never phone home, collect analytics, or
  upload diagnostics automatically. Problem Reports remain local-only and stripped of file, vault,
  and account names.
- **Secret handling:** Pass secrets from the Swift app to the Rust CLI via `--stdin-secrets` only
  (never CLI arguments or release environment variables). Zeroize key material on drop.
- **Local mount & future sharing isolation:** Keep the NFSv3 mount strictly bound to `127.0.0.1`
  with UID enforcement. Any future LAN sharing feature (see [docs/LOCAL_SHARING.md](docs/LOCAL_SHARING.md))
  must be opt-in, TLS-encrypted, separate-credentialed, allowlist-by-default, and strictly confined
  inside each share's root path.

## 3. Code Quality & Verification

Before opening a pull request or cutting a release (on macOS):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --features locktight-cli/test-tools -- -D warnings
cargo test --workspace --locked
(cd app && swift test)
```

For release builds, run `scripts/build-app.sh` and verify its post-build checks pass (hardened
runtime, stripped symbols, no `$HOME/` leaks, no `test-tools` commands or env vars).

## 4. Documentation & Licensing

- Keep `docs/` in sync when changing behavior, formats, CLI flags, or setup flows (GitHub Pages
  builds automatically from `docs/*.md` on pushes to `main`).
- Disclose significant AI/LLM-assisted contributions clearly in PR descriptions.
- All contributions are licensed under the project's [Apache License 2.0 with the Commons Clause](LICENSE).
