# Engineering & Safety Rules for AI Coding Agents

Read this file before modifying code, tests, scripts, or documentation in LockTight.

## 1. Backward Compatibility & Zero Data Loss (Non-Negotiable)

- **Every build must be upgrade-safe from `v1` (`1.0.0 build 1`) and all prior releases.**
  - Existing vaults, backups, 24-word recovery kits, local keyfiles, `config.json`, `catalog.db`,
    `cache/`, `stage/` (uncommitted Finder edits), and `UserDefaults` must either work unchanged
    or migrate losslessly with an automated test proving the upgrade path.
  - Never change existing `SUITE_V1` wire formats, blob geometry, or KDF/AAD/magic constants in
    `crates/locktight-core/src/consts.rs`. Bump the suite/schema version for breaking format
    changes and retain compatibility with older versions.
  - **Never regenerate or weaken frozen compatibility fixtures** in
    `crates/locktight-core/tests/fixtures/v1` or `fixtures/dc6ac3c`. Add a new sibling fixture
    directory if a new format version is added.
  - Both `crates/locktight-core/tests/format_v1.rs` and `app/Tests/LockTightKitTests/FormatTests.swift`
    must continue to pass without weakening assertions.

## 2. Security Boundaries (Non-Negotiable)

- **Network allowlist:** Never weaken `DriveEndpoints::check()` / `authorize()` or enable HTTP
  redirects in `crates/locktight-core/src/backend/drive.rs`. Keep `drive.file` as the only OAuth
  scope.
- **Test-only overrides:** Keep `LOCKTIGHT_DRIVE_API_BASE`, `LOCKTIGHT_DRIVE_TOKEN_URL`,
  `LOCKTIGHT_TOKEN_FILE`, `test-damage`, and `test-stage` strictly behind
  `#[cfg(feature = "test-tools")]`. Never weaken the release verification checks in
  `scripts/build-app.sh`.
- **Secrets & privacy:** Never pass passphrases, recovery words, or keys via CLI args or release
  env vars (use `--stdin-secrets`). Never add telemetry, analytics, update-check pings, or file/
  vault/account names in `problems.log` / Problem Reports.
- **Mount & sharing confinement:** Keep `nfsserve` bound strictly to `127.0.0.1` with UID checking.
  When implementing planned LAN sharing, follow [docs/LOCAL_SHARING.md](docs/LOCAL_SHARING.md)
  strictly (opt-in, mandatory TLS 1.3, separate vault-encrypted per-share credentials, allowlist
  default, `ScopedFs` traversal/symlink/`Destination` confinement, instant kill switch on lock).

## 3. Repository & Documentation Hygiene

- **Source of truth:** `docs/` is the single source of truth for both repository documentation and
  the GitHub Pages site (`site/build.py` renders `docs/*.md` automatically via
  `.github/workflows/pages.yml`).
- Update relevant docs (`docs/USAGE.md`, `docs/SETUP.md`, `docs/ARCHITECTURE.md`, `docs/DESIGN.md`,
  `docs/RELEASE.md`) whenever changing behavior, CLI flags, UI flows, or formats.
- Never commit build artifacts (`/target`, `/build`, `/_site`, `/app/.build`), `.DS_Store`,
  OAuth credentials (`client_secret*.json`, `oauth_client.json`), personal scratch files
  (`/notes.md`, `/notes.txt`), or local paths/usernames.
- Before finalizing code changes on macOS, verify:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo clippy --workspace --all-targets --features locktight-cli/test-tools -- -D warnings`
  - `cargo test --workspace --locked`
  - `(cd app && swift test)`
