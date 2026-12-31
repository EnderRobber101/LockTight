# Release checklist

What is left before LockTight is published, as source code or as an app for other people. Each
item says who has to do it.

## Compatibility & Migration Policy (Every Release)

Starting from **`v1` (`1.0.0`, build 1)** onward, every new build or release **must** preserve
user data across upgrades:

1. **Backward compatibility or lossless migration is mandatory.** A newer LockTight release must
   either open vaults, backups, recovery kits, keyfiles, and local state (`config.json`,
   `keyfile.json`, `catalog.db`, `stage/`, `cache/`, and app preferences) created by all prior
   released builds directly, **or** automatically migrate them without losing any files—including
   uncommitted Finder changes waiting in `stage/`.
2. **Never mutate existing on-Drive formats or KDF labels in place.** The protocol constants in
   `crates/locktight-core/src/consts.rs` (`SUITE_V1`, magic bytes, HKDF labels, AAD labels) are
   immutable. Any format or schema change must introduce a new version identifier, keep full read
   (or clean upgrade) support for older versions, and fail safely with an "update LockTight" error
   if an older build encounters a newer format.
3. **Frozen compatibility fixtures must always pass.** Run `format_v1.rs`
   (`crates/locktight-core/tests/fixtures/v1`), `third_review.rs` (`fixtures/dc6ac3c`), and
   `FormatTests.swift` before every release. Never regenerate or overwrite an existing fixture
   directory—add a new fixture directory alongside older ones when introducing a new format version.
4. **The update itself is tested.** Run `scripts/upgrade-test.py` with the app that will be released, once for each
   released installer. It installs the old version (build 1, if no other is named), lets it make a vault with everything
   that can be left behind, replaces it with the new app, and lets a Mac with the old version read the result. Every
   released installer stays available for this.
5. **Document any user-visible upgrade steps.** If an upgrade triggers any one-time user action
   (such as re-confirming recovery words or reviewing held-back edits), document it under
   **Updating** in [SETUP.md](SETUP.md) and in the GitHub Release notes before publishing.

## Status (2026-12-30)

- **Code:** formatted with `rustfmt`, no warnings from the Rust code checker (`cargo clippy`,
  also with the test tools) or the Swift compiler. No secrets, tokens or personal paths in the
  repository. Build output (`target/`, `build/`, `app/.build/`) is excluded from git.
- **Tests:** every suite passes (DESIGN.md §17 has the numbers).
- **Security:** audited by the developer on 2026-12-23, with 12 fixes, and reviewed a second time by a
  second developer on the same day, with 11 findings. A third review had 8 findings and a fourth 21. All
  are changed (DESIGN.md §19). The release review of 2026-12-24 checked them and led to 4 more, which
  the reviewer has not checked yet. An outside review of the encryption is still to come.
- **Tests in unusual situations (2026-12-24 to 26):** about 130 more problems were found and changed (DESIGN.md §19). They
  touch nearly every part of the program, and no reviewer has seen these changes yet. No format on Google Drive, of a
  backup or of a key file has changed.
- **Local Sharing (2026-12-29):** built, and tested on one Mac with macOS's own WebDAV client behind a relay. GNOME Files and
  Infuse on other devices passed on 2026-12-30 (DESIGN.md §19). It is a new
  way into an open vault, and nobody else has reviewed it yet. It is off by default. The installer of build 1 does
  not have it. Its settings are in a new file on this Mac (`sharing.enc`), which older builds ignore. Build 1 and the new version were
  tried in turns on one vault, with Finder changes, tags and offline files. Nothing was lost. No format on Google
  Drive has changed.
- **Local Sharing and Finder on another Mac (2026-12-30):** macOS has no TLS 1.3 for WebDAV, so Finder needs TLS 1.2. The owner
  decided for a switch that allows it. It is off by default, because TLS 1.2 does not protect against quantum computers. Version
  1.1.0 has no such switch, and its steps for a Mac are wrong. Nobody has opened a share in a window of Finder yet.
- **Uploads after changes, and the update from build 1 (2026-12-30):** built and tested. `scripts/upgrade-test.py` passes, and
  uploads after changes also ran on the real Google Drive (`scripts/live-changes-test.py`). No migration is needed, and the
  way back to build 1 works. Six problems that build 1 has too are changed (DESIGN.md §19).
- **Builds:** `scripts/build-app.sh` makes `build/LockTight.app` for Apple silicon, signed ad hoc. It
  uses exactly the library versions in `Cargo.lock`, and stops if a test command is in the app.
  `scripts/build-dmg.sh` makes the installer from it. Other people can use it as a beta, after they
  allow the first start in System Settings.
- **Stage:** a beta. The outside security review is still to come.

## Before publishing the source code

1. **License: done (2026-12-23).** Apache 2.0 with the Commons Clause, in [LICENSE](../LICENSE).
   Two things for the owner to settle before publishing:
   - **The name.** The file names "The LockTight Authors" as the licensor. A real person or
     company name is clearer if the license ever has to be enforced.
   - **The wording.** Call the project "source available" and not "open source", because the
     Commons Clause bars selling.
2. **Keep the vendored license.** `vendor/nfsserve` is BSD 3-Clause. Its `LICENSE` file and
   copyright lines must stay with the code, and its README lists LockTight's changes.
3. **Commit the work: done (2026-12-26).** Everything is on the branch `main`, and the
   installer is built from a clean commit. Settings shows which one. It still has to be merged into `main`, and there is no copy outside this Mac yet.
4. **Publish the installer** as a file of a GitHub release, with its SHA-256 (`build/*.sha256`). It is not
   in the repository.
5. **Sign the release.** The commits so far are not signed. Make a signed git tag for each release, build
   from a clean clone of that tag, and publish the SHA-256 in a second place that an attacker of the
   first cannot change.
6. **Add continuous testing** (recommended by the reviewer). A macOS runner can run
   `cargo test --workspace --locked`, `cargo clippy` and `swift test` on every change, once with the
   newest Rust and once with Rust 1.89, the oldest version that the libraries accept. Rust 1.89 itself has
   not been tried yet.

## Before giving the app to other people

1. **Swap the post-quantum libraries** (developer). The RustCrypto `ml-kem` and `ml-dsa` crates
   implement the standards but have not been independently audited. All calls are in
   `crates/locktight-core/src/crypto.rs`. Moving to `aws-lc-rs` needs care with the recovery kit
   (DESIGN.md §20). A security review of the whole design is also worth having.
   [CRYPTO_REVIEW.md](CRYPTO_REVIEW.md) is a package for the reviewer.
2. **Apple Developer ID** (owner). Skipped for now (2026-12-22): the app will not be in the App
   Store. Without it people can still open the app, after they allow it in System Settings. To add it, join the
   Apple Developer Program and create a Developer ID Application certificate. Then the build must:
   - sign the helper and the app with that identity. The hardened runtime is already on
     (2026-12-23);
   - check that Touch ID works with a real fingerprint in that build;
   - notarize with `xcrun notarytool` and staple the ticket.
   Without this, macOS warns that the app is from an unidentified developer, and the Keychain
   asks again after every update.
3. **Intel Macs** (developer, if wanted). The build is Apple silicon only. A universal build
   needs the `x86_64-apple-darwin` Rust target, `lipo` for the helper, and
   `swift build --arch arm64 --arch x86_64` for the app.
4. **Google sign-in: decided (2026-12-23).** Each person makes their own Google Cloud project, and
   [SETUP.md](SETUP.md) and the app show how. One thing is left (owner): try the personal mode steps
   once with a real Google account, because they have only been checked against Google's help pages.
5. **Third-party notices: done (2026-12-23).** `scripts/make-notices.py` collects them, and the app shows
   them under **Settings → General**.
6. **Local Sharing with real devices** (owner). The steps are in [TESTING.md](TESTING.md): an iPhone, another Mac,
   Tailscale or NetBird, Bonjour, and what macOS's firewall asks. The outside review should also cover
   `crates/locktight-share`.
7. **The installer on another Mac** (owner). Download it there with a browser and follow
   [SETUP.md](SETUP.md). The first start of a downloaded copy cannot be tested on the Mac that built it
   without going through macOS's own prompts.
8. **Version numbers: done for v1 (2026-12-26).** The version (`1.0.0`) and the build number (`1`) are in
   `Cargo.toml`. They go into the app's `Info.plist`, Settings and the name of the installer, and the git tag
   `v1` marks the source. Raise the build number for every new installer, and the version for each release. The app of the
   release v1.1.0 still says 1.0.0, build 2. Since version 1.1.1 (build 3, 2026-12-30) the app and the release have the
   same number.

## Still to verify on the real Google Drive

These work against the local stand-in for Drive and the fake Drive API, but have not run on the
real Google Drive yet (DESIGN.md §20 keeps the full list):

- an outage longer than 15 minutes, and an upload refused for lack of room;
- Clean Up of duplicate files;
- the damage and repair test with its new safety rules (`scripts/live-repair-test.sh`). It needs a separate
  Google test account;
- putting back a file list that Drive lost, and replacing damaged settings or file lists;
- pausing and stopping a backup (uploads and Finder tags passed on 2026-12-21);
- what was changed from 2026-12-23 to 26 for unusual cases: a folder that was renamed, moved or trashed,
  lists that come late, and a second Mac that reads while the first one cleans up;
- several Macs on one vault;
- full parity groups of 40 production-size blobs;
- Touch ID with a real fingerprint.

The mount smoke test passed on 2026-12-26 with build 1, after it had shown a mistake that is fixed now (DESIGN.md §19),
and on 2026-12-30 with the changes of version 1.1.1. The dropped-connection, pause and big-file tests on the real Google
Drive passed on 2026-12-26 with build 1. So did the sleep test, in which the Mac slept for 6 minutes during an upload and a
download.

On 2026-12-30 the dropped-connection and pause tests and the new one of uploads after changes passed there with version
1.1.0. Google's own 7-day sign-out came on the same day. LockTight said so and created nothing, and after a new sign-in
everything went on. Version 1.1.1 changes nothing in how files go to Google Drive, so these tests were not repeated with it.

## Edge cases

Seven were found by testing and reading the code on 2026-12-21, and all are fixed. DESIGN.md §20
says how, and what remains of each: closing the lid still puts the Mac to sleep, and Finder
changes that are not uploaded yet have no Time Machine copy.

## Before keeping the only copy of anything in it

LockTight should not hold the only copy of important files until the items above are done and it
has been used for a while alongside another backup.
