# Release checklist

What is left before LockTight is published, as source code or as an app for other people. Each
item says who has to do it.

## Status (2026-12-23)

- **Code:** formatted with `rustfmt`, no warnings from the Rust code checker (`cargo clippy`,
  also with the test tools) or the Swift compiler. No secrets, tokens or personal paths in the
  repository. Build output (`target/`, `build/`, `app/.build/`) is excluded from git.
- **Tests:** every suite passes (DESIGN.md §17 has the numbers).
- **Security:** audited by the developer on 2026-12-23, with 12 fixes (DESIGN.md §19). An outside
  review is still to come.
- **Builds:** `scripts/build-app.sh` makes `build/LockTight.app` for Apple silicon, signed ad hoc.
  That is enough on the Mac that built it. It is not enough to give the app to anyone else.

## Before publishing the source code

1. **License: done (2026-12-23).** Apache 2.0 with the Commons Clause, in [LICENSE](../LICENSE).
   Two things for the owner to settle before publishing:
   - **The name.** The file names "The LockTight Authors" as the licensor. A real person or
     company name is clearer if the license ever has to be enforced.
   - **The wording.** Call the project "source available" and not "open source", because the
     Commons Clause bars selling.
2. **Keep the vendored license.** `vendor/nfsserve` is BSD 3-Clause. Its `LICENSE` file and
   copyright lines must stay with the code, and its README lists LockTight's changes.
3. **Commit the work: done (2026-12-23).** Everything is on the branch `main`.
   It still has to be merged into `main`, and there is no copy outside this Mac yet.
4. **Add continuous testing** (optional). A macOS runner can run `cargo test --workspace`,
   `cargo clippy` and `swift test` on every change.

## Before giving the app to other people

1. **Swap the post-quantum libraries** (developer). The RustCrypto `ml-kem` and `ml-dsa` crates
   implement the standards but have not been independently audited. All calls are in
   `crates/locktight-core/src/crypto.rs`. Moving to `aws-lc-rs` needs care with the recovery kit
   (DESIGN.md §20). A security review of the whole design is also worth having.
2. **Apple Developer ID** (owner). Skipped for now (2026-12-22): the app will not be in the App
   Store. Without it people can still open the app, after a warning from macOS. To add it, join the Apple Developer Program and create a Developer ID
   Application certificate. Then the build must:
   - sign the helper and the app with that identity. The hardened runtime is already on
     (2026-12-23);
   - check that Touch ID works with a real fingerprint in that build;
   - notarize with `xcrun notarytool` and staple the ticket.
   Without this, macOS warns that the app is from an unidentified developer, and the Keychain
   asks again after every update.
3. **Intel Macs** (developer, if wanted). The build is Apple silicon only. A universal build
   needs the `x86_64-apple-darwin` Rust target, `lipo` for the helper, and
   `swift build --arch arm64 --arch x86_64` for the app.
4. **Google sign-in** (owner).
   - Today each person connects their own Google Cloud OAuth client
     ([GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md)). For a public app, LockTight would ship
     one client instead.
   - Move the OAuth app from Testing to In production. In Testing, Google signs LockTight out
     every 7 days.
   - LockTight uses only the `drive.file` scope, which Google lists as non-sensitive, so no
     security assessment is needed. Google may still ask to verify the app's name, logo and
     privacy policy.
5. **Third-party notices** (developer). The Rust and Swift dependencies' licenses (mostly MIT and
   Apache 2.0) ask for their notices to ship with the app. A tool such as `cargo-about` can
   collect them into one file for the app bundle. LockTight's own `LICENSE` is already copied into
   the app by `scripts/build-app.sh`.
6. **Version numbers** (developer). The version comes from the workspace (`0.1.0`) and goes into
   the app's `Info.plist`. Raise it for each release.

## Still to verify on the real Google Drive

These work against the local stand-in for Drive and the fake Drive API, but have not run on the
real Google Drive yet (DESIGN.md §20 keeps the full list):

- signing in again after Google's own 7-day sign-out, an outage longer than 15 minutes, and an upload
  refused for lack of room;
- Clean Up of duplicate files;
- pausing and stopping a backup (uploads and Finder tags passed on 2026-12-21);
- most of the developer-review fixes;
- several Macs on one vault;
- full parity groups of 40 production-size blobs;
- Touch ID with a real fingerprint.

The mount smoke test and the dropped-connection test on the real Google Drive passed on 2026-12-23
with the audited build. A Mac that really falls asleep during an upload has not been tried.

## Edge cases

Seven were found by testing and reading the code on 2026-12-21, and all are fixed. DESIGN.md §20
says how, and what remains of each: closing the lid still puts the Mac to sleep, and Finder
changes that are not uploaded yet have no Time Machine copy.

## Before keeping the only copy of anything in it

LockTight should not hold the only copy of important files until the items above are done and it
has been used for a while alongside another backup.
