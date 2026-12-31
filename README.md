<h1><img src="site/icon.png" alt="LockTight icon" width="40" align="absmiddle"> LockTight</h1>

Experimental post-quantum encrypted storage and backup on your own Google Drive, for macOS.

LockTight encrypts file contents, filenames, and folder structure locally before anything leaves
your Mac. Data is packed into fixed-size 256 MiB blobs with random names so Google Drive does not
see the names, sizes, or count of your files ([what still leaks](docs/DESIGN.md#what-still-leaks)).
Key wrapping uses hybrid **ML-KEM-1024 + X25519**, catalog snapshots are signed with hybrid
**ML-DSA-87 + Ed25519**, and bulk data is encrypted with **AES-256-GCM**.

> [!WARNING]
> **Experimental project — use at your own risk. Data loss is possible.**
>
> LockTight is an experimental beta. Its custom container format, hybrid composition, parity code,
> and post-quantum Rust libraries have **not** received an independent third-party security or
> cryptography audit. **Do not store the only copy of anything important in LockTight.** Always keep
> separate backups of irreplaceable data.

## AI Usage Disclosure

I want to be upfront about how this was built: I used an **LLM** heavily to write the Rust engine,
the SwiftUI Mac app, the tests, and the docs.

That said, **this was not simply "vibe coded."** I spent a lot of time planning the whole thing out
up front—the architecture, threat model, crypto design, storage layout, failure modes, and
trade-offs—and I directed every stage, reviewed changes, and tested it myself on a real Mac and
real Google Drive. It has also gone through several rounds of reviews, chaos/fuzz testing,
power-loss testing, and an internal security check that caught and fixed a lot of bugs (including
real data-loss bugs).

Still, because an LLM wrote most of the code and no independent outside expert has audited it yet,
please treat this as an experimental project. You can read the full details in
[docs/DESIGN.md](docs/DESIGN.md#19-fixes-from-the-developer-review-and-the-security-audit) and
[docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md).

## Features

- [x] **Post-quantum hybrid encryption:** AES-256-GCM in 64 KiB frames, hybrid ML-KEM-1024 + X25519
  key wrapping, hybrid ML-DSA-87 + Ed25519 catalog signatures, Argon2id local passphrase wrapping,
  and a 24-word BIP-39 recovery kit.
- [x] **Tamper detection & rollback protection:** Authenticated AES-256-GCM frames, SHA-512 file
  verification on read/restore, hybrid-signed catalogs with a local rollback high-water mark, and
  resumable Full Checks that catch modified, missing, or swapped objects without returning bad data.
- [x] **Reed–Solomon parity & repair:** Configurable parity (default `40+2`, ~5% extra space) to
  rebuild missing or corrupted blobs and parity objects, plus catalog recovery from this Mac's
  verified copy.
- [x] **Encrypted folder backups:** Separate scheduled backups of chosen Mac folders using an
  offline key file (the Mac can write backups, while restoring always requires the key file).
- [x] **Metadata hiding:** Files are packed into uniform 256 MiB blobs with random keyed names,
  hiding filenames, folder trees, and individual file sizes from Google Drive.
- [x] **Your own Google OAuth client (`drive.file` scope):** Connects straight from your Mac to
  your own free Google Cloud project with no middleman server, and can only see files LockTight
  itself created (also works with a local disk or folder instead of Drive).
- [x] **Native Finder folder:** Mounts your unlocked vault at `~/LockTight` through a locked-down,
  loopback-only (`127.0.0.1`) NFSv3 server with RAM/SSD caching and optional virtual `.zip` folder
  browsing.
- [x] **Pre-Flight Diff & automatic uploads:** Edits in Finder stay staged locally until you upload
  them (or on a schedule you pick, or some time after your last change), with bulk-delete protection, open-file detection, pauses on
  hotspots/Low Data Mode, and resumable/pausable uploads.
- [x] **macOS menu bar app:** Touch ID quick unlock (via Apple's Secure Enclave), auto-lock on idle
  or sleep, offline pinned files, Recently Deleted restore, Clean Up (`gc`/`defrag`), a "What
  Google Sees" view, and local-only Problem Reports stripped of file and account names.
- [x] **Local Sharing (optional, off by default):** Opens chosen folders of the unlocked vault on your
  phone, tablet, or another computer in the same network or VPN, through WebDAV over HTTPS (TLS 1.3, and
  TLS 1.2 for Finder only if you allow it) with a separate login per folder and a list of allowed devices.
  Tried with GNOME Files and Infuse so far.

Requires **macOS 14 or later on Apple silicon** (M1+).

> [!IMPORTANT]
> Before installing or connecting LockTight to your Google Drive, please read the
> [Terms of Service](https://enderrobber101.github.io/LockTight/terms/) and
> [Privacy Policy](https://enderrobber101.github.io/LockTight/privacy/).

## Quick Start

> [!NOTE]
> **Check the latest commit message before building `main`:** if it ends with `(incomplete)`,
> `main` currently contains unfinished work-in-progress changes and will not build or work as a
> complete app. Check out the last known good build commit below (or the latest release tag such as
> `v1`) before building.

1. **Install or build:** Follow [docs/SETUP.md](docs/SETUP.md) for the full walkthrough (or grab
   the prebuilt installer from [Releases](https://github.com/EnderRobber101/LockTight/releases)), or
   build the last known good commit yourself on a Mac:
   ```bash
   git checkout v1.1.1           # latest release (build 3; or `git checkout v1` for v1)
   scripts/build-app.sh          # builds build/LockTight.app
   open build/LockTight.app
   ```
2. **Connect Google Drive:** Set up your own free personal Google Cloud Desktop OAuth client
   ([docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md)).
3. **Create a vault:** Write down your 24-word recovery kit, unlock your vault, and use it in
   Finder, the menu bar app, or the CLI ([docs/USAGE.md](docs/USAGE.md)).

## Documentation

| Document | What's in it |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | First-time install, Google Drive setup, creating a vault, adding a second Mac, updating, and FAQ |
| [docs/USAGE.md](docs/USAGE.md) | Building from source, Mac app guide, full CLI & Finder mount reference, backups, and local storage layout |
| [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) | Manual Google Cloud OAuth setup and troubleshooting |
| [docs/LIMITS.md](docs/LIMITS.md) | Real-world Google Drive daily upload/download limits, API quota units, and LockTight overhead |
| [docs/TESTING.md](docs/TESTING.md) | Rust/Swift test suites, chaos/scale tests, Finder mount smoke tests, and live Google Drive tests |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture, module breakdown, and what the tests cover |
| [docs/DESIGN.md](docs/DESIGN.md) | Threat model, cryptography spec, file formats, review findings, and known limitations |
| [docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md) | Starting point for anyone reviewing the cryptography |
| [docs/RELEASE.md](docs/RELEASE.md) | Release checklist, upgrade compatibility policy, and verification status |
| [docs/LOCAL_SHARING.md](docs/LOCAL_SHARING.md) | Design, limits, and tests of the optional WebDAV-over-HTTPS sharing in the local network or a VPN |

## Repository Layout

```text
crates/locktight-core   Core engine: crypto, blob format, packer, reader, catalog, Drive client, GC/defrag, backups
crates/locktight-mount  Hardened local NFSv3 mount server, staging overlay, RAM/SSD caches
crates/locktight-share  Local Sharing: WebDAV-over-HTTPS server, access rules, certificate, encrypted settings
crates/locktight-cli    `locktight` CLI executable
app/                    SwiftUI menu bar app (`LockTightKit` library + `LockTight` app)
vendor/nfsserve         Vendored NFSv3 server library (BSD-3-Clause) with LockTight hardening patches
scripts/                App/DMG build scripts and automated/live test harnesses
docs/                   Setup, usage, testing, architecture, design, and crypto review docs
```

## Planned / TODOs

- [ ] Get an independent third-party cryptography and security review of the container format,
  hybrid key combiner, parity code, local NFS mount, and Local Sharing server.
- [ ] Look into moving the post-quantum primitives (`ml-kem` / `ml-dsa`) to an
  audited/FIPS-validated library (like `aws-lc-rs`) without breaking existing recovery kits.
- [ ] Sign and notarize macOS builds with an Apple Developer ID so macOS stops showing ad-hoc
  Gatekeeper and Keychain prompts after updates.
- [ ] Add macOS GitHub Actions CI for `cargo test --workspace --locked`, `cargo clippy`, `swift
  test`, and Rust 1.89 compatibility checks.
- [ ] Finish live Google Drive testing for the remaining edge cases (multiple Macs on one vault,
  full 40+2 parity groups, live damage/repair on a dedicated test account, real Touch ID testing,
  and long sleep/outage runs).
- [ ] Try Local Sharing with real devices: an iPhone, another Mac, Tailscale/NetBird, and Bonjour.
- [ ] Publish signed Build 2+ DMG installers built cleanly from tagged commits (and optional Intel
  `x86_64` universal builds if there's interest).

## License

LockTight is licensed under the [Apache License 2.0 with the Commons Clause](LICENSE):
- **Allowed:** Using, modifying, and sharing it for personal or internal work use.
- **Not allowed:** Selling it, or offering a paid product/service whose value comes mostly from
  LockTight.

Because of the Commons Clause, LockTight is **source available** rather than OSI open source.
`vendor/nfsserve` keeps its own [BSD 3-Clause license](vendor/nfsserve/LICENSE).
