# LockTight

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

This project was built extensively with an **LLM** (large language model):
- An LLM wrote the Rust engine, SwiftUI Mac app, test suites, and documentation under human
  direction, design decisions, and testing on a real Mac and Google Drive.
- The codebase has gone through multiple iterative code reviews, fuzz/chaos runs, power-loss tests,
  and an internal security review, which uncovered and fixed many bugs—including data-loss bugs.
- Because the code and security review were largely AI-assisted and no independent external audit
  has been performed, treat this strictly as experimental software. See
  [docs/DESIGN.md](docs/DESIGN.md#19-fixes-from-the-developer-review-and-the-security-audit) and
  [docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md) for full details.

## Overview

- **Client-side encrypted storage** on your own Google Drive (via your own Google Cloud OAuth
  client with least-privilege `drive.file` scope) or a local folder, with Reed–Solomon parity
  (default `40+2`) and integrity checks/repair.
- **Finder integration:** Mounts your unlocked vault at `~/LockTight` over a local loopback-only
  NFSv3 server. Local edits stay staged on your Mac until uploaded manually or on a schedule.
- **macOS menu bar app:** Touch ID quick unlock (Apple Secure Enclave), automatic locking, offline
  pinned files, storage overview, and "What Google Sees" inspection.
- **Encrypted folder backups:** Independent encrypted backups of selected Mac folders with their own
  separate key file.

Requires **macOS 14 or later on Apple silicon** (M1+).

## Quick Start

1. **Install or build:** Follow [docs/SETUP.md](docs/SETUP.md) for the full user setup guide, or
   build from source on macOS:
   ```bash
   scripts/build-app.sh          # builds build/LockTight.app
   open build/LockTight.app
   ```
2. **Connect Google Drive:** Create your own free personal Google Cloud OAuth Desktop client
   ([docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md)).
3. **Create a vault:** Write down your 24-word recovery kit and start adding files via Finder, the
   menu bar app, or the CLI ([docs/USAGE.md](docs/USAGE.md)).

## Documentation

| Document | Contents |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | First-time installation, Google Drive connection, vault setup, adding a second Mac, updating, and FAQ |
| [docs/USAGE.md](docs/USAGE.md) | Building from source, Mac app walkthrough, full CLI & Finder mount reference, backups, and local storage layout |
| [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) | Manual Google Cloud OAuth client setup and troubleshooting |
| [docs/TESTING.md](docs/TESTING.md) | Automated Rust/Swift test suites, chaos/scale tests, mount smoke tests, and live Google Drive tests |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture, module breakdown, and test suite overview |
| [docs/DESIGN.md](docs/DESIGN.md) | Threat model, cryptography specification, file formats, audit findings, and known limitations |
| [docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md) | Focused guide for independent cryptographic reviewers |
| [docs/RELEASE.md](docs/RELEASE.md) | Release checklist and current verification status |

## Repository Layout

```text
crates/locktight-core   Core engine: crypto, blob format, packer, reader, catalog, Drive client, GC/defrag, backups
crates/locktight-mount  Hardened local NFSv3 mount server, staging overlay, RAM/SSD caches
crates/locktight-cli    `locktight` CLI executable
app/                    SwiftUI menu bar app (`LockTightKit` library + `LockTight` app)
vendor/nfsserve         Vendored NFSv3 server library (BSD-3-Clause) with LockTight hardening patches
scripts/                App/DMG build scripts and automated/live test harnesses
docs/                   Setup, usage, testing, architecture, design, and crypto review docs
```

## License

LockTight is licensed under the [Apache License 2.0 with the Commons Clause](LICENSE):
- **Allowed:** Using, modifying, and sharing the software for personal or internal work use.
- **Not allowed:** Selling the software or offering a paid product/service whose value derives
  substantially from LockTight.

Because of the Commons Clause restriction, LockTight is **source available**, not OSI open source.
`vendor/nfsserve` retains its own [BSD 3-Clause license](vendor/nfsserve/LICENSE).
