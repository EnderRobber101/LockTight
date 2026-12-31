# LockTight design document

**Status:** Phases 1 to 5 built and tested, as of 2026-12-23. Local Sharing was built on 2026-12-29 and has not been
tried with other devices yet.

This document explains how LockTight was designed and built: what is included, how each part
works, and why each decision was made. It also records the changes made along the way and the
reasons for them.

Related documents:

| Document | What it holds |
|---|---|
| [PLAN.md](PLAN.md) | The original plan (imported 2026-12-16), extended sections §9 to §12, and the revision log |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The byte-level reference: formats, key derivations, module tables, test tables |
| [TESTING.md](TESTING.md) | Step-by-step instructions for running every test yourself |
| [SETUP.md](SETUP.md) | The setup guide for users: install, connect Google, first vault, more Macs |
| [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md) | Creating the Google Cloud OAuth client, in detail |
| [LOCAL_SHARING.md](LOCAL_SHARING.md) | Local Sharing: the owner's design, what was built in another way, its limits and its tests |
| [README](../README.md) | Building, the Mac app, the CLI commands |

Where this document and ARCHITECTURE.md overlap, ARCHITECTURE.md has the exact byte layouts and
this document has the reasons.

## Contents

1. [Summary](#1-summary)
2. [Goals and non-goals](#2-goals-and-non-goals)
3. [Threat model](#3-threat-model)
4. [How the parts fit together](#4-how-the-parts-fit-together)
5. [Cryptography](#5-cryptography)
6. [What is stored on Google Drive](#6-what-is-stored-on-google-drive)
7. [Catalog, commits and several Macs](#7-catalog-commits-and-several-macs)
8. [Packing data: chunks, blobs and the Active Tail](#8-packing-data-chunks-blobs-and-the-active-tail)
9. [Deleting, Clean Up and repacking](#9-deleting-clean-up-and-repacking)
10. [Parity and repair](#10-parity-and-repair)
11. [Full Check](#11-full-check)
12. [Google Drive integration](#12-google-drive-integration)
13. [The Finder mount](#13-the-finder-mount)
14. [The Mac app](#14-the-mac-app)
15. [Encrypted backups of Mac folders](#15-encrypted-backups-of-mac-folders)
16. [Main flows, step by step](#16-main-flows-step-by-step)
17. [Testing and verification](#17-testing-and-verification)
18. [How the design changed, and why](#18-how-the-design-changed-and-why)
19. [Fixes from the developer review and the security audit](#19-fixes-from-the-developer-review-and-the-security-audit)
20. [Known limitations and open items](#20-known-limitations-and-open-items)
21. [Glossary](#21-glossary)

---

## 1. Summary

LockTight is a macOS app that stores files in the owner's own Google Drive so that Google, or
anyone who later gets a copy of the Drive data, learns nothing about them. That covers names,
sizes, counts, folder structure and contents. It is meant to hold up against a future quantum
computer ("store now, decrypt later").

The vault appears in Finder as an ordinary folder, `~/LockTight`. Files copied there wait on the
Mac until they are uploaded, either after the owner reviews a list of changes or automatically
on a schedule. On Drive, everything lives in one visible folder, `My Drive/LockTight/`, as files
with random-looking names. All data files are exactly 256 MiB, and every byte is encrypted. The
owner's other Drive files are never touched; Google itself enforces that.

### What was built

| Phase | What it includes | Built |
|---|---|---|
| 1 | Post-quantum crypto, the 256 MiB packer with the Active Tail, the encrypted catalog, the Pre-Flight Diff, the Google Drive client, the CLI | 2026-12-16 |
| 2 | Garbage collection, Locality-First defrag, the randomized chaos test suite | 2026-12-16 |
| 2.5 | Reed–Solomon parity (40+2), `repair`, the resumable Full Check | 2026-12-18 |
| 3 | The NFSv3 Finder mount, staging, RAM and SSD caches, Slow Internet Mode, zip browsing, pins | 2026-12-18 |
| 4 | The SwiftUI menu bar app, Touch ID, auto-lock, the recovery kit screens | 2026-12-19 |
| 5 | Encrypted backups of Mac folders, with a key file kept on a USB drive | 2026-12-19 |
| Reviews | Every everyday feature in the app, storage overview, Clean Up, What Google Sees, Finder name, automatic upload, stray cleanup | 2026-12-20 |
| Reviews | Pause and Stop, sign-in from the app, a check for room, uploads that wait out any outage, vault names | 2026-12-21 and 22 |
| Audit | A security audit with 12 fixes, and room always left on this Mac's disk | 2026-12-23 |
| Reviews | Four developer reviews and a release review, with 48 findings, all changed (§19) | 2026-12-20 to 24 |
| Tests | Power cuts, sleep, the app's windows, damaged files, full and missing disks, several programs and Macs at once. They found about 150 more problems, all changed but one (§19) | 2026-12-24 to 26 |
| Local Sharing | Folders of the open vault for a phone or another computer in the same network or VPN, by WebDAV over HTTPS (§14) | 2026-12-29 |
| Uploads after changes | Automatic uploads some time after the last change (§14), and a test of the update from build 1 (§17) | 2026-12-30 |
| Other devices | Local Sharing tried with GNOME Files and Infuse, a word about macOS's firewall, and TLS 1.2 by a switch for Finder (§14). Version 1.1.1 | 2026-12-30 |

### Size of the code

| Part | Language | Lines |
|---|---|---|
| `crates/locktight-core` (engine, with its tests) | Rust | about 60,600 |
| `crates/locktight-mount` (Finder mount, with its tests) | Rust | about 33,000 |
| `crates/locktight-share` (Local Sharing, with its tests) | Rust | about 10,000 |
| `crates/locktight-cli` (command-line tool) | Rust | about 7,300 |
| `app/` (Mac app and LockTightKit, with its tests) | Swift | about 22,200 |
| `vendor/nfsserve` (patched NFS server library) | Rust | about 5,200 |

---

## 2. Goals and non-goals

### Goals

From the original plan:

- **Zero-knowledge cloud storage.** Drive sees only uniform, random-named encrypted files.
- **Post-quantum security.** The NSA CNSA 2.0 algorithm set (NIST Category 5), each paired with
  a classical algorithm, with a version field for future algorithms.
- **Fast transfers.** Designed to fill a 1 Gbps link, within Google Drive's API limits.
- **No extra SSD space for large uploads.** Dragging a file into the app streams it from where it
  is, through compression and encryption, to Drive.
- **Finder integration.** A local NFSv3 mount with no kernel extension.
- **Low idle memory** and adjustable RAM and SSD caches, with three internet speed modes (Slow
  Internet, Normal and Fast).
- **A preview before every change.** The Pre-Flight Diff lists exactly what will be added,
  replaced or deleted, and nothing runs until it is confirmed.

Added by the owner during the project:

- **Live next to normal Drive files** (2026-12-16). LockTight is one tenant of an existing
  Drive. It keeps all its files in one folder and never reads or changes anything else.
- **One folder, everything encrypted** (2026-12-16). No subfolders, no readable file names, no
  readable bytes, including the small control files.
- **Recover from rare damage** (2026-12-17 and 18). Parity rebuilds damaged or missing files on
  Drive, and a Full Check verifies everything on demand.
- **Encrypted backups of Mac folders** (2026-12-18).
- **Everything from the app** (2026-12-20). The CLI should not be needed for normal use.
- **Do not forget to upload** (2026-12-20). Automatic upload on a schedule the owner picks, or some time after
  the last change (2026-12-30).
- **Open files on the owner's other devices** (2026-12-29). Only in the local network or a VPN, only while the vault is
  unlocked, and only if the owner turns it on.

### Non-goals

- **Not a protection against a compromised Mac.** The Mac is trusted (see §3). Malware running
  as the owner while the vault is unlocked can read the files.
- **Not file sharing between people.** One owner, one Google account. Local Sharing is for the owner's own devices.
- **Not live two-way sync.** Several Macs can use one vault, but only one writes at a time, and
  changes reach other Macs when they upload and the others pull.
- **Not a replacement for a second backup location.** Parity and the vault live in the same
  Google account. Losing the account loses both. Backups can go to an external disk as well.
- **Not cross-platform.** macOS only.

---

## 3. Threat model

### Who LockTight protects against

| Adversary | What they have | What LockTight does |
|---|---|---|
| Google, or anyone with the Drive data (now or years later) | Every byte in the LockTight folder, file names, sizes, timestamps | Files packed into blobs of one size, keyed random names, encryption of every byte, post-quantum key exchange and signatures |
| A future quantum computer | The same data, stored now | ML-KEM-1024 and ML-DSA-87 (Category 5), AES-256 (Grover leaves about 128 bits) |
| Someone who changes files on Drive | Write access to the folder | Every 64 KiB frame is authenticated, the catalog is signed, rollbacks are detected |
| Another user account on the same Mac | Access to 127.0.0.1 | A 0700 mount folder, a secret per-session export path, HMAC-protected file handles, limits on connections and message sizes |
| Someone who finds the backup USB stick | The backup key file | Optional passphrase on the key file; the Google account is not written in the file |
| Someone in the same network, while Local Sharing is on | Can reach one port of the Mac | TLS 1.3 (TLS 1.2 only if the owner allows it), a list of allowed devices that is checked before anything is read, a login for each folder, a limit for wrong passwords and for everything that a client sends |

### What is protected

- **Confidentiality:** file names, sizes, counts, types, folder structure and contents.
- **Integrity:** any change, swap, truncation, splice or rollback of data on Drive is detected.
  Wrong bytes are never returned.
- **Availability:** up to 2 damaged or missing data files per parity group can be rebuilt.
  A lost Mac is covered by the recovery kit (the vault) and the backup key file (backups).

### Assumptions

- **The Mac is trusted.** FileVault protects the disk. The local catalog, the Active Tail copy
  and staged Finder changes are plaintext on disk, inside folders only the owner can read
  (0700 and 0600). This was a decision in the original research: it avoids encrypting twice on
  the Mac.
- **The owner keeps the 24-word recovery kit** somewhere safe. Without it, a new Mac cannot open
  the vault. That is by design.
- **The Google account itself** is protected by the owner (password, two-step sign-in).

### What still leaks

Anyone with the Drive data can see:

- that LockTight is in use;
- the number of 256 MiB files, so the stored volume to within 256 MiB. This is the number of blobs, not
  of the owner's files;
- a few smaller files next to them: the settings, the lease and the file list, each padded to a fixed
  size or to a power of two;
- when uploads happen, and how many commits there have been;
- the size bucket of the catalog snapshot (a power of two, at least 1 MiB).

They cannot see anything about individual files.

While Local Sharing is on, someone in the same network can see that a port of this Mac is open. A device that is not
allowed gets nothing else from it, also not the certificate. With Bonjour, which is off by default, everybody in the
network can see the name of the Mac and that it shares something.

### What an attacker can still do

- **Delete or withhold data.** Parity covers a few lost files per group. Deleting the whole folder
  is covered only by backups on another target.
- **Roll a brand-new Mac back** to an older signed catalog. A Mac that already used the vault keeps
  a high-water mark and reports a rollback. A new Mac has nothing to compare against.
- **Use a device that is allowed.** Whoever has an unlocked phone with the login of a share can open that share while
  sharing is on. **Block** and a new password for the folder end that.

### Detection never deletes

The owner asked early on whether "rollback detected… snapshots were removed or rolled back" also
removes files. It does not. Every check (`verify`, the Full Check, sync) only reports. Nothing is
changed until the owner runs a repair or a cleanup, each with its own preview. Anything a repair
replaces goes to the Drive trash, so it is still there for manual recovery.

---

## 4. How the parts fit together

```
 Finder and other apps
        │  NFSv3, macOS's own client, 127.0.0.1 only
        ▼
 ┌──────────── locktight mount (Rust process, started by the app) ─────────────┐
 │  NFS server (vendor/nfsserve)  →  MountFs: catalog view + staging overlay     │
 │  control socket (JSON lines)   ←  the app and the CLI                         │
 │  Local Sharing, if it is on    ←  phones and computers, WebDAV over HTTPS     │
 │  VaultActor  →  locktight-core: crypto, packer, catalog, parity, check …      │
 └──────────────────────────────────────┬──────────────────────────────────────┘
                                        │  HTTPS, Google Drive API v3, scope drive.file
                                        ▼
                             My Drive/LockTight/  (one flat folder)

 LockTight.app (SwiftUI) ── secrets over stdin, events over stdout ──► the process above
                         ── one-shot commands with --json ──────────► locktight (CLI)
```

### The four Rust crates

- **`locktight-core`** is the engine. It knows nothing about Finder or the app. Its modules:
  - `crypto`: keys, the frame cipher, the hybrid KEM and signatures, Argon2id, the recovery seed.
  - `format`, `packer`, `reader`: blob layout, writing and reading data.
  - `catalog`, `snapshot`: the SQLite catalog and its encrypted, signed snapshots.
  - `names`, `vaultfile`, `lease`, `control_files`: keyed names, the vault config, the write lock.
  - `vault`: every command and the commit protocol.
  - `maintenance`: garbage collection, defrag and stray detection.
  - `parity`, `stripes`, `check`, `repair`: Phase 2.5.
  - `preflight`: the Pre-Flight Diff.
  - `backup/`: Phase 5.
  - `backend/`: Google Drive, a local folder, and a fault injector for tests.
- **`locktight-mount`** is the Finder mount: the NFS filesystem, staging, caches, zip browsing and
  the control socket.
- **`locktight-share`** is the server of Local Sharing. It knows nothing of the vault. The mount gives it one through a
  small interface (`ShareFs`), so it can be tested without one.
- **`locktight-cli`** is the `locktight` command. The app bundles it and runs it.

### The Mac app

- **`LockTightKit`** is a Swift library with no UI. It holds:
  - running the CLI (`CLI`, `MountDaemon`);
  - the control socket client (`ControlClient`);
  - the reply types (`Models`);
  - Touch ID (`QuickUnlock`);
  - policies (`Policy`, `Network`, `AutoUpload`, `Backup`).
- **`LockTight`** is the SwiftUI app: the menu bar window, the main window, Settings, setup,
  the recovery kit and backups.

### Where LockTight keeps things on the Mac

| Place | What |
|---|---|
| `~/Library/Application Support/LockTight/` | Settings (`config.json`), the Google sign-in client, and one folder per vault: the catalog, the key file, the tail copy, the open parity group, staged changes, the cache, the check progress, the settings of Local Sharing |
| The login Keychain | The Google refresh token |
| `~/LockTight` | The mount point, only while unlocked |
| `~/Downloads` | The backup key file, until the owner moves it to a USB drive |
| App preferences (UserDefaults) | Auto-lock, cache sizes, the upload schedule, the backup schedule |

**What protects these files.** A Mac's disk does not notice a wrong bit. So each of LockTight's files has a checksum or
a signed copy to compare with, and the ones that cannot be made again have a second copy. ARCHITECTURE.md lists them
with what happens if one is damaged or lost, and §19 has the tests.

LockTight reads the folders the owner picks for backup, and nothing else. It writes nowhere else
on the Mac. On Drive it can only see files it created itself.

---

## 5. Cryptography

### The algorithm suite

| Job | Algorithm | Why |
|---|---|---|
| Data encryption | AES-256-GCM in 64 KiB frames | Hardware-accelerated on Apple Silicon (about 4.9 GB/s measured); AES-256 keeps about 128-bit strength against Grover's algorithm |
| Key exchange (recovery kit, backups) | ML-KEM-1024 + X25519, combined | CNSA 2.0 Category 5. Hybrid: both take part every time, and both would have to be broken |
| Catalog and backup index signatures | ML-DSA-87 + Ed25519, both must verify | Same reasoning |
| Key derivation | HKDF-SHA-512 | Standard, one input key gives many independent keys |
| File integrity | SHA-512 of the plaintext | Catches compression bugs and cache corruption as well as tampering |
| Passphrase | Argon2id, 1 GiB memory, 3 passes, 4 lanes | Makes guessing the passphrase expensive if the Mac's disk is copied |

**Why this suite.** The research compared NIST's general default (ML-KEM-768, Category 3) with
the stricter NSA CNSA 2.0 set. LockTight uses CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256,
SHA-512) and adds X25519 and Ed25519 next to them. If a flaw is ever found in the lattice
algorithms, the classical ones still protect the data until a quantum computer exists.

**Hybrid combiner.** The key-encryption key is HKDF over both shared secrets, bound to both
ciphertexts, both public keys and the context (the "X-Wing" style). Breaking one of the two
algorithms is not enough.

**Algorithm agility.** Blob headers, catalog headers and key files carry a suite number (now 1).
A future suite, for example with HQC (planned FIPS 207), can be added without rewriting old data. A
file with a suite number that this version does not know is refused, with a message that asks for an
update.

### Key hierarchy

```
24-word recovery kit (BIP-39, 256-bit seed)  ← on paper or a USB drive, never stored by LockTight
  └─ HKDF → ML-KEM-1024 + X25519 key pair (the recovery key pair)
        public half: names and seals the vault config on Drive
        private half: opens it, giving the config and the master key (MK)

passphrase ─ Argon2id ─► key-encryption key ─ wraps ─► MK   (key file on this Mac only)
quick key (random) ─ wraps ─► MK                           (second slot, for Touch ID)

MK ─ HKDF-SHA-512 ─┬─ blob key       (salt = blob id)
                   ├─ catalog key    (salt = per-snapshot salt)
                   ├─ name key       (AES-256 permutation for file names)
                   ├─ lease key      (salt = per-write salt)
                   ├─ parity mask    (salt = parity object id)
                   ├─ config MAC key
                   └─ signing keys   (ML-DSA-87 and Ed25519 seeds)
```

### Decision: the recovery kit is the only way into a new Mac

- **Decision (owner, 2026-12-16).** Drive stores the master key sealed only to the recovery key
  pair. The passphrase protects the key file on each Mac and nothing else.
- **Why.** If Drive held a passphrase-wrapped key, anyone with the Drive data (Google included)
  could try passphrases offline forever. With the recovery-kit-only model there is nothing on
  Drive to guess at.
- **Turned down.** "Passphrase + Google sign-in" on a new Mac: more convenient, but it puts a
  crackable object on Drive.
- **Cost.** A new Mac needs the 24 words. Losing both the Mac and the kit loses the vault.

### Other crypto decisions

- **One key per blob, fixed nonces.** Each blob has a fresh random id, so its key (HKDF of the
  master key with that id) is unique. That makes a counter nonce per frame safe, and makes the
  encryption deterministic for a given id. Determinism matters for repair: a rebuilt blob is
  byte-for-byte the original (§10).
- **Frames are bound to their place.** Each frame's AAD holds the blob header and the frame
  index, so frames cannot be swapped, reordered, cut off or moved into another blob.
- **Signing keys come from the master key.** Verification never trusts a public key read from
  Drive.
- **KDF labels are fixed constants** (`locktight/blob/v1` and so on). The display name lives in one
  constant (`APP_NAME`) and renaming the app never changes a key.
- **Keys in memory, as far as possible.** LockTight's own 32-byte keys are wiped when they are no longer
  needed. macOS is asked to keep them out of swap (`mlock`). It can refuse, and then LockTight says so
  once in its log and carries on. The wiping of the libraries (ML-KEM, ML-DSA, AES-GCM, SHA-2, Argon2,
  BIP-39) is switched on, and a test does not compile if one of the private key types loses it. Copies
  that a compiler or a library makes for a moment, on the stack or in registers, cannot be ruled out.
- **Checked against a second implementation.** Files made by version 1 of the format are kept in the
  repository (`tests/fixtures/v1`). Every build must open them (`format_v1.rs`), and so must Apple's
  CryptoKit, which shares no code with the Rust libraries (`FormatTests.swift`).
- **Libraries.** The post-quantum code uses RustCrypto's `ml-kem` 0.3 and `ml-dsa` 0.1. They
  implement FIPS 203 and 204 in pure Rust but are **not independently audited**. All post-quantum
  calls are inside `crypto.rs`, so swapping in `aws-lc-rs` (FIPS-validated ML-KEM) is a contained
  change. This is recommended before storing data that cannot be replaced (§19).

---

## 6. What is stored on Google Drive

### Decision: one flat folder, everything encrypted

- **Decision (owner, 2026-12-16).** Everything lives directly in `My Drive/LockTight/`, with no
  subfolders. Every name looks like a random UUID and every byte is ciphertext or random.
- **Why.** The owner wants LockTight to sit beside a normal Drive without clutter, and wants
  nothing readable on Drive at all, including the small control files.
- **What it replaced.** The original plan used `blobs/00/` to `blobs/ff/` subfolders, a
  `catalog/snap_<version>.bin` name, and readable magic numbers in headers. The first live test
  (2026-12-16) used that layout. It was then changed, and the old test folder was moved to the
  Drive trash at the owner's request.
- **Is one folder big enough?** Drive allows 500,000 items per folder. At 256 MiB each, that is
  about 120 TiB, four times the largest Google One plan.

### The files

| File | Size | What it is |
|---|---|---|
| Data blobs | exactly 256 MiB | Encrypted, compressed pieces of files |
| Parity | exactly 256 MiB | 1 or 2 per group of up to 40 blobs; looks the same as a blob |
| Catalog snapshots (the newest 2 versions, two copies of each) | a power of two, at least 1 MiB | The encrypted, signed file list |
| Vault config (two copies) | exactly 1 MiB | Parameters and the master key, sealed to the recovery kit |
| Lease | exactly 1 MiB | The encrypted write lock |

### Keyed names

- **How.** `name = UUID-format(AES-256(name key, prefix ‖ kind ‖ payload))`. One AES block is a
  permutation, so names look random and never collide.
- **What the payload holds.** For a blob it is random, and the 16-byte name *is* the blob id. For
  a snapshot it is the version number. Parity names are random and fresh on every upload.
- **Why.** The vault can tell its own files apart (decrypting the name tells the kind), and
  nobody else can. Several vaults can share the folder without seeing each other's files.
- **The config's name** uses a key derived from the recovery *public* key instead. So the 24
  words alone find it, with no vault id to remember.

### Decision: uniform 256 MiB blobs

From the research:

- **Small files would hit rate limits.** Drive allows about 3 write requests per second per
  account. Packing small files into large blobs avoids that.
- **Variable sizes leak.** Splitting each file into a few chunks would reveal the rough size of
  every file.
- **1 GiB blobs are no faster.** On 1 Gbps with HTTP/2, 256 MiB and 1 GiB give nearly the same
  throughput (under 0.5% apart). Two blob sizes would also let Drive tell media from project
  folders, and padding a 600 MB video to 1 GiB wastes 400 MB.
- **Reads stay small.** Blobs are encrypted in 64 KiB frames, and the cache works in 1 MiB pages,
  so looking at one file never downloads a whole blob.

### Blob format

- **Header (64 bytes).** The blob id, then an encrypted block holding the magic `LTB1`, the suite
  and flags. Nothing in it is readable.
- **Frames.** AES-256-GCM, 64 KiB of plaintext plus a 16-byte tag each. The last frame is shorter,
  so the blob is exactly 256 MiB. That gives 4,094 full frames plus one of 65,488 bytes, a
  capacity of 268,369,872 bytes.
- **Padding before encryption.** Unused space is filled with zeros *before* encrypting, so a
  half-empty blob looks the same as a full one.

### Small objects

- **Catalog snapshots** are padded to a power of two of at least 1 MiB. Without this, the size
  would reveal roughly how many files the vault holds.
- **The vault config** is `ML-KEM-1024 ciphertext ‖ X25519 ephemeral key ‖ AES-256-GCM(padded
  JSON)`, sealed to the recovery key. Each Mac keeps a plain copy (`vault.json`) and does not need
  the sealed one again after setup.
- **The lease** is `salt ‖ AES-256-GCM(key from the master key and salt, padded JSON)`.
- **Same size class.** All three are in the same size class, so their sizes do not reveal what
  they are.

### Decision: share the Drive with normal files

- **Decision (owner, 2026-12-16).** LockTight must work in a Drive that is also used normally.
- **Enforced by Google.** The OAuth scope is `drive.file`. Google only lets LockTight see files it
  created. The owner's other files are invisible to it, even through a bug.
- **Enforced by the code too.** Every request targets ids inside the LockTight folder. Deleting is
  limited to files the catalog references, or files whose name decrypts as this vault's and that
  meet strict rules (§9).
- **Files the owner drops into the LockTight folder** are ignored, never deleted.
- **Google Drive for desktop.** In "Mirror files" mode it would download every blob to the Mac,
  so the setup guide says to use "Stream files" or to exclude the folder.

---
## 7. Catalog, commits and several Macs

### The catalog

- **What it is.** A SQLite database on the Mac with these tables:
  - `nodes`: files, folders and links;
  - `extents`: where each piece of each file is;
  - `blobs`: each blob's state and how full it is;
  - `snapshots` and `meta`;
  - `stripes`, `stripe_members` and `parity`: the parity groups;
  - `pending_deletes`: files to delete after the next commit.
- **Why local.** Folder listings and searches are answered on the Mac with no Drive request. This
  keeps browsing instant and stays far below Drive's per-minute quota.
- **On Drive** it is stored as a snapshot:
  - a 128-byte header (a salt, then the encrypted magic `LTC1`, version, parent, time and vault
    id);
  - the body: AES-256-GCM frames over the zstd-compressed database;
  - a signature (Ed25519 and ML-DSA-87 over the SHA-512 of header and body);
  - random filler up to the padded size.
- **Two snapshots are kept** on Drive, so a damaged newest one can be noticed and the one before
  it is still there.

### Decision: signatures plus a high-water mark

- **The plan** relied on signatures to stop rollback.
- **The gap.** A valid but *old* signed snapshot is still a rollback, and a signature cannot tell.
- **What was built.** Each Mac remembers the highest version it has seen and the highest it has
  published. Drive offering anything lower is reported as a rollback.
- **Limit.** A brand-new Mac has no memory to compare against (§3).

### Decision: a lease and a commit id, not version numbers alone

- **The plan** used the snapshot version number for single-writer safety.
- **The gap.** Two Macs could both write "version 7". The number alone cannot tell them apart.
- **What was built.**
  - **Lease:** an encrypted lease file names the Mac that holds the write lock (a random install
    id), with an expiry. It lasts 15 minutes, is confirmed after a 2-second settle time, and is
    refreshed every 5 minutes while a command runs. A lease that ran out, for example while the Mac slept,
    counts again only after it was renewed and read back.
  - **Commit id:** every commit gets a random `commit_id`, so "our v7" and "their v7" differ.
  - **Newer-snapshot check:** publishing refuses if Drive already has an equal or higher version
    this Mac did not write.

### The commit protocol

Every command that changes the vault runs these steps. A crash at any point leaves either the
state before or the state after, never a mix.

1. **Lease.** Take and confirm the write lock.
2. **Sync down.** Reconcile with the newest snapshot on Drive (table below).
3. **Upload data.** Pack and upload new blobs and parity, and compare each with Google's checksum (§12).
   A crash here leaves only unreferenced files, which Clean Up removes.
4. **Local commit.** One SQLite transaction: version + 1 and a new commit id.
5. **Publish.** Upload the encrypted, signed snapshot. It always goes up as a file of its own and never
   over one that is there. Before a second try, and once more after it arrived, LockTight looks at what is on
   Drive. If another Mac published the same or a newer version meanwhile, this Mac takes its own list back and
   says that the vault was taken over (2026-12-24, §19).
6. **Clean up.** Delete replaced blobs, replaced parity and snapshots beyond the two kept.

A copy of the signed snapshot as it was published stays on the Mac (`snapshot.last`). If Drive loses the
newest one, this copy goes back byte for byte (§19, F2).

**Sync-down rules** (`l` = local version, `r` = newest on Drive, `uploaded` = newest this Mac
published):

| Situation | Action |
|---|---|
| `r > l` | Download, check signature and vault id, use it. Refuse if `r` is below this Mac's high-water mark. |
| `r < l` and `uploaded < l` | Our commit never reached Drive (crash between steps 4 and 5). Since fix 1 (§19), opening and syncing only report it; **Resume Upload** publishes it after a review. |
| `r < l` and `uploaded = l` | Refuse: snapshots on Drive were removed or rolled back. **Restore File List…** can put this Mac's copy back (§19, F2). |
| `r = l` and `uploaded < l` | Download Drive's copy and compare commit ids. Same: it is ours (crash after upload). Different: another Mac won; adopt theirs, and our blobs become orphans. |
| The same, but every copy on Drive is damaged | If this Mac wrote last, the upload is unfinished, and **Resume Upload** publishes the list again. If another Mac wrote last, refuse: the list may be that Mac's (§19). |

The row about the commit ids was added after the chaos tests found a hole. Without it, a Mac that crashed before
publishing could keep building on its own catalog and drop another Mac's changes without a word.

### Decision: every preview carries a token

- Plans (`plan_put`, `plan_rm`, `plan_gc`, `plan_defrag`, and the mount's `changes`) record the
  catalog version they were made against. Running a plan refuses if anything moved in between.
- The app gets a token with each preview and must send it back to run the change. So what the
  owner approved is exactly what runs.
- For Finder uploads the token covers the commit id, every staged change and the identity of every
  destination, and it is checked again under the write lock (§19, fix 1). For other plans it is
  the first 8 bytes of the SHA-512 of the Pre-Flight Diff.
- **What was reviewed is what is sent.** For files dropped on the Upload page the plan also remembers
  which version of each file was reviewed. If the file has changed since, it is left out and named, and
  the file in the vault stays (§19, F4).
- Tokens use the full 64-bit range, and the app's JSON code keeps all 64 bits (tested).

### Several Macs

- Any Mac with the recovery kit can join and read. **One Mac is the designated writer**, recorded
  in the catalog. A Mac set up from the kit starts read-only until the owner makes it the writer
  and confirms the old writer has stopped (§19, fix 3). The lease still keeps two writes from
  overlapping.
- **Pulling changes.** The mount pulls other Macs' changes every 10 minutes, and on **Check for
  Changes from Other Macs**.
- **Staged changes meet a newer catalog** like this:
  - an edit to a file another Mac deleted becomes a new file;
  - a staged delete or move of something already gone is dropped;
  - an item whose folder disappeared moves to the top as "NAME (conflict N)";
  - an edit whose file got a newer version in the vault is held back, and so is anything that would now
    replace something it was not made from. LockTight says so, and the owner decides (§19, A2).
- **One writer per Mac.** A local write lock (`write.lock`) is shared by the app's mount, the CLI
  and every job. A second operation fails before it writes. While the vault is mounted, CLI
  commands that change it also refuse to run, so the mount's copy of the catalog never falls out of
  step with its own Mac.

---

## 8. Packing data: chunks, blobs and the Active Tail

### Decision: independent 4 MiB chunks

- **The plan** compressed each file as a whole with zstd.
- **What was built.** Files are cut into 4 MiB pieces. Each is compressed on its own (zstd level 6),
  and only if that saves at least 3%. Files with extensions that are already compressed (jpg, mp4,
  zip and so on) are not compressed at all.
- **Why.**
  - **Random access:** Finder can read the middle of a large compressed file without starting at
    the beginning.
  - **Speed:** pieces are compressed in parallel.
  - **Memory:** use stays bounded.
- **Pieces can cross a blob boundary.** The catalog maps each piece of each file to a blob,
  offset, stored length and compression. Every file also records its SHA-512, checked on every
  download.

### Packing order

Files are packed folder by folder, so opening a folder touches as few blobs as possible. The
packer reads, hashes, compresses and encrypts in parallel and streams finished blobs to Drive.
Large uploads from the app's Upload page or the CLI go straight from the source file to Drive,
with no copy on the SSD.

### Transfer settings

| Setting | Value | Why |
|---|---|---|
| Uploads at once | Set by the speed mode: 1, 2 or 8 (the CLI alone: 4) | One stream to Google rarely fills a fast line |
| Downloads at once | Set by the speed mode: 2, 4 or 16 (the CLI alone: 8) | The same, for downloads |
| Upload chunk | 32 MiB (a multiple of 256 KiB) | Drive's resumable upload rule |
| Download slice | up to 16 MiB, nearby reads merged | Fewer requests |

### Decision: three internet speed modes

- **The request.** The owner's connection is slow, so the gentle mode had to stay. The owner also
  asked whether LockTight could fill a 1 Gbps line the way rclone does with many transfers at once.
- **What was found.** The CPU was never the limit (see Measured speed below), but three parts
  sent one stream at a time:
  - uploads waited for each blob to finish before the next one started;
  - Finder read 16 MiB ahead with at most 2 requests waiting;
  - Keep Offline downloaded one piece after another.
  A single TCP stream to Google usually reaches far less than 1 Gbps, so these could not fill
  the line.
- **What was built.** One setting with three values. The app explains each one on its Internet
  Speed page, and the menu bar has only the picker.

  | Mode | Downloads at once | Uploads at once | Finder read-ahead | Upload spool on the Mac |
  |---|---|---|---|---|
  | Slow Internet | 2 | 1 | none; only what is opened | none |
  | Normal (default) | 4 | 2 | 16 MiB, growing to 64 MiB | up to 3 blobs (about 0.8 GB) |
  | Fast | 16 | 8 | 16 MiB, growing to 256 MiB | up to 9 blobs (about 2.4 GB) |

- **Where the limits apply.** Finder reads, Keep Offline, uploads, parity uploads, restores and
  checks all follow the mode. A change applies to Finder reads at once and to uploads, restores
  and checks from the next job. The older `standard` name still means Normal.
- **The upload spool.** To upload several blobs at once, each sealed blob is written, already
  encrypted, to `upload-spool/` in the vault's folder on the Mac and uploaded from there, then
  deleted. At most uploads + 1 blobs wait there. The spool is used only when the Mac has room for
  it plus 1 GiB; otherwise uploads stream one blob at a time as before. Slow Internet mode never
  uses it.
- **Read-ahead that grows.** A file read from start to end starts with 16 MiB of read-ahead and
  doubles it as the read continues, up to 16 MiB per download stream. A file opened at random
  places gets no extra downloads.
- **Parity uploads in parallel.** Each parity file is as large as a blob, and they used to go one
  at a time after the data. They now use the same limit as blob uploads.
- **Limits that remain:**
  - Google allows each account 750 GB of uploads a day.
  - Drive's guidance is a sustained rate of about 3 write requests per second per user. At full
    1 Gbps, 32 MiB chunks are about 3.5 requests a second. If Drive answers with a rate-limit
    error, LockTight backs off and retries.
  - Each request carries at most one 4 MiB compression piece of one blob, so a small file cannot
    use many connections. A file of a few hundred megabytes can.
- **How it was checked.** A test wraps the storage in a simulated connection with a fixed speed
  and delay per request (`throughput`, §17). One large file downloaded 10.7 times faster with 16
  connections than with one, and 8 blobs uploaded 3.2 times faster 8 at a time. One at a time
  stays one at a time. The speeds on the owner's line are under Measured speed below.

### The Active Tail

- **The idea.** At most one blob may be partly full: the Active Tail. Its plaintext is kept on the
  Mac (`tail.bin`, checked by SHA-512).
- **A new upload:**
  1. starts a new blob with a fresh id, seeded byte for byte with the old tail's contents, so
     existing file pieces keep their offsets;
  2. appends the new data, sealing full blobs and keeping the remainder as the new tail;
  3. marks the old tail for deletion; it is deleted only after the new snapshot is on Drive.
- **Nothing is downloaded.** If `tail.bin` is missing, only the used frames are fetched.
- **It is read from the disk, not kept in memory.** An open vault keeps one checksum for each MiB
  of `tail.bin` and checks every part it reads. If a part is damaged, the read goes to Drive, and
  the next upload fetches a fresh copy first.
- **The cost.** Every commit that touches the tail uploads a full 256 MiB blob. This shaped later
  decisions:
  - Finder changes are staged and uploaded in batches (§13);
  - automatic upload defaults to once a day, and an upload after changes waits until things are quiet (§14);
  - parity does not cover the tail (§10).

### Measured speed

Development Mac (M5 Pro, release build, local backend):

| Operation | Speed |
|---|---|
| AES-256-GCM, one 256 MiB blob | 55 ms to encrypt (4.9 GB/s), 8 ms to decrypt in parallel |
| Upload of a 650 MB file, no parity | 824 MB/s |
| The same with 40+2 parity | 284 MB/s (also writes 512 MiB of parity) |
| Download with SHA-512 check | 1,062 to 1,322 MB/s |
| Full verify | 1,834 to 1,950 MB/s |

So on a 1 Gbps link (about 118 MB/s) the network is the limit, not the CPU.

**On the real Google Drive (2026-12-21).** Apple's `networkQuality` measured the owner's line at
186 Mbps up and 218 Mbps down (about 22 and 26 MiB/s). One 384 MiB file in Fast mode:

| | Time | Speed | Share of the line |
|---|---|---|---|
| Upload, 8 at once | 48.1 s | 8.0 MiB/s | about a third |
| Download, 16 at once | 16.3 s | 23.6 MiB/s | about 90% |

- **Every upload has a fixed cost of about 14 seconds**, even for a 22 byte file. It is about two
  dozen small requests one after another (take the lease, wait 2 seconds and check it, list the
  folder, publish the signed file list). They keep two Macs from overwriting each other, so they
  were left as they are. Large uploads hardly notice it.
- **Smaller files are slower because of that.** With the final build, 192 MiB went up at 5.0 MiB/s and
  came down at 19.8 MiB/s.
- **Parity adds to small uploads.** The speeds count only the file. This upload also sent 32 MiB of
  parity.
- **Speeds vary.** An earlier run on the same line, partly while other work ran on the Mac, gave 1 to
  4 MiB/s. An earlier live test downloaded at about 50 MiB/s.

**On gigabit Ethernet (2026-12-22).** The Mac was connected at 1 Gbps. `networkQuality` measured
777 Mbps down and 902 Mbps up. One 1 GiB file, 64 MiB blobs, real Google Drive:

| | Whole job | Line speed while moving data (median) | Highest |
|---|---|---|---|
| Upload, 2 at once (Normal) | 50.4 s, 20.3 MiB/s | 39 MiB/s, 327 Mbps | 695 Mbps |
| Upload, 8 at once (Fast) | 33.3 s, 30.7 MiB/s | 86 MiB/s, 721 Mbps | 987 Mbps |
| Download, 4 at once (Normal) | 39.8 s, 25.7 MiB/s | 29 MiB/s, 241 Mbps | 456 Mbps |
| Download, 16 at once (Fast) | 18.9 s, 54.1 MiB/s | 79 MiB/s, 665 Mbps | 872 Mbps |
| Download, 16 at once over HTTP/1.1 | 20.3 s, 50.5 MiB/s | 67 MiB/s, 565 Mbps | 877 Mbps |

- **Fast mode uses most of a gigabit line**: about 80% of the measured upload speed and 85% of the
  measured download speed, with peaks close to the full line.
- **The whole job is slower than that** because of the fixed steps before and after the transfer.
  The larger the upload, the less they matter.
- **HTTP/2 stays for downloads.** HTTP/1.1 was not faster on this line either.
- **Google never asked for fewer requests** in these runs (no retries).

---

## 9. Deleting, Clean Up and repacking

### Soft delete

- Deleting or replacing a file marks it deleted in the catalog. Nothing leaves Drive yet.
- Everything deleted together shares one unique stamp, so restoring brings back exactly that
  batch, even when several deletes happen in the same second.
- The app's **Recently Deleted** page lists them newest first, each with **Restore**. It restores exactly the
  item in that row, also when several versions were deleted at one path. An item whose folder is deleted
  too says so. The folder can come back first, or the item goes into the top folder (§19, A7).
- Folders count like files: the preview lists each folder that is deleted or removed for good (§19, A21).

### Clean Up (garbage collection)

Clean Up (`gc` in the CLI) frees space on Drive:

1. **Removes deleted files for good:** all of them, or those deleted more than 7 or 30 days ago.
   The app asks a second time before this, because it cannot be undone.
2. **Deletes blobs** nothing refers to any more.
3. **Deletes orphans:** blobs left behind by an interrupted upload.
4. **Moves strays to the Drive trash** (added 2026-12-20, below).
5. **Optionally repacks** blobs that are mostly empty or have no parity (defrag, below). Removing files empties blobs further, so the
   preview works out the repacking on the file list as it will be after the removal. If something else
   would be repacked by then, that part is left out and the app says so (§19, A11).

### Decision: Clean Up only touches this vault's own files

The owner asked that Clean Up only touch files in the LockTight folder and also clear stray files.
The rules (`classify_leftovers` in `maintenance.rs`):

- **Only names that decode with this vault's keys** are candidates. Anything else (another
  vault's files, a backup's files, the owner's own files) is counted and left alone. The preview
  says how many.
- **Orphans** must decode as this vault's blob, be unknown to the catalog, be exactly one blob in
  size, and have been in the approved plan. They are deleted.
- **Strays** go to the Drive trash:
  - **Duplicate:** a second file under the name of a blob or parity file the catalog records with
    another Drive id, while the recorded copy is present. Drive allows two files with one name; a
    retried upload can leave one.
  - **Odd size:** a blob or parity name the catalog does not know, and not exactly one blob long,
    for example a cut-off upload.
  - **Old snapshot:** a catalog snapshot older than the two kept, once this Mac's newest one is on
    Drive.
- **Never touched:** the recovery-sealed config, the lease, and anything already queued for
  deletion.
- **Checked again just before acting.** Strays are classified again under the lease, and the
  preview's token covers them, so what the preview shows is exactly what happens.

**Why orphans are deleted but strays are trashed.** An orphan is certainly this vault's, certainly
unused and exactly one blob of ciphertext: there is nothing to recover from it. A stray is
unusual by definition. Keeping it in the trash for 30 days costs little and leaves room to look at
it.

### Decision: when to delete and when to use the Drive trash

| Action | Uses | Why |
|---|---|---|
| Clean Up removing garbage blobs, replaced tails, old parity | Delete | Certainly unused; trashed files still count against the Drive quota |
| Clean Up removing strays | Trash | Unusual files, kept 30 days in case |
| Repair replacing a damaged blob | Trash | The damaged copy may help with manual recovery |
| Delete Vault | Trash | Lets the owner undo it for 30 days, then recover with the 24 words |
| Remove from This Mac | Nothing in storage | It is for a vault whose files are gone already |
| Delete This Backup | Trash | Same reason |
| `drive old-folders --trash` | Trash | Old test folders from the first layout |

Google empties its trash after 30 days. A disk has nothing like that, so there the trash is the folder
`LockTight/Trash`, and LockTight says where it is and that it takes up space until the person deletes
it. LockTight never empties it by itself: the person may still want the files.

### Repacking (defrag)

- **What it does.** It rewrites sealed blobs whose reclaimable share (dead data plus padding) is
  above 20%, and blobs that have no parity although the vault uses it. It always includes the Active
  Tail, and can also make one folder contiguous.
- **Locality-First Best-Fit.** Pieces are grouped by folder. Whole folders that fit in the
  remaining space go first, so a folder ends up in as few blobs as possible.
- **Checked before committing.** Every affected file is read back through the new layout and its
  SHA-512 checked *inside the open transaction*. On any mismatch it rolls back and deletes the new
  blobs.
- **Deleted files still count as live,** so restoring still works after a repack.

### Parity during Clean Up

- Removing a blob from a parity group means folding it out of the parity (`P' = P ⊕ B`). The
  blob is downloaded once and every frame is checked first, so a damaged blob can never corrupt
  parity. The group's parity is downloaded too, unless it is the open group cached on this Mac.
- `gc --keep-dead-blobs` skips those downloads and leaves dead blobs until the next repack.
- A group that loses all its members is dropped with no download.
- **The open group stays when repacking empties it** (2026-12-24, §19). The new blobs are already in it.
  Before this change the group was dropped with the old blobs, and the new ones were left without parity.
  Their files were safe, but damage to them could not have been repaired. Repacking gives such blobs their
  parity back, and the preview counts them.

---

## 10. Parity and repair

### Why parity

Google keeps its own redundant copies, so real damage is rare. The realistic cases are:

- a blob deleted by accident, in the Drive web page or by a sync app;
- a cut-off upload;
- a LockTight bug.

Parity lets LockTight rebuild such a blob instead of losing the files stored in it.

### How the choice was made

The owner and an LLM worked through the options in conversation:

1. **First version (2026-12-17):** one XOR parity blob per group of up to 100 blobs (about 1%
   space, any 1 bad blob per group), with an optional second Reed–Solomon parity.
2. **The owner's question:** which option gives the least extra space for 1 and for 2 failures,
   given that damage is rare and parity is read only for repair?
3. **The comparison:** two XOR groups of 10+1 versus Reed–Solomon over 20 blobs with 2 parity.
   Both cost 10%. The XOR version loses data in about 48% of two-failure cases (when both bad
   blobs fall into the same group). Reed–Solomon survives every two-failure case.
4. **Final choice (2026-12-18): Reed–Solomon 40+2.** Any 2 bad blobs in a group of 42 can be
   rebuilt, wherever they are, for 2 / 40 = 5% extra space. Two parity blobs is the minimum
   possible for surviving 2 failures.

A 100 GiB vault (400 blobs) has 10 groups and 20 parity blobs (5 GiB).

### How it works

- **The code.** The RAID-6 form of Reed–Solomon over GF(2⁸): `P = ⊕ Dᵢ` and `Q = ⊕ gⁱ·Dᵢ`
  (polynomial 0x11D, `g = 2`), byte by byte over the blobs' stored ciphertext. One lost blob is
  rebuilt from P (or Q), two from P and Q together.
- **Settings.** Off, 40+1, 40+2 (default) or 20+2 in the app; any `K+M` with `M` of 1 or 2 in
  the CLI. A change applies to blobs written from then on.

### Decision: written in-house, not with `reed-solomon-simd`

- **The plan** named the `reed-solomon-simd` crate.
- **Why in-house.** The incremental update needs each position's coefficient explicitly, which that
  library does not expose. The RAID-6 code is about 300 lines, with tests of every one- and
  two-loss case.

### Partly filled groups

Before a group has 40 blobs, the empty slots count as all-zero blobs. They are never created,
stored, uploaded or downloaded. XOR with zero changes nothing, and any coefficient times zero is
zero, so a partial group's parity is exactly the parity of its real blobs.

- From the first sealed blob, any 2 bad blobs of the group can be rebuilt.
- The 2 parity blobs (512 MiB) are a bigger share until the group fills: 200% with 1 blob, 20%
  with 10, 5% when full. A small vault keeps that bigger share.

### Decision: updated from the new blob alone

The owner asked whether every upload would need the parity file and other blobs downloaded. It does
not:

- **Parity is linear.** Adding a blob at position `i` is `P' = P ⊕ B` and `Q' = Q ⊕ (cᵢ·B)`.
  The Mac has `B` in memory anyway, because it just encrypted it.
- **The open group's parity is kept on the Mac** (`parity/open-p.bin` and `open-q.bin`). It is
  trusted only when its recorded ids and SHA-512s match the catalog.
- **If that copy is missing** (a new Mac, a cleared folder), the open group is closed as it is and
  a new one starts. Again nothing is downloaded.
- **Uploaded once per command,** and only when a blob was sealed. That is 2 × 256 MiB, about
  65 seconds at the owner's upload speed.

### Decision: the Active Tail is not covered

The tail changes on every write. Covering it would add a 512 MiB parity upload to even the smallest
change. So the newest small files (at most one blob's worth) are not protected by parity until the
tail fills and is sealed. When the last blob of an upload stays the tail, it is folded back out of
the parity. If the tail is lost, `repair` re-uploads it from the Mac's own copy.

### Decision: parity is masked before upload

- **The problem.** A group with one member would have `P = B`, an exact copy of a blob that Google
  could match.
- **The fix.** Stored parity is XOR-ed with an AES-256-CTR keystream, keyed from the master key and
  the parity object's random id. Every parity object is unique, random-looking data. Two versions
  of a group's parity no longer XOR to anything stored.

### Decision: a fresh name for every parity upload

Updated parity is uploaded as a new file with a new keyed name. The old one is deleted only after
the catalog commit. It is never overwritten in place. This matches the Active Tail, so Google
cannot tell parity from data by how it changes.

### Integrity of parity

Parity has no frame tags of its own, so the signed catalog stores a SHA-512 of every parity file.
Tampered parity can only make a repair fail. It can never get bad data accepted, because a rebuilt
blob is checked against the blob's own tags.

### Repair

1. **Finding damage.** The listing shows missing or wrong-size files. The last Full Check shows
   damaged frames, exactly, because every 64 KiB frame has a tag.
2. **Preview.** The Pre-Flight Diff shows what will be rebuilt and how much will be downloaded.
3. **Reading only what is needed.** When only frames are damaged, only those byte ranges are read
   from the other members: a few flipped bytes cost a few MiB, not 10 GiB. A whole missing blob
   needs 40 of the other 41 blobs, about 10 GiB. Every frame that is read this way is checked too. If one of them is
   damaged, and nobody knew it, LockTight reads the rest of the group, notes all the damage it finds and writes nothing
   in this group. The next preview includes it, and then parity can often rebuild both (2026-12-30, §19).
4. **Checking before upload.** A rebuilt blob must pass its header, every frame tag and every
   SHA-512 of the files with data in it. If not, the group has more damage than parity covers:
   nothing changes, and the affected files are listed by path.
5. **Upload.** The rebuilt blob goes up under its **original name**, next to the damaged copy.
   It is read back, a catalog that uses its new id is published, and only then does the damaged
   copy go to the Drive trash. A journal on the Mac lets the next repair finish or undo an
   interrupted one (§19, fix 3). Before that fix, the damaged copy was trashed first, and a crash
   in between left the blob missing.

**The settings file and the file list** follow the same rule. The replacement is made next to the damaged
copy, read back by its own id, and only then does the damaged one go to the trash (§19, F8).

### Decision: two copies of the settings file and of the file list (2026-12-26)

- **Why.** A new Mac needs both before it can read anything, and parity does not cover them. One wrong bit in
  the newest file list, or a settings file that somebody deleted, kept every new Mac out of the vault. The old
  Mac works from its own copies, so it noticed nothing, and each upload said that all is well.
- **What each upload does.** It looks at the settings file, writes it again if it is missing or damaged, and
  tells the owner. Then it sends the file list twice. The second list goes out before old data is deleted, because
  the list before this one may need that data.
- **What it costs.** One more small file for each upload: 1 MiB with 1,000 files in the vault, 2 MiB with 10,000 and
  8 MiB with 50,000. The smallest upload has 256 MiB of data already.
- **Why the file list has the checksum of the settings file.** The settings are sealed with new random numbers each
  time, and only the 24 words open them. Without the checksum another Mac could not tell a file that was written
  again from a damaged one.
- **An upload never fails because of this.** The files of that upload are safe without the second copies. What did
  not work is tried again at the next upload.
- **Backups** have two copies of their settings for the same reason. Their file lists stay single, because at least
  two versions are kept. A backup writes the second copy when its new version is complete. A run that fails, for
  example on a full storage, leaves the storage as it was.

**Why the original name.** Encryption is deterministic for a blob id, so the rebuilt blob is
byte-for-byte the original. Its name, its parity and every file's pieces stay valid, and nothing
else has to change. Rebuilt parity gets a fresh name instead, and the old one goes to the trash.

**Speed.** Rebuilding one missing 256 MiB blob from its group took 0.65 seconds on the development
Mac, not counting downloads.

### Not a backup

Parity lives in the same Google account. Losing the account, or deleting the whole folder, loses
the parity too. More than 2 bad blobs in one group cannot be rebuilt; the files in them are
listed, and everything else stays readable.

---

## 11. Full Check

The Full Check (`locktight check`, **Check & Repair** in the app) downloads and verifies the whole
vault. It is planned in PLAN.md §11.

### What it checks

- every blob is present and exactly 256 MiB;
- every frame's tag (decrypted in memory, nothing written to disk);
- every file's SHA-512;
- every parity file's SHA-512, and that each group's parity matches its blobs.

### Decision: warn about data use first

The owner asked for a notice before starting, because a check can download the whole vault. It
shows the amount, the estimated time at the last measured speed, and a warning about data caps.
It waits for confirmation.

### Decision: pause and continue

- **Progress is saved after each object.** Ctrl-C, `check --pause`, the Pause button, quitting the
  app or the Mac sleeping all pause it.
- **Running it again continues** at the next unchecked object. Nothing already checked is
  downloaded again.
- **If the vault changed in between,** new objects are added and removed ones dropped.
- **Files spanning many blobs.** A file's SHA-512 is computed from its pieces as the blobs stream
  past, in any order. The hash state is saved with the progress, and out-of-order pieces wait in a
  small spill folder, so even such a file survives a pause.

### Gentle on the connection

- **Speed limit:** `--max-rate` sets one.
- **Metered networks:** the app pauses a running check on a phone hotspot or in Low Data Mode, and
  continues on an ordinary network, unless the owner allows metered networks.
- **Spot check:** `--sample 5%` checks a random 5% of blobs, different ones each run.

### It never changes anything

The report (`check/report.json` on the Mac) lists damaged files by path, damaged or missing blobs,
and which of them parity can repair. Repair is a separate step with its own preview.

**Damage that was found is remembered** (`check/known.json`), whether a check or a repair found it. It is forgotten when it is
repaired, or when a later check has looked at the same place and found it whole. A spot check or a new check that is not
finished forgets nothing that it has not looked at (2026-12-30, §19).

### Quick verify and Full Check

`verify` without `--full` checks the control files and the listing without downloading data. The
Full Check replaced the old `verify --full` as the deep check. `verify --full` still exists, now
with the same damage reporting. Both read every byte from storage. The copy of the newest blob on this
Mac is never used for a check, because it says nothing about the one on Drive (§19, F5).

---

## 12. Google Drive integration

### Decision: the owner's own OAuth client

- **Decision (from the plan).** The owner creates a personal Google Cloud OAuth client (Desktop
  app type) and LockTight signs in with it.
- **Why.** A shared, published client asking for Drive access would need Google's yearly paid CASA
  security audit. A personal client avoids that, and keeps the owner's own API quota.
- **Every Mac must use a client from the same Google Cloud project.** `drive.file` visibility is
  tied to the project, so a different project would not see the vault's files. The setup guide
  says to keep a copy of the client file with the recovery kit.
- **Setup steps** are in [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md).
- **The same for everyone (owner, 2026-12-23).** When LockTight is shared, each person makes their own
  project. LockTight does not ship a client of its own.

### Decision: the `drive.file` scope

It is the least privilege that works. It is also a non-sensitive scope, so publishing the owner's
app needs no Google review. With it, LockTight cannot see the owner's other files at all (§6).

### Testing mode and the weekly sign-in

- **The owner got stuck** at Google's **Publish app** button during setup (2026-12-16). It stays
  greyed out until the Branding page has a home page and a privacy policy link on a domain the
  owner controls.
- **What was decided.** Stay in **Testing** mode with the owner listed as a test user. That needs
  nothing else.
- **The cost.** Google expires refresh tokens after 7 days for apps in Testing, so about once a
  week LockTight asks to sign in again. Data is not affected.
- **Fixed in the app (owner, 2026-12-22).** Before, uploads failed with a technical message that
  told the owner to use Terminal, and a failed automatic upload waited for its next scheduled time.
  Now:
  - Google's refusal is its own kind of error (`Error::SignedOut`). The command-line tool ends with
    status 3 for it, so the app never has to read the message text.
  - The app shows a card, **Google signed LockTight out**, with a **Sign In with Google** button. It
    is in the menu bar window, on the lock page and on every page. One notification is sent.
  - The app looks for it by itself: at launch, every 6 hours while the vault is locked, and all the
    time while it is open.
  - An upload or backup that is running when it happens waits, then continues after the sign-in.
  - After the sign-in, an automatic upload or backup that was due starts at once. One that failed
    for another reason stays due and is tried again within 15 minutes.
  - Signing in with a different Google account is refused when that account does not hold this
    Mac's LockTight folder, and the old sign-in is kept.
- **How it was checked.** `scripts/app-signin-test.sh` runs the app's own logic with stand-ins for
  Google and the browser. It has not been tried with a sign-in that Google itself let expire.
- **How to avoid it.** The guide explains how to publish later (a free GitHub Pages site works, and
  no logo, to avoid verification).

### Decision: the guide uses Google's personal mode (2026-12-23)

- **What it is.** Google has a [quick setup for personal
  use](https://support.google.com/cloud/answer/15544987). One page makes the project and the client.
  Only the account that made it can sign in, and Google says that the 7-day limit and the
  "unverified app" warning do not apply.
- **Why.** Strangers have to be able to do this step alone. It takes one page and one switch, and it
  removes the weekly sign-in.
- **The limits.** A project that exists cannot be changed to personal mode, and LockTight only sees
  files made with the same project. The owner's own vault stays on the ordinary project, unless it is
  made again.
- **Not tried yet.** The steps come from Google's help pages. No vault has run on a personal mode
  project so far. The ordinary project stays in the guide as the second way.
- **When a step is skipped.** If the Drive API is not turned on, Google answers every request with a
  long technical message. LockTight now recognizes it (`Error::ApiOff`), and the first page of the app
  says that one step is left, with a button to Google's page and **Check Again**.

### The client

- **Sign-in:** PKCE with a loopback redirect. The refresh token is kept in the Keychain.
- **Where credentials go:** only to Google's own HTTPS addresses. Each request's address is checked
  before the token is attached, redirects are never followed, and the upload address Google
  returns must be on the Drive API's host (§19, fix 4).
- **Uploads:** resumable sessions in 32 MiB chunks. After a lost response, the client asks Drive
  how many bytes it has (`Content-Range: bytes */N`) and continues from there. It never re-sends
  blindly.
- **Downloads:** HTTP Range requests. If a server ignores Range, the client cuts the data itself.
- **Errors:** 429, 5xx and `rateLimitExceeded` are retried with exponential backoff and jitter, up
  to 8 tries. A 401 triggers one token refresh.
- **Request budget:** every request waits for its share of Google's limit first, and a rate limit
  answer pauses all transfers. See the decision below.
- **Timeouts:** 30 seconds to connect. A connection on which nothing moves for 3 minutes is
  dropped and the request is tried again. For uploads the limit is on silence, not on the whole
  chunk, so a slow line can take as long as it needs.
- **Two kinds of connection.** Blob uploads use HTTP/1.1, one connection each. Everything else
  shares one HTTP/2 connection. See the decision below.
- **Finding the folder:** among the folders LockTight created, wherever the owner has moved it.
  Lookups sort by creation time, so every Mac picks the same folder if a duplicate ever exists.
  Folder creation looks again before creating, in case a response was lost.
- **Storage quota:** read with `about.get`, which works with `drive.file` (tested live). The app
  uses it for the storage overview.

### Decision: HTTP/1.1 for uploads, HTTP/2 for downloads

- **The question.** The first live speed test ran far below the line speed, and more transfers at
  once did not help. The client let Google choose HTTP/2 for everything, so all requests shared
  one connection. rclone turns HTTP/2 off for Drive.
- **How it was compared.** One throwaway vault, 64 MiB files, HTTP/1.1 and HTTP/2 taking turns so
  that both saw the same network:

  | | HTTP/1.1 | HTTP/2 |
  |---|---|---|
  | Upload, 8 at once | 28.8 s and 29.8 s | 32.6 s and 40.6 s |
  | Download, 16 at once | 12.9, 15.4 and 13.7 MiB/s | 17.3, 17.4 and 16.2 MiB/s |

- **The choice.** Each direction uses the one that was faster. The upload difference is small and
  comes from two runs each; the download difference was the same in all three pairs.
- **A dead shared connection.** With HTTP/2 every request uses the same connection. If the network
  goes away silently (a Wi-Fi change, sleep), new requests would keep using it. The client asks
  Google for a sign of life after 15 seconds of silence, and drops the connection if none comes
  within 20 seconds.

### Decision: stay inside Google's limits (owner, 2026-12-22)

- **The question.** The owner asked that parallel requests follow Google's terms and do not
  overload its servers.
- **What Google's pages say** (read on 2026-12-22):
  - The [usage limits](https://developers.google.com/workspace/drive/api/guides/quotas) allow
    325,000 quota units a minute for each user of an app. A download request costs 200, a listing
    100, a change 50 and other reads 5. An account can upload 750 GB a day.
  - After a rate limit answer, an app must wait and try again with growing pauses, up to 32 or 64
    seconds.
  - The [terms](https://developers.google.com/terms) forbid going around the limits and
    disrupting the service. No page forbids parallel requests or names a number.
- **What was built** (`backend/pace.rs`):
  - Every request takes its units from a budget before it is sent. The budget refills at 80% of
    Google's limit, and with its reserve it can never pass the limit in any one minute. Requests
    wait when it is empty.
  - When Google answers with a rate limit, **all** transfers pause together: 1, 2, 4 and up to 64
    seconds, or for as long as Google's `Retry-After` says (at most 2 minutes). Before, only the
    request that was refused waited, and the others went on.
- **It does not slow transfers down.** With it, the same gigabit test gave 32.5 MiB/s up and 52.6
  MiB/s down (30.7 and 54.1 before). At 1 Gbps, 16 MiB download pieces use about 90,000 units a
  minute, about a quarter of the limit. The budget matters for many small reads at once.
- **Modes stay as they were:** at most 8 uploads and 16 downloads at once.
- **Limit of this.** Each running LockTight process has its own budget. An open vault, a backup
  running next to it, and a second Mac on the same account share Google's limit, and then the
  pause above does the work. One Google sign-in shared by many people (a public app)
  would also share the limit of 1,000,000 units a minute for the whole app.

### Decision: jobs wait out a lost connection

**Changed on 2026-12-22:** uploads and backups now wait without a limit (next section). The 15
minutes below still hold for restores, checks and Clean Up.

- **The question.** The owner asked what happens if the Internet drops during an upload or a
  download.
- **Before.** A lost connection was retried like a server error: 8 tries over about a minute.
  A router restart or a move between networks stopped the job. A large upload then started
  again from the beginning.
- **What was built.**
  - A failed connection (no route, refused, timed out, reset part way) is its own kind of
    error, apart from errors the server answers with.
  - Uploads, parity uploads, restores, checks and backups wait for the connection for up to 15
    minutes, trying again at least every 20 seconds. Then they carry on where they were. An
    upload continues from the last byte Google confirmed.
  - While a job waits, the app shows "Waiting for the Internet connection since …" under its
    progress bar, in the window and in the menu bar.
  - Opening a file in Finder does not wait: someone is looking at a spinning wheel, so it gives
    an error after about a minute, as before. The background sync every 10 minutes does not wait
    either, so it never holds up the jobs behind it.
- **When the 15 minutes run out.** The job stops with a network error. Nothing half done is
  published, because the catalog is uploaded last. A restore leaves no partial file and no
  temporary file. Blobs that were already complete stay on Drive as leftovers, which Clean Up
  removes. The same job can run again later, and automatic upload tries again 15 minutes later.
- **Why 15 minutes.** Long enough for a router restart or a short outage at the provider. Not so
  long that a job looks stuck forever. The lease is not a limit: it is checked by owner, not by
  time, so a job that waited can still publish.
- **Three gaps found later (2026-12-21).** The first outage tests replaced the whole Drive client
  with a simulated one, so they could not see mistakes in the client itself:
  - A download cut off part way was reported by the HTTP library as an unreadable answer. LockTight
    took that as final and the job stopped at once. It now counts as a lost connection.
  - The 3 minute limit covered a whole 32 MiB upload chunk. On a line slower than about 1.5 Mbps
    per upload, every chunk was cut off and continued again and again. Now only silence counts.
  - If the answer that confirms an upload was cut off, the chunk was sent again without asking
    Google what it had. It now asks first.
- **How it was checked.** `outage` tests cut a simulated connection during uploads and
  restores: a 1.5 second cut is waited out and the data is exact; a cut that outlasts the
  patience stops cleanly, the job runs again afterwards, and Clean Up removes the 3 blobs the
  cut-off upload had finished. The fake Drive now also drops connections part way through its
  answers, and small test servers check a slow upload, a stuck upload and a dead HTTP/2
  connection. The cut-off download was reproduced before it was fixed. The Internet was not
  switched off during a real transfer to Google Drive.

### Decision: an upload never gives up on the connection (owner, 2026-12-22)

- **The request.** A large upload started over when the Internet was out for more than 15 minutes.
  The owner asked for it to continue from the blob that was cut off, and for that blob to be
  handled properly.
- **What was built.** An upload or backup that can be paused now treats a lost connection like a
  pause. It waits as long as it takes, and the owner can still stop it. Blobs that are already on
  Drive are not sent again.
- **The blob that was cut off** (`send_object` in `backend/mod.rs`):
  1. LockTight asks Google how much of it arrived, and continues from the last confirmed byte.
  2. Google keeps an unfinished upload for a week. If it is gone, only that blob is sent again, from
     a copy on the Mac or by encrypting the same data again.
  3. Before sending it again, LockTight removes a finished copy with the same name, in case Google
     had stored the blob and only the answer was lost. So there are never two copies.
- **The lease after a long wait.** Another Mac may have taken over the vault meanwhile. The lease is
  confirmed again before the file list is published. If it is gone, the upload stops and the other
  Mac's work is left alone.
- **What it costs.** LockTight stays unlocked while an upload waits, and the app says so.
- **What it does not cover.** Quitting LockTight, a crash or a restart of the Mac ends the upload.
  The next one starts over, and Clean Up removes what was left.
- **Commands typed in Terminal** still give up after 15 minutes, because they have no Stop button.
- **How it was checked.** With the fake Drive and the simulated connection: an outage longer than the
  patience, a dropped upload that had been stored and one that had not, a takeover during the
  outage, and a sign-out during an upload and during a backup. Not yet on the real Google Drive.

### Decision: compare every upload with Google's checksum (2026-12-24)

- **Before.** An upload counted as done as soon as Google answered with an id for the file.
- **Now.** LockTight asks for the size and the SHA-256 of the file as Google stored it, and compares both
  with what it sent. A copy that arrived wrong is removed and sent again, up to the usual number of times. It
  never becomes part of the vault.
- **If Google sends no checksum,** LockTight asks once more. If there still is none, only the size is compared.
  Google's documentation says that the checksum is there "if available"
  ([Drive API, files](https://developers.google.com/workspace/drive/api/reference/rest/v3/files)).
- **Checked on the real Google Drive** (2026-12-26): it sent a checksum after every upload of a small throwaway vault. The log
  has a line for each upload without one, and there was none.

### Decision: check the room before an upload (owner, 2026-12-22)

- **Before.** LockTight warned when space was low but let the upload start. It then failed with
  Google's own error text.
- **The rule.** An upload starts only if the storage has room for the most it can take, **plus
  1 GiB**. Otherwise nothing is sent, and the message says how much is needed, how much is left, how
  much to free, and what emptying the Drive trash would give.
- **What is counted** (`storage.rs`): the new files before compression, the Active Tail that is sent
  again, whole 256 MiB blobs, and the parity files of each group that gets a new blob. So even a
  small file needs 256 MiB, plus the 1 GiB.
- **What passes without the check:** renames, moves and deletions. They add no data, and deleting is
  how to make room.
- **Backups** follow the same rule.
- **If the Drive fills anyway**, for example because another app uploads at the same time, the job
  stops, removes what it sent and says that Google Drive is full.
- An account without a storage limit always passes.

### Decision: pause, continue and stop an upload (owner, 2026-12-21)

- **The request.** A Pause and Resume button for uploads, a Stop button, and a way to hold
  automatic uploads for a while.
- **What was built.** Every upload can be paused and stopped: Finder changes, files dropped on the
  Upload page, automatic uploads, and backups. The buttons are under the progress bar in the
  window and in the menu bar.

| | Pause | Stop |
|---|---|---|
| Takes effect | when the pieces already on their way have arrived | in seconds (see the last piece, below) |
| What was sent | stays on Drive | is removed from Drive |
| Afterwards | Resume continues from the same place | the next upload starts over |
| Files and changes on the Mac | untouched | untouched |
| The vault | not changed yet | not changed |

- **How it works** (`JobControl` in `progress.rs`). The upload code passes a checkpoint before
  each piece. A pause waits there. A stop interrupts the piece being sent, then the upload removes
  the blobs it had finished.
- **The point of no return.** Just before the vault records the new files, the switch closes. From
  then on the job only finishes, and the buttons go away. So a stop can never leave a half
  recorded upload.
- **The last piece of a blob is never interrupted**, unless the connection is lost. Google
  completes the file when that piece arrives, and giving up then could leave a file that LockTight
  does not know about. So a stop can wait for up to 32 MiB per upload: 12 seconds in the live test,
  and longer on a slow connection. The app shows "Stopping" meanwhile.
- **A paused upload keeps LockTight unlocked.** Locking ends the mount, and the upload with it.
  The app says so under the progress bar. Pressing Lock during a pause explains the choice: resume
  it, and LockTight locks when it ends, or stop it and lock now.
- **A paused upload lets the Mac sleep.**
- **Stop asks first**, in place, and says what happens. The same question offers **Stop and Pause
  Automatic Uploads**, because stopping one upload alone would let the next one start by itself.
- **Limits.** Google keeps an unfinished upload for one week. After a longer pause that blob has
  to be sent again. If LockTight is quit or the Mac restarts during a pause, the upload starts
  over, and the changes are still on the Mac.
- **Checked on the real Google Drive** (2026-12-21, `scripts/live-pause-test.py`, 24 of 24): two
  stops left Drive with exactly the files it had before, and an upload paused for 60 seconds in
  the middle continued and came back bit-exact.

---
## 13. The Finder mount

### Decision: a local NFSv3 server

From the research:

| | Local NFSv3 (chosen) | Local SMB2/3 |
|---|---|---|
| Copying nested folders | Fast POSIX semantics, symlinks, Unix names | Chatty with thousands of small files unless Apple's extensions are built |
| Security on localhost | Needs hardening (below) | Has per-session sign-in |
| Finder stalls | Needs non-blocking handlers and local staging | Drops the connection with a dialog |
| Effort in Rust | Compact; OrbStack and rclone prove it works | A large protocol to build and harden |

OrbStack shows its Linux files in Finder the same way: a user-space NFS server mounted through
macOS's built-in client. That avoids kernel extensions and the "Reduced Security" mode they need
on Apple Silicon. LockTight uses a patched copy of the `nfsserve` library (`vendor/nfsserve`; the
patches are listed in its README).

### Hardening

- **Listener:** only on `127.0.0.1`, on a random port.
- **Mount folder:** `0700`, owned by the owner. The root of the mount also reports `0700`.
- **One mount per session:**
  - each session has a fresh random 256-bit export path;
  - the MOUNT service answers only while LockTight's own mount call runs, and EXPORT lists nothing;
  - file handles carry an HMAC-SHA512 tag under a per-session key, so handles from an earlier
    session, or forged ones, are refused as stale.
- **Caller check.** Requests are accepted only from the owner's user id, or from root (`mount_nfs`
  runs as root). NFS user ids are self-declared, so this keeps out honest clients of other users;
  the secret export path and the handle tags are the real protection.
- **No hanging.** `soft,intr` with tuned timeouts, so a stuck server cannot freeze Finder forever.
- **File locking.** `locallocks` keeps advisory locks on the Mac.
- **Limits.** At most 64 connections, 10 seconds for a silent one, and 4 MiB per message (§19).

### Decision: Finder shows "LockTight"

- **The problem (owner, 2026-12-20).** Finder's sidebar showed the vault as "127.0.0.1", and the
  window title showed the secret export path.
- **What OrbStack does.** It mounts as `OrbStack:/OrbStack`: a server *named* "OrbStack". Finder
  shows that name. The `mount_nfs` tool cannot do that.
- **What was built.** LockTight calls `mount(2)` itself with the kernel's own mount arguments
  (`nfs_args.rs`). It names the server "LockTight" apart from its address (still 127.0.0.1) and
  gives a fixed "mounted from" of `LockTight:/<mount folder>`. The export path still exists; it is
  just no longer shown.
- **Fallback.** If the kernel refuses that call, `mount_nfs` is used: same behavior, shown as
  127.0.0.1. Unlocking cannot break because of it.
- **A bug it fixed.** The old options passed both `nolocks` and `locallocks`, and `nolocks` won, so
  file locking was off. Apps that lock files (SQLite, Office) could get errors. Locking now works.

### Decision: changes are staged, then uploaded

- **The plan** committed writes to Drive as they happened.
- **What was built.** Every change made through the mount goes to a staging area on the Mac
  (`stage/`) at SSD speed. Nothing goes to Drive until the owner uploads, after the Pre-Flight
  Diff, or until the automatic upload runs (§14).
- **Why.**
  - Every upload costs at least one 256 MiB blob (the Active Tail), so batching matters.
  - The owner sees exactly what will change first.
  - Finder never waits on the network.
- **Details:**
  - staged changes survive unmounting, a crash of LockTight and a restart. After a power loss, an edit
    that was not completely on the disk is held back and shown (§19, F1);
  - an upload publishes everything as one version: moves, deletions, folders and files (§19, F7);
  - a partial write to a vault file first downloads it and checks its SHA-512 (copy-on-write);
    cutting a file to zero needs no download;
  - macOS clutter (`.DS_Store`, `.Spotlight-V100` and others) stays on the Mac and is never
    uploaded; Finder can read back what it wrote;
  - Finder tags, comments and custom icons are uploaded. NFS has no place for them, so macOS
    writes them to a small companion file (`._name`). LockTight keeps that file on the Mac, saves
    what it says with the item in the vault, and makes it again on another Mac;
  - after a commit, items keep the file ids Finder already holds (an alias table), so open files
    and windows never see "stale file handle";
  - an upload refuses if anything changed after the preview, or if another Mac changed the vault;
    the token covers every staged change, every destination and the staged files as they are on the disk,
    and it is checked again under the write lock (§19, fix 1 and A13);
  - replacing one item with another happens as one step. If it cannot be done, both stay as they were
    (§19, A1);
  - an item that is held back is left out as a whole, with everything that needs its place. The other
    changes go up without it (§19, A10);
  - a folder that was deleted here stays in the vault if something came into it since (§19, release
    review);
  - new names, moves and deletions reach the disk within two seconds, so a power cut much later cannot
    undo them.
- **Note.** Staged files are not encrypted on the SSD, like any file the owner saves. That is one
  reason automatic upload exists.

### Reads and caches

- **Lookup order:** the RAM cache, then the Active Tail copy, then the SSD cache, then Drive
  (ranged downloads of up to 16 pages, deduplicated).
- **Pages.** A page is 16 frames, 1 MiB of plaintext.
- **Decision: the SSD cache stores ciphertext.** Pages are cached exactly as they are on Drive,
  with their tags.
  - **Why:** the cache is encrypted at rest for free, and a corrupted page is caught by its tag,
    dropped and downloaded again.
  - **Never stale:** blob ids are never reused for different bytes, so a cached page cannot go out
    of date.
- **Normal and Fast modes** (§8 has the numbers):
  - read-ahead that starts at 16 MiB and grows while a file is read in order;
  - at the end of a file, the next files in the folder are prefetched (up to 64 MiB or 64 files),
    so folder copies stream;
  - idle RAM is released after 10 minutes, and SSD pages unused for 7 days are evicted.
- **Slow Internet mode:** only the requested pages are downloaded. No read-ahead, no prefetch, no
  time-based eviction; least-recently-used pages go only when the cache is full.
- **Pins (Offline Files).** Pinned files and folders are downloaded now and never evicted. New
  files in pinned folders are downloaded after each sync. Downloads for a pin run as many at a
  time as the speed mode allows. A pin belongs to the item and not to its path, so it stays after a rename, a
  move, and a save by an app that replaces the file (§19).
- **When data has moved.** The folder follows every new version of the vault, also in the middle of a Clean Up or a
  repair, before the old data is deleted. If another Mac moved the data, the read waits while LockTight fetches the
  newer file list (§19).

### Decision: macOS keeps what it knows for 1 to 2 seconds (2026-12-29)

- **The problem.** With Local Sharing, a phone can change a file while Finder shows it on this Mac. macOS asks an NFS server
  again only after 5 to 60 seconds, so Finder showed the old state for about 5 seconds.
- **What was built.** The mount asks macOS to look again after 1 to 2 seconds (`acregmin` and the like). It costs a few
  small questions to a server on the same Mac.
- **A second problem was behind it.** macOS throws away the contents that it has of a file only if the date of the file is
  another one. NFS dates here are whole seconds (§20). A phone that saved a file twice within one second could
  leave the first version on the Mac's screen, without an end.
- **What was built.** Contents that come from another device always get a date that the old ones did not have, if need be one
  second later.

### Decision: Keep Offline has no cap of its own

- **Before.** Pinned pages lived in the SSD cache and counted toward its 10 GB limit. Many pins
  left little room for the normal cache, and the total could pass the limit.
- **The request.** The owner keeps more than 10 GB offline.
- **What was built.** Pinned pages stay in the same encrypted page store, but only unpinned pages
  count toward the cache limit. Eviction never touches pinned pages, and unpinning a file returns
  its pages to the normal cache, where the limit applies again.
- **The safety check.** Before keeping something offline, LockTight works out how much it still
  has to download and compares that with the free space on the Mac's disk. It always leaves 5 GB
  free and refuses with a clear message otherwise. A piece that many small files share counts once. The background
  re-pin after a sync makes the same check. What it could not download is named on the page and tried again.
- **What the app shows.** The cache gauge shows only the limited part. Kept-offline data is shown
  apart, with the free space on the Mac.
- **What was asked for is remembered at once** (2026-12-27). Before, LockTight noted it when everything was
  downloaded. If the vault locked during a download of several GB, the request was forgotten. Now it is noted first
  and downloaded in the background. The page shows how much is left, and the download goes on after a lock or a
  lost connection.
- **Cache sizes.** RAM 1 GiB by default (256 MB to 4 GB), SSD 10 GiB by default. The plan scaled
  the RAM default to the Mac's memory; a fixed default was chosen as more predictable.

### Decision: give memory back to macOS

- **The problem.** An open, idle vault used about 1 GB. The plan says 25 to 50 MB.
- **The causes:**
  - Checking the passphrase uses 1 GiB for about a second, on purpose (§5). LockTight freed it,
    but macOS keeps large freed blocks with the program in case it wants them again, and counts
    them as its memory. Uploads left up to another 1 GB in the same way.
  - The plaintext of the Active Tail, up to 256 MiB, stayed in memory while the vault was open.
- **What did not work.** macOS has a call that asks for freed memory back
  (`malloc_zone_pressure_relief`). In a test on macOS 27.3 it returned nothing.
- **What was built:**
  - LockTight's Rust code takes blocks of 1 MiB and more directly from the system and returns them
    the moment they are freed (`memory.rs`). What was in them is gone at that moment too.
  - The Active Tail is read from `tail.bin` (§8).
  - Each blob is in memory once, readable, and is encrypted piece by piece while it is sent (2026-12-25). Before, a blob
    was there twice, and more often while uploads overlapped. A backup keeps at most one blob more than it uploads at
    once.
- **What did not change.** The passphrase check still uses 1 GiB, so guessing is as expensive as
  before, and unlocking still needs that much for about a second. No vault, key or file format
  changed.

| Memory of an open vault | Before | After |
|---|---|---|
| Just unlocked, idle | 1,031 MB | 6 MB |
| After a 700 MB upload | 2,057 MB | 55 MB |

- **Measured** on a vault in a local folder with 256 MiB blobs and the normal passphrase check.
  The app itself adds about 19 MB. A 1 GiB upload and restore took about the same time as before
  (6.7 and 2.6 seconds before, 7.0 and 2.7 after, average of three).
- **What is left after an upload.** About 43 MB is memory that the compression library (written in
  C) freed and macOS keeps. macOS keeps at most 16 such blocks, so it does not grow.
- **The RAM cache is separate.** After reading files, up to 1 GiB (a setting) stays in use until
  nothing was read for 10 minutes.

### Decision: zip contents in a sibling folder

- **The plan** showed `.zip` files as folders.
- **What was built.** Next to each `NAME.zip` there is a read-only `NAME.zip.contents` folder.
- **Why.** The zip itself stays a real file, so copying it copies the archive.
- **How it is read:**
  - the zip's directory is found with one read of its last 64 KiB, and ZIP64 is supported;
  - stored entries are read in place, and deflated ones are inflated on demand;
  - unsafe names (`..`, absolute paths) are skipped;
  - nothing is downloaded until the folder is opened, and a folder that could not be read is an error and not empty;
  - names that are not Unicode are read as the zip format says (DOS code page 437). Old zip files from a Korean
    Windows have Korean letters there. LockTight recognizes them and shows them in Korean (§19);
  - `--no-zip-folders` turns the feature off.
- **Packed project folders** from the plan were not needed: every file is already stored as
  independent compressed pieces and is directly browsable.

### Crashes, unmounting and macOS privacy

- **Crash leftovers.** If the process dies, the kernel keeps a dead mount. The next mount finds it
  in the kernel's mount table (which reads nothing on the mount, so it cannot hang), recognizes it
  as LockTight's, force-unmounts it in about 10 seconds and mounts again. A lock per folder and per
  vault shows whether a process still stands behind a mount, so a mount that is in use is never removed
  (`place.rs`; §19, F11).
- **Unmounting** tries `unmount(2)`, then `umount`, then `diskutil unmount`. The last one works
  through Disk Arbitration, which asks other programs first and now and then takes 10 to 13 seconds for it. Each try has a time limit and is ended when it is over. Before each try
  LockTight makes sure that the volume in that folder is still the same one. Whether it worked is read
  from the list of volumes, never from the answer of a tool (§19, A6).
- **After an error inside LockTight** the open vault ends as a whole: it writes what waits to the disk, unmounts, and the
  app says so. A half-changed state in memory is never used again (§19).
- **Discovered while building:** macOS treats the mount as a network volume. Finder can open it
  freely. Every other app (Terminal, editors) needs the "Network Volumes" permission, and macOS
  asks the first time. That is why unmounting falls back to `diskutil`.

---

## 14. The Mac app

### Decision: a thin app that runs the CLI

- **The plan** had the SwiftUI app talk to a Rust daemon over XPC.
- **What was built.** The app bundles the CLI (`Contents/Helpers/locktight`) and runs it:
  - **unlocking** starts `locktight --stdin-secrets mount --app` as a child process. The secret
    goes over its stdin, and the child reports `mounted` and `unmounted` events on stdout;
  - **everything else while unlocked** goes over the mount's Unix control socket as JSON lines
    (same user only);
  - **one-shot commands** (setup, recovery, backups) run the CLI with `--json`.
- **Why.**
  - The same isolation without a privileged helper.
  - All crypto and Drive code stays in one place, the Rust core.
  - **Closing stdin locks the vault.** Lock, quit and an app crash all close the pipe, and the mount
    unmounts (forcing it after 2 seconds if Finder holds files) and exits. A crashed app can never
    leave the vault open.
- **Secrets** go only through stdin, as `NAME=value` lines, never through arguments, the
  environment or files. A test checks that a secret cannot inject an extra line.
- **Which helper.** A release build runs only the helper inside its own bundle, and only if the
  bundle's signature is valid. The helper gets a fixed environment (§19, fix 4).
- **The app polls** `status` every 2 seconds (every second while a job runs). Uploads, checks,
  repairs and Clean Up run as background jobs in the mount, with live progress.

### Touch ID

- **How it works.** `quick-unlock enable` (with the passphrase) adds a second slot to the Mac's
  key file: the master key sealed under a random 256-bit quick key. The app seals that quick key
  to a Secure Enclave P-256 key, as follows:
  - the enclave key needs a fingerprint on every use (`.biometryCurrentSet`);
  - sealing uses ECDH with an ephemeral key, then HKDF-SHA256 and AES-256-GCM, bound to the vault
    id;
  - the result is stored in `quick-<vault>.json` (mode 0600). It holds only an opaque handle that
    this Mac's Secure Enclave alone can use.
- **Why this design.**
  - The passphrase is never stored anywhere.
  - Adding or removing a fingerprint retires the key, so Touch ID turns itself off.
  - Turning Touch ID off removes both the file and the slot, so an old copy opens nothing.
- **Without fingerprints.** On a Mac with no fingerprints set up, the Touch ID card opens the
  Mac's own Touch ID setting.

### Locking

- **Auto-lock** after 15 minutes to 24 hours, or never, counted from unlocking (the plan's
  re-authentication timer).
- **On sleep** there are three choices in **Settings → General** (2026-12-23):
  - *Lock, but let what is running finish first* (the default). If a job runs, or an app copies files in the
    folder, the vault stays unlocked while the Mac sleeps, and locks when that has ended after waking up. The
    settings say so.
  - *Lock, and stop what is running.* macOS waits up to 15 seconds while LockTight locks. An upload is stopped
    before the folder is taken away, because macOS can need many seconds for the folder. If the upload is already in its last
    step, it is finished first (2026-12-30, §19).
  - *Stay unlocked.*
- **"Locked" means that the process has ended** (2026-12-23, §19, R8). The keys are in the memory of the
  mount process, so an answer from it is not enough. The app waits for its end. It kills its own process
  if that hangs. A process from Terminal is asked and never killed. If its end cannot be confirmed, the
  app says that the vault may not be locked, and tries again when the Mac wakes. "I could not find out" is
  never taken for "it has ended".
- **The keys and the volume are two different things** (§19, A6). macOS can keep an empty LockTight volume
  in Finder for a while although the vault is locked. The app then says that the vault is locked and that
  the volume is still listed. The next unlock removes it.
- **Running jobs:** a running upload, check or repair postpones the timed lock until it ends, because
  locking stops the job. A paused upload counts as running (§12).
- **Quitting** asks first if a job or a copy would stop, then locks.
- **A mount started in Terminal** shows as unlocked and is locked through its control socket.

### Decision: the automatic lock cuts nothing off (2026-12-27)

- **The problem.** The vault locked when its time was over, one hour after the unlock by default. Only jobs of
  LockTight itself put that off. Locking takes the folder away, so a long copy, a film or a download of offline files
  stopped in the middle, without a warning. An app with a document open from the folder could not save it any more.
- **What was built:**
  - **LockTight knows when the folder is used.** The mount notes when an app last read or changed a file, and how much of
    the offline files is still to come (`activity.rs`). What macOS keeps for itself, such as `.DS_Store`, does not
    count.
  - **It waits.** When the time is over, a job, a copy or a download finishes first. A copy has ended when nothing moved for
    60 seconds, and a download when nothing came for 5 minutes. Copies and downloads get at most 12 hours. An app that
    reads in the folder all the time cannot keep the vault open for days.
  - **It says so before.** A notification comes 5 minutes before the lock, with the button **Stay Unlocked**. If the screen is
    locked, macOS asks for the password before the button does anything. The menu and the Overview page show the same. The
    icon in the menu bar shows the minutes that are left, for anyone who has missed the notification or turned them off.
  - **Locking by hand** during a copy waits for the copy, and the button changes to **Lock Now**. Here 10 seconds
    without any data are enough.
  - The Mac does not go to sleep from idleness during a copy.
  - **It does not trust an old answer.** LockTight decides right after it has asked the vault what goes on. If the vault does not
    answer, its last answer gets older, and after 10 minutes even a job does not put the lock off any more. The
    time that the Mac sleeps does not count here.
- **Why a notice each time.** LockTight cannot see whether a document that is open in an app has changes that are not
  saved.

### First run and the recovery kit

- **The window opens by itself (2026-12-23)** when there is no vault yet, and when LockTight is opened
  again while it runs. Before, a new user saw only a small lock icon in the menu bar.
- **The Google steps are in the app (2026-12-23):** four numbered steps, each with a button for the page
  it needs. Before, the page named a file that a person with only the app does not have.
- **Where to store:** Google Drive, or **Testing without Google Drive** (a local folder stands in
  for Drive).
- **Decision: a passphrase rule (owner, 2026-12-20).** At least 8 characters, a capital letter and
  a symbol. A checklist under the fields ticks off each rule as you type. The core checks the same
  rule (`passphrase.rs`) for the vault, recovery, passphrase changes and backup key files.
  Existing passphrases still unlock.
- **The recovery kit:**
  - the 24 words and a QR code of them;
  - **Print…** on one page (the screen warns that printing goes through the macOS print system);
  - **Save as Text File…** (owner, 2026-12-20): readable only by the owner, left out of Time
    Machine, with a warning before saving into iCloud Drive, Google Drive or Dropbox;
  - the owner confirms the words were saved, then types 3 random words back;
  - the words are not stored and cannot be shown again;
  - **the vault takes no files before that** (2026-12-23, §19, F3). If the setup is cut off, the lock
    screen offers **Finish Setting Up**, which makes new words. A vault from an older version asks for its
    words once, on the Overview page (§19, R4);
  - **earlier words:** when new words are confirmed, LockTight removes the settings files that the earlier
    words open. The list of these files is in the encrypted file list, so it outlasts a lost record on the
    Mac. The app then says whether the earlier words stopped working, or that it cannot confirm it. A copy
    of the settings that someone made before cannot be called back (§19, A5).
- **More than one vault (2026-12-22).** The lock screen has **Create or Recover Another Vault…**. It
  opens the same pages as the first run, and the vaults already on the Mac stay as they are. With
  two or more vaults, the lock screen and the menu show which one to unlock. Before, a second vault
  could only be added in Terminal.
- **Recovering on another Mac:** type the words, or **Import Text File…**. The reader accepts the
  kit file, any text that numbers the words, or the bare 24 words. It refuses a backup key file by
  name, so the two are not confused.

### Decision: the app does everything (owner, 2026-12-20)

The owner said the CLI will mostly go unused, so every everyday feature moved into the app,
grouped in a sidebar:

| Group | Pages |
|---|---|
| **Files** | Overview, Finder Changes, Upload, Offline Files, Recently Deleted |
| **Health** | Check & Repair, Clean Up |
| **Protection** | Backups, Account & Security, What Google Sees |

- **Account & Security** holds:
  - where the vault is stored, and **Sign In Again…**;
  - **Change Passphrase…**, which asks for the current one;
  - Touch ID and the Parity setting;
  - the recovery kit;
  - **Delete Vault…**: it moves every vault file to the Drive trash, after the owner types the
    vault's short ID and the passphrase.
- **The lock screen** has a card for a vault that cannot be opened because of its storage: the newest file list is
  lost, its folder is not there, or none of its files are. Each says what happened and has the button that helps:
  **Restore File List…**, or **Remove from This Mac…** (§16).
- **To support these pages,** the mount's control socket gained `cleanup_plan`, `cleanup`,
  `deleted`, `restore`, `inspect`, `parity`, `passwd` and `storage`.
- **Only `drive old-folders` stayed CLI-only:** a one-off tidy-up for test vaults from before the
  one-folder layout.

### The look

- **Decision (owner, 2026-12-20): cleaner and more modern, with pastel colors, while staying light
  on memory and CPU.**
- **What was built.** Each page has a pastel tint (sky, mint, lavender, peach, rose, butter,
  slate), each with a light and a dark shade, and a tinted icon.
- **Light on resources.** Everything is plain SwiftUI shapes and colors. No images, blur or
  animation, so the look costs no extra memory or CPU.

### Layout decisions from the owner's reviews

- **Blank window (fixed).** Choosing some sidebar pages made the window go blank. A page's subtitle
  asked for a minimum height the split view could not give, and macOS then drew both columns
  empty. Pages now accept any height.
- **Misaligned top edge and unused margins (fixed).** The toolbar band and the page did not line
  up, and pages left space unused at the right and bottom. The title bar band is now hidden
  (macOS 15 and later), pages fill the whole width and height, and list pages (Finder Changes,
  Upload, Recently Deleted, What Google Sees) stretch their lists to the bottom.
- **Headings scroll away.** Each page's icon and title scroll with the page and fade out under
  the top edge, through a gradient mask. macOS 26's own scroll-edge effect was tried first, but it
  did nothing under a hidden title bar. List pages keep their heading in place.
- **The menu bar window** kept its tallest height and centered smaller content in it, leaving
  empty space. It now fits its content.
- **Bigger buttons.** Open in Finder, Upload Changes, Open LockTight and Back Up Now are now large
  buttons near the top.
- **A banner** no longer covers a page's last button.

### Storage overview

- **What the Overview's Storage card shows:**
  - room left on Google Drive, read with `about.get` (or the disk's free space for a local folder);
  - what sits in the Drive trash;
  - the vault's size by kind;
  - wasted space and deleted files;
  - the last Full Check.
- **Warnings:**
  - when less than a tenth of the storage is left (with the threshold kept between 1 and
    20 GiB);
  - a stronger one when the waiting changes, plus the room an upload needs, would not fit. An
    upload re-sends the tail and parity before the old copies go.
- **Notifications:** once per warning level.

### What Google Sees

- **Decision (owner, 2026-12-20): show what each file is responsible for.** The first version
  showed only a short label per file.
- **What was built:**
  - each row shows the random name, the size and the kind (data blob, newest small files, parity,
    file list, write lock, recovery seal, leftover, not this vault's), with a short summary such as
    "group 1 · slot 3 · 12 files · 70% full";
  - selecting a row shows a sentence on its role. For a blob, that includes the files it holds and
    the parity that protects it. For a parity file, it lists the blobs it can rebuild, each a link
    that jumps to that blob. For a file list, it says whether it is the copy in use;
  - pills at the top count each kind.
- **No downloads.** It is all worked out from the catalog on the Mac (`Vault::inspect_entries`).
  Google can tell none of it.
- **A bug the first live test found:** the page failed to load when the folder held another
  vault's files, because the mount sent `null` for them. It now sends "not this vault's" and
  `ours: false`, and a test puts a second vault in the folder.

### Decision: automatic upload (owner, 2026-12-20)

The owner asked for uploads every X minutes, hours or days, in case of forgetting. It should
default to once a day, be possible to turn off, and repeat from a time the owner picks ("every
12 PM, repeating every X hours"), so it runs when the Mac is known to be on Wi-Fi.

**Settings** (Settings → Uploads, or **Schedule…** on Finder Changes):

| Setting | Choices | Default |
|---|---|---|
| Upload Finder changes automatically | on or off | on |
| When | at set times, or after changes (see the next decision) | at set times |
| Every | 15 or 30 minutes; 1, 2, 3, 4, 6, 8 or 12 hours; 1, 2, 3, 7 or 14 days | 1 day |
| At / Starting at | any time | 12:00 PM |
| Wait after the last change | 2, 5, 10, 15 or 30 minutes; 1, 2 or 4 hours | 10 minutes |
| Also on phone hotspots and in Low Data Mode | on or off | off |
| Ask me first if it would delete or replace | more than 10, 50 or 200 files, or never ask | more than 50 |

**How the times are worked out** (`AutoUploadSchedule` in `LockTightKit/AutoUpload.swift`):

- **Minute and hour steps** repeat from the start time within each day. "Every 6 hours from
  12:00 PM" means 12 AM, 6 AM, 12 PM and 6 PM. All the choices divide a day evenly.
- **Day steps** count calendar days from the day the schedule was set. "Every 2 days at 9 AM"
  stays on its rhythm.
- **Daylight saving changes** are handled (tested).

**When it runs at set times.** The app checks every 10 seconds and after each status poll. An upload runs when
all of these hold:

- the last scheduled time is after the last one handled, and after the schedule was set (so
  turning it on does not upload at once);
- the vault is unlocked, and there are staged changes;
- no other job is running;
- the network is not metered, unless allowed.

A time missed while locked, asleep or offline runs at the next chance. A failed upload stays due and
is tried again after 15 minutes, and the reason stays on screen until then. The same reason is
notified once. An upload that the owner stopped is not started again until its next time.

**What it leaves out** (2026-12-23, §19, A3). Nobody looks at this upload, so it takes only files that are
surely complete:

- a file that changed in the last 30 seconds;
- a file that an app still has open for writing, however long ago it wrote the last time;
- a file for which LockTight cannot know that the app was finished, for example because LockTight ended in the
  middle of the save;
- a file that would become empty although the vault has contents for it.

The rest goes up. A file that was only being saved is tried again after 15 minutes. For the others the app
names the file, and the app that has it open, and asks the owner to look at it in Finder Changes. There the
owner can upload it, and the review says which files become empty or may not be complete.

**How LockTight knows that a file is complete** (2026-12-24). NFSv3 has no message for "the file was closed".
Until this date LockTight took the COMMIT message for that. The release review showed that macOS also sends it
in the middle of a save, because it only means "put these bytes on the disk". Now LockTight asks macOS which
apps have the file open for writing. A file also counts as complete when macOS let go of the volume. The
limit: an app that saves in several steps and closes the file between them looks finished after each step.

**What it does:**

1. Asks the mount for the Pre-Flight Diff of a scheduled upload (`changes` with `scheduled`).
2. Commits with that preview's token, so exactly what was previewed is uploaded.
3. If the batch would delete or replace more files than the set number, it uploads nothing. The
   changes wait in Finder Changes, and a notification asks the owner to review them.

**Status:** a line in the menu bar window, on the Overview and on Finder Changes says when the
next upload is, or why it is waiting. Settings shows the last upload that finished, and separately the last
try with its reason if it did not (§19, F10).

**A break in automatic uploads (owner, 2026-12-21).** **Pause Automatic Uploads** holds them for 1
hour, until 6:00 AM tomorrow, or until they are resumed. It is on Finder Changes, in the menu bar
window, in Settings → Uploads, and in the question that Stop asks.

- **It covers scheduled backups too.** The reason for a break is usually the connection, and a
  weekly backup would use it just as much.
- **The schedule is kept.** An upload time missed during the break runs when the break ends.
- **Uploading by hand still works**, and so does Back Up Now.
- **Why an end time and not only a switch.** The switch in Settings already existed. A switch
  turned off for one evening is easily forgotten, and then nothing is uploaded for weeks. A break
  ends by itself, unless the owner chooses "until I resume".

**Why these choices:**

- **Why in the app, not the mount.** The app already knows the lock state, the network type and
  the notification settings, and it shows the status. The mount stays simple and only does what it
  is asked.
- **Why once a day by default.** Each upload re-sends the 256 MiB Active Tail, so frequent uploads
  cost bandwidth. Staged files are unencrypted on the Mac, so leaving them for days is not ideal
  either. Once a day at midday balances the two.
- **Why the review threshold.** A mistake, or a program gone wrong, could replace or delete many
  files while the owner is away. Holding large batches keeps that from reaching the vault
  unreviewed. Deleted files can still be restored until Clean Up either way.

### Decision: an upload some time after the last change (owner, 2026-12-30)

The owner asked for uploads that start by themselves when files have changed, after a time that the owner sets. Every new
change starts that time again. So a file that is corrected right after the first save goes up once, and nothing is uploaded
when nothing has changed.

- **How it is used.** **Settings → Uploads → When: After changes**, and the wait. The line on Overview, on Finder Changes and in the
  menu then says "Uploads automatically today at 3:42 PM, if nothing changes until then".
- **Every change has a number.** The mount counts changes of contents, names, dates and tags, and its status says the highest
  number among those that an upload would take (`last_change`). It is 0 when nothing waits. What macOS keeps for itself, such as
  `.DS_Store`, gets no number. The count is kept with the staged changes, so it goes on after a restart.
- **It costs nothing to look.** The app asks for the status every 2 seconds in any case, and now compares two numbers. No
  folder is searched, and no file is read. The mount sees each change itself, so nothing else has to watch the folder.
- **The rules** are in `ChangeWatch` (`LockTightKit/AutoUpload.swift`):

| What happens | What LockTight does |
|---|---|
| Something changed | It waits until nothing has changed for the set time, and then uploads everything |
| The changes never stop | It uploads after 4 times the wait, but not before 1 hour |
| Changes waited already when the vault was unlocked | They go up at once. They had their wait before |
| Something changes during an upload | It waits again, for the new changes only |
| A file was still being saved | It looks again after the wait, at most 15 minutes later |
| The upload failed | It tries again after 15 minutes |
| The changes have to be reviewed first, or the owner stopped the upload | Nothing, until something else changes |
| The owner turns this on, or sets another wait | The wait begins at that moment |

- **Everything else is as with set times:** the limit for deleted and replaced files, what is left out because it may not be
  complete, breaks, metered networks, and the reason on screen when it waits.
- **The automatic lock lets the changes go up first.** They would stay on this Mac, not encrypted, until the next unlock. There
  is one try, because a vault must not stay open when an upload does not work. Locking by hand does not wait.
- **Why it is not the default.** An upload with new or changed files sends at least one blob of 256 MiB, however small the files
  are. Someone who works in the folder all day with a wait of 2 minutes can send many of them. The settings say so.
  Moves, new names and deletions alone send no blob.
- **Why the wait is at least 2 minutes.** Many apps save in several steps, and an upload that nobody looks at leaves out files that
  changed in the last 30 seconds.

### Vault names (owner, 2026-12-22)

- **What it is.** A vault can have a name of up to 40 characters, such as "Family photos". It is
  asked when the vault is made, and can be changed in **Account & Security** or with
  `locktight name`. A vault without a name shows the first 8 characters of its id.
- **Where it is kept.** In the encrypted file list on Drive, so Google cannot read it and every Mac
  gets it. Each Mac also keeps a readable copy next to the vault's other files. The lock page needs
  it before the vault is unlocked.
- **What it reveals.** Someone who can read the files of the owner's Mac account can read the name.
- Only the writer Mac can change it.

### Decision: a disk image as the installer (2026-12-23)

- **What it is.** `scripts/build-dmg.sh` makes `build/LockTight-VERSION-build-NUMBER.dmg` with the app, a link to
  Applications and a short read-me. An installer package (`.pkg`) was not needed: LockTight is one app
  with nothing to put elsewhere on the Mac.
- **The first start.** The owner chose not to have an Apple Developer account. macOS therefore blocks the
  first start of a downloaded copy until the person allows it in System Settings. The read-me is next
  to the app because it is needed before the app can open.
- **Which source it is.** The app contains the commit it was built from, and shows it when the pointer is
  over the version in Settings. The script also writes the SHA-256 of the disk image.
- **Versions and builds (2026-12-26).** The version says which release it is: `v1` in git is version 1.0.0.
  The build number says which installer it is, and goes up with every new one. The app of the release v1.1.0 still says
  1.0.0, build 2. Since 1.1.1 (build 3) the app and the release have the same version. Both numbers are in
  `Cargo.toml`. Settings shows them, and the installer has them in its name. The script does not replace
  an installer that is already there, so a saved one stays exactly as it was.
- **Licenses.** `scripts/make-notices.py` collects the license texts of all libraries inside the app. The
  build stops if one has no license text.

### Other app features

- **Notifications** for finished jobs, storage warnings, held uploads and the automatic lock. LockTight asks macOS for the
  permission at the first unlock. If they are turned off, the Overview page says so once, with a button that opens the
  right page of System Settings.
- **Opening at login** (`SMAppService`). Automatic uploads and scheduled backups run only while LockTight is open, and the
  switch in the settings was easy to miss. Since 2026-12-27 the Overview page asks once, and the two schedules say
  it when the switch is off. An app that still runs from the disk image cannot open at login. LockTight then asks to be
  moved to Applications.
- A custom app icon. A Dock icon can be shown for trials (`LOCKTIGHT_DOCK=1`).
- **Settings tabs:** General (auto-lock, lock on sleep, which vault, opening at login, the problem report), Uploads,
  Touch ID, Performance (internet speed, cache sizes, zip folders).
- **Internet Speed page** in the window: one card per mode with what it is best for and what it
  does, and the current limits. The menu bar has a three-way picker.
- **Testing support:** `LockTight --selftest` runs the app's own model against a throwaway
  vault, and `LockTight --snapshot DIR` renders every screen to PNG with sample data.

### Decision: a problem report without names (2026-12-27)

- **The problem.** When something went wrong, there was nothing to look at afterwards. The tool wrote its warnings to a
  place that nobody sees when the app starts it.
- **What was built.** The tool writes `problems.log` in LockTight's folder: the time, how serious it was, the place in the
  code, and the kind of error. **Settings → General → Save Problem Report…** makes a text file of it, together with the
  versions, the settings and the state of the vault.
- **No text of a message is written down.** A message can have the name of a file in it. Only fixed words and
  numbers get into the log, and a test checks this. The cost: the log says what happened and where in the code, and not
  to which file.
- **It stays small.** Two files of 128 KB at most. A problem that goes on is written down once in 10 minutes, with how
  often it came.
- **It stays on the Mac.** LockTight sends the report nowhere. The owner decides who gets the file.

### Decision: Local Sharing (2026-12-29)

- **The wish (owner).** Open files of the vault on a phone or another computer at home, without setting up LockTight there.
  The owner wrote the design ([LOCAL_SHARING.md](LOCAL_SHARING.md)) and a first version of the engine.
- **What was built.** A server for WebDAV over HTTPS. The owner chooses folders. Each one gets an address, a login and a mode:
  Read Only, Read and Write, or Drop-Box (only upload). It is off until the owner turns it on, and off again after each
  lock unless the owner wants it otherwise.
- **Why WebDAV.** It needs one port and no administrator rights. Linux and many apps for phones know it. It can send any
  part of a file, so a film can be watched without copying it first. SMB needs a port that macOS uses itself, and NFS has
  no encryption and no real logins.
- **Why inside the process of the mount.** That process has the keys of the open vault. Another one would need them as well,
  and it would have to be ended by itself at each lock.
- **Why a new device is turned away first.** A device that is not on the list cannot even try a password. The app shows who was
  turned away, and one click lets it in. So nobody has to look up addresses.
- **Why the Mac makes its certificate itself.** No authority signs one for an address in a home network. So each device
  warns once, and the app shows the fingerprint to compare.
- **Why no new library.** The certificate needs a few hundred bytes of one fixed form. A library that can make every form
  would have been one more thing to trust. LockTight writes it with `aws-lc-rs`, which is in the app for HTTPS anyway,
  and three other programs check it in the tests. WebDAV is written in LockTight too, because each request has to go
  through the same checks.
- **Lock means lock.** At lock, quit and sleep, sharing ends before anything else. The lock goes on when no device is
  connected any more and no change is being made.
- **What a device changes is a Finder change.** It waits on this Mac and shows up in the Pre-Flight Diff. So the automatic
  upload also stops and asks if a device deletes many files.
- **A change is made whole or not at all.** A phone can lose its connection at any moment. A half upload never gets into the
  vault, and a folder is deleted with everything in it or stays.
- **What is written on this Mac comes first.** A file that an app here is writing is "locked" for other devices.
- **What it costs.** There is one more way into an open vault. An allowed device with the login of a folder can open that
  folder. This is why it is off by default, why every folder has its own login, and why the list of allowed devices
  comes first.
- **Why the page asks the firewall** (2026-12-30). In the first test with a real computer, macOS's firewall turned it away. The
  computer said "connection refused", and LockTight could not know about it. So the page now asks the firewall and says it.
- **The page of the app** says in words what is on, who is connected, who was turned away and what keeps a device from
  connecting. A sheet for each kind of device has the steps, with a QR code of the address. The code never has the password.

### Decision: TLS 1.2 only by a switch (2026-12-30)

- **The problem.** The design asks for TLS 1.3. Finder on another Mac has only TLS 1.2 for WebDAV, also in macOS 27.3, and so
  has VLC 3 for Mac. Neither of them could connect. A test with macOS's client had passed all the time and did not show it,
  because a relay adds the encryption there.
- **What was built (owner's decision).** The switch **Allow older encryption (TLS 1.2)** on the page Local Sharing. The details are in
  LOCAL_SHARING.md §10.
- **Why it is off by default.** TLS 1.2 does not protect against quantum computers, and protection from them is what LockTight was
  made for. So it is the owner who gives that up, and only for the programs that need it.
- **Why not leave Finder out.** It is the first thing that people try on a Mac, and every Mac has it. Other programs have to be
  installed there first.
- **Why a note and an (i).** The note comes when TLS 1.2 is about to be allowed, and says in a few sentences what the issue is. Whoever
  knows it can switch the note off. The (i) next to the switch is always there, with the issue and with examples of
  programs that need the switch and programs that do not.
- **Why "Don't show again" needs "Allow TLS 1.2".** macOS keeps the tick in a note only if its action is confirmed. LockTight leaves it that
  way. **Cancel** changes nothing at all.
- **Why the (i) is an AppKit button.** The popover of SwiftUI closes at the first click on its own button. If the mouse had already
  opened the text, a click would have taken it away. Now the text opens when the mouse rests on the (i), a click keeps
  it open, and it works with VoiceOver and the keyboard.
- **Why one switch for all folders.** The encryption begins before the device says which folder it wants.
- **Why the reason is named.** The program on the other device only shows some error. LockTight had listed such a device as one that
  did not accept the certificate, and that was wrong. Now it says that the encryption is too old, and where the switch is.
- **An earlier version may have opened the vault,** for example in Terminal. It does not know the switch. The app then shows
  the switch as not available, and says that locking and unlocking helps.
- **What it costs.** While it is on, somebody who records a connection of such a program could read it later with a quantum
  computer.

---

## 15. Encrypted backups of Mac folders

A second copy of folders the owner chooses (Documents, Desktop, projects), for when the Mac is
lost, stolen or dead. It is separate from the vault, with its own key and schedule. Planned in
PLAN.md §12; code in `crates/locktight-core/src/backup/`.

### Where and when

- **In the same `LockTight` folder.** Backup files look exactly like vault files to Google: keyed
  names, 256 MiB blobs, everything encrypted. Google cannot tell which files are backups.
- **An external disk** can be a target too, as a second target with the same key (`--use-key`).
- **Schedule:**
  - weekly by default (Sunday 03:00), daily as an option, and **Back Up Now**;
  - a missed run happens at the next chance, on mains power and, for Drive, an ordinary network;
  - a failed attempt waits an hour before the next try;
  - if there was no daily backup for 3 days, or no weekly one for 14, the app says once a week what it waits for. A
    schedule that waits for a disk was silent before.
- **Versions:** two are kept (this week's and last week's), plus one pinned version if chosen. A
  new version must finish before the oldest is removed. A version that cannot be restored any more does not count. One
  that this Mac did not make stays for 30 days, because it can have files that this Mac has lost (§19).
- **A folder that is not there keeps its last copy** (2026-12-24, §19, release review). A folder that is
  missing, that is empty all at once, or that cannot be read says nothing about its files. Its last copy goes on
  in every new version, and the app names the folder.
- **The backup of an earlier key** stays until the new one has every file of it that is still on this Mac, and was
  checked in storage. Then it goes to the trash. If one of its versions is pinned, it stays. A card in the app, or
  `backup delete-old`, gives it up earlier. It first names what only it has, also the files that were deleted on this
  Mac since, and the pinned version.
- **The place is checked** (2026-12-23, §19, A17). Before each run and each removal, the place has to hold
  what the Mac's index says is there. If the folder is missing or holds something else, nothing is written,
  and the app offers **Choose Where It Is Now…** or **Start Again in an Empty Folder…**. A disk that is not
  connected can no longer lead to a second backup in an empty folder on the Mac.
- **One backup per key and place** (§19, A4). The settings file has one name per key, so a second backup
  with the same key in the same place would replace it.
- **Never its own output** (§19, A8). The `LockTight` folder in a target is skipped, however its path is
  written.
- **Pause, continue and stop** work as for other uploads (§12). A backup runs as a separate
  process, so the app sends it `pause`, `resume` or `stop` over its input. If the app goes away
  during a pause, the backup stops instead of waiting forever. The next run removes what a stopped
  backup had sent. A stopped backup waits for its next scheduled time, so it does not start again
  by itself an hour later.

### Decision: the Mac can write backups but not open them

- **The backup key** is a random 256-bit key, separate from the vault's recovery kit. It is the
  seed of a hybrid ML-KEM-1024 + X25519 key pair, plus naming and signing keys (ML-DSA-87 +
  Ed25519).
- **The Mac keeps only the public half.** Each run encrypts under a fresh random key sealed to it.
- **Why.** Someone who later gets into the Mac still cannot read old versions of files that have
  since been changed or deleted. Restoring always needs the key file, even on the same Mac.
- **Why a key file and no passphrase.** Nothing on Drive depends on a passphrase, so nothing there
  can be cracked by guessing. A separate key means a leak of one key does not open the other, and
  backups still work if the vault is lost.

### Decision: upload only, never download

- **The Mac keeps an index** of every version: paths, sizes, times, SHA-512s and where each piece
  is. A run reads only files whose size, dates or identity on the disk changed. The change time is part of
  that, because a program can put the modification date back but not the change time (§19, A9). Moved or
  copied files are found by SHA-512 and not uploaded again.
- **Compare the contents of every file** is a switch for the next run. It reads everything, for an owner who
  does not want to rely on dates. Files that are only in iCloud are otherwise kept by size and date, because
  reading them would download them. The run says how many there were.
- **The small files are looked at in every run.** Nothing opens without the settings and the list of a version. The Mac
  knows what it wrote there, so it writes a damaged or missing one again.
- **The notes on this Mac have a second copy** and a checksum, because a wrong entry would otherwise be found only when
  somebody needs the backup (§19).
- **Freeing space.** Space from a dropped version is freed by emptying blobs that are less than
  half used, writing their live pieces again from the Mac's own files (checked against their
  SHA-512 first). What is new is stored first, and a blob is emptied only if that leaves fewer blobs. Each blob is sent
  in full, however little is in it.
- **Why.** The Mac cannot open old backups, so it could not repack them by downloading.

### Decision: stronger compression, no parity

- **Compression.** zstd level 19, pieces up to 64 MiB, small files packed together, against the
  vault's level 6 on 4 MiB pieces. Already-compressed files are stored as they are. The extra CPU
  time hides behind the upload speed.
- **Why no parity.** Versions replace each other every week. Instead, each run downloads a random
  5% of the blobs and compares them with the SHA-512 recorded at upload, which needs no key. A
  damaged blob's files are written again from the Mac in the same run.

### The key file

- **Saving it.** `LockTight Backup Key.txt` goes to Downloads with no dialog:
  - it never overwrites an older key file (a new one gets a number);
  - it is readable only by the owner and left out of Time Machine;
  - a warning appears if Downloads is inside a synced folder.
- **What it contains.** The key as 24 words and as 52 characters with a checksum, and short
  restore steps. It does not name the Google account, so a lost USB stick does not say where to
  look.
- **Moving and checking it.** The app asks the owner to move the file to a USB drive and keeps
  reminding until it is done. Before the first backup, the owner picks the file on the USB drive
  and the app checks it matches. If the file has a passphrase of its own, the app asks for it. No backup is ever
  made with a key nobody kept.
- **Later:** a reminder once a year to check the key file, because USB flash memory can fade. A
  passphrase on the key file is optional.
- **Finding the backup.** The key alone finds the backup, because the name of its sealed settings
  file is derived from the key. No backup id is needed.
- **A lost key file while the Mac still works:** make a new key. The app asks where to save it and whether it gets a
  passphrase, as at the first time. The next run uploads everything again, then the old versions go to the trash.

### Restore and removal

- **Restore** on any Mac: Restore from Backup, sign in, choose the key file (or type the words),
  pick this week's or last week's version and where to put the files. The version index's
  signature is checked, a swapped or rolled-back version is refused, and every file's SHA-512 is
  checked.
- **No silent choice** (§19, A15 and A18). If the version that was asked for cannot be opened, the restore
  stops and names it. The owner can then pick another one. If a chosen path is not in the version, nothing
  is restored, unless a partial restore is chosen, and then the missing paths are named.
- **A restore gives back what it can.** One damaged file does not stop the others. If the disk or the connection goes
  away, the restore stops, and the next one goes on with the files that are missing.
- **"Latest" is shown before it replaces anything** (§19, release review). A list on the storage cannot tell that a
  newer version is missing from it. So "latest" with overwriting shows the version and its date, and goes on by
  itself only if this Mac's own record proves that it is the last one. Otherwise it asks.
- **Writing restored files.** Restore never follows a link, writes each file to a private temp
  file, checks it, and publishes it in one step without replacing a file that already exists
  (§19, fix 2).
- **Delete This Backup** (added 2026-12-20). Before it, a backup's files could never be removed:
  "Stop Backing Up" keeps them, and their random names make them impossible to pick out by hand.
  It moves only that backup's files to the Drive trash. It covers earlier keys of the backup, and looks
  again afterwards. If a file is still there or a version cannot be found, the backup stays on record as
  "not finished", and **Delete Again…** goes on (§19, A16).

### What backups do and do not cover

- **Cover:** a lost, stolen or dead Mac; files deleted by mistake; a bad edit; ransomware noticed
  within two weeks (longer with a pinned version).
- **Do not cover:**
  - losing the Google account (a disk target covers that);
  - losing the Mac and every copy of the key file. Then nobody can open the backups, the owner
    included. That is by design.

---
## 16. Main flows, step by step

### First setup with Google Drive

1. The owner creates a Google Cloud project with an OAuth client, with the steps the app shows
   ([SETUP.md](SETUP.md)).
2. LockTight signs in through the browser (PKCE, loopback). The refresh token goes to the
   Keychain.
3. The owner chooses a passphrase that meets the rule.
4. The core makes the master key and the 24-word recovery kit. It seals the config to the recovery
   key and uploads it under its derived name, and writes the passphrase-wrapped key file on the Mac.
5. The app shows the kit. The owner saves it (paper, print or text file) and types 3 words back. The core
   then checks that the words open the settings on Drive, as a new Mac would. Only now does the vault
   take files.
6. The vault unlocks and opens in Finder at `~/LockTight`.

### Unlock and lock

1. **Unlock** with the passphrase or Touch ID. The app starts the mount process and sends the
   secret over stdin.
2. The process unwraps the master key, pulls the newest catalog, starts the NFS server and mounts.
   It reports `mounted`.
3. **Lock** (by the menu, the timer or quitting) closes stdin. The process unmounts, zeroes
   its keys and exits. Before sleep the app sends `unmount` with `now`, which also stops a running job
   and has a time limit. The app shows "locked" when the process has ended.

### Changing files in Finder, then uploading

1. Finder writes go to the staging area at SSD speed.
2. **Finder Changes** shows the Pre-Flight Diff: added, replaced, deleted, renamed or moved,
   folders created. macOS clutter is listed as staying local.
3. **Upload These Changes** sends the preview's token back:
   1. sync down;
   2. check the token;
   3. upload new and changed files;
   4. publish one catalog with the files, the folder changes, the moves and the deletions;
   5. delete what was replaced.
4. Staged items turn into vault items, keeping their file ids.

### Automatic upload

1. At the scheduled time, or when nothing has changed for the set time, the app asks for the Pre-Flight Diff if the
   vault is unlocked and there are staged changes. Files that are not surely complete are not in it (§14).
2. If it would delete or replace more than the set number of files, it stops and notifies the
   owner.
3. Otherwise it commits with the preview's token, as above. The time is recorded when the upload has
   finished.

### Upload page (drag and drop)

1. The owner drops files or folders from anywhere on the Mac.
2. The app shows the Pre-Flight Diff of where they will go.
3. On confirmation, they stream from where they are, through compression and encryption, to
   Drive. Nothing is copied to the SSD first. A file that changed after step 2 is left out and named.
4. This page is refused while Finder changes are staged. In Terminal, `put`, `rm`, `mv` and `undelete`
   work while the vault is locked, and changes made in Finder can wait at that time. A Finder change that
   would then replace something newer is held back (§7).

### Reading a file

1. Finder asks for a byte range.
2. The mount looks in RAM, then the tail copy, then the SSD cache, then downloads the pages needed.
3. Every frame's tag is checked as it is decrypted. Damaged data gives an I/O error, never wrong
   bytes.
4. In Normal and Fast modes the next pages, and the next files in the folder, are fetched
   ahead.

### Another Mac changed the vault

1. Every 10 minutes, or on **Check for Changes from Other Macs**, the mount syncs down.
2. A newer signed catalog replaces the local one.
3. Staged changes are reconciled (§7).

### Clean Up

1. **Preview Clean Up…** lists what will be removed for good, the blobs freed, the strays to be
   trashed, any parity download, and how many other files are left alone.
2. Removing deleted files for good asks a second time.
3. Clean Up runs in the background under the lease. It re-checks strays, deletes garbage, trashes
   strays, repacks if asked, and updates parity.

### Full Check and repair

1. **Full Check…** shows the data-use notice and waits.
2. It downloads and checks everything, saving progress after each object. Pause and continue at
   will.
3. The report lists damaged files and what parity can fix.
4. **Repair** previews what it will rebuild and download, rebuilds, checks every tag and hash,
   uploads, reads the result back, and only then trashes the damaged copies.
5. If it finds more damage on the way, it leaves that group as it is and says so. The next preview includes it.

### A new or replacement Mac

1. Install LockTight, sign in to Google with a client from the same Google Cloud project.
2. Choose **Recover with My Recovery Kit**, and type the 24 words or import the kit file.
3. The recovery key pair is derived. The config's name is computed, and the config is found,
   opened and checked.
4. The owner chooses a passphrase for this Mac. A key file is written, and the newest catalog is
   pulled.
5. If the config or catalog on Drive is damaged, recovery stops with a message saying the words are
   fine and naming `repair`, and leaves nothing half set up. If Drive holds a damaged and a good copy,
   the good one is used.

### Backup run and restore

1. **A run** reads changed files, compresses and encrypts them under a fresh run key, uploads
   them, and spot-checks 5% of blobs. It signs and uploads the version index last, then removes
   the oldest version and frees space. Damaged data is written again from this Mac. Files that only an
   older version had, and that are gone from this Mac, are named in the result.
2. **A restore** needs the key file and the Google account. It checks the signed index, downloads
   the pieces, and checks every file's SHA-512.

### A phone opens a shared folder

1. The owner shares a folder on the page **Local Sharing** and turns sharing on. LockTight makes the certificate, if there is
   none yet, and listens on each address of this Mac in a local network or a VPN.
2. The phone scans the QR code. Its address is not on the list, so the connection ends before anything is read. The page
   shows the phone, and the owner clicks **Allow**.
3. The phone tries again. Its browser warns about the certificate, and the owner compares the fingerprint.
4. The phone sends the login of the folder. Every request is kept inside that folder.
5. A file is read like in Finder: from the caches of this Mac, or from Drive in pieces while it is being sent.
6. What the phone uploads goes to a temporary file. When all of it is there, it becomes a Finder change in one step, and
   it goes to Drive with the next upload.
7. The owner locks the vault. All connections end at once, and then the vault is locked.

### Delete Vault

1. The owner types the vault's short ID and the passphrase.
2. LockTight looks for what is only on this Mac: Finder changes that were never uploaded, files
   that are held back, contents that lost their name, an upload that stopped half-way, and files that storage has lost
   and this Mac still has. The trash never
   gets those. If there are any, it lists them and deletes nothing. The owner chooses: cancel, save copies
   in a new folder first, or delete them too. Copies are compared with the originals before anything is
   deleted. If the list cannot be read, nothing is deleted either (§19, A14). If storage has lost the newest file
   list, LockTight asks as well, because nobody could bring the files back from the trash without it.
3. The core lists the vault's files, takes the lease and looks again. If another Mac has become the
   writer, or the files are not exactly the ones listed (in Terminal, the ones the owner saw), nothing is
   removed.
4. It trashes the vault's files: blobs and snapshots first, then the config, then the lease.
5. Only then is the vault removed from the Mac, so an interrupted run can be finished by running it
   again. This Mac notes when a deletion begins. So the next run knows that the file list is in the trash and not lost.
6. Restoring the files from the Drive trash and recovering with the 24 words brings back everything that
   had been uploaded.

### Remove from This Mac

For a vault whose files are gone for good (§19 has the reasons for each step).

1. An unlock says that the vault's folder is not there, or that storage has none of its files. The card on the lock
   screen offers **Remove from This Mac…**. The owner types the vault's short ID.
2. LockTight looks at storage. If a file of the vault is there, it refuses. If there are only files that this Mac does
   not know, it asks for the passphrase, because only the vault's keys can tell whose they are. If it is signed out of
   Google, it cannot look, and says so on the page of step 1.
3. It lists what only this Mac still has: Finder changes that were never uploaded, and files whose contents are all in its
   cache. The owner cancels, saves copies in a new folder, or gives them up. Copies of files from the vault need the
   passphrase, because the cache is encrypted.
4. It looks at storage once more, and then removes everything that it keeps of the vault on this Mac. Storage is not
   changed.

---

## 17. Testing and verification

### How it is tested

- **Against things that fail like Drive does.** A local folder backend, an in-process fake of the
  Drive v3 API, and a fault injector. The fake injects errors, lost responses (after the server
  applied the request), partly saved chunks, ignored Range headers and revoked tokens. The fault
  injector adds random crashes.
- **Against a model.** The chaos tests run random operations and compare every file bit for bit
  with a model after each step. A crashed operation must leave exactly the state before or after. The vault,
  the backups and the Finder folder each have such a test. Kinds of them run over a stand-in for Google that loses answers,
  and on disks that another program fills.
- **At every place in between.** Where two things can meet (a program and another one, a job and a lost connection, a read
  and data that is being moved), the test puts the second one at every step of the first, one after the other.
- **By breaking things on purpose.** The owner asked to "change the file and see if the app
  notices". `scripts/feature-tests.sh` damages the vault about 20 ways, on Drive and on the Mac,
  and checks that each one is noticed, that no wrong bytes come back, and that repair restores
  everything.
- **Through the real pieces.**
  - The app's integration tests drive the real CLI and a real hidden mount.
  - `scripts/mount-smoke-test.sh` goes through macOS's own NFS client. The owner runs it, because
    the development app does not have the Network Volumes permission.
- **By taking the power away.** `scripts/power-loss-test.py` copies a disk image at random moments, with only what
  has reached the disk, and opens every copy.
- **Like a person.** `scripts/gui-test.sh` uses the app's real windows by the texts on them.
- **As an update.** `scripts/upgrade-test.py` takes a released installer, checks its SHA-256, and lets that app make
  what people have: a vault with parity, changes that wait, tags, offline and deleted files, a backup, the app's settings, a
  shared folder if that version can share, and an upload that was cut off. Then the new version takes its place and has to
  go on with all of it.
- **By looking.** `LockTight --snapshot` renders every screen. The running app is clicked through
  on throwaway folders.
- **On the real Google Drive.** Throwaway vaults, asked for each time, always removed afterwards to
  the Drive trash, with the owner's other files checked untouched.

### Current results (2026-12-30)

| Suite | Result |
|---|---|
| Rust tests (`cargo test --workspace`) | 785 passed. 9 are skipped by default: two with very large files, a benchmark, five helpers for other tests, and one that would make macOS's firewall ask |
| Code checker (`cargo clippy`, also with test tools) | no warnings |
| Swift tests (`swift test`) | 99 passed and 1 skipped, including the integration tests |
| `scripts/upgrade-test.py` (the update from a released version, and the way back) | 58 of 58 from build 1, and 61 of 61 from build 2 |
| Random histories | 800 of the vault, 1,000 of backups and 400 of the Finder folder, with 60 to 120 steps each. About half of the first two ran over a stand-in for Google that loses answers, breaks off uploads and is late with its lists. Three failed, each time because of the test itself (§19), and pass since it is corrected. With the changes of 2026-12-26: 1,040 more of the vault, 480 of backups and 220 of the Finder folder, and none failed. The suite itself runs only a few |
| Old and new versions of LockTight take turns on one vault, with two Macs (not a part of the project) | 66 random histories with two older versions. None failed since a mistake of the script is corrected |
| `scripts/power-loss-test.py` (disk images at random moments) | passed, 6 stories. The repair story passed 32 more times since it really runs its check (§19) |
| `scripts/gui-test.sh` (the app's real windows) | 15 stories, 1,361 steps |
| `scripts/sharing-mount-test.py` (macOS's own WebDAV client behind a relay) | 57 of 57 on 2026-12-30, with a part for TLS 1.2. The 49 checks without it passed nine times before |
| All 511 quick Rust tests ten times each, ten at once, on a busy Mac | 5,110 runs, none failed. With the changes of 2026-12-26, 392 of them five times each: 1,960 runs, none failed. Tests that fail now and then can hide a real problem (§19) |
| The reviewer's own checks of 2026-12-24 for backups | passed |
| `scripts/live-sleep-test.py` (a Mac that sleeps during an upload and a download on real Drive) | 12 of 12 on 2026-12-26. The owner put the Mac to sleep, and it slept for 6 minutes |
| `scripts/feature-tests.sh` (damage and every command) | 191 of 191 |
| `scripts/app-signin-test.sh` (Google's sign-out and a Drive API that is off, seen from the app; what an automatic upload leaves out; Delete Vault with changes that were never uploaded) | passed |
| `scripts/app-plumbing-test.sh` (the app's side of the bridge, and memory limits) | 128 of 128 |
| `scripts/build-dmg.sh` (the installer checks itself) | passed; the app installed from it opens its setup window on the first start |
| `scripts/app-selftest.sh` (the built app) | passed, including the internet modes, a break in automatic uploads, a second vault recovered next to the first, sleep with a vault that Terminal opened (also one that hangs), and the recovery words of an older vault |
| `scripts/mount-smoke-test.sh` (real NFS client) | passed, run by the owner on 2026-12-23, before the second review, with its fixes, and again with the fixes of the third review. Passed on 2026-12-26 with everything since then, after it had shown a mistake (§19), and on 2026-12-30 with the changes of version 1.1.1 |
| `scripts/live-pause-test.py` (pause, stop and Finder tags on real Drive) | 24 of 24 on 2026-12-21, on 2026-12-26 with build 1, and on 2026-12-30 with version 1.1.0 |
| `scripts/live-bigfile-test.py` (a 600 MB file in 256 MiB blobs on real Drive) | 9 of 9, run by the owner on 2026-12-22, and again on 2026-12-26 with build 1 |
| `scripts/live-outage-test.py` (dropped connection, crash, Clean Up and automatic upload on real Drive) | 23 of 23, run by the owner on 2026-12-22, on 2026-12-23 with the audited build, on 2026-12-26 with build 1, and on 2026-12-30 with version 1.1.0 |
| `scripts/live-changes-test.py` (an upload some time after the last change on real Drive) | 10 of 10 on 2026-12-30 with version 1.1.0. The upload began 122 seconds after the last change, with a wait of 2 minutes |
| `scripts/live-repair-test.sh vault` (parity on real Drive) | 58 of 58 before both reviews; 58 of 58 against the stand-in for Google after them |
| `scripts/live-repair-test.sh backup` (backups on real Drive) | 26 of 26 before both reviews; 26 of 26 against the stand-in for Google after them |
| `scripts/live-repair-selftest.sh` (the safety of those two) | 22 of 22 |
| `scripts/at-once-test.py` (many commands at once) | passed with 14 different seeds until 2026-12-26, and with 9 more on 2026-12-30. One of the first showed a mistake of a change made the same day, and one of the others a mistake that every version had (§19) |
| `scripts/scale-test.py` (100,000 files) | passed. Times and memory are in §19 |
| Files of more than 4 GiB (`large.rs` of the mount) | passed |

The sleep and big-file tests ran on the real Google Drive with build 1 of 2026-12-26, and the other three with version 1.1.0. The
changes since then (§19) change nothing in how files are uploaded. The two repair tests did not run there with build 1,
because they need a second Google account. Against the stand-in for Google they passed with it: repair 58 of 58, backup 26 of 26.

### What each suite covers

| Suite | Covers |
|---|---|
| Core unit tests | Google's request budget and the shared pause; frame cipher and tamper detection, hybrid KEM and signatures, recovery words, blob header, keyed names, catalog, snapshots, sealed config, key file, best-fit order |
| `roundtrip` | Every command on a local backend; two vaults and user files in one folder; damage pinned to exactly the files touched; damaged control files noticed and repaired |
| `chaos` | 4 seeds × 120 random operations with 3% failures, random crashes, and random damage with repairs; parity audited after every step; a fresh Mac recovers at the end. 4,400 operations with 114 crashes were run during development. |
| `reaudit` (core) | The second review: a lost file list put back by a new process, a repair of the settings and the file list cut off at every point, no files before the recovery kit is confirmed, uploads bound to the reviewed version, checks that read from storage |
| `reaudit` (mount) | The second review: lost contents never empty a file, writes called safe only once they are, resizing, saving during uploads, a mixed batch as one version, a reused number, requests in the moment an upload ends |
| `third_review` (core and mount) | The third review: edits made before an update, with a vault that the older version really made (`tests/fixtures/dc6ac3c`); edits cut off at each point, with and without a restart of the Mac; nothing of a left-out file in any decrypted blob; no files without a record of the recovery words; approvals that belong to exactly one preview |
| `fourth_review_*` (core, CLI and mount) | The fourth review: refused moves that change nothing, edits against a newer version, saves that are not finished, one held item among others, a changed staged file, Delete Vault with changes that were never uploaded; recovery words replaced with a lost or damaged record and cut off at every step, three deleted versions in every order, Clean Up as previewed, clashing names, permissions and dates, empty folders, commands with no answer; backups with one key twice, in the wrong or a moved folder, with their own output, with dates put back, with an index that cannot be opened, and deletes that could not finish |
| `format_v1` and `FormatTests` | Files kept from version 1 of the format open with every later build, and with Apple's CryptoKit |
| `locked_memory` | LockTight still works when macOS refuses to lock its keys in memory |
| `multimac` | A recovered Mac is read-only until a confirmed takeover; a second operation on one Mac fails before writing; the lease never overwrites another holder; unpublished commits wait for Resume; the file list restored from this Mac; snapshots uploaded but not recorded |
| `approval` (mount) | A stale Finder preview writes nothing and the fresh one names the replacement; the scheduled upload's limit is checked on the real plan; opening leaves an unfinished upload pending |
| `safe_restore` and `safe_write` | Restore never follows links, never replaces a file it was not asked to, stays inside the folder, keeps existing folders' metadata, and leaves no partial plaintext |
| `fake_drive` | The real Drive client against the fake: lifecycle, every failure mode, answers cut off part way, sign-in (including a forged redirect), a sign-out during an upload and a backup, another Google account, a Drive without enough room or that fills up half-way, an upload that Google dropped, coexistence with decoys, Delete Vault, old folders, stray cleanup, What Google Sees, and what Google can see (names, sizes, no markers, entropy above 7.99 bits per byte) |
| `parity` | One and two losses rebuilt exactly with the predicted downloads; three refused; frame-level repair; damaged parity; the tail; pause and resume of the check; sampling; one repair interrupted at about 24 points |
| `release_review` (core and CLI) and `fourth_review` (mount) | The release review: missing, empty and unreadable folders, one and two folders, a new backup key, "latest" with and without proof, a flush in the middle of a save, a file that came into a deleted folder |
| `sleep` | A Mac that sleeps at each point of an upload while another one takes over |
| `chaos_backup`, `chaos_mount` | Random histories of backups and of the Finder folder, compared with a model |
| `chaos_found` | A small test for each problem that `chaos_mount` found |
| `local_damage`, `local_damage_backup`, `local_damage_work`, `local_damage_stage` (mount) | Each of LockTight's files on this Mac damaged, lost or set back in time, and work that is cut off at any request |
| `new_mac` | The two files that a new Mac needs first, lost or damaged in one copy or in all of them, also while an upload is unfinished; recovery words that were replaced; vaults and backups from before the second copies |
| `at_once` | One program changes the vault at every place in the middle of what others look at |
| `moving_data`, `offline_files`, `wire`, `large` (mount) | Reading while data moves, what stays offline, the folder over a real NFS connection, files of more than 4 GiB |
| `bad_spots`, `unplugged`, `full_disk` (core and mount) | Storage that cannot be read or goes away, and a disk without room |
| `gone` (core), `gone_for_good` (CLI), `leave` (mount) | A vault whose files are gone: its disk, another Mac's deletion, a lost Google account. What is said, asked and saved, deletions and removals that are cut off, and that storage stays as it is |
| `names`, `memory_jobs`, `no_questions` (CLI) | Names in other spellings and LockTight's own places, one copy of a blob in memory, a tool that never waits for an answer |
| `decoders` | Broken file lists, settings, blobs, key files and recovery kits |
| `backup` | 16 tests: round trips, damage, swapped and rolled-back versions, lost index, new key, pinning, two targets, interrupted runs, freeing space |
| `hostile` (mount) | What another program or a crafted file could do: vanishing clients, a huge message, false lengths, silent connections, a nearly full disk, positions past the end, crafted zip files |
| Mount tests | The filesystem driven as NFS drives it: zip browsing, Finder-style edits, the exact Pre-Flight Diff, file ids kept after commit, restart, Slow mode, pins, kept-offline pages outside the cache limit, the adjustable download limit, a tampered SSD cache, a blob damaged while mounted |
| `outage` | The connection cut during an upload and during a restore: a short cut is waited out with exact data and the app's waiting notice; a long cut stops cleanly with nothing published and no partial file, the same job runs again, and Clean Up removes what the cut-off upload left; Finder-style reads and server errors are not waited out; an upload with a Stop button waits out a longer outage, and stops when another Mac took over meanwhile |
| `vault_name` | Named, renamed and unnamed; the name reaches a second Mac; Google cannot see it |
| `edge_cases` | Finder tags kept and restored; a file that changes while it is read; one that never holds still; unreadable files left out and named; names that differ only in case or accents; a vault from a newer version; an upload and a backup paused, continued and stopped; stopping while the connection is down |
| `awake` | macOS is asked to stay awake only while data moves (checked with `pmset`) |
| `certificate`, `engine`, `local_sharing`, `settings` (`locktight-share`) | Settings that version 1.1.0 wrote. The sharing server over real TLS: who gets in, what each kind of share allows, uploads that are cut off or stop moving, ranges, locks, guessing, limits, the certificate as macOS, OpenSSL and `rustls` see it, and each way in which connections have to end at once |
| `sharing`, `sharing_vault` (mount) | Sharing of a real vault: settings, lock, sleep, networks that come and go, a port that is taken; and what other devices change, whole or not at all, also with a full disk and with programs here that use the same files |
| `scripts/sharing-mount-test.py` | macOS's own WebDAV client on a share of a throwaway vault |
| `last_change` (mount) | The number of the newest change: which changes count, that it goes on after a restart, and that something that is again as the vault has it does not wait |
| `scripts/upgrade-test.py` | An update from a released version with everything that it can leave behind, another Mac that still has the old version, and the way back |
| `tags` (mount) | Tags set in Finder are saved with their items, follow changes from another Mac unless changed here, and can be removed; a stopped upload keeps the changes staged |
| `throughput` | A simulated connection with a fixed speed and delay per request: one large file downloads at least 4 times faster over 16 connections, and 8 blobs upload at least 2.5 times faster 8 at a time; one at a time stays one at a time |
| Swift tests | Every reply decodes, 64-bit tokens, secrets cannot inject lines, auto-lock rules, recovery words, QR code, Touch ID store, the upload schedule and uploads after changes (19 tests), the helper's environment and trust check, the write-safety replies |

### What is verified where

| Feature | Local tests | Live on Google Drive |
|---|---|---|
| Upload, download, delete, restore, move | yes | yes |
| Recovery from the 24 words on a "new Mac" | yes | yes |
| Storage quota (`about.get`) | yes | yes |
| Clean Up: removing for good and repacking | yes | yes |
| Clean Up: files a crash left behind | yes | yes (2026-12-22) |
| Clean Up: duplicate and odd-sized stray files | yes (fake Drive) | not yet |
| Connection dropped during an upload and a restore | yes | yes (2026-12-22, only LockTight's own connection was cut) |
| Parity repair, 11 kinds of damage | yes | yes (58 checks) |
| Full Check with pause and continue | yes | yes (part of the repair run) |
| What Google Sees | yes | yes (the live tests read the detailed list) |
| Change passphrase, parity setting, check for changes | yes | yes |
| Delete Vault | yes | yes (with a second vault present) |
| Remove from This Mac | yes (a folder, and a Drive without a sign-in) | not yet |
| Backups, restore on a "new Mac", Delete This Backup | yes | yes (26 checks) |
| Automatic upload at set times | yes (end to end in the app, on a local stand-in) | yes (2026-12-22, owner's run) |
| Automatic upload after changes | yes (in the app's windows, on a local stand-in) | yes (2026-12-30, 10 checks) |
| Update from build 1 | yes (the released installer, a vault in a folder) | only reading the saved Google sign-in (2026-12-30) |
| Pause, continue and stop an upload | yes (also clicked through in the running app) | yes (24 checks, with tags) |
| Pause, continue and stop a backup | yes | not yet |
| Finder tags | yes, also through macOS's NFS client (owner's run) | yes, read back on a "new Mac" |
| Finder mount through macOS's NFS client | yes (owner's run) | (local) |
| Local Sharing | yes: on one Mac macOS's WebDAV client behind a relay, Safari's engine and the app's windows, and in a real network GNOME Files and Infuse. No window of Finder, no Safari on an iPhone and no VPN yet | (local) |
| Several real Macs | simulated only | not yet |
| Touch ID with a real fingerprint | logic only | (no fingerprint on the development Mac) |
| Full 40-blob groups of 256 MiB blobs | small blobs only | largest live upload 327 MB |

### Problems found by testing, and fixed

The problems from the last two days of testing, about 140, are in §19: "The release review" and "Tests in unusual situations".
The ones from before:

- **The sync-down hole** (chaos tests): a crashed, unpublished commit could later override another
  Mac's changes. Fixed with the commit id comparison (§7).
- **From the damage tests (2026-12-18), seven fixes:**
  1. Full verify stopped at the first damaged file with an unclear error. It now lists every
     damaged file and keeps going.
  2. `check` blamed every file in a damaged blob. It now names only the files actually touched.
  3. Verify found a damaged blob, then repair said "nothing to repair". Both now say to run
     `check` first.
  4. A damaged settings file or catalog on Drive went unnoticed, and a new Mac then could not
     recover. A damaged settings file even claimed the 24 words were wrong. Now `verify` notices,
     `repair` uploads a fresh copy from the Mac, and the message says the words are fine.
  5. A failed recovery left a half-set-up vault. It now cleans up after itself.
  6. A damaged local catalog showed a raw database error. It now says the Drive data is fine and
     how to rebuild.
  7. An emptied Drive folder was reported as "rollback detected". It now says the folder may have
     been emptied or moved, and to check the Drive trash.
- **The smoke test hung** on the owner's first run. `locktight init` waited for Enter after
  showing the recovery words, but the script sent its output to a log, so the prompt was never
  seen. The CLI now asks only when the prompt can be seen, and the scripts never read from the
  keyboard.
- **A confusing "Read-only file system" line** in the smoke test was a passing check whose shell
  error leaked out. It now prints an `ok:` line.
- **The upload progress line** was wider than the Terminal window and left fragments on screen. It
  now always fits one line.
- **The app never showed how far a backup was.** The command-line tool prints its progress fields in
  alphabetical order and the app expected them in another order, so it ignored every line. Found
  when the backup got a Pause button (2026-12-21). The order no longer matters.
- **Finder Changes said "No changes to upload" after a failed upload**, until it was refreshed. The
  changes were never lost. The page now reloads when a job ends (2026-12-21).
- **A test that failed half the time** (2026-12-21). It checked that a slow upload is not cut off,
  with 8 MiB. macOS can hold that much in its network buffers, so LockTight saw everything leave
  and then nothing move. The test now sends 64 MiB and passed 36 of 36 runs.
- **What Google Sees failed to load** next to another vault's files (live test). Fixed (§14).
- **The blank main window**, **file locking off on the mount**, and **the menu bar window's empty
  space** (owner's reviews). Fixed (§13, §14).

---

## 18. How the design changed, and why

### Timeline

**2026-12-16**

- **Plan imported.** The owner's research PDF and final plan were read, and four questions were
  answered:
  - the name is LockTight, kept in one constant;
  - build Phases 1 and 2, then check in;
  - test against a stand-in for Drive until an OAuth client exists;
  - recovery by recovery kit only.
- **Phases 1 and 2 built** and committed as the first commit.
- **Live next to normal Drive files** made a requirement (§6). The owner got stuck at Google's
  Publish app step, so the guide gained the Testing-mode route (§12).
- **The owner supplied an OAuth client.** The first live test on Google Drive ran at about
  7.9 MiB/s up and 50 MiB/s down.
- **One flat folder, everything encrypted.** The owner asked to keep everything in one folder and
  everything encrypted. The layout changed to keyed names, encrypted headers, the sealed config
  and the encrypted lease (§6).
- **Test vaults cleaned up.** The test folder from the old layout was trashed at the owner's
  request. To trash the 512 MiB test vault too, `destroy` (later Delete Vault) was built, along
  with `drive old-folders`.

**2026-12-17**

- **Parity and Full Check planned.** The owner asked how hard-disk parity works and whether it
  weakens security. Parity was added to the plan (XOR, 100+1), with the Full Check and its
  data-use notice and pause and continue (§10, §11).

**2026-12-18**

- **Reed–Solomon 40+2.** After comparing options with the owner (§10), and answering how parity
  works before a group fills (virtual zero blobs).
- **Phase 2.5 built:** parity, repair and the Full Check.
- **Phase 3 built:** the Finder mount, with staged changes and an explicit upload.
- **Damage tests.** The owner asked for every feature to be tested by changing files and checking
  that LockTight notices. 129 checks, 7 fixes (§17).
- **Smoke test.** The first run hung on a hidden prompt; that was fixed and the owner's run passed.
- **Backups planned** (§15).

**2026-12-19**

- **Phase 4 built:** the Mac app.
- **Phase 5 built:** backups. Also `gc --keep-dead-blobs`, the metered-network pause of the Full
  Check, notifications, an app icon and Open at login.

**2026-12-20**

- **First app review:**
  - the passphrase rule;
  - the recovery kit as a text file, with import;
  - the storage overview;
  - the blank-window fix.
- **Everything in the app:** every everyday feature moved into the app and the sidebar was grouped.
  The pastel look was added, and the Drive quota was tested live.
- **Live test of the app's features** on Drive. It found and fixed the What Google Sees bug.
- **Second review:**
  - Finder shows "LockTight", which also fixed file locking;
  - the owner asked whether anything outside the LockTight folder is touched (no: `drive.file`,
    and the code's own rules);
  - live parity and backup tests on Drive;
  - Delete This Backup;
  - the menu bar window redesign.
- **Third review:** the window's top edge alignment and full-width, full-height pages.
- **Fourth review:**
  - headings that scroll and fade;
  - automatic upload;
  - Clean Up for stray files, touching only this vault's files;
  - What Google Sees explaining each file.
- **This design document** was written.
- **Developer review.** The owner and a second developer sent four security fixes (§19):
  - an upload runs exactly what was approved, and open and sync never publish;
  - restore never follows links or replaces files it was not asked to;
  - one designated writer, a local write lock, and repairs that survive a crash;
  - credentials only to Google, release builds use only their own signed helper, and live damage
    tests on a separate account and this run's objects only.
- **Old builds removed.** `cargo clean` freed 9.0 GiB of Cargo build output.
- **Speed and Keep Offline.** The owner asked whether LockTight could fill 1 Gbps, asked for Keep
  Offline to have no 10 GB limit, and asked for Slow, Normal and Fast modes explained in the app:
  - Keep Offline pages no longer count toward the cache limit, with a free-space check (§13);
  - parallel uploads through an encrypted spool, parallel parity uploads, growing read-ahead and
    parallel pin downloads (§8);
  - the three modes, with an Internet Speed page in the app.
- **Dropped connections and release check.** The owner asked what happens when the Internet drops
  mid-transfer, and whether the project is ready to publish:
  - jobs wait up to 15 minutes for a lost connection, and the app says so (§12);
  - a cut-off upload reports the network error instead of a generic one;
  - code formatted with `rustfmt`, personal paths removed from the docs, and a release checklist
    ([RELEASE.md](RELEASE.md)).
- **Live speed test and connection fixes (2026-12-21).** Measuring real transfers led to separate
  connections for uploads, and to three gaps in how lost connections were handled (§12).
- **Edge cases, pause and stop (2026-12-21).** The owner asked which cases had been missed. Testing
  and reading the code found seven, and all are fixed (§20). In the same round the owner asked for
  Pause, Resume and Stop for uploads (§12), and for a break in automatic uploads (§14).
- **Sign-out, room, long outages and names (2026-12-22).** From a list of what was left, the owner
  chose four things to build: Google's sign-out shown and fixed in the app, a check for room plus
  1 GiB before each upload, uploads that wait out any outage (all in §12), and vault names (§14).
- **Security audit and disk room (2026-12-23).** The owner asked for a last audit and a failsafe. It
  led to 12 fixes and to the rule that LockTight always leaves 5 GiB on this Mac's disk (§19).
- **A second developer review (2026-12-23).** It covered commit `dc6ac3c` and led to 11 changes. The main
  one is about edits in Finder that a power loss cuts off (§19).
- **A third developer review (2026-12-23).** It covered commit `ec1b1a8` and led to 8 changes, four of
  them for serious findings (§19). The common point was that a missing record had been read as "all is
  well": no identity, no mark, no setup state. It now means "not known", and LockTight waits and asks.
- **A fourth developer review (2026-12-23).** It covered commit `322c135` and led to 21 changes in Finder
  changes, locking, the vault commands and backups (§19). The common point was an answer that said more
  than LockTight knew.
- **The release review (2026-12-24).** It covered the changed source before it was committed. It led to 4 changes, and to tests of
  power cuts, sleep, the app's windows and random histories. Those tests found 22 more problems (§19).
- **Tests in unusual situations (2026-12-24 to 26).** The owner asked to go on testing. About 130 more problems were found
  and changed: damaged files on this Mac, late lists and lost answers of Google Drive, full and missing disks, several
  programs and Macs at once, names in other spellings, memory and speed (§19). The common point was that LockTight trusted what
  it had written down itself, and its own disk. Now it checks both.
- **Version 1 and what followed (2026-12-26 and 27).** The owner named the state version 1.0.0, build 1, and asked to look for
  improvements. The main one: the automatic lock no longer cuts off copies and downloads (§14, §19).
- **Ready for others as a beta (2026-12-23).** The owner decided that each person sets up their own
  Google Cloud project. That led to the setup guide, the steps in the app, the installer (§14), the
  license notices, and a README that says how AI was used.
- **On GitHub, and Local Sharing (2026-12-28 and 29).** The owner published the project with shorter guides and a website, wrote
  the design of Local Sharing and a first version of its engine, and asked to go on from there. The engine was gone
  through line by line and connected to the vault, and the app got its page (§14, §19).

- **Uploads after changes, and the update from build 1 (2026-12-30).** The owner asked for automatic uploads that start some time
  after the last change (§14), and for a test that the next version works as an update of build 1, which people have from
  GitHub. No migration is needed. The tests on the way found six more problems (§19).
- **Version 1.1.1 (2026-12-30).** The owner opened a shared folder with GNOME Files and Infuse, and asked that Local Sharing works
  with programs for WebDAV in general. Finder and VLC on a Mac did not get in, so the owner decided for a switch that allows
  TLS 1.2 (§14, §19).

### Changes from the original plan

| Plan | Built | Why |
|---|---|---|
| Recovery by passphrase or kit | Recovery kit only | Owner's decision: nothing on Drive that a passphrase guess could open |
| `blobs/00`–`ff`, `catalog/snap_<v>.bin`, readable headers | One flat folder, keyed names, every header encrypted | Owner's requirement: one folder, everything encrypted |
| Drive scope not stated | `drive.file`, one visible folder | Least privilege; Google enforces coexistence; no review needed |
| Catalog snapshot size not stated | Padded to powers of two of at least 1 MiB | Otherwise the size reveals the file count |
| Whole-file zstd | Independent 4 MiB zstd pieces | Random access, parallel compression, bounded memory |
| Signatures for rollback | Signatures plus a local high-water mark | An old signed snapshot is still a rollback |
| Single writer by version number | Encrypted lease, commit id, newer-snapshot check | Two Macs' "v7" must be told apart |
| Upload per change | Batched per command; tail seeded on the Mac | Each commit costs a 256 MiB tail upload |
| Writes committed on the mount | Staged, then uploaded after the Pre-Flight Diff, by hand or on a schedule | Batching and review; staging survives restarts |
| Audited PQC libraries | RustCrypto `ml-kem` and `ml-dsa`, not audited, behind one module | Works everywhere today; the `aws-lc-rs` swap is contained |
| No parity | Reed–Solomon 40+2, masked, in-house, fresh names | Owner asked for self-repair; see §10 for each choice |
| `.zip` as virtual subfolders | A sibling `NAME.zip.contents` folder | The zip stays a real, copyable file |
| Packed project folders | Not needed | Every file is already stored as browsable pieces |
| SSD cache pages of 1–4 MiB, optionally compressed | 1 MiB pages stored as ciphertext | Encrypted at rest for free; data is already compressed |
| RAM cache default by Mac memory | 1 GiB default, 256 MB to 4 GB | Predictable |
| Peer-UID check | User or root, plus the secret export and handle tags | NFS user ids are self-declared |
| Mount pinned in the Finder sidebar | `~/LockTight`, listed under Locations, named "LockTight" | A Favorites entry needs a deprecated API |
| App talks to the daemon over XPC | The app runs the CLI as a child: stdin secrets, a control socket | No privileged helper; closing stdin locks, so a crash locks |
| Touch ID unlock | A quick-key slot sealed to a Secure Enclave key needing current fingerprints | The passphrase is never stored |
| Re-auth timeout | Counted from unlocking; a running job postpones it | Locking would stop the job |
| Backups not planned | Phase 5 | Owner's request |
| Files are only on the Mac with the vault | Local Sharing, off by default | Owner's request: open files on a phone or another computer at home |
| Single writer by lease alone | One designated writer recorded in the catalog, a local write lock, a confirmed takeover | Developer review: one active client is enough, and an expired lease is not proof the other Mac stopped |
| Repair replaced the damaged copy in place | Upload, read back, publish, then trash, with a journal | Developer review: a crash must never leave a blob missing |
| Standard and Slow Internet modes | Slow Internet, Normal and Fast, setting parallel downloads, uploads and read-ahead | Owner's request: fill a 1 Gbps line, and keep a gentle mode for a slow one |
| Pins kept inside the SSD cache limit | Kept-offline data has no cap; a free-space check leaves 5 GB | Owner keeps more than 10 GB offline |
| No license chosen (`UNLICENSED`) | Apache 2.0 with the Commons Clause (2026-12-23) | Owner's request: anyone may use and change the code, but nobody may sell it. Plain Apache 2.0, GPL and AGPL all allow selling. PolyForm Noncommercial also bars use at work. The cost is that LockTight is "source available" and not "open source" |

## 19. Fixes from the developer review and the security audit

On 2026-12-20 the owner and a second developer reviewed LockTight and sent a handoff with four
fixes. Their framing: the vault needs only one active client at a time, and backup scheduling,
completeness and retention are deferred. The restore fix still applies to vault exports and backup
restores. This section records what each fix changed, how, why, and how it was tested.

### Fix 1: an upload runs exactly what was approved

**The problems.**
- The approval token was a short hash of each staged item's key and version. Another Mac's commit,
  or a file that appeared at a destination, could change what an upload replaced after the owner
  approved the preview.
- Opening the vault or syncing published an unfinished commit from an earlier session without
  asking (the sync-down rule "our commit never reached Drive: publish it now").
- The automatic upload checked its "ask above N changes" limit against the preview, not against
  what the upload ran.

**What was built.**
- **One plan, one token.** The preview and the upload both come from the mount's `prepare()` step.
  The token is the first 8 bytes of a SHA-512 over:
  - the vault's current commit id;
  - every field of every staged row;
  - the identity of every destination: node id, type, size, time, SHA-512 and deleted state, or
    the fact that the destination is empty.
- **Checked twice.** The upload checks the token before it takes any lock. It checks it again
  after it takes the write lock and syncs. If anything differs, it writes nothing and asks for a
  new review.
- **Replacements are named.** A new file at a path that now holds a vault file is listed under
  Overwritten, with the old size and SHA-512. Before, it was listed under Added.
- **Open and sync are read-only on Drive.** They never publish. If this Mac has a commit that never
  reached Drive, the app shows **Unfinished upload** with a **Review and Resume…** button
  (`locktight resume` in Terminal). Resume shows its own preview: the version it will publish and
  what it will remove. Its token is bound the same way.
- **The scheduled limit uses the real plan.** The automatic upload sends its limit with the upload.
  The mount counts deletes and replacements in the plan it will run, before the lock and again
  under it. Over the limit, nothing is written and the app asks the owner.

**Why.** What the owner approves must be exactly what runs. A preview made from one state and an
upload against another was the gap the review found.

**Tests.** `approval.rs` (3 tests): a stale preview writes nothing and the fresh preview names the
replacement; a scheduled upload over its limit is refused before writing; opening leaves an
unfinished upload pending until it is resumed. `multimac.rs` covers the same rules in the core.

### Fix 2: a restore writes only where it was asked to

**The problem.** Vault export (`get`) and backup restore built paths as strings and wrote files in
place. A link inside the destination could send a write outside it. A file that appeared during the
restore could be overwritten. A failed restore could leave part of a file behind.

**What was built** (`safe_write.rs`).
- **Open once, then walk.** The destination folder is opened once. Every folder below it is opened
  relative to its parent with `O_NOFOLLOW`, so a link anywhere on the way is refused. Names with
  `..`, `/` or NUL are refused.
- **A private temp file.** Each file is written to `.locktight-tmp-<random>` in its final folder,
  created with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode 0600.
- **Checked before it is published.** The temp file's SHA-512 is compared with the catalog's.
- **Published in one step.** Without overwrite, the temp file is renamed with
  `renameatx_np(RENAME_EXCL)`, which fails if a file appeared in the meantime. The existing file
  stays as it was and the restore reports it. With overwrite, `renameat` replaces only that file.
- **Folders.** Only folders the restore created get the saved times and permissions. Folders that
  already existed keep theirs. Until the fourth review this was true for backups only (A19).
- **Clean up.** A temp file is removed on any error. Each restore lists its temp files in a journal
  named after its process id, and the next start removes temp files whose process has ended.

**Why.** A restore runs with the owner's full permissions, sometimes into a folder other programs
use. What is already in that folder must not be able to steer it.

**Tests.** `safe_restore.rs` (3 tests) and 5 unit tests: an export never follows links or replaces
files it was not asked to; a failed export leaves no partial plaintext; a backup restore stays
inside the chosen folder and keeps existing files.

### Fix 3: one writer, and repairs that survive a crash

**The problems.**
- The lease kept two Macs from writing at the same moment. But a second Mac could write as soon as
  the lease expired, even if the first Mac was only asleep.
- On one Mac, the app's mount, the CLI and a background job could each start a write.
- Repair moved the damaged copy to the trash before it uploaded the rebuilt one. A crash in between
  left the blob missing.
- If the current catalog on Drive was lost, only a new Mac from the recovery kit could get back.

**What was built.**
- **A local write lock.** `vaults/<id>/write.lock`, held with `flock`. The mount, the CLI and every
  job take it first. A second operation fails with "busy" before it writes anything.
- **A designated writer.** The catalog records the install id of the one Mac that writes. Creating
  a vault makes this Mac the writer. A Mac set up from the recovery kit starts read-only.
- **Takeover.** **Make This Mac the Writer…** (Account & Security, or
  `locktight writer take-over --other-mac-stopped`) needs the owner to confirm that LockTight has
  stopped on the other Mac. It is refused while the other Mac's lease is live, even with
  force-unlock.
- **A stricter lease.** The lease refresher stops and marks the lease lost if the record on Drive is
  no longer this Mac's. Publishing confirms the lease first. Releasing removes only this Mac's
  record. Since 2026-12-25 a Mac that only reads never asks for the lease, and one that ends in the far future, from a
  wrong clock, does not count.
- **Repair with a journal** (`vaults/<id>/repair-journal.json`). The order is now:
  1. upload each rebuilt object next to the damaged copy (Drive allows two files with one name;
     reads go by the id the catalog records);
  2. read it back and check it;
  3. commit and publish a catalog that uses the new ids, and confirm it reads back;
  4. only then move the damaged copies to the trash.

  A crash at any step leaves either the old references or a checked replacement. The next repair
  finishes or undoes the interrupted one.
- **Catalog recovery from this Mac.** If the current catalog on Drive is damaged or missing,
  **Restore File List…** (Check & Repair, or `locktight repair --catalog-from-mac`) shows the last
  checked catalog on this Mac, its version and date, and what Drive holds now. After a confirm it
  puts that catalog back as the version it is. (The first version of this fix could not start after a
  restart. See F2 below.)

**Why.** The vault only needs one active client. Making that rule explicit is simpler and safer
than merging the work of two writers.

**Tests.** `multimac.rs`; a crash sweep in `parity.rs` that interrupts one repair at
about 24 points and checks each outcome; unit tests of the lock.

### Fix 4: credentials go only to Google, and tests stay apart

**The problems.**
- The app ran whichever helper `LOCKTIGHT_CLI` named and passed its whole environment along. The
  helper receives the passphrase.
- The CLI honored variables that pointed the Drive API, the token endpoint and the token store
  somewhere else. A changed variable could send the refresh token to another host.
- The resumable upload address from Google was used without a check, and the access token went
  with every chunk.
- The live damage test ran on the owner's own Google account and picked files from the listing.

**What was built.**
- **Release app.** It uses only `Contents/Helpers/locktight`, and only if that is a regular file
  (no link) inside the bundle and the bundle's signature, nested code included, is valid
  (`SecStaticCodeCheckValidity` with strict validation). Otherwise the app reports that the helper
  is missing. `LOCKTIGHT_CLI` and the Cargo build lookup exist in development builds only.
- **A fixed environment.** The helper runs with a fixed PATH and the owner's HOME, TMPDIR, USER and
  LANG. Other `LOCKTIGHT_*` variables pass through in development builds only. `LOCKTIGHT_HOME`
  and `LOCKTIGHT_LOG` pass in every build: the first only chooses the data folder on this Mac, and
  the second only sets the log level. (The first version dropped `LOCKTIGHT_HOME` too; the app
  self-test caught it, because the helper then looked in the default data folder.)
- **Approved addresses.** The core sends credentials only to `https://www.googleapis.com` (the
  access token), `https://oauth2.googleapis.com` (the refresh token) and
  `https://accounts.google.com` (sign-in). Each request is built first, and its address is checked
  before the token is attached. Redirects are never followed.
- **Upload address checked.** The upload address Google returns must be on the Drive API's own
  host. Anything else is refused before the first chunk.
- **Test-only overrides.** The endpoint, token file and fast key derivation variables exist only in
  builds with `--features test-tools`. A test server on this Mac is allowed only by a flag those
  builds set.
- **Live tests on a separate account.** `live-repair-test.sh` needs `LIVE_TOKEN_FILE`, the sign-in
  of a separate Google test account. It refuses to run if that is the same account as this Mac's
  main sign-in; it compares Google's permission ids, never addresses. The first version worked out which
  files were its own from folder listings. The second review found that this was not safe enough, and F9
  below describes what replaced it.

**Tests.** 2 unit tests of the address rules; a fake-Drive test in which unapproved addresses send
no request at all and a foreign upload address is refused; Swift tests of the environment and of
the helper check (a link and an unsigned bundle are refused); a dry run of the live script on a
local folder with the restricted damage tool (58 and 26 checks).

### Second developer review (2026-12-23)

The second developer reviewed commit `dc6ac3c`: they built it twice, compared the result with the app, and
wrote extra tests. They found no hidden upload and no sign of a replaced program. They did find that
three of the four fixes above were incomplete, and reported 11 findings, F1 to F11. F1 to F6 were
reproduced with a test. Each one was confirmed in the code before it was changed, and each change has a
test. The reviewer has not checked the changes yet.

| # | What was found | What was changed |
|---|---|---|
| F1 | If the contents of a Finder edit were lost (a power cut, a disk error), LockTight made an empty file in their place and could upload it over the good one | Missing contents never become an empty file. Such an edit is marked *incomplete*: it cannot be read and is never uploaded, and the vault keeps its version. The owner keeps what is left, discards the edit, or saves the file again (`stage.rs`) |
| F1 | The mount told macOS that a write was safely on the disk when it was not | Writes are answered as "not yet on the disk", and macOS's request to make them safe (`COMMIT`) is carried out with `fsync` |
| F2 | After a restart, **Restore File List** could not start, because opening the vault refused first | It opens from this Mac's files alone, in the locked app and in Terminal, and can do nothing else. It puts back the signed copy that was published, as the version it was, after it has checked storage and the writer again |
| F3 | A vault took files even if its recovery kit had never reached the owner | It takes files only after the words are shown to be there and to open the settings on Drive. A setup that was cut off continues with new words. The kit file is written to a private file first, read back, and then put in place |
| F4 | The Upload page could send a newer version of a file than the one reviewed | The plan remembers which version was reviewed. A file that replaces another is compared by its contents, a new file by its identity, size and dates. If it changed, it is left out and named |
| F5 | `verify --full` used the copy of the newest blob on this Mac, so damage on Drive could go unseen | Checks read every byte from storage |
| F6 | Changing the size of a file in Finder could make the mount wait for itself for ever | The size change uses the file that is already open. Saving, resizing and the snapshot for an upload take turns |
| F7 | An upload that was stopped could leave the moves and deletions published without the files | Everything in a batch is published as one version, or nothing is |
| F8 | Repair could remove a damaged settings file or file list before the new one was safe | The new one is made next to it, read back by its own id, and only then does the damaged one go to the trash. Whoever reads these files tries every copy and uses one that verifies |
| F9 | The live damage test worked out its own files from folder listings, and could take a stranger's file for its own | It uses a folder of its own, notes the id of every file when Google returns it, and refuses all others. It stops if an account or a listing is not clear. `scripts/live-repair-selftest.sh` tests this against a stand-in for Google |
| F10 | During sleep the vault could stay unlocked without saying so, and "last automatic upload" was set before the upload had finished | The sleep setting has three choices and says what each one does. The last finished upload and the last try are shown separately (§14) |
| F11 | A number that SQLite had used before could lead an edit to another file | Every item has a lasting identity, and an edit follows that |
| F11 | A move was checked before the lock and not again under it | It is worked out again under the lock, and a folder can never end up inside itself |
| F11 | Two vaults asking for the same folder could remove each other's mount | One lock per folder and per vault, held as long as the mount runs (`place.rs`) |
| F11 | Delete Vault did not look again after it had taken the lease | It does, and removes nothing if the writer or the files are different |

**Also from the review:** the wording about memory and about the hybrid algorithms (§5), a check of the
suite number, kept files that every later build must open, a second implementation that opens them, the
exact library versions in every build (`--locked`), a build that stops if a test command is in the app, and
the minimum Rust version that the libraries really need (1.89). When a chosen restore folder leads
somewhere else through a link, LockTight now says where the files will go.

**Found while testing the changes, and fixed:**
- **The moment an upload ends.** An upload gives the files in Finder new internal numbers. A request that
  had looked up the old number just before could be told that the file no longer exists. It happened in 5
  of about 990 runs under load. Numbers are now looked up only while nothing can change them. More than
  1,000 runs since then had no failure.
- **Clean Up and repair while a file is being read.** The data can move between the lookup and the read.
  The mount now answers "ask again later", and macOS does.
- **Backups:** when damage was found in data that only the older version had, the result did not name the
  files. It does now.

**What was not changed.** The reviewer recommends signed releases, a Developer ID and automatic tests on
every change. Those are steps for the owner ([RELEASE.md](RELEASE.md)).

### Third developer review (2026-12-23)

The same developer reviewed commit `ec1b1a8`, the version with the 11 changes above. Three of those changes
were incomplete in ways that could lose or send data (R1 to R3), one could be got around (R4), and four
smaller points were open (R5 to R8). Each one was confirmed in the code, each change has a test, and the
problems of R1 to R4, R7 and R8 were seen on the reviewed version first. The reviewer has not
checked the changes yet.

| # | What was found | What was changed |
|---|---|---|
| R1 | A Finder edit made before an update could be uploaded over an unrelated file that had been given the same number. The automatic upload did this without asking | Every item of an older file list gets a lasting identity before any edit is looked at. An edit from a version that recorded none is held back, with its contents, until the owner decides. An older version that changes the list in between is noticed, and then all identities are made again |
| R2 | If LockTight stopped in the middle of a save and the contents were cut short, but the Mac had not restarted, the short or empty file was uploaded over the good one | A mark on every edit that is not settled is trusted after every restart of LockTight, not only of the Mac. Such an edit is held back whatever its length is. Emptying a file on purpose still works, because that edit was settled |
| R3 | A file that changed after the review was left out of the file list, but its new contents were already inside an encrypted blob | A file is checked as a whole before any of it is packed. Files from 64 MiB are cloned first and read twice, and each piece must match its hash before it is used. The same holds for backups |
| R4 | If the record of the setup was lost, or an older version had made the vault, it took files although nobody had shown that they have the recovery words | Only a record that names the vault and its current settings counts. Without one the vault can be read, but takes no files until someone enters the words, or asks for new ones and confirms them. Earlier words work until then |
| R5 | The released helper had an option for tests that skipped this check (`--no-kit-check`) | The option is gone, from the tests as well. The app build stops if the helper accepts it |
| R6 | Two previews with the same names and sizes got the same approval number, so approving an old one could send the newer files | Each preview has a random number of its own, and only the newest can be approved, once. Clean Up and Repair approvals cover everything they show and the exact version of the vault |
| R7 | Restore File List accepted an approval even if other files had become affected since | The approval covers every missing object and every affected file. The README says that the working list is signed again if the signed copy is gone |
| R8 | With **Lock, and stop a running job**, the app did not check that the vault had really locked before the Mac slept, and for a vault opened in Terminal it did not wait at all | See §14, Locking. The settings text says what macOS and LockTight can promise |

**Found while testing the changes, and fixed:**
- **A request whose sender hung up was refused.** The app first sent "lock now" and closed the connection at
  once. The mount asks macOS who is calling, and macOS cannot tell after that. The app now keeps the
  connection open until the process has ended.
- **A hang could not be ended.** The app sent a polite signal that the mount process catches. It now ends
  the process for good, and only its own.

**The cost of R1 and R4.** After this update every vault asks once for its 24 words, and Finder changes
that waited during the update can be held back. Both ask for a decision that LockTight cannot make by itself.

**The cost of R3.** Files from 64 MiB are read twice. The first reading is shown as "checking a large
file". On an internal SSD that is short compared with the upload.

### Fourth developer review (2026-12-23)

The same developer reviewed commit `322c135`, the version with the 8 changes above. The report has 21 findings
(A1 to A21) and three smaller points. Several of them could lose or replace data, or say that something was
done when it was not. Each change has a test. Where the reviewed version could run the test, the test failed
there first. The reviewer has not checked the changes yet.

**Finder changes and locking**

| # | What was found | What was changed |
|---|---|---|
| A1 | A move that was refused had already deleted what was in its place | Everything is checked first. Then both items change in one step on the disk, or neither does |
| A2 | A Finder edit that waited could replace a newer version of the file, made on the same Mac | Such an edit is held back until the owner decides. Agreeing covers only the version that was shown |
| A3 | An upload during a save could send a half-saved or empty file | The automatic upload takes only files that are surely complete, and names the others (§14). A review says which files become empty or may not be complete |
| A6 | Removing the Finder volume could hang, and an old volume stayed listed after a lock | Each try has a time limit. The app reports "locked" and "the volume is still listed" as two things (§14) |
| A10 | One item that was held back stopped the upload of everything else | Only that item and what needs its place stay behind. The rest goes up (§13) |
| A13 | A staged file whose contents another program changed after the review was sent, if its length was the same | The approval covers the file on the disk: its number, size and dates. It is compared again after the copy that goes up is made |
| A14 | Delete Vault also deleted Finder changes that were never uploaded, and these do not go to the trash | They are listed first. The owner cancels, saves copies, or deletes them too (§16) |

**Vault commands**

| # | What was found | What was changed |
|---|---|---|
| A5 | If the record on the Mac was lost while the recovery words were being replaced, the earlier words went on working and nobody was told | The names of all kits are also in the encrypted file list. After new words are confirmed, LockTight says whether the earlier ones stopped working or whether it cannot confirm that |
| A7 | Restore in Recently Deleted could bring back another version than the one in that row, or offer something that cannot come back | The request names exactly one item. If its folder is deleted too, the row says so and offers the top folder |
| A11 | Clean Up could repack more than its preview showed | The preview shows the repacking as it is after the removal. Other work than that is left out |
| A12 | Two files for the same place in the vault failed in the middle of an upload, with a warning that the file list is damaged | They are refused before anything is sent, with their paths. The warning about damage appears only for damage |
| A19 | A change of only the permissions or the date was not saved, and exported folders lost theirs | Both are saved without sending the contents again, are shown in the preview, and come back with an export |
| A20 | `mkdir`, `mv` and `undelete` changed the vault without the preview that the README promised | They show it and ask. The README says which commands work in another way |
| A21 | Deleting an empty folder did nothing or worked, depending on what else was named | Folders are counted and listed like files, in the preview and in what is done |

**Backups**

| # | What was found | What was changed |
|---|---|---|
| A4 | A second backup with the same key in the same place made the first one impossible to find | It is refused. `set-target` or another place is the way |
| A8 | A backup to a folder could back up its own files | The `LockTight` folder of the target is always skipped. A key file in a place where it does not help is named |
| A9 | A changed file whose date was put back was not backed up | The change time and the identity on the disk count too. `--compare-contents` reads every file |
| A15 | "Latest" and "previous" chose an older version without saying so if the newest could not be opened | They never fall back. The version that cannot be opened is named |
| A16 | Delete This Backup could forget a backup that was still there | It is forgotten only when nothing of it is left. Until then it stays on record, and can be deleted again |
| A17 | A backup whose folder had moved was split over two places, and both versions were reported as kept | The place has to hold this backup before each run. A missing or wrong folder stops the run and is shown |
| A18 | A restore of several paths reported success although one was not in the backup | Nothing is restored until every path is found, unless a partial restore is asked for |

**Smaller points:** what an upload passes over because of its name is listed with its path; the preview says
when the room on Drive is not known; the recovery kit file gets its name only when it is complete.

**Found while testing the changes, and fixed:**
- **A held file could disappear from Finder.** If a folder was deleted and made again, and a file in it was
  held back, the next upload hid that file. This was a mistake in the change for A10.
- **The preview named moved files as deleted.** If a folder was moved out of another one, and the outer one was
  then deleted, the preview listed the files of the moved folder as deleted. The upload itself kept them.
- **The mount smoke test could wait for ever.** It now stops by itself after four minutes.

**The common point.** An answer such as "done", "latest" or "locked" was given when only a part of it was
known. LockTight now checks the result, or says what it does not know.

**What it costs.** The first backup after this update reads every file once, because the older index has no
identity to compare. Nothing is sent again. `kit new` publishes one more version of the file list.

### The release review (2026-12-24)

The same developer reviewed the source with the 21 changes above, before it was committed. The review confirmed
the build, ran the suites again and found three problems that could lose data, and a fourth in a restore. All
are changed, and each has a test that failed before. The reviewer has not checked the changes yet.

| # | What was found | What was changed |
|---|---|---|
| 1 | A backup that skipped a missing folder deleted the earlier backup, for good, although only that one had the folder's files | The last copy of a missing, empty or unreadable folder goes on in every new version. The backup of an earlier key stays until the new one has every file of it, and then goes to the trash (§15) |
| 2 | A flush in the middle of a save was read as the end of the save, so the automatic upload stored half a file | A file counts as complete when no app has it open for writing any more, or when macOS let go of the volume (§14) |
| 3 | A folder was deleted in Finder, a new file came into it by another way, and the next upload deleted that file too | The folder stays with only what came into it since. The rest of it is deleted, and the owner is told. The approval covers everything that a deleted folder takes along |
| 4 | "Latest" with overwriting replaced newer files with an older version when the newest version was missing from the list | "Latest" shows the version and its date first. It goes on by itself only if this Mac's record proves that it is the last one (§15) |

The review also asked for tests that nobody had run yet. They are listed below with what they found.

**Power cuts** (`scripts/power-loss-test.py`). LockTight works on a small disk image. At random moments the program is
frozen and the image is copied, with only what had reached the disk by then. Each copy is opened as after a
restart of the Mac. Found and changed:

- File lists and locks in a folder on a disk were not flushed. After a power cut they could be empty.
- When the power failed after an upload was published and before this Mac had noted that, LockTight took its own
  upload for another Mac's version, and held every file in it back as a conflict. It now compares the contents.
- New names, moves and deletions in the Finder folder could be undone by a power cut much later.

**Sleep during an upload** (`tests/sleep.rs`, `scripts/live-sleep-test.py`). Found and changed:

- **A Mac that fell asleep while its file list was on the way went on with that after waking.** If the vault had
  been taken over on another Mac meanwhile, it wrote its list in the place of the other one and reported success. What
  the other Mac had saved was then in no list any more. This was the most serious one of this round (§7).
- A lease that had run out during the sleep counted as valid.
- In a folder on a disk, two writes of the lock at the same moment could get in each other's way, and the job ended
  with an error. Google Drive was not affected.

**The app's own windows** (`scripts/gui-test.sh`). The test opens the real windows, which nobody can see, finds every button,
field and dialog by its text, and uses them. Found and changed:

- When the vault's process ended by itself during an upload, the app only said that the vault is locked.
- The note about a volume that is still listed replaced the message before it.
- A backup version could be chosen only with the mouse, and not with VoiceOver or the keyboard.
- Two wrong texts.

**Random histories of the vault and of backups** (`chaos.rs` with more seeds, `chaos_backup.rs`). Found and changed:

- Repacking could leave the new blobs without parity, and blobs without parity never got it back (§9).
- The Clean Up preview left out the parity that repacking downloads.

**Broken input to every decoder** (`decoders.rs`). File lists, settings, blobs, key files and recovery kits were changed,
cut, mixed and mistyped at random. One problem was found and changed: a backup key file with its words, its characters
and its checksum line all damaged at once could give another key without a warning.

**Random histories of the Finder folder** (`chaos_mount.rs`, `chaos_found.rs`). Files are created, written, moved, deleted and
kept open at random, while uploads run, stop half-way or are replaced by another Mac's version, while another Mac
changes files and folders, and while LockTight ends and starts again. After each step the folder, and in the end the vault, are compared with a model.
Found and changed:

| What happened | When |
|---|---|
| A new folder with the name of a deleted one vanished from Finder with everything in it | The old folder had been moved before it was deleted, and an automatic upload left out an unfinished file in the new one |
| A new folder vanished in the same way | It had the old name of a folder whose move still waited |
| Waiting changes went into the wrong folder | LockTight started again, and another Mac had moved the folder and made a new one with its name |
| A file opened with the contents of another one, and an app could have written into the wrong file | An upload stopped just before it was published, and another Mac's version took its place |
| A stored file was deleted from the vault | A program had moved its old version to a hidden helper name in the middle of a save, and an upload ran at that moment |
| A file that was moved or deleted came back, and finished files were held back as conflicts | An upload had stopped just before it was published |
| A finished file was held back as cut off | It was saved during an upload, and LockTight ended seconds later |
| An upload stopped with an error, and so did the next automatic ones | In a folder that was deleted and made again, a new item needed the place of a stored one that had to stay for now |

The first four could make an owner believe that files were gone, or mix them up. In the last four nothing was lost for good:
deleted files could be restored until Clean Up. Each has a small test of its own.

**What these tests do not show.** A disk that loses writes it has confirmed; a real sleep; the real Google Drive with this
version; a real fingerprint. [TESTING.md](TESTING.md) says how to run what needs a person. A real sleep and the real
Google Drive followed on 2026-12-26.

**Independent cryptographic review.** [CRYPTO_REVIEW.md](CRYPTO_REVIEW.md) is a package for an outside cryptographer. It does not
replace the review, and no such review has been done.

### Tests in unusual situations (2026-12-24 to 26)

After the release review the owner asked: "continue working, test more, find more problems if there are any". So the
next tests were made from a list of what no test had tried yet. Each one puts LockTight into a situation in hundreds or
thousands of ways and compares the outcome with what should be there: this Mac's own files damaged or set back in time,
Google Drive answering late or not at all, disks that are full or pulled out, two programs or two Macs at once, names
in several spellings, very large and very many files. They found about 130 problems. All are changed except one, which
is at the end. Almost every change has a test that failed before it.

No file format changed on Google Drive, in a backup or in a key file. The files that only this Mac uses have checksums
and second copies now, and files from an earlier version are still read.

**The most serious ones.** These could cost files, or show something wrong without a word.

| What happened | What happens now |
|---|---|
| A wrong byte in this Mac's copy of the file list was signed with the next upload, and reached every Mac | The copy is compared with the list that was signed last, before each change and before each signature. The signed one takes its place |
| With the list and both signed copies damaged, finishing a cut-off upload published the damaged list | The newest list from storage is used. The damaged one is never signed |
| A damaged list of Finder changes that wait made files vanish without a word, or kept the vault from opening | The list has a checksum and a second copy. Contents that belong to no entry come back in a folder **Recovered Files** |
| Damage to what a backup notes on this Mac made versions that were wrong or could not be opened. Every run said OK | The notes and the settings are checked before each run and have second copies |
| The backup's settings or a version's list was damaged on storage. Every run said OK, and no restore worked | Each run looks at them first and writes them again |
| A Mac was set back to an earlier state of its disk. The next backup deleted newer versions, with files that were nowhere else | Versions that this Mac did not make stay for 30 days, and the app says why |
| A version that was pinned during a backup run could be deleted by that run | What the owner changes during a run is read again before anything is deleted |
| On a disk folder, a repair of two blobs was cut off. The next repair moved the good copy of the second one to the trash | The record of a repair has the exact file of each copy |
| A folder with more than about 1,200 items never finished listing in Finder | A listing goes on after the last item that macOS has |
| In a zip folder a second file could be missing if both names were not Unicode | The names are read as the zip format says, and each entry is there |
| "The new backup has every file of it" was shown for the backup of an earlier key, although files deleted on this Mac since, and a pinned version, were only in there | The window counts and names them. A pinned version keeps the old backup from going by itself |
| The vault's settings file was missing or damaged on storage. Each upload said that all is well, and with the 24 words no new Mac could open the vault | Each upload looks at the file, writes it again, and says so |

**What a new Mac needs** (`new_mac.rs`, and harm to these files in the random tests). A new Mac reads two small files first: the
settings, which only the 24 words open, and the newest file list. There are two copies of each now (§10).

- **Why the message about two damaged lists names a price.** Without the newest list a new Mac can use the one before it.
  Then the last upload is lost, and so is everything in the blobs that this upload replaced. LockTight never chooses
  that by itself. The message says which files to move to the trash, and what is lost.
- **Why unlocking only tells, and does not write.** Opening a vault never changes what is on storage. The next upload does.
- **Why LockTight looks at who wrote last.** A damaged file list can be this Mac's own, cut off in the middle, or one that
  another Mac published meanwhile. If this Mac put its own in the place of the other one, there would be two vaults, and
  each would undo what the other one uploads. The lock file on storage names the Mac that wrote last. If that is another
  Mac, or if nobody knows, LockTight refuses and names the other ways. Taking the lock replaces that name. So an upload, a
  takeover, a new recovery kit and Delete Vault all look first.

| What happened | What happens now |
|---|---|
| Only a check could tell that the settings file was gone | Unlocking tells it too |
| One wrong bit in the newest file list kept each new Mac out, and the message named no way out | The second copy is used. If both are damaged, the message says what can be done |
| After the main Mac had written the settings file again, a check on another Mac called the new file damaged | The file list has the checksum of the right one |
| New recovery words were made, and another Mac of the vault still had the first ones. A repair there made the first words work again | That Mac takes over the new words, and asks for them once before it takes files |
| Words that were replaced were said to belong to another vault | The message says that newer ones took their place |
| The app showed messages about the vault, but `locktight put` and other commands did not | They print them as notes |
| **Check & Repair** offered to put a lost file list back, and then refused | It points to **Restore File List**, and the button for that is right below |
| An upload was cut off, and what had arrived of its file list was damaged, for example by a power cut on an external disk. This Mac did not open the vault any more, although it still had everything | The upload counts as unfinished. The vault opens, and **Resume Upload** publishes the list again |
| An upload was unfinished, and the file list before it was damaged. **Resume Upload** had no preview, and a repair was offered and then refused | The preview uses this Mac's own copy of that list, and the repair names **Resume Upload** |
| LockTight was ended in the moment between the two copies of a new file list. There was one copy until the next upload, also after a Clean Up | Clean Up adds the second one |
| A second change within a minute downloaded the whole file list for nothing | Nothing is downloaded |

**This Mac's own files** (`local_damage*.rs`). Each file in LockTight's folder was deleted, emptied, cut, filled with
zeros, given a wrong bit, or set back to an earlier state.

- **Why the file list has no checksum of its own.** Its signed copy is already there and says more: it proves what the list
  was at the last upload. A checksum would have to be renewed at every step of every change.
- **Why the other two databases have one.** The list of waiting changes and the notes of a backup have no signed copy, and
  nothing else knows what is in them. The database clears the checksum by itself at each change (triggers). When the
  work is complete it is written again, together with the second copy.
- **Why damage has to be proven.** A full disk or too many open files also gives an error when a file is opened. If that
  counted as damage, LockTight would replace a good file.

| What happened | What happens now |
|---|---|
| Damaged small files (settings, key file, list of vaults) had no way out | The list of vaults is made again from the vaults' folders. The 24 words make the key file and the settings again |
| A forgotten passphrase could not be replaced on a Mac that has the vault | **Forgot Your Passphrase?** on the lock screen sets a new one with the 24 words, and keeps everything else on this Mac |
| Two programs with one vault open undid each other's notes | Each note is changed for itself, under a lock |
| A damaged cache list kept the vault from opening, or emptied the Offline Files page | The cache starts again. What is kept offline has a file of its own |
| One wrong bit in the first bytes of a database made it "read-only" for good | It counts as damage |
| A wrong letter in the file list's table descriptions was not noticed | The descriptions are compared too |
| A full disk, too many open files, or a file in use could be taken for damage | Only damage that SQLite or a checksum proves counts |
| The second copy of the list of waiting changes was not renewed after a restart | It is renewed when the vault opens |
| A check whose process was killed could never be continued, or reported parity as damaged that is fine | How far it got is written with checksums. What is not proven is checked again |
| Two checks of one vault shared the same files | One check at a time |
| Damage that a paused check had found stayed on the list after a repair | It is looked at again |
| Asking what a quick check would do deleted a paused Full Check | Only the start of a new check does, and the preview says so |
| A local copy of parity that could not be read made every upload fail | The next blobs begin a new parity group |
| A damaged record of a repair blocked every later repair | The next repair goes on without it |
| Whole blobs of a cut-off repair stayed on this Mac's disk | They are removed |

**Backups** (`local_damage_backup.rs`, `chaos_backup.rs`).

| What happened | What happens now |
|---|---|
| Settings that were changed while a backup ran were undone at its end | They stay |
| A backup could be forgotten while it ran | Refused, with the reason |
| With unreadable settings the Backups page was blank, and scheduled backups stopped without telling anyone | The page says what is wrong and what to do |
| Who started a second backup on this Mac was told that "another Mac" uses the vault | It says that this Mac is backing up right now |
| A version whose list was gone counted as one of the two that are kept | Only versions that can be restored count |
| With a damaged and a good copy side by side a restore could take only the damaged one | It takes the good one |
| A damaged piece was downloaded again for every small file in it | Once |
| When storage was lost during a restore, each remaining file failed after up to 15 minutes | The restore stops at once. The next one goes on with what is missing |
| Listing the versions without a connection waited up to 15 minutes for each | It waits once |
| If the last blob was less than half full, each run stored at least one blob again, although nothing had changed | A blob is emptied only if that leaves fewer blobs. On an almost full storage the version is made without it |
| The connection ended just when an old version was deleted. The next run said that its list was missing, or that a blob was damaged | An old version goes off this Mac's record first |
| A key file with a passphrase of its own could not be checked in the app, so its backup never started | The app asks for the passphrase |
| **Make a New Backup Key…** always saved a key file without a passphrase to Downloads | It offers both choices, as at the first time |
| If only the LockTight folder inside the chosen folder was gone, the app said that the disk is not connected | It says what is missing |
| A scheduled backup that waited for weeks was told only on the Backups page | A notice after 3 days (daily) or 14 days (weekly), at most once a week |

**Google Drive** (`fake_drive.rs`, `drive_seed_1` in the random tests). The stand-in for Google now also loses answers after it
has done the work, ends uploads, and is late with its lists.

| What happened | What happens now |
|---|---|
| After the LockTight folder was deleted or moved to the trash, a new vault or backup failed, or went into the trash | A folder in the trash is never used. A new one is made |
| After the folder was renamed or moved, a new Mac found no vault | The folder is the one that has the vault's settings file |
| Google's "408 Request Timeout" ended an upload for good | It is tried again |
| A repair gave up when Google had dropped an unfinished upload | The object is sent again, as in an upload |
| A list that was some seconds late gave false alarms | Before a file counts as gone, the list is asked for again for about five seconds |
| Two access tokens that Google refused in a row ended a job with a technical message | Up to four new ones, with pauses |
| After an update macOS asks whether LockTight may use its saved sign-in. Whoever clicked **Deny** was told that Google had signed LockTight out | The message says what happened, and that a second try with **Always Allow** is enough |
| Daily limits and "too many files" gave Google's raw answer, and "will retry" after LockTight had given up | Plain words with what to do |

**Damage in storage, and disks that go away** (`bad_spots.rs`, `unplugged.rs`). A real disk image is pulled out in the
middle of requests.

| What happened | What happens now |
|---|---|
| One spot that could not be read ended every Full Check, so a repair never learned of the damage | It counts as damage, and the check goes on |
| One damaged file stopped the restore of a whole folder | The others are restored, and the damaged ones are named |
| With the newest blob damaged, a new Mac could read no file, not open the vault, and never upload | The vault opens. The damaged blob is closed, and new files go into another one |
| A group that could be rebuilt was left alone if one of its files also had bytes in a lost blob | It is rebuilt |
| After a loss that parity cannot make good, Clean Up failed every time | The lost files can be deleted, and the rest gets its parity again |
| For a vault on a disk that is not connected, each command said "rollback detected". Uploads could make a new folder in the disk's place, and deletions counted as done | It says that the disk is not there. Nothing is written or noted |
| Unfinished files of up to 256 MiB stayed on a disk for good | They are removed after a week |
| On a disk, "the trash" was a hidden folder that nobody ever emptied. Whoever deleted a vault or a backup to make room got no room and could not find the files, and the app spoke of Google's 30 days | It is the folder `LockTight/Trash`. The app says where it is and that it takes up space until it is deleted, and the storage overview counts it |
| In Finder one damaged spot made up to 16 MB around it unreadable | Only what needs the damaged bytes fails |
| After a Full Check the app did not say that some files could not be checked | It does |

**The Finder folder** (`wire.rs`, `offline_files.rs`, `names.rs`, `moving_data.rs`).

- **Why names are looked up in each spelling.** `é` can be one letter, or `e` with an accent after it. Foundation, which most Mac
  apps use, asks for the second form whatever the folder shows (measured). A disk with APFS finds both, so the LockTight
  folder has to as well.
- **Why a pin belongs to the item.** It belonged to the path. Many apps save a file by writing a new one and putting it in the
  old one's place, and then the path had another item.

| What happened | What happens now |
|---|---|
| A file or folder that is kept offline lost that when it was renamed, moved, or saved by an app that replaces it | It stays offline |
| Earlier versions of files that are kept offline stayed on the disk for good | They become ordinary cache |
| Offline files that could not be downloaded were missing without a word, and were not tried again | The page names the reason, and they are tried again |
| Keeping a folder with many small files offline was refused, because shared pieces were counted once per file | Each piece counts once |
| With less than 5 GiB free, a file that was on this Mac already could not be kept offline, although that takes no more room | It can |
| If the list of offline files could not be read for a moment, everything lost its mark | Nothing is changed then |
| Names with accents or Korean letters could not be opened by most apps if they were uploaded in the composed form | Found in each spelling |
| The folder refused names that APFS takes (over 255 bytes, as in Korean) | The limit is 255 letters, as on APFS |
| Uploading the same files again from a disk that spells names in the other way made second items that look the same | They are the same files |
| The end of an upload changed a file's time by a part of a second, so apps thought that somebody else had changed the file | Times are whole seconds from the start |
| A new folder lost the permissions that it was made with | It has them |
| If a program changed a file's size in the moment in which its upload ended, it was told to ask again, and a Mac waits some seconds before it does | The change is made at once |
| Every file looked like a program | Only what is marked as one |
| Replies to old handles were incomplete, and hard links gave a wrong error | As the NFS standard says |
| A request that failed inside LockTight got no answer, so the app that asked waited for ever | It gets an error |
| After an error inside LockTight nothing in the open vault worked, locking failed, and nobody was told | The vault ends in order, and the app says so. Changes that wait are kept |
| Uploading or backing up the home folder took in LockTight's own caches, and even the open vault | LockTight passes over its own places |
| A file whose old contents macOS refused to remove, right before a save, showed as empty | It shows its old contents |
| Zip folders: letters of Japanese and Chinese Windows made wrong folders, and one folder in two spellings showed twice | One folder with its right contents |
| Showing a folder with zip files in Finder downloaded at least 1 MiB of each | Nothing is downloaded until the zip folder is opened |
| A zip folder that was opened without a connection stayed empty until a restart | It gives an error, and works when the connection is back |

**A full disk** (`full_disk.rs`, `full_mac_1` and `full_storage_1` in the random tests). Another program fills the disk at any
moment, down to the last byte.

- **The rule.** What is refused did not happen, not half and not later. Each change in the Finder folder is one step that is
  done or not done.
- **Something about APFS** (measured on macOS 27.3). When a file could not get longer because the disk was full, macOS can
  refuse for good to write it to the disk (`ERANGE`), also after there is room again. If the file was on the disk
  before it got longer, this does not happen. So LockTight writes a file to the disk before it gets longer.

| What happened | What happens now |
|---|---|
| A new folder or file that was refused for lack of room came back after a restart | It does not |
| After the vault could not open on a full disk, a file could be there twice | Once |
| An upload ended when there was no room to note it. Its files showed as waiting, and deleted files came back later | It is noted as soon as there is room, before anything else |
| An upload whose last step failed was forgotten, or a file that is fine was held back | It is finished later, without more room |
| A file that could not get longer could never be closed or saved afterwards | It can |
| One file with a disk error kept all others from the disk | The others are saved |
| The cache counted wrongly after a full disk and grew over its limit | It keeps to its limit |
| The messages were technical, or named the wrong disk | They name the disk and what to do |

**Two Macs, and several programs at once** (`at_once.rs`, `moving_data.rs`, `multimac.rs`, `scripts/at-once-test.py`).

- **Why "try again" and not an error.** Another Mac may have moved the data of a file since the last look. So the read waits
  for a newer file list. If there is none, the data is gone, and the app gets an error after about half a minute. A
  read must never wait for ever.

| What happened | What happens now |
|---|---|
| On a second Mac a file could not be opened in Finder for up to 10 minutes after the main Mac had cleaned up or repaired | The newer list is fetched at once |
| At the end of a Clean Up the old data was deleted before the Finder folder knew the new places | The folder knows them first |
| A Mac that only reads took the write lock for a moment. The main Mac's upload could be refused, and the text recommended a forced unlock | A Mac that only reads never asks for it |
| Each upload of the main Mac could show "An earlier upload did not finish" on a second Mac, with a button that cannot work there | It is not shown there |
| Checks, repair plans and What Google Sees named files as missing or left over that another program had just uploaded or replaced | What storage has is compared with what the list needed at that time |
| If another program changed the vault right between the listing of storage and the comparison, `verify` counted too few blobs, and What Google Sees called a blob unknown | Storage is listed again |
| A long check or download reported files as damaged that another program had moved or deleted | It goes on with the new list |
| A check on a second Mac fetched a newer list, and the Finder folder there was not told | It follows |
| Plans and lists could be made from two states of the vault, which could look like damage or end the program | Each one shows one state. A plan from an earlier state is refused |
| While one program published its file list, another one on the same Mac could be told that an earlier upload did not finish, and to use **Resume Upload** | It is told that the vault is in use right now |
| The Clean Up preview could fail when another program changed the vault at that moment | It is made again |
| A paused check could run for ever after two Macs had made a version with the same number | It compares more than the number |
| Who asked for a Full Check could get the rest of a paused quick check without being told | It is told |

**Memory and speed.** Every blob was in memory twice, once as it is and once encrypted, and more often while uploads
overlapped. Now it is there once, and is encrypted piece by piece while it is sent. Finding out what changed no longer
reads the whole file list into memory.

| Measured (peak of the whole program) | Before | Now |
|---|---|---|
| 100,000 files in the vault, one more file is uploaded | 7.6 s, 1,707 MiB | 3.3 s, 148 MiB |
| 100,000 files uploaded for the first time | 16.9 s, 1,769 MiB | 9.3 s, 410 MiB |
| 100,000 files, a backup with one new file | 3.4 s, 1,592 MiB | 2.9 s, 314 MiB |
| First backup of 2.4 GB in 256 MiB blobs | 8.6 s, 1,718 MiB | 7.9 s, 775 MiB |
| Backup with one small new file, 256 MiB blobs | 1,441 MiB | 304 MiB |

Measured on the development Mac with a vault in a local folder, so without the time for the Internet. Some commands are slower
now, because they look at the vault's state first: listing the vault takes 0.25 seconds in place of 0.14, and the status 0.24 in place of 0.11.

A file that is renamed, moved or given another date while it is uploaded is no longer uploaded a second time.

**Clocks, languages and texts.**

| What happened | What happens now |
|---|---|
| This Mac's clock was once in the future. Automatic uploads and backups stopped until that date, a pause of one hour lasted for years, the vault locked too late, files deleted then could never be cleaned up, and another Mac could not take over | Times in the future do not count |
| A passphrase with letters such as `é` or `한` was "wrong" when another keyboard or program typed it in the other form | Both forms are tried |
| When the app was ended by force, the vault's process crashed as well, and `locktight ls \| head` ended with an error | Printing never ends the program |
| Refusals were told in technical or wrong words | They say what happened and what to do |

**What the final runs show.** No file came back with wrong contents without an error, and no key encrypted two contents
(`one_key` watches all of them). Files of more than 4 GiB, 1,000 folders in one another and 100,000 files
worked, and LockTight never had more than 64 files open.

**Still open.** In one of many random histories on a full disk, **Resume Upload** said that the vault had changed since its preview,
which was not so. It did not come back in the histories after that. LockTight then asks to look at the preview again, and
nothing is lost.

**One test was replaced.** `reading_a_file_that_is_being_moved_waits` checked the old way of handling data that is being moved. Eight
tests in `moving_data.rs` check the new one.

**One test had checked less than it said.** The repair part of `scripts/power-loss-test.py` started its Full Check without `--yes`. The
tool refused, and the script did not look at that. So until 2026-12-25 only deleted files were repaired in it, and never
damaged ones. Now a check that did not run counts as a failure.

**Some random histories failed because of the tests,** and the tests are corrected:

- The stand-in for Google broke off the same upload more often than LockTight tries again.
- A backup's new list arrived with a wrong byte, and the connection ended in the same moment. The test expected that this
  list can be used. LockTight refuses it, names the older versions, and sends it again with the next backup.
- A Clean Up worked with a late list, which did not have a file that a broken-off upload had left shortly before. The next Clean Up
  removes it.
- LockTight said to use **Resume Upload** first, and the test went on without that.

**Two tests failed only now and then, when the Mac was busy.** One of them showed a real problem: changing the size of a file in
the moment its upload ended made Finder wait some seconds. The other one was wrong. It cut the connection after 13
requests and forgot that an upload reads the file list first. To find more of this kind, all quick tests ran ten times
each at the end.

### A vault whose files are gone (2026-12-26)

**The problem.** Delete Vault begins in storage. So a vault whose disk was lost, that another Mac had deleted, or whose Google
account does not exist any more stayed on this Mac for good, with its keys, a readable list of its files and its cache.
Backups had a way out, and vaults did not. The owner asked for one.

**What was added.** **Remove from This Mac…** in the app and `locktight forget` in Terminal. They remove what LockTight keeps
of the vault on this Mac, and never change storage.

| Decision | Why |
|---|---|
| It refuses while a file of the vault is in storage | Delete Vault is the way then. Otherwise files that nobody can open would stay in Google Drive and take up room |
| It works without the passphrase | Who has lost a disk may have forgotten the passphrase, too. LockTight asks for it only to tell whose files are there if it does not know them, to repair a damaged list, and to copy files of the vault |
| It first shows what only this Mac still has, and removes nothing yet | A yes to the removal is not a yes to losing something. Files that were kept offline, opened lately or uploaded last can still be complete in the cache |
| The copies go through the same code as an ordinary restore | Every part and every file is checked. A file that is damaged is named, and LockTight asks once more |
| The names of everything that was in the vault are saved with the copies | Nothing else on this Mac says afterwards what was lost |
| An error that can pass is no reason to remove anything | A connection that is down does not mean that the files are gone |
| Without a Google sign-in it says that it cannot look, and stops unless the person confirms that | Google signs a Mac out now and then, and then the vault is still there |
| The vault's folder first gets another name, and is deleted then | After a power cut the vault is there as a whole or not at all. The next start of LockTight finishes the rest |

**What else changed.**

| What happened | What happens now |
|---|---|
| When storage had no file of a vault, the message spoke of a rollback | It says that the files are gone, why that can be, and what to do |
| With the disk not connected, LockTight asked for the passphrase first. A wrong one only got "wrong passphrase" | It says first that the folder is not there |
| Delete Vault was cut off after the file lists were in the trash. It could not be finished, because the vault did not open without its list | This Mac notes that the deletion began, and the next run finishes it |
| Storage had lost the newest file list. Delete Vault only gave the message about a rollback | It says what is lost with the list, and asks. The card about the lost list has **Delete Vault…** as well |
| Delete Vault said nothing about files that storage had lost and only this Mac still had | It lists them with the Finder changes and can save them |
| The card for a lost file list stayed when the owner chose another vault | A card belongs to its vault |

**How it was tested.** With the disk gone, emptied, back again, and back while LockTight waited for an answer. A deletion was cut
off after every single request, on a disk and on the stand-in for Google, and then finished. A removal was killed at 40
moments. In 44 random vaults the files that LockTight found were exactly those that Finder could read without the storage.
Eight commands at once removed one vault, and only one of them did it. The app's real windows go through all of it in the
story `gone`.

**Three mistakes of this change** were found before it was finished, and each has a test now:

- Another Mac was not told about new recovery words any more. The full run of all tests showed it.
- A folder named `.removed` in LockTight's own folder would have counted as a removed vault without a name, and that is the
  folder of all vaults.
- The page in the app said that LockTight stops if the vault's files are still there. Without a Google sign-in it cannot
  look, and it went on. Now the page says so, and the tool stops if nobody was told.

### What the Finder test showed (2026-12-26)

**The problem.** `scripts/mount-smoke-test.sh` ran again after three days of changes. The step "an app that pauses in the
middle of a save" passed once and failed once. LockTight had left the half file out both times. The second time it said "LockTight
did not see that the app which writes it was done", when it should have named the app that had the file open.

**Two causes.** Both are in the question to macOS which files are open:

| What happened | What happens now |
|---|---|
| The regular check and the preview of an upload asked at the same time. The second one was turned away, and took that for "macOS does not know" | They ask one after the other, and each one asks for itself. An answer from before the question could miss a file that was opened since |
| macOS asks LockTight's own folder about each open file there. The preview waited for macOS on a thread that also answers the folder. When the other threads were idle, nobody answered until the limit of 3 seconds, and Finder waited as well | While LockTight waits for macOS or for the disk, another thread takes over the folder |

**What it meant.** Nothing was lost or uploaded too early. The folder could stop for 3 seconds when the changes were shown and
an app had a file open. An automatic upload could give the wrong reason, and then it did not try again soon.

| Measured on a real folder (`target/release/locktight`) | Before | Now |
|---|---|---|
| Longest wait of the folder during 10 previews, with a file open | 3,094 ms | 118 ms |
| Wrong reasons in one minute of previews without a break | 7 of 3,864 | 0 of 3,806 |

Copying 1,500 files and one of 700 MB, uploading, checking and deleting never kept the folder waiting for much more than a
quarter of a second, before and after the change.

**How it is tested.** Two tests fail with the old code: `two_that_ask_at_the_same_time_both_get_an_answer`, and
`the_server_answers_while_a_preview_waits_for_macos`, which gives the server only one thread.

**The test itself had two mistakes.** It used `rm -r` on a folder with macOS's hidden `._` files. macOS removes these together with
their file, so `rm` says that they are missing, on every disk that has them. When the test failed, it also left a small
program running.

**A test that failed by chance.** `a_killed_repair_ends_well_the_next_time` ends a repair at random moments and checks that enough of them
were in the middle of the uploads. On a fast disk most repairs were over before that. Now it goes on, with earlier moments,
until there are enough.

### Improvements after version 1 (2026-12-27)

The owner named version 1.0.0 (build 1) and asked to look for improvements. These were found by using the app and by reading
the code again.

| Before | Now |
|---|---|
| The automatic lock stopped a copy, a film or a download of offline files after one hour, without a warning | It waits for them, and gives notice 5 minutes before (§14) |
| A download of offline files was forgotten if the vault locked before it was finished | It is remembered at once, and goes on after the next unlock (§13) |
| After a restart of the Mac, uploads and backups on a schedule did not run until someone opened LockTight, and nothing said so | LockTight offers to open at login, and the schedules say it if that is off (§14) |
| Korean names in old zip files were shown in DOS letters, for example `╟╤▒█` | They are shown in Korean |
| There was nothing to send to a developer after a problem | A report without names (§14) |
| Some texts said "on Drive" for a vault on a disk, and the page Clean Up named a folder that such a vault does not have | The texts fit both |
| macOS asked for the permission for notifications only when the first one was due. If they were turned off, nothing said so | LockTight asks at the first unlock, and says it once if they are off |

**How Korean names are recognized.** Old zip files do not say in which letters their names are. LockTight looks at all names of
one zip together that are not Unicode. If at least half of their letters are common Korean syllables, the zip counts as
Korean. Then each folder and file name is checked by itself, so a German name next to Korean ones stays as it is. A
name that cannot be Korean is shown as before. Japanese and Chinese names are not converted.

**How it is tested.** `what_was_asked_for_is_remembered_before_it_is_here`, `there_is_room_for_all_that_is_promised` and
`the_status_says_when_the_folder_was_last_used` (mount), `korean_names_are_shown_in_korean`, four tests of the log
(`problems.rs`), `testAutoLockWaitsForCopies` and `testProblemLog` (app), and the story `timer` of `scripts/gui-test.sh`, in
which the time of the lock runs out during a copy.

### Local Sharing (2026-12-29)

**The first version of the engine.** It had the design's rules and good tests. Reading it line by line, with "what would a client
do that wants to break this?" in mind, showed these weak spots before it met a real vault.

| Before | Now |
|---|---|
| A download was read into memory as a whole before the first byte was sent | It is sent in pieces of 1 MiB |
| A lock was given to everyone who asked, and no change looked at it | A lock belongs to one client. Others get "locked" |
| A name that is no share was answered in another way than a real one, so names could be found out | Both get the same answer after the same work |
| The right password for one folder made LockTight forget the wrong ones for all folders. So whoever had one password could go on guessing the others | Each folder counts by itself |
| A connection could miss that it was to be cut. When the rules changed, only the first 200 devices were looked at, and one that came in at that moment was missed | The rules and all connections are behind one lock. A cut connection stays cut |
| Switching off one folder, or changing its password, did not end the connections to it | It does, and the other folders go on |
| The free space was looked at only if the client said how long the file is | It is looked at again after every 32 MiB |
| There was no limit for connections, and a silent one stayed for ever. The idle timer waited for it | 24 for one device, 96 in all, and 60 seconds. The timer counts use |
| A range that LockTight cannot read was refused | The whole file is sent, as the standard says |

**Found with real programs.** The tests of the engine passed, and then macOS's own client, Safari's engine and the app showed more.

| Problem | Now |
|---|---|
| Copying a file with Finder tags to a share failed in rare moments. macOS makes a small `._` file for the tags and sometimes reads it again at once, but LockTight had already dropped it | These files are held in memory for 10 minutes. 2,800 copies with tags went through without an error |
| `cp` said nothing when LockTight refused an upload, because macOS does not pass that on | LockTight refuses when the client asks for a lock, and macOS does pass that on |
| Finder on this Mac could go on showing the old contents of a file that a phone had saved twice within a second | Such contents always get a new date (§13) |
| Films and sound did not play in Safari's engine | They have a policy of their own, without `sandbox` |
| Two programs could get the same port, LockTight on one address and the other one on all | LockTight looks whether anybody has the port, and says so |
| A mistake that was older than sharing: a file that lost its Finder tags and was then deleted came back from **Discard** without its tags | It comes back with them |
| macOS lets a program that the app starts open only 256 files. Many connections and files at once could use them up | LockTight raises its own limit to 10,240 |
| When the vault was locked while devices loaded files at full speed, almost half of them were never told. They waited until their own time limit. LockTight ended the connection with a reset, which is sent only once, and macOS ignores it if the data before it fills the buffer of the receiver. iPhones have the same network code | What macOS has already taken over may go on for a quarter of a second, and then the device hears a normal end. A device that has no room for more gets the reset, which it hears. 6,000 cuts of nine devices each went through without a miss |

**What macOS does by itself.** One loss is left, and it is not LockTight's. If a program on another Mac has read a file by memory
mapping and then changes a part of it, macOS's WebDAV client can drop the change without an error. The same happens with
Apple's own Apache server. LOCAL_SHARING.md §10 has it with the other limits of clients.

### Uploads after changes, and the update from build 1 (2026-12-30)

**The update needs no migration.** Nothing that build 1 wrote has another format now: not the files on storage, not those on this
Mac, and not the settings of the app. New are the settings of Local Sharing (`sharing.enc`, once it is used), the list of known
damage (`check/known.json`) and five settings of the app, which begin with what build 1 did. So updating means replacing the
app. The way back works too, and a Mac that still has build 1 can use the same vault.

**How that is tested.** `scripts/upgrade-test.py` runs the app from the released installer in a folder of its own. After the
new version has taken its place, the test compares every file, the changes that wait, the tags, the offline files with the storage
taken away, the deleted files, the backup and the settings. It goes on with the upload that build 1 had not finished, repairs
damage with the parity that build 1 made, and gives the new app the answers of a build 1 that still runs. At the end build 1
opens the vault again.

**On the real Google Drive (2026-12-30).** The new version passed the tests there of a dropped connection, a crash, Clean Up,
pause, stop, tags, and an upload after changes. Google had ended the sign-in before the first of them, because its 7 days were
over. LockTight said so and created nothing. After a new sign-in the tests went on.

**Six problems came up on the way.** Build 1 has all of them. None lost data, but the second and the third could leave damage
unrepaired for longer, because nobody was told.

| Problem | Now |
|---|---|
| "2 changes wait" stayed on screen after a complete upload. LockTight counted entries that say the same as the vault | Only what an upload would take counts |
| A repair met a second damaged blob in the same group, which no check had seen. It gave up with "more damage than its parity covers", although parity could rebuild both. It published a new version without a change, and forgot damaged parity files of groups that it had not rebuilt. The app said "Repair finished. Damaged blobs were rebuilt and checked." | The repair checks all that it reads, notes the new damage, and writes nothing in that group. The next preview includes it, and the app lists what was not rebuilt (§10) |
| A spot check made LockTight forget damage that a Full Check had found | Damage stays noted until it is repaired or found whole (§11) |
| "Lock, and stop what is running" took the folder away first, and stopped the upload only then. macOS can need many seconds for the folder, for example while another network volume hangs. The upload went on in that time, and could even finish | The upload is stopped first |
| When LockTight was locked at once or quit in the last step of an upload, that step was cut off. The next unlock asked about an unfinished upload | The last step cannot be stopped, so it gets up to 10 seconds to finish |
| With a vault on a disk, a check could report a damaged copy of the file list that was only gone: another program had replaced it between looking and reading. On Google Drive this was right already | A copy that is gone is left out |

**Tests:** `a_repair_notes_damage_that_no_check_has_seen`, `a_full_check_replaces_what_a_repair_noted` and
`a_quick_check_forgets_no_damage` (`parity`), `last_change` (mount), `ChangeWatchTests` (app), the stories `changes` and `damage` of
`scripts/gui-test.sh`, "Locking at once" in `scripts/app-plumbing-test.sh`, with a macOS that seems to need 4 seconds for the folder, and
`a_copy_that_goes_away_is_not_a_damaged_one` (core).

### The first tests with other devices (2026-12-30)

GNOME Files on a computer with Linux and the app Infuse used a throwaway vault in a real network
([LOCAL_SHARING.md](LOCAL_SHARING.md) section 11). The server needed no change. The app now says so when macOS's firewall turns
other devices away. It has the steps for Linux, and it shows the server, the port and the path one by one.

**What did not work.** While the steps for each program were checked, Finder turned out to be unable to connect: macOS has no
TLS 1.3 for WebDAV. Version 1.1.0 names Finder in its steps for a Mac, and that is wrong. The owner decided for a switch that allows
TLS 1.2 (§14). With it, macOS's own client and VLC 3 get as far as their question about the certificate, which only a person can
answer. Through a relay that has checked the certificate and speaks TLS 1.2, macOS's client opened the share, and read and wrote files.
**Tests:** `tls_1_2_gets_in_only_while_the_person_allows_it`, `a_handshake_that_began_before_tls_1_2_was_switched_off_leads_nowhere` and
`nothing_that_is_broken_gets_in_by_the_switch` (share), `tls_1_2_is_off_until_the_person_allows_it` (mount), `SharingTests` and the story
`sharing` (app), and a part each of `scripts/sharing-mount-test.py` and `scripts/upgrade-test.py`.

**A lock was refused for a moment too long.** A backup that began right after another one had ended could be refused with "this Mac
is backing up right now". A program that is just being started has a copy of every open file for a moment, so of the lock too. The
lock for changes to a vault already waited for that, up to 0.1 seconds. The locks for backups and for mounting now use the same
code. In the app each backup is a process of its own, so only a test on a very busy Mac met it. **Tests:**
`a_backup_can_start_right_after_another_one` (core) and `a_vault_can_be_mounted_right_after_it_was_unmounted` (mount).

**A download could stop with "No such file or directory".** Every version since the first one has this mistake. A command that
reads files keeps a copy of the newest blob on this Mac. It wrote that file and then opened it by its name. If another command
cleaned up in that moment and removed the file, the download stopped with this error. A second try worked, and nothing in the vault
was wrong. The same code runs when a vault is opened and when the folder follows a change. Now the file is opened before it gets
its name, so it stays readable when somebody removes it. `scripts/at-once-test.py` met it with a random order that it had not tried
before. **Test:** `a_copy_of_the_tail_that_another_program_removes_is_not_missed` (core). Without the fix, all 30 of its downloads fail.

**The test of the app's windows showed them on the screen.** It opened them beside the screen, but macOS moves such a window
back when it opens, and its dialogs with it. So whoever sat at the Mac could see them while the test ran. Now they are fully
transparent, clicks go through them, and each story checks all the time that nobody could see one.

**Two tests and a helper of the tests were wrong,** and only a very busy Mac showed it:

- A test of uploads on a full disk forgot that a refused upload may have put the whole new file there already.
- A test expected that a disk stays full. macOS gives some room back a moment later.
- The helper that makes small disks for the tests could leave a disk image attached after its folder was gone. Now it asks macOS
  whether the image is really let go.

### What changed for the owner

- A Mac set up from the recovery kit can read the vault but cannot write until it is made the
  writer.
- An unfinished upload is never published without a review.
- An upload whose preview went stale is refused, and the app shows a fresh preview.
- The live damage test needs a separate Google test account.
- A new vault asks for three of the recovery words before it takes files.
- A Finder edit that a power loss cut off is shown under Finder Changes, and is not uploaded.
- A file that changes between the review and the upload is left out and named.
- A vault from an older version asks once for its 24 recovery words before it takes files.
- If a lock cannot be confirmed, the app says so and does not show the vault as locked.
- An edit that would replace a newer version in the vault is held back, and the owner decides.
- The automatic upload names files that it does not take, because they may not be complete.
- Delete Vault asks about changes that were never uploaded.
- A vault whose files are gone for good can be removed from this Mac, after LockTight has shown what only this Mac still has.
- If the disk with the vault is not connected, LockTight says so before it asks for the passphrase.
- Two files that would get the same place in the vault are refused before the upload.
- `mkdir`, `mv` and `undelete` ask first. A script needs `--yes`.
- A backup whose folder is missing or was moved stops and asks where it is now.
- Restoring several paths from a backup restores nothing if one of them is not in it, unless a partial
  restore is chosen.
- A backup goes on with the last copy of a folder that is missing, and names it.
- Restoring "latest" over existing files asks first, unless this Mac knows that it is the last version.
- An automatic upload waits for a file as long as an app has it open for writing, and names the app.
- A deleted folder stays if something came into it since.
- A forgotten passphrase can be replaced on the lock screen, with the 24 words.
- Contents of Finder changes whose entry was lost come back in a folder **Recovered Files**.
- The backup page says what keeps a backup from running, and a notice comes after 3 or 14 days.
- Before the backup of an earlier key is given up, the app names the files that are only in it, also deleted ones.
- A key file can have a passphrase of its own, and the app asks for it.
- What is kept offline stays offline after a rename or a save, and the page says what could not be downloaded.
- Uploads and backups of the home folder pass over LockTight's own files.
- The automatic lock waits for copies and downloads, and says 5 minutes before that it comes.
- LockTight asks once whether it should open at login.
- **Settings → General → Save Problem Report…** makes a file for whoever looks for the cause of a problem.
- The page **Local Sharing** opens folders of the vault for a phone or another computer. It is off until it is turned on.
- Finder on another Mac can open a shared folder only after the owner has allowed TLS 1.2. The app says before that what the
  issue is.
- Automatic uploads can start some time after the last change, instead of at set times. The daily upload stays until the owner
  chooses that.
- If a repair could not rebuild everything, **Check & Repair** lists what is left.

### Security audit (2026-12-23)

The owner asked for one last security audit before the outside review. LockTight's own code, the
patched NFS library and the app were read with one question in mind: what can a stranger's data, or
another program on this Mac, make this do? All 299 Rust libraries were also checked against the
public OSV vulnerability database, with no known vulnerability on that date.

This was an audit by the developer of the same code. It does not replace the outside review.

**Nothing was found that shows file contents or keys to Google.** The encryption, the signatures, the
rollback checks and the path checks of a restore needed no change, apart from the limit in row 8.

| # | What was found | Who could use it | Fix |
|---|---|---|---|
| 1 | A connection that broke off at the wrong moment stopped the Finder mount's server | Any program on this Mac | Such errors are ignored and the server carries on |
| 2 | One message could claim to be up to 2 GB, or hold a list that claims to be huge, and take that much memory | Any program on this Mac | Messages stop at 4 MiB, and memory grows only with what really arrives |
| 3 | Connections that never send anything were kept without a limit | Any program on this Mac | At most 64 at once, and a silent one is closed after 10 seconds |
| 4 | A write or read position near the largest possible number overflowed | A program using the mount | Refused with an error |
| 5 | A crafted zip file could make the zip folders very slow, very deep or wrong | Someone who sends the owner a zip file | Limits on entries (1 million) and depth (256), a fast name search, checked positions. The folder then shows as empty |
| 6 | During Google sign-in, any local program could end the sign-in with an error, or block it by staying silent | Any program on this Mac | Only answers with the sign-in's own secret count, and each connection gets 5 seconds |
| 7 | An answer from Google's address was read to its end, however long | Whoever controls the server side | Limits per kind of file |
| 8 | A changed backup key file could ask for any amount of memory for its passphrase | Someone who can change the key file | At most 8 GiB, 64 passes and 64 lanes |
| 9 | A restore could set the setuid and setgid bits, which let a program run as another user | Someone who can write to the vault | These two bits are never restored |
| 10 | The passphrase stayed in the helper's memory after unlocking | A program that can read the helper's memory | It is wiped after the vault opens |
| 11 | Another program of the same user could load its code into the helper | A program running as the owner | The app and the helper use macOS's hardened runtime |
| 12 | The built app contained folder names of the Mac it was built on, and with them the user name | Anyone who gets the app | The build removes them, and stops if one is left |

Two mistakes that could lose work were found on the way and fixed:

- the new file list is now on the disk completely before it replaces the old one;
- an upload where Google kept accepting a piece without storing it repeated forever. It now waits
  between tries and then gives up.

**How the fixes were checked.** Each has a test that does what an attacker would do. The most serious
ones are in `crates/locktight-mount/tests/hostile.rs`. Four of them were also run against the old
server code, and all four failed there. One test found a mistake in a fix: macOS reports a new
connection as ready before anything has been sent, so silent connections were not closed. For row
11, a small library was loaded into both builds: its code ran in the old one and not in the new one.
For row 10, the memory of an unlocked helper was searched for the passphrase. The old build held it
twice, and the new one did not hold it at all.

### Decision: always leave room on this Mac's disk (2026-12-23)

- **The problem.** Files copied into the LockTight folder wait on this Mac until they are uploaded.
  Nothing stopped them from filling the disk, and macOS works badly on a full disk.
- **The rule.** LockTight always leaves 5 GiB. When a copy would go below that, it first empties its
  own download cache, and then refuses the copy. Finder says that there is not enough space.
- **The exception.** Files up to 16 MiB can still be saved until 1 GiB is left, so that a document
  that is open can be saved. Changing bytes that are already stored is always allowed.
- **What Finder sees.** The LockTight folder reports the Mac's real free space minus the 5 GiB. It
  reported 1 TB before, so Finder started copies that could not fit.
- **What the app shows.** A card appears in the window and in the menu bar when space is low, with
  how much an upload would free and a button that leads to it. A notification comes when a file was
  refused.
- **Restores** check the room first and leave 1 GiB. They refuse before the first download.

---

## 20. Known limitations and open items

### Before storing data that cannot be replaced

- **Swap the post-quantum libraries** for `aws-lc-rs`. Today's RustCrypto crates implement the
  standards but are not independently audited. All calls are in `crypto.rs`, and `aws-lc-rs` 1.20 is
  already in the app, because the HTTPS layer uses it. Two things to know first (checked
  2026-12-21):
  - its ML-KEM keys cannot be made from a seed, and LockTight makes them from the recovery words.
    Something else has to expand the seed, or existing recovery kits stop working;
  - only a build with its `fips` feature uses the FIPS-validated module.
- **Sign the app with an Apple Developer ID.** It is signed ad hoc today, so macOS asks about the
  Keychain after every rebuild, and Gatekeeper warns when the app is copied to another Mac.

### A file larger than one blob, checked on 2026-12-22

A 600,000,000-byte file was uploaded to the real Google Drive in a throwaway vault with the normal
256 MiB blobs. It used 3 blobs and 2 parity files. A simulated new Mac with only the recovery words
restored it, and it was identical (SHA-512). A Full Check found no damage. Including padding and
parity, 1,280 MiB went up at 22.4 MiB/s and the file came down at 34.3 MiB/s. The open vault used
8 MB before the upload, at most 1,320 MB during it and 58 MB after it.

The same test passed again on 2026-12-26. This time it was 27.3 MiB/s up and 43.1 MiB/s down, with 9 MB, 315 MB and 60 MB of
memory.

### Not verified yet

- On the real Google Drive: Clean Up of duplicate and odd-sized strays (tested against the fake
  Drive).
- Some changes since 2026-12-23 on the real Google Drive: what LockTight does when the folder was renamed, moved or put in the
  trash, when a list comes late, when Drive lost a file list, and when a second Mac reads while the first one cleans up. Normal
  use, a dropped connection, a crash, Clean Up and an automatic upload passed there on 2026-12-26 and 2026-12-30.
- The live damage test with its new safety rules. It has only run against the stand-in for Google.
- A real power cut. The tests copy a disk image while LockTight works, with only what macOS has written by then.
  They cannot show a disk that loses writes it has confirmed.
- Rust 1.89, the oldest version the libraries accept. The builds use 1.100.
- Wi-Fi or the router really switched off during a transfer. The live test cuts LockTight's own
  connection to Google for 20 seconds, and the rest of the Mac stays online.
- Pausing and stopping a backup on the real Google Drive.
- Saves by real Mac apps while an automatic upload starts. The tests send the same requests that macOS sends.
- A sleep of more than 15 minutes during an upload, in which the vault's lease runs out, and a closed lid. The tests simulate
  the first. A sleep of 6 minutes from the Apple menu passed on the real Google Drive on 2026-12-26.
- Several real Macs on one vault (simulated in tests only).
- Full parity groups of 40 production-size blobs (the largest live test had two full blobs and two
  parity files).
- Touch ID with a real fingerprint (none is set up on the development Mac).
- Local Sharing with these devices: Safari on an iPhone, another Mac with Finder and Safari, WinSCP and Cyberduck, a device in
  Tailscale or NetBird, Bonjour with macOS's question for the Local Network permission, and the question of macOS's firewall.
  The automatic tests run on one Mac, over 127.0.0.1. GNOME Files on a real computer and the app Infuse passed
  (LOCAL_SHARING.md §11).
- A real change of the Mac's clock or time zone while LockTight runs. The tests give LockTight files with wrong dates.
- An update from build 1 with Touch ID. Its code is as in build 1. The Google sign-in that an earlier version had saved in the
  Keychain could be read by the new one, after macOS had asked (2026-12-30).

### Edge cases found on 2026-12-21, all fixed

1. **Finder tags were lost.**
   - Tags, comments, custom icons and other extended attributes are now saved in the encrypted
     file list, next to the name and the dates, and set again on restore (`attrs.rs`). Google
     cannot see them.
   - An item can add up to 256 KiB. A larger one, such as a big custom icon, is left out.
   - What macOS keeps for itself, such as the date a file was last opened, is not copied.
   - Files uploaded before this fix have no tags in the vault yet. Uploading the same folder again
     adds them without sending the contents again.
   - Encrypted backups (§15) keep them too.
2. **A file that changed while uploading was stored as a mix.**
   - The size and modification time are compared before and after reading (`stable.rs`). If they
     differ, the file is read again from a clone: an instant copy that APFS makes without using
     space. Files of 64 MiB and more are cloned first.
   - A file on another disk cannot be cloned, so it is read once more. If it changed again, it is
     left out and named.
   - A clone is one moment of one file. An app that spreads its data over several files, such as a
     running database, should still be closed first.
3. **The Mac could fall asleep during a long job.** macOS is asked not to sleep from idleness while
   data moves (`power.rs`). The display may turn off. Closing the lid or choosing Sleep still
   sleeps the Mac, and so does an empty battery.
4. **`Report.txt` and `report.txt` in one folder** stopped a restore. Most Mac disks see them as one
   name. The second is now written as `report (2).txt`, and the restore says so
   (`restore_names.rs`).
5. **Time Machine copied LockTight's working files**, which are readable. LockTight's folder is now
   marked to be left out. The other side of this: Finder changes that are not uploaded yet have no
   Time Machine copy. Everything else in that folder can be made again from Drive with the
   recovery kit.
6. **One unreadable file stopped the whole upload.** It is now left out and named with the reason,
   in the preview and in the result. If an older version is in the vault, it stays there.
7. **An older app did not notice a vault made by a newer one.** The format numbers are checked, and
   the message asks for an update. Versions built before 2026-12-21 do not have this check. The
   format itself has not changed: the build from 2026-12-20 can still read and write a vault with
   tags in it, and the tags stay.

Tried in the same session and handled well: names with emoji, line breaks and 255 characters; a
named pipe; the app killed during an upload; two uploads at once; a full disk during a restore;
50,000 small files (7 seconds, then about 7 MB of file list with every later upload).

### Design trade-offs that remain

- **Each upload that touches the Active Tail sends 256 MiB.** Batching and the daily default
  limit it. Uploads after changes with a short wait send more.
- **The newest small files are not covered by parity** until the tail fills.
- **Staged changes are unencrypted on the Mac**, and a power cut can lose the last seconds of what was
  being saved. LockTight then holds that file back and says so. It never uploads a damaged or empty file
  in its place (§19, F1). Automatic upload limits how long changes wait.
- **An upload can leave a file out.** A new file on the Upload page whose contents, date or tags change
  between the review and the upload is left out and named. A file that something writes to all the time
  can therefore not be uploaded there directly. Backups are not affected.
- **By default the vault stays unlocked while the Mac sleeps if a job is running** or an app copies files in the
  folder. Settings has a choice that locks at once.
- **The automatic lock can cut off something that pauses.** A film that is paused for more than a minute, or a document that
  is only open, does not count as use. The notice 5 minutes before is for these. If notifications are turned off for
  LockTight, only the menu bar shows it.
- **macOS does not wait for ever before it sleeps.** LockTight takes at most 15 seconds of that time. With
  an empty battery macOS may not wait at all. If the lock is not confirmed, the keys can be in memory
  during the sleep, and LockTight says so afterwards.
- **A backup that is running has a key of its own** and goes on when the Mac wakes. Locking the vault does
  not stop it.
- **A brand-new Mac can be shown an older catalog** without noticing.
- **Only one Mac writes.** Moving the writer to another Mac needs the owner to confirm that
  LockTight has stopped on the old one.
- **A crash during an upload or a backup to a disk can leave a hidden file** of up to 256 MiB in the `LockTight` folder on
  that disk. LockTight removes it after a week.
- **What a cut-off backup left in Google Drive** can stay until the run after the next, if Google's list was late.
- **After a crash another Mac waits up to 15 minutes** before it can take over. The Mac that crashed can go on at once.
- **Dates in the Finder folder** are whole seconds between 1970 and 2106, which is what NFS version 3 has. A folder is never
  older there than the moment of unlocking. A file that is marked as read-only can still be changed.
- **Old zip files** that do not have Unicode names show them in DOS letters, except Korean ones. A few short Korean names with
  rare syllables may not be recognized.
- **A full disk and a crash together.** If LockTight ends before it could note a finished upload, files that were changed
  after it show as conflicts, and deleted ones come back. Nothing is lost.
- **A vault whose files are there cannot be removed from one Mac alone.** Delete Vault removes it for every Mac. Whoever has
  neither the passphrase nor the 24 words has to move its files to the trash by hand, and can remove it then.
- **Finder on another Mac and VLC 3 for Mac need TLS 1.2,** which is off until the owner allows it. While it is on, somebody who
  records a connection of such a program could read it later with a quantum computer. TLS 1.3 prevents that only for
  programs that have the post-quantum key exchange, and Infuse 8.5 did not (LOCAL_SHARING.md §10).
- **Local Sharing opens one more way into an unlocked vault.** It is off by default. An allowed device with the login of a folder
  can open that folder, whoever holds the device.
- **Finder cannot use a Drop-Box folder,** and the Explorer of Windows does not accept a certificate that a Mac made.
- **macOS's WebDAV client can lose a change of a part of a file** without an error (§19). Whole files always arrive.
- **What Finder on another Mac writes about tags is not kept.** The tags of the vault's own files stay.
- **LockTight cannot free the disk by itself.** Finder changes that are not uploaded yet stay on this
  Mac. When space is low, the owner has to upload them or free space elsewhere (§19).
- **Only the helper wipes the passphrase.** macOS manages the password field in the app's window, so a
  copy can stay in the app's own memory until LockTight quits.
- **The hardened runtime is only as strong as the signature.** With an ad hoc signature, a program
  running as the owner can still replace the app itself. A Developer ID would let macOS notice.
- **On a connection slower than about 0.2 Mbit/s** the end of a chunk can take longer than the 3
  minute limit on silence, because LockTight cannot see data leave macOS's network buffers. It then
  asks Google what arrived and continues from there, so this costs time and no data.
- **A connection lost for more than 15 minutes stops a restore, a check or a Clean Up.** Uploads and
  backups wait without a limit.
- **Quitting LockTight, a crash or a restart during an upload starts it over.** The blobs it had
  finished wait for Clean Up.
- **Leaked recovery words cannot be replaced.** The words open the vault for good, so the only way
  out today is a new vault with the files moved into it.
- **Removing a blob from a parity group** downloads it and the group's parity, unless
  `--keep-dead-blobs` is used.
- **Folder copies in Finder also copy the `NAME.zip.contents` folders.** Turn zip folders off if
  that matters.
- **Other apps need the Network Volumes permission** to open files on the mount. Finder does not.
- **Google sign-in expires weekly** with an ordinary Google Cloud project in Testing. A personal mode
  project should not have this limit (§12). The app asks for it
  and continues afterwards (§12).
- **Backups:** after making a new backup key, versions under the old key stay until the new backup has every file
  of them that is still on this Mac. If a folder is missing for good, they stay until the owner deletes them. A file that
  was deleted on this Mac just before that run is then only in the Drive trash, for 30 days.
- **A backup of the home folder leaves out LockTight's own files,** open vaults and storage folders. Finder changes that
  were not uploaded are among them, so they are in no backup until they are uploaded.
- **Backups, what they cannot notice.** A version that is missing on the storage altogether cannot be
  noticed by a new Mac, because only the old Mac's index knew of it. After **Start Again**, the files in the
  old place stay there and are not part of a later delete. If this Mac's index names a version that is
  nowhere, a delete cannot finish, and **Stop Backing Up** is the way out.
- **Earlier recovery words, when LockTight is not sure.** A vault from an older version that shares its folder
  with another vault can say "cannot confirm" although nothing is wrong. Copies of the settings that someone
  took before the words were replaced still open with the earlier words.
- **Older vaults have no folder permissions.** Versions before the fourth review saved every folder as `755`.
  Uploading such a folder again corrects it.

---

## 21. Glossary

| Term | Meaning |
|---|---|
| **Active Tail** | The one blob that may be partly full; it takes the newest small files and is rewritten under a new name on each upload |
| **Allowlist** | The devices that may connect to Local Sharing. Every other one is turned away before anything is read |
| **Blob** | A 256 MiB encrypted file on Drive holding pieces of files |
| **Catalog** | The SQLite file list on the Mac: every file, folder, piece and blob |
| **Catalog snapshot** | The catalog encrypted, signed and padded, as stored on Drive |
| **Chunk, piece** | A 4 MiB part of a file, compressed on its own |
| **Commit id** | A random id per commit that tells two Macs' commits of the same version apart |
| **Drop-Box** | A shared folder into which other devices can only put new files. It has nothing to do with the company |
| **Extent** | A catalog row saying where a piece of a file lives: blob, offset, length, compression |
| **Fingerprint** | The SHA-256 of this Mac's certificate for Local Sharing. If a device shows the same one, nobody is in between |
| **Frame** | 64 KiB of data encrypted and authenticated on its own inside a blob |
| **Group, stripe** | Up to 40 blobs protected by the same parity files |
| **High-water mark** | The highest catalog version this Mac has seen; anything lower is a rollback |
| **Keyed name** | A file name made by encrypting the file's kind and id; random-looking to everyone else |
| **Lease** | The encrypted write lock on Drive that keeps two Macs from writing at once |
| **Master key** | The 256-bit root key of a vault |
| **Orphan** | A blob of this vault that nothing uses, left by an interrupted upload; Clean Up deletes it |
| **Parity (P, Q)** | Files computed from a group's blobs that can rebuild up to 2 lost blobs |
| **Pre-Flight Diff** | The list of exactly what a change will add, replace or delete, shown before it runs |
| **Quick key** | A random key, sealed by the Secure Enclave, that unlocks the vault with Touch ID |
| **Recovery kit** | The 24 words that open the vault on any Mac |
| **Backup key file** | The file (24 words and 52 characters) that opens the backups; kept on a USB drive |
| **Share** | A folder of the vault that other devices can open, with an address, a login and a mode of its own |
| **Staging** | Where Finder changes wait on the Mac until they are uploaded |
| **Stray** | An unusual leftover file of this vault (a duplicate, an odd size, an old snapshot); Clean Up trashes it |
| **Token** | A short hash of a preview, sent back to run exactly that change |
| **WebDAV** | A standard way to work with files over HTTP. Finder and many apps for phones know it |
| **`drive.file`** | The Google permission that lets LockTight see only files it created |
