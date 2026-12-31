# LockTight — Final Technical Architecture & Implementation Plan

A native macOS desktop application (**Swift / SwiftUI** UI + **Rust** core engine) providing post-quantum encrypted, zero-metadata archival and project storage on Google Drive, exposed through a hardened local NFSv3 mount in Finder with 1 Gbps parallel transfers.

> **Source:** imported from `/Users/Shared/pqc_gdrive_mac_final_plan.md` on 2026-12-16 with the
> app name filled in. Changes made since are listed in the [revision log](#revision-log) at the
> end. How the built system differs from this plan is in [ARCHITECTURE.md](ARCHITECTURE.md#deltas-from-the-plan).

## 1. Core Design Goals

- **Zero-knowledge cloud storage:** Google Drive sees only a flat pool of uniform **256 MiB** random-named encrypted blobs—no filenames, folder hierarchy, file counts, or individual file sizes.
- **Post-quantum security (Store Now, Decrypt Later):** Meets NSA CNSA 2.0 Category 5 requirements with classical hybrid defense-in-depth and algorithm agility.
- **1 Gbps throughput (~125 MB/s):** Parallel HTTP/2 `Range` downloads and resumable uploads designed around Google Drive's API limits.
- **Zero extra SSD space for huge uploads:** Streaming compression, framing, encryption, and upload directly from source files in RAM via the app/CLI.
- **Seamless macOS Finder integration:** Hardened local **NFSv3** mount (`~/LockTight`, pinned to Finder sidebar) supporting bidirectional copying of large files and deeply nested small-file folders, with zero kernel extensions.
- **Low idle RAM + smart dynamic caching:** Native Rust + SwiftUI idling at ~25–50 MB RAM, with user-configurable RAM (up to 16 GB) and SSD caches, plus Standard and Slow Internet operating modes.
- **Self-repair from rare damage:** Reed–Solomon parity (2 parity blobs per 40, ≈5% extra space) rebuilds any 2 damaged or missing blobs per stripe, and a resumable Full Check verifies every blob on demand, warning about data use first. See [§10](#10-parity-repairing-a-damaged-or-missing-blob) and [§11](#11-full-check-resumable-verification-of-every-blob).
- **Encrypted backups of Mac folders:** weekly by default, two versions kept, strongly compressed,
  restorable on any Mac with a key file the user keeps on a USB drive. See [§12](#12-encrypted-backups-of-mac-folders).
- **Strict change verification:** Mandatory Pre-Flight Diff review before any add, overwrite, delete, garbage collection, or defrag commits.
- **Coexists with an ordinary Google Drive:** LockTight is one tenant of the user's existing Drive, not its owner. All encrypted blobs, catalog snapshots and control files live in **one visible folder** (`My Drive/LockTight/`). Everything else (regular unencrypted files, folders, Google Docs, shared items) is never read, listed, changed, moved or deleted, and keeps working with Google's own apps, sharing and sync client. See [§9](#9-coexistence-with-the-users-other-google-drive-files).

## 2. Post-Quantum Cryptography & Key Lifecycle

| Layer | Algorithm / Primitive | Role & Security Properties |
| :--- | :--- | :--- |
| **Master Key (`MK`)** | 256-bit CSPRNG key | Root vault secret; held only in `mlock`-protected RAM while unlocked and zeroized on lock |
| **Per-Blob Key Derivation** | `HKDF-SHA-512` | `blob_key = HKDF-SHA-512(MK, salt = blob_id, info = "blob-v1")` |
| **Bulk Frame Encryption** | `AES-256-GCM` (64 KiB frames) | Hardware-accelerated on Apple Silicon (3–6+ GB/s per core); ~128-bit PQ security against Grover's algorithm |
| **Frame Nonce & AAD** | 96-bit counter + `(version \|\| blob_id \|\| frame_index)` | Deterministic per-frame nonce (safe via unique per-blob keys); prevents frame swapping, truncation, or cross-blob splicing |
| **Key Wrapping & Sharing** | Hybrid `ML-KEM-1024 + X25519` | Wraps `MK` for offline recovery kits and physically sharing access with another Mac (CNSA 2.0 Category 5 + classical fallback) |
| **Catalog Signatures** | Hybrid `ML-DSA-87 + Ed25519` | Authenticates every uploaded catalog snapshot to prevent silent rollback or tampering |
| **Local Unlock** | `Argon2id` + macOS Secure Enclave | High-memory passphrase KDF; optional Secure Enclave wrapping for daily Touch ID unlock |
| **End-to-End File Integrity** | `SHA-512` (plaintext) | Computed on-the-fly during streaming upload; verified on download, defrag, and integrity audits |

### Unlock, Auto-Lock & Crypto-Agility

- **Configurable Re-Auth Timeout:** User-selectable auto-lock timer in Settings (`15 min`, `30 min`, `1 hr`, `4 hrs`, `12 hrs`, `24 hrs`) plus an optional **Lock on Mac Sleep** toggle.
- **Lock Behavior:** Unmounts `~/LockTight` cleanly, zeroes `MK` from RAM, and requires Touch ID or passphrase to remount.
- **Algorithm Agility:** Keyfiles, blob headers, and catalog headers include a `suite_version` field so future NIST standards (such as `HQC` / FIPS 207) can be added cleanly without breaking existing data.
- **Trusted Mac Assumption:** Local SSD and RAM caches on macOS remain unencrypted (relying on macOS FileVault) with optional `zstd` compression on SSD for efficiency.

## 3. Uniform 256 MiB Binary Blob Format & Packing Strategy

Every data object stored on Google Drive is **exactly 256 MiB (`268,435,456` bytes)** with a random-looking keyed UUID filename, all in one flat folder (500,000 items/folder × 256 MiB ≈ 120 TiB, well above any Google One plan). Large videos and compressed project folders are completely indistinguishable on Drive.

```text
[ Blob Header: 64 bytes (authenticated as AAD) ]
  magic (4B) | suite_version (2B) | flags (2B) | blob_id (16B) | reserved (40B)

[ Encrypted Frame Stream: 64 KiB plaintext payload + 16B GCM tag per frame ]
  Frame 0 | Frame 1 | ... | Frame N  (final partial frame padded to exact 256 MiB)
```

### Key Packing Rules

- **Multi-Blob Extent Spanning:** Every file maps to an ordered list of extents across one or more blobs, enabling 99–100% packing density with no file-size restrictions.
- **Directory-Grouped Packing:** Small and project files are compressed per-file in RAM with `zstd` (medium/high; skipped automatically for already-compressed media like `.mp4`, `.mkv`, `.zip`, `.jpg`) and packed sequentially by directory so opening a folder hits the fewest possible blobs.
- **Active Tail Blob (100% Fill, Zero Re-Download):**
  - Only **one** partially filled blob (`ACTIVE_TAIL`) exists at any time and stays cached locally on the Mac.
  - Small incremental uploads append to the local tail, re-pad to 256 MiB, encrypt under a **fresh `blob_id`**, upload to Drive, commit the new catalog snapshot, and delete the old tail blob—without re-downloading the tail from Drive.
  - When incoming data exceeds remaining tail space, it fills the tail to **100.0%**, seals it permanently, and spills the remainder into a new `ACTIVE_TAIL`.
- **Zero-SSD Streaming Upload (App Dropzone / CLI):** Large files and folders stream directly `source → zstd (if compressible) → 64 KiB AEAD frames → Drive resumable upload (16–32 MiB PUTs)` using ~256 MB RAM and **0 bytes** of extra SSD space.

## 4. Dual-Stored Encrypted SQLite Catalog Schema

The catalog is stored locally on the Mac for instant directory browsing and mirrored on Google Drive (a keyed, random-looking name in the same folder) as an encrypted, `ML-DSA-87 + Ed25519` signed snapshot. A monotonically increasing `snapshot_version` enforces single-writer safety.

```sql
CREATE TABLE snapshots (
    version          INTEGER PRIMARY KEY,
    created_at       INTEGER NOT NULL,
    parent_version   INTEGER,
    signature_pqc    BLOB NOT NULL        -- ML-DSA-87 + Ed25519
);

CREATE TABLE blobs (
    blob_id          BLOB PRIMARY KEY,    -- 16-byte UUIDv4
    drive_file_id    TEXT NOT NULL,
    state            TEXT NOT NULL,       -- ACTIVE_TAIL | SEALED | PENDING_GC
    total_bytes      INTEGER NOT NULL,    -- 268435456 (256 MiB)
    live_bytes       INTEGER NOT NULL,
    dead_bytes       INTEGER NOT NULL,
    padding_bytes    INTEGER NOT NULL,
    created_at       INTEGER NOT NULL
);

CREATE TABLE nodes (
    node_id          INTEGER PRIMARY KEY,
    parent_id        INTEGER,             -- NULL for root
    name             TEXT NOT NULL,
    node_type        TEXT NOT NULL,       -- FILE | DIR | SYMLINK
    size_bytes       INTEGER NOT NULL,    -- Uncompressed size
    mtime            INTEGER NOT NULL,
    mode             INTEGER NOT NULL,
    sha512           BLOB,                -- 64-byte plaintext SHA-512
    deleted_at       INTEGER,             -- NULL if live; Unix timestamp if soft-deleted
    pinned_offline   INTEGER DEFAULT 0
);

CREATE TABLE extents (
    node_id          INTEGER NOT NULL,
    extent_index     INTEGER NOT NULL,
    blob_id          BLOB NOT NULL,
    blob_offset      INTEGER NOT NULL,    -- Byte offset inside blob plaintext stream
    compressed_len   INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    compression      TEXT NOT NULL,       -- NONE | ZSTD
    PRIMARY KEY (node_id, extent_index)
);
```

## 5. Hardened Local NFSv3 Mount & Bidirectional Folder Copying

- **Mount Location:** `~/LockTight` pinned to the Finder sidebar—isolated from the main macOS filesystem, requiring zero kernel extensions, and unmounting cleanly on lock or quit.
- **Localhost Hardening:**
  - Bound strictly to `127.0.0.1` on an ephemeral port.
  - Mounted inside a `0700` user-owned directory with an unguessable 256-bit random per-session export path and peer-UID verification.
  - Non-hanging mount options (`soft` with tuned timeouts) and strictly non-blocking async NFS RPC handlers.
- **Bidirectional Folder Copying:**
  - **Finder/Terminal → Mount (Writes):** Writes land immediately in a local SSD staging directory at native SSD speed (filtering out `.DS_Store` and `._*` AppleDouble clutter) so copying thousands of nested files never stalls Finder. Committing triggers the Pre-Flight Verification Diff and streams into 256 MiB Drive blobs.
  - **Mount → Finder/Terminal (Reads):** Opening or copying a folder triggers directory-grouped blob prefetching over 6–8 parallel HTTP/2 `Range` streams at 1 Gbps.
  - **Huge Files with Low Free SSD Space:** Dragging files directly into the Mac app window (or CLI) bypasses local staging and streams straight to Drive with 0 extra SSD space.
- **Virtual Archive Access:**
  - Packed project folders appear as ordinary browsable folders on the mount with transparent on-the-fly `zstd` decompression.
  - Existing `.zip` files uploaded as-is are exposed as read-only virtual subfolders by reading their Central Directory via a single tail `Range` request.

## 6. Transfer Engine, Dual-Tier Cache & Operating Modes

- **1 Gbps Transfer Engine:**
  - **Downloads:** 6–8 concurrent HTTP/2 `Range` streams (16–32 MiB slices across or within 256 MiB blobs) to saturate ~125 MB/s.
  - **Uploads:** 2–4 concurrent resumable upload streams (256 KiB aligned, 16–32 MiB PUTs) with exponential backoff on `403`/`429`, staying far below Google Drive's ~3 writes/sec sustained ceiling.
- **Idle Footprint:** Native Rust + SwiftUI idles at ~25–50 MB RAM; caches allocate lazily only during active reads/writes.
- **RAM Cache (Random-Access Layer):**
  - Settings dropdown: `256 MB`, `512 MB` (default on 8 GB Macs), `1 GB` (default on 16 GB+ Macs), `2 GB`, `4 GB`, `8 GB`, `16 GB`.
  - Absorbs high-churn random reads first so browsing does not thrash or wear out SSD cache storage.
- **SSD Cache (Configurable Cap, e.g., `10 GB`–`200 GB` / custom):**
  - **Pinned Offline Bucket:** Explicit "Download for Offline Access" files stay on local SSD until unpinned (compressible files optionally stored `zstd`-compressed).
  - **Active/Hot LRU Bucket:** Caches 1–4 MiB aligned pages decoupled from the 256 MiB blob size, so peeking at a single file never downloads an entire 256 MiB blob.

| Setting / Behavior | Standard Mode (1 Gbps) | Slow Internet Mode (Bandwidth-Saver) |
| :--- | :--- | :--- |
| **RAM Cache Timeout** | Releases idle RAM after 5–10 min back to ~25–50 MB | Longer / no timeout while mounted (within RAM cap) |
| **SSD Cache Eviction** | Standard LRU up to configured SSD cap | **No time-based eviction**; retains cached data indefinitely up to SSD cap, evicting LRU only when full |
| **Read-Ahead Prefetch** | Parallel sequential read-ahead for instant video scrubbing & folder copies | Disabled; downloads only explicitly requested byte ranges |

## 7. Pre-Flight Verification, Soft-Delete GC & Optimize/Defrag

- **Pre-Flight Verification Diff (Mandatory Guardrail):** Every add, overwrite, delete, GC, or defrag produces a reviewable transaction diff listing exact counts and paths for **Added**, **Overwritten** (old vs. new size and `SHA-512`), and **Deleted** files. Execution requires explicit confirmation.
- **Instant Soft-Delete & Safe Garbage Collection:**
  - Deleting or overwriting a file marks `deleted_at` in a new catalog snapshot and moves its blob bytes from `live_bytes` to `dead_bytes` (instant and reversible).
  - On confirmed GC, blobs with `live_bytes == 0` are deleted directly from Google Drive with zero re-upload.
- **Optimize & Defrag (Locality-First Bin-Packing):**
  - Targets fragmented or partially dead blobs (e.g., `dead_bytes > 20%`) and scattered folders.
  - Downloads only surviving `live_bytes` via `Range` reads, sorts directories into contiguous runs, and repacks using **Locality-First Best-Fit** into **99–100% full** 256 MiB blobs (splitting across blob boundaries only when needed for 100% density while minimizing blob hops per folder).
  - Verifies every repacked file's `SHA-512` before committing the updated catalog and queuing old blobs for confirmed deletion.

## 8. Tech Stack, Auth & 4-Phase Build Roadmap

- **Rust Core Daemon:** `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, an in-house RAID-6 form of Reed–Solomon over GF(2⁸) for parity (§10), `aes-gcm`, `argon2`, `sha2`, `zstd`, `rusqlite`, `tokio` + `reqwest` (HTTP/2 Drive client), and local NFSv3 server (`nfsserve` / custom async NFSv3).
- **macOS App (Swift / SwiftUI):** Menu bar + settings/transfer window, Secure Enclave / Touch ID unlock, re-auth timer, RAM/SSD cap dropdowns, Standard/Slow Internet toggle, drag-and-drop zero-disk uploader, Offline pinning, and Pre-Flight Diff confirmation UI.
- **Google Drive Authentication:** Personal **Bring-Your-Own Google Cloud OAuth Client ID** (Desktop App type), avoiding Google's annual CASA third-party audit while retaining full API quota.

### Build Phases

- **Phase 1 — Rust Core PoC (CLI):** PQC crypto (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `SHA-512`), 256 MiB streaming packer with Active Tail Blob, encrypted SQLite catalog, Pre-Flight Diff engine, and 1 Gbps parallel Drive upload/download.
- **Phase 2 — Optimize, Defrag & Randomized Verification Suite:** Locality-first bin-packing defragger, soft-delete GC, and a **randomized chaos/fuzz test harness** (synthetic nested small-file trees + 500 MB+ files undergoing random adds, overwrites, deletes, and defrags, asserting 100% `SHA-512` bit-for-bit equality and zero leaked/orphaned blobs).
- **Phase 2.5 — Parity & Full Check (done 2026-12-18):** Reed–Solomon 40+2 parity over sealed blobs, updated incrementally from the new blob alone and uploaded under fresh names (§10), `locktight repair`, and the resumable `locktight check` with its data-use notice, pause/continue, rate limit and spot checks (§11). Comes before Phase 3 because parity changes the on-Drive format (a new object kind and a stripe table in the catalog), which is easiest before real data is stored.
- **Phase 3 — Hardened Local NFSv3 Mount & Dual Cache (built 2026-12-18):** Bidirectional NFSv3 mount with local SSD write-back staging, folder-aware prefetching, RAM/SSD cache manager, Standard vs. Slow Internet Mode, and virtual `.zip` browsing. Also pinning for offline use and an explicit `commit` after the Pre-Flight Diff. Deviations are in the revision log; the end-to-end run through macOS's NFS client is `scripts/mount-smoke-test.sh`.
- **Phase 4 — Native SwiftUI Mac App (built 2026-12-19):** Menu bar + window UI, Touch ID + configurable re-auth timeout (15m–24h + lock on sleep), drag-and-drop zero-disk uploader, Offline pinning, and printable PQC recovery kit. Built as `app/` (`scripts/build-app.sh` makes `build/LockTight.app`); deviations are in the revision log.
- **Phase 5 — Encrypted Backups (§12, built 2026-12-19):** `locktight backup init|run|restore|status`, a weekly background run from the Phase 4 app, two kept versions, zstd level 19, a 5% spot check per run, the key file with its verification step and yearly reminder, and Restore from Backup on a new Mac. Comes after Phase 4 because the schedule, the move-to-USB reminder and the key check belong to the app. Deviations are in the revision log.

## 9. Coexistence with the User's Other Google Drive Files

LockTight must work in a Drive that is also used normally, with unencrypted files alongside it.

- **One folder:** every object LockTight creates lives directly in `My Drive/LockTight/`: no
  subfolders. Nothing is ever written anywhere else. Several vaults may share the folder.
- **Everything on Drive is encrypted:** file names are keyed and look like random UUIDs (no
  `.json`, no version numbers, no file types), and every byte of every file is ciphertext or
  random: blobs (256 MiB), catalog snapshots, the vault config (sealed to the recovery kit) and
  the lease (power-of-two sizes ≥ 1 MiB). No magic numbers, JSON or ids are readable.
- **Enforced by Google, not just by our code:** the OAuth scope is `drive.file`, so Google only
  lets LockTight see files that LockTight itself created. The user's other files are invisible to
  it and cannot be read, listed, modified or deleted, even through a bug.
- **Enforced by our code too:** every list, read, update and delete targets IDs inside the
  LockTight folder. Garbage collection deletes only (a) blobs the catalog itself references and
  (b) orphans: files whose name decrypts, under this vault's key, as one of its blobs **and**
  that are exactly one blob (256 MiB) in size. Anything else, including another vault's files,
  is left alone.
- **User files dropped into the LockTight folder** (or a user-made folder that also happens to be
  called "LockTight") are ignored, never deleted.
- **Same rules for the `local:` backend** (a plain folder, e.g. one synced by Google Drive for
  desktop): LockTight touches only files directly in `LockTight/` beneath it.
- **Google Drive for desktop:** if the user runs Drive for desktop in *Mirror files* mode, it
  would download every 256 MiB blob to the Mac. The setup guide (and later the Phase 4 app) tells
  the user to use *Stream files*, or to exclude the `LockTight` folder from mirroring.
- **Tested:** the fake Drive used in the test suite emulates `drive.file` visibility. A dedicated
  test fills a Drive with ordinary user files (including decoys: a user folder named
  "LockTight", UUID-named and blob-sized files, a stray file inside LockTight's folder) and two
  vaults sharing the folder, runs a full lifecycle including GC and defrag, and asserts every
  user file and the other vault are unchanged, there is exactly one folder with no subfolders,
  and no LockTight file on Drive has a readable name or a readable byte.

## 10. Parity: Repairing a Damaged or Missing Blob

Damage to a blob on Drive is rare: Google keeps its own redundant copies. The realistic cases
are a blob deleted by accident (in the Drive web UI or by a sync app), a truncated upload, or a
LockTight bug. Parity lets LockTight rebuild such a blob instead of losing the files stored in
it, for about 5% extra Drive space.

- **Code: Reed–Solomon 40+2.** Sealed data blobs are grouped into stripes of up to 40 blobs,
  each with 2 parity blobs (systematic Reed–Solomon over GF(2⁸): data blobs stay as they are,
  parity is stored separately). All are 256 MiB.
  - **Any 2 bad blobs in a stripe of 42 can be rebuilt**, wherever they are. This is the minimum
    possible parity for 2 failures.
  - **Extra space: 2 / 40 = 5%.** A 100 GiB vault (400 blobs) has 10 stripes and 20 parity blobs
    (5 GiB).
  - **Why not XOR:** at the same storage, two XOR groups of 10+1 lose data in about 48% of
    two-failure cases (when both bad blobs fall in the same group). Reed–Solomon 40+2 uses half
    that storage and survives every two-failure case.
  - **Configurable per vault:** stripe width (`k + m ≤ 255`) and parity count (`m = 1` or `2`),
    or off: `locktight init --parity 40+2`, `locktight parity 40+1`. A change applies to blobs
    written from then on.
  - **As built:** the RAID-6 form of Reed–Solomon (`P = ⊕ Dᵢ`, `Q = ⊕ gⁱ·Dᵢ` over GF(2⁸) with
    the polynomial 0x11D and `g = 2`), written in-house rather than with `reed-solomon-simd`:
    the incremental update needs each position's coefficient explicitly, and the code is about
    300 lines with exhaustive tests of every one- and two-erasure case.
- **Partial stripes (before 40 blobs exist):** the empty positions count as all-zero blobs.
  They are virtual: never stored, uploaded or downloaded. Because XOR with zero changes nothing
  and any coefficient times zero is zero, a partial stripe's parity is exactly the parity of its
  real blobs, and filling position `i` later is the ordinary incremental update. Nothing but the
  2 parity blobs is ever stored. The catalog records which positions are filled.
  - From the first sealed blob on, any 2 bad blobs of the stripe can be rebuilt.
  - Until the stripe fills, the 2 parity blobs (512 MiB) are a larger share: 200% with 1 sealed
    blob, 20% with 10, 5% once full. A small vault (for example 1 GiB) keeps that larger share.
- **Repair cost:** tolerance is per stripe, and a repair reads the rest of the stripe.
  - A whole missing blob: download any 40 of the remaining 41 blobs, about 10 GiB.
  - A damaged 64 KiB frame: download only the same range from 40 blobs, about 2.5 MiB.
- **Computed over ciphertext:** parity combines the *encrypted* bytes of the blobs. Every blob
  has its own key (derived from its random blob id), so the result is indistinguishable from
  random. The parity math never needs the vault's keys and never sees file contents; keys are
  used only to check a repaired blob.
- **Masked before upload (as built):** a stripe with a single member would otherwise have
  `P = B`, an exact duplicate Google could match. So stored parity is XOR-ed with an AES-256-CTR
  keystream whose key is derived from the vault key and the parity object's random id. Every
  parity object is therefore unique random-looking data, and two versions of a stripe's parity
  no longer XOR to anything stored.
- **Read only for repair:** normal reads never touch parity. It is read only when a blob is
  found damaged or missing: by a read, by `verify`, or by the Full Check (§11).
- **Updated incrementally, never by re-reading the stripe:** parity is linear, so a change is
  applied from the changed blob alone. No other data blob is ever downloaded to update parity.
  - **A new sealed blob** joins the open stripe: `P' = P ⊕ B` and `Q' = Q ⊕ (c_i · B)`, where
    `c_i` is the fixed Reed–Solomon coefficient of the blob's position. The Mac has `B` in
    memory anyway, because it just encrypted it.
  - **The open stripe's current parity is kept on the Mac** (2 × 256 MiB), so updating it needs
    no download. If that copy is missing (a new Mac, a cleared cache), LockTight closes the open
    stripe as it is and starts a new one; again nothing is downloaded. `defrag` can later merge
    short stripes.
  - **Uploaded once per session**, and only in sessions that sealed at least one blob. That is
    2 × 256 MiB (about 65 s at 7.9 MiB/s). A setting can batch it further, at most once a day,
    leaving the newest blobs unprotected until then.
  - **The Active Tail is not covered by default.** It changes on every write, so covering it
    would add a 512 MiB parity upload to even the smallest change. Until the tail fills and is
    sealed, its contents (at most one blob of the most recent small files) are unprotected. An
    option, "Also protect recent small files", covers it at that cost.
  - **`gc` removing a blob** must take it out of its stripe's parity (`P' = P ⊕ B`), so the
    removed blob is downloaded once (256 MiB), and the Pre-Flight Diff shows that download. The
    removed blob's frames are checked before it is folded out, so a damaged blob can never
    corrupt parity. As built, the stripe's parity is downloaded too (2 × 256 MiB) unless it is
    the open stripe cached on this Mac; a stripe that loses all its members is simply dropped,
    with no download. `gc --keep-dead-blobs` (built 2026-12-19) instead keeps dead blobs on
    Drive until the next `defrag`, trading space for no download.
  - **`defrag`** rebuilds parity for the stripes it rewrites. It reads that data anyway.
- **Fresh name on every parity upload:** updated parity is uploaded as a new object with a new
  keyed name, and the old one is deleted only after the catalog commit. It is never overwritten
  in place. This is the same pattern as the Active Tail, so Google cannot tell parity from data.
  Old parity versions reveal nothing: XOR-ing two versions gives only the new blob, which Google
  already stores encrypted.
- **Repair (`locktight repair`):**
  - Detection is exact: every 64 KiB frame has an authentication tag, so LockTight knows which
    blob and which byte ranges are bad.
  - The Pre-Flight Diff shows what will be rebuilt and how much will be downloaded.
  - A rebuilt blob must pass every frame tag and every file SHA-512 before it is uploaded. If it
    fails, the stripe has more damage than its parity covers; nothing is changed, and the files
    affected are listed by path.
  - **As built:** the repaired blob is byte-for-byte the original (same id, same key, same
    deterministic encryption), so it is uploaded with its **original name**, and the stripe's
    parity and the catalog's file extents stay valid. The damaged copy is moved to the Drive
    trash first, never deleted, in case it is needed for manual recovery. Rebuilt parity gets a
    fresh name, and the old object goes to the trash too.
  - Only damaged frames are rebuilt when the rest of the blob is intact: a few flipped bytes
    cost a few MiB of downloads, not 10 GiB.
  - **The Active Tail** is not in a stripe; if it is lost, `repair` re-uploads it from this Mac's
    local copy of its plaintext when that copy matches the catalog.
  - More damage than parity covers is reported with the affected files' paths, and that stripe
    is left untouched.
- **Security:** confidentiality and metadata privacy are unchanged (ciphertext-derived,
  random-looking, opaque names, uniform size, fresh names). Parity has no tags of its own, so the
  signed catalog stores a SHA-512 of every parity blob. Tampered parity can only make a repair
  fail, never get bad data accepted, because rebuilt blobs are checked against the existing tags.
- **Not a backup:** parity lives in the same Google account. Losing the account, or deleting the
  whole folder, loses the parity too. More than 2 bad blobs in one stripe cannot be rebuilt. The
  files in them are reported, and everything else stays readable. Small objects are not in
  stripes: several catalog snapshot versions are already kept, and the vault config is to be
  stored twice.

## 11. Full Check: Resumable Verification of Every Blob

A deep check that downloads and verifies the whole vault. CLI: `locktight check`. Mac app:
"Check Vault…". It replaces today's `verify --full`, which does the same checks in one go but
without the notice, pause/continue or parity.

- **What it checks:**
  - every blob is present and exactly 256 MiB;
  - every 64 KiB frame's authentication tag (decrypted in memory; nothing is written to disk);
  - every file's SHA-512;
  - every parity blob's SHA-512 and, stripe by stripe, that parity matches its data blobs.
- **Data-use notice before it starts**, with a confirmation (CLI prompt or `--yes`; app dialog):
  > This check downloads about 118.5 GiB (474 blobs) from Google Drive. At your recent speed
  > that takes about 4 hours. On a slow or metered connection it can count against data caps.
  > You can pause and continue at any time.
- **Pause and continue:**
  - Progress is saved after every blob, in the vault's folder on this Mac: catalog version,
    blobs done, and the results so far.
  - Pause with Ctrl-C, `locktight check --pause` from another terminal, or the Pause button.
    Quitting the app, or the Mac sleeping, also pauses it.
  - Continue by running `locktight check` again (or the Resume button): it picks up at the next
    unchecked blob, so nothing already checked is downloaded again. A blob interrupted halfway
    is re-checked from its start.
  - If the vault changed in between (new files, `gc`, `defrag`): new blobs are added to the list,
    removed blobs are dropped, and unchanged blobs already checked are not checked again.
  - `--restart` discards saved progress.
- **Gentle on the connection:** `--max-rate 20MiB/s` (an app slider) keeps it in the
  background. The app also pauses automatically on an expensive network (a phone hotspot) or in
  Low Data Mode, unless the user allows it.
- **Spot check (low data):** `--sample 5%` checks a random 5% of blobs, different ones each run,
  building confidence over time with little data use.
- **As built:** a file's SHA-512 is computed from its chunks as the blobs stream past, in
  whatever order they arrive; the hash state is saved with the progress, and out-of-order pieces
  wait in a small spill folder, so a file spanning many blobs survives a pause. The download
  speed of each run is remembered for the next notice's time estimate. The report is kept on this
  Mac (`<vault>/check/report.json`) and `repair` reads it. The app pauses a running check on an
  expensive network (a phone hotspot) or in Low Data Mode and continues it on an ordinary
  network; a setting allows checks on metered networks.
- **Never deletes or changes anything.** The final report lists:
  - damaged files by path;
  - missing or damaged blobs;
  - which of them parity can repair, and how much the repair would download.

  It then offers `locktight repair` (§10), which has its own Pre-Flight Diff and confirmation.

## 12. Encrypted Backups of Mac Folders

A second copy of folders the user chooses on this Mac, for when the Mac is lost, stolen or dead.
It is separate from the vault, with its own key, schedule and rules. CLI: `locktight backup`.
Mac app: "Backups…".

- **What:** folders the user picks, such as Documents, Desktop or a projects folder. Caches,
  `node_modules`, `.DS_Store` and similar clutter are skipped by default; the list is editable.
- **Where:** the same `My Drive/LockTight/` folder as the vault, so the one-folder rule (§9)
  still holds. Backup files look exactly like vault files to Google: keyed random names, 256 MiB
  blobs, everything encrypted. Google cannot tell which files are backups. An external disk can
  be a target instead of Drive, or as well.
- **Schedule:** **weekly by default** (Sunday 03:00). Daily is an option, and so is "Back up now".
  If the Mac was asleep or off, the run happens at the next chance when the Mac is awake, on
  power and on an ordinary network (not a phone hotspot or Low Data Mode). The Phase 4 app runs it
  in the background; the CLI is `locktight backup run`.
- **Versions kept:** two, this week's and last week's, so the user can go back up to two weeks.
  Optionally, the second one can be a pinned version that is not replaced. A new version must
  finish and pass its check before the oldest is removed, so two complete versions always exist.
  Files that did not change are shared between the versions, so two versions take about one copy
  plus one week of changes.
- **Uploads only, never downloads:** the Mac keeps an index of what each version holds (paths,
  sizes, SHA-512s), so a run uploads only new or changed files. Space from the dropped version is
  reclaimed by writing still-needed files again from the Mac's own copies during a run, after
  checking their SHA-512 still matches. The Mac never downloads and repacks old backups, because it
  cannot open them (see below). If the Mac's index is lost, the next run uploads everything again.
- **Stronger compression:** zstd level 19 with a long window, pieces up to 64 MiB, and small files
  packed together, against the vault's level 6 on separate 4 MiB pieces. Already-compressed data
  (photos, video, zip) is stored as it is. The extra CPU time is hidden behind the upload speed.
  Restoring one small file downloads the whole piece it sits in, which is fine for backups.
- **No parity:** versions replace each other every week. Instead, each run downloads a random 5%
  of the backup's blobs and compares them with the SHA-512 recorded at upload. No key is needed
  for that check. A damaged blob is written again from the Mac's copies in the same run.

### Encryption: a key file instead of a passphrase

- **The backup key:** setup creates a random 256-bit key, separate from the vault's recovery kit.
  That way backups still work if the vault is lost, and a leak of one key does not open the other.
  Nothing on Drive depends on a passphrase, so nothing there can be cracked by guessing.
- **Post-quantum:** the key is the seed of a hybrid ML-KEM-1024 + X25519 key pair, the same scheme
  as the recovery kit. Data is AES-256-GCM, hashes are SHA-512, and each version's index is signed
  with ML-DSA-87 + Ed25519. This is the CNSA 2.0 algorithm set.
- **The Mac can write backups but not open them:**
  - The Mac keeps only the public half of the key pair, plus keys for naming and signing. None of
    them can decrypt a backup.
  - Each run encrypts under a fresh random key, which is sealed to the public half.
  - Someone who later gets into the Mac still cannot read old versions of files that have since
    been changed or deleted.
  - Restoring always needs the key file, even on this Mac.
- **Tampering:** each version's index is signed, so a restore detects a version that was
  changed, swapped, or replaced with an older one.
- **Finding the backup:** as with the vault's recovery kit, the name of the backup's sealed
  settings file is derived from the key. The key file alone finds the backup in the folder; no backup id is needed.

### The key file

At setup, LockTight saves the key as a plain text file, `LockTight Backup Key.txt`, in the user's
**Downloads** folder, and the user moves it to a USB drive. The CLI's `locktight backup init` also
saves to `~/Downloads`; `--key-file <path>` picks another place.

- **Saving it:**
  - **No dialog:** the file goes straight to Downloads, and the app says where it went.
  - **Never overwritten:** if a file of that name already exists, the new one gets a number
    (`LockTight Backup Key 2.txt`), so an older key is never lost.
  - **Kept private:** the file is readable only by the user, and it is marked to be left out of
    Time Machine, so it does not end up in other backups of this Mac. The mark travels with the
    file when it is moved.
  - **Synced Downloads folder:** if Downloads is inside a cloud-synced location, such as Google
    Drive for desktop, iCloud Drive or Dropbox, the app warns before saving. Otherwise the key
    would go online, next to the backups.
- **Moving it:** the app asks the user to move the file to a USB drive. Until that is done, it
  shows a reminder, because a key left on this Mac is lost along with the Mac.
- **What the file contains:**

  ```
  LockTight Backup Key
  Created 2026-12-18 · Backup ID 7F3K-Q2M9 (not secret: tells key files apart)

  Anyone with this file and access to your Google account can open your backups.
  Keep it on a USB drive or on paper, not on your Mac and not in Google Drive or iCloud.

  The key as 24 words:
    1. …  2. …  3. …  (24 numbered words)

  The same key as characters:
    XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
  Checksum: XXXX

  To restore on a new Mac:
    1. Install LockTight and choose Restore from Backup.
    2. Sign in to the Google account that holds your backups.
    3. Choose this file, or type the 24 words.
    4. Pick this week's or last week's backup and where to put the files.
  ```

  The checksum catches a typo or a damaged file. The file fits on one printed page.
- **Not in the file:** the Google account name. A lost USB stick should not say where to look.
  The user writes it down separately if they might forget it.
- **Verified before the first backup:** after moving it, the user picks the key file on the USB
  drive. The app checks that it matches the public key. Backups do not start until this succeeds,
  so no backup is ever made with a key nobody kept. If a copy is still in Downloads (the user
  copied it rather than moved it), the app offers to move that copy to the Trash.
- **Two copies recommended:** two USB sticks, or one USB stick and a printout. USB flash memory
  can lose data after years without power, so the app reminds the user once a year to check the
  key file. The check is the same verification step.
- **Optional passphrase on the key file (off by default):** with it, a found USB stick alone is
  not enough. The file is never on Drive, so nobody can guess at it without the stick itself.
- **Lost key file while the Mac still works:** "Make a new backup key" saves and verifies a new
  key file. The next run uploads everything again under the new key. When the new backup has every file of the
  versions under the old key, they go to the trash and the old key file becomes useless. The Mac cannot
  re-seal old versions, because it cannot open them.

### Restoring when the Mac is gone

On any Mac: install LockTight → Restore from Backup → sign in to Google → choose the key file
from the USB drive (or type the 24 words) → pick this week's or last week's version, and all
folders or some → choose where to put the files. Every file's SHA-512 is checked as it is
restored. CLI: `locktight backup restore --key-file <path> --version latest|previous --to <folder>
[paths…]`.

- **Protects against:** a lost, stolen or dead Mac; files deleted by mistake; a bad edit;
  ransomware noticed within two weeks (longer with a pinned version).
- **Does not protect against:**
  - **Losing the Google account:** the backups are in it too. An external disk as a second
    target covers that.
  - **Losing the Mac and every copy of the key file:** then nobody can open the backups,
    including the user. That is by design.

## Revision log

- **2026-12-16:** imported; app named LockTight. Recovery model fixed as *recovery kit only*
  (nothing passphrase-derived on Drive).
- **2026-12-16:** added the coexistence requirement (§1, §9): LockTight shares the user's Drive
  with ordinary unencrypted files, keeps all its encrypted blobs in one folder and never touches
  anything else.
- **2026-12-16:** one flat `LockTight` folder (no `vault-<id>/`, `blobs/00–ff/` or `catalog/`
  subfolders) and everything on Drive encrypted: keyed random names, encrypted blob and catalog
  headers, the vault config sealed to the recovery kit, an encrypted lease. Recovery needs only
  the 24 words (no vault id).
- **2026-12-17:** added parity (§10): 1 XOR parity blob per stripe of up to 100 sealed blobs by
  default (≈1% space, any 1 bad blob per stripe rebuilt), optional Reed–Solomon second parity
  (≈2%, any 2), read only for repair, computed over ciphertext. Added the resumable Full Check
  (§11) with a data-use notice, pause/continue, rate limit and spot checks. New Phase 2.5 in the
  roadmap (§8).
- **2026-12-18:** parity (§10) changed to **Reed–Solomon 40+2** (≈5% space, any 2 bad blobs per
  stripe rebuilt; XOR in groups of 10 costs twice the space and loses data in about 48% of
  two-failure cases). Parity is updated incrementally from the new blob alone, with the open
  stripe's parity kept on the Mac, so no data blob is downloaded for an update. Partial stripes
  treat empty positions as virtual zero blobs. Parity is uploaded once per session, only when a
  blob was sealed, under a fresh name each time. The Active Tail is not covered by default (an
  option covers it). `gc` may defer deleting dead blobs until `defrag`.
- **2026-12-18:** Phase 2.5 built. Deviations from §10–11: in-house RAID-6 Reed–Solomon instead
  of `reed-solomon-simd`; parity masked with a per-object AES-CTR keystream before upload; a
  repaired blob keeps its original name (identical bytes); `gc` also downloads a stripe's parity
  unless it is cached; the "keep dead blobs until defrag" option and the app's automatic pause on
  metered networks are not built yet.
- **2026-12-18:** Phase 3 built (`crates/locktight-mount`, CLI `mount`, `unmount`, `changes`,
  `commit`, `discard`, `pin`, `unpin`, `pins`, `mode`, `cache`, `sync`). Deviations from §5–6:
  - **Uploads:** Finder changes are staged and uploaded only by an explicit `commit` after the
    Pre-Flight Diff. Staged changes survive restarts, and macOS clutter stays local.
  - **Zip browsing:** a `.zip`'s contents appear in a sibling read-only `NAME.zip.contents`
    folder, so the zip itself stays a real file.
  - **Packed project folders:** not needed, because every file is already stored as
    independent zstd chunks.
  - **SSD cache:** 1 MiB pages are cached as the original ciphertext, so the cache is encrypted
    at rest.
  - **RAM cache:** defaults to 1 GiB rather than depending on the Mac's memory.
  - **Peer-UID check:** it also admits root, because `mount_nfs` is setuid. The one-shot random
    export and the HMAC'd handles are the real protection.
  - **Left to the Phase 4 app:** the Finder sidebar entry and unmount on lock or quit.
  - **Discovered:** macOS's Network Volumes privacy permission applies to every app but Finder,
    so unmount falls back to `diskutil`.
- **2026-12-18:** added encrypted backups of Mac folders (§12, Phase 5). Design points:
  - **Location:** the same `LockTight` folder, indistinguishable from vault files.
  - **Schedule and versions:** weekly by default, with two versions kept.
  - **Storage:** zstd level 19, no parity, a 5% ciphertext spot check per run.
  - **Key:** a random 256-bit backup key with no passphrase. At setup it is saved as a text file
    to Downloads, the user moves it to a USB drive, and it is verified from there before the
    first backup. The Mac holds only the public half, so it
    can write backups but not open them.
- **2026-12-19:** Phase 4 built (`app/`: the LockTightKit library and the LockTight app, plus CLI
  `--json`, `--stdin-secrets`, `quick-unlock` and `mount --app`, and control-socket jobs for
  upload, check and repair). Deviations from §8:
  - **App ↔ core:** the app runs the bundled CLI as a child process instead of using XPC.
    Secrets go over its stdin and everything else over the mount's Unix control socket. Closing
    stdin locks, so an app crash also locks the vault.
  - **Touch ID:** a second key-file slot holds the master key sealed under a random quick key.
    The app seals that quick key to a Secure Enclave key that needs the current fingerprints, so
    the passphrase is never stored, and changing fingerprints turns Touch ID off.
  - **Re-auth timeout:** counted from unlocking. A running upload, check or repair postpones the
    lock (and the lock on sleep) until it ends, because locking stops the job.
  - **Finder sidebar:** the vault is mounted at `~/LockTight`, which macOS lists under Locations
    while it is unlocked. There is no Favorites entry: that needs a deprecated API.
  - **Uploads:** the drag-and-drop uploader is refused while Finder changes are staged, so the
    two can't conflict.
  - **Not built yet:** a custom icon, macOS notifications (results show in the app), and the
    Full Check's automatic pause on metered networks.
- **2026-12-19:** Phase 5 built (`crates/locktight-core/src/backup/`, CLI `locktight backup …`,
  the app's Backups window). Also built: `gc --keep-dead-blobs`, the app's automatic pause of the
  Full Check on metered networks, macOS notifications, an app icon, and "Open at login".
  Deviations from §12:
  - **Key file:** `--key-folder` picks the folder (the file name is fixed and never overwritten).
    The key is also written as 52 characters with a checksum, as planned.
  - **Moved and copied files:** found by SHA-512 and not uploaded again.
  - **Freeing space:** a blob is emptied when less than half of it is still used. A big file's
    pieces in such a blob are written again one by one, read from their place in the file and
    checked against the piece's recorded SHA-512. If the file changed, it is stored again whole.
  - **Schedule:** a missed run happens at the next chance; a failed attempt waits an hour before
    the next try. Runs need mains power and, for Google Drive, an ordinary network.
  - **Several targets:** a disk can be a second target with the same key (`--use-key`).
  - **Tested:** 10 core tests (round trips, damage, swapped or rolled-back versions, a vault in
    the same folder, a lost index, a new key, pinning, two targets, interrupted runs and flaky
    networks, freeing space) check that the target holds only opaque files. The app was clicked
    through with a throwaway folder and a disk target. Live run on Google Drive on 2026-12-20
    (`scripts/live-repair-test.sh backup`, 26 checks): two versions, both restored exactly, a
    restore on a "new Mac" with only the key file, a blob removed on Drive and healed by the
    next run, a flipped byte refused by restore without wrong data, then Delete This Backup.
- **2026-12-20:** From the user's review of the app:
  - **Passphrase rule:** every new passphrase (vault, recovery, `passwd`, backup key file) needs
    at least 8 characters, a capital letter and a symbol, checked in the core
    (`passphrase.rs`) and in the app, which shows a checklist as you type. Existing passphrases
    still unlock.
  - **Recovery kit as a text file:** `init --save-kit FILE`, and **Save as Text File…** in the
    app (mode 0600, left out of Time Machine, a warning before saving into a synced folder).
    Recovery reads it back: `recover --kit-file FILE`, and **Import Text File…** in the app.
    The reader accepts the kit file, any text that numbers the words, or the bare 24 words, and
    refuses a backup key file by name.
  - **Storage overview:** `locktight storage`, the mount's `storage` request and the Overview
    page show room left (Drive's `about.get` storage quota, or the disk's free space), the
    vault's size by kind, wasted space, deleted files, and the last Full Check. A warning
    appears when less than a tenth of the storage is left (between 1 and 20 GiB), and a
    stronger one when the changes waiting to upload plus the room an upload session needs
    (the tail and parity are re-uploaded before the old copies go) would not fit; the app
    notifies once per level. (Cleanup came to the app the same day; see below.)
  - **Fixed:** the main window went blank after choosing some sidebar pages. A page's
    subtitle asked for a minimum height the split view could not give, and macOS then drew
    both columns empty. Pages now accept any height.
- **2026-12-20:** The app now covers every everyday CLI feature, so the CLI isn't needed for
  normal use:
  - **Live quota test:** `drive space` read the real account's storage through `about.get`
    with the `drive.file` scope (no extra permission needed).
  - **Sidebar in three groups:** Files (Overview, Finder Changes, Upload, Offline Files,
    Recently Deleted), Health (Check & Repair, Clean Up) and Protection (Backups, Account &
    Security, What Google Sees).
  - **New in the app:** Clean Up (`gc` + `defrag` with a preview and a second confirmation
    before deleted files are removed for good), Recently Deleted with Restore (`undelete`),
    What Google Sees (`inspect`), Check for Changes from Other Macs (`sync`), Change
    Passphrase (`passwd`, needs the current one), the Parity setting, Sign In Again (`drive
    login`) and Delete Vault (`destroy`, after typing the vault's short ID and the
    passphrase). The mount's control socket gained `cleanup_plan`, `cleanup`, `deleted`,
    `restore`, `inspect`, `parity` and `passwd`.
  - **Left CLI-only:** `drive old-folders`, a one-off tidy-up for pre-flat-layout test vaults.
  - **Look:** pastel cards (sky, mint, lavender, peach, rose, butter, slate), each with a
    light and a dark shade, and a tinted icon per page. All plain SwiftUI shapes and colors:
    no images, blur or animation, so it costs no extra memory or CPU.
  - **Fixed:** on a Mac with no fingerprints the Touch ID card now opens the Mac's own Touch
    ID setting; a banner no longer covers a page's last button.
  - **Live test on Google Drive** (throwaway vaults, 4 MiB blobs): Recently Deleted, Restore,
    Clean Up (purge + repack: 2 blobs deleted, 1 written, 22 s), storage, What Google Sees,
    parity change, Change Passphrase, Check for Changes, lock, read back and `verify --full`
    all passed. Delete Vault moved exactly the vault's 5 files to the Drive trash; a second
    vault in the same folder confirmed every other file (including an older vault's) was left
    alone.
  - **Fixed (found by that test):** What Google Sees failed to load when the folder held
    another vault's files: the mount sent `null` for them. It now sends "not this vault's"
    and `ours: false`, and the app shows them dimmed with a count. The mount test now puts a
    second vault in the folder to cover this.
- **2026-12-20:** From the owner's next review:
  - **Finder shows "LockTight":** the mount used to appear as "127.0.0.1" in Finder's sidebar,
    with the secret export path as the volume name. LockTight now calls `mount(2)` itself with
    the kernel's XDR mount arguments, naming the server "LockTight" apart from its address and
    giving a fixed "mounted from" of `LockTight:/<mount folder>` (as OrbStack does). `mount_nfs`
    stays as a fallback.
  - **Fixed:** file locking was off on the mount (`nolocks` beat `locallocks`); apps that lock
    files (SQLite, Office) now get local advisory locks as intended.
  - **Delete This Backup** (Backups → More, CLI `backup delete`): moves every file of a backup
    to the trash and forgets it. Before, a backup's files could never be removed from Drive.
  - **Menu bar window:** fits its content (it used to keep its tallest height and center smaller
    content in it), and Open in Finder, Upload Changes, Open LockTight, Back Up Now and Unlock
    are large buttons near the top.
  - **Live repair test** (`scripts/live-repair-test.sh`, with a test-only `test-damage` command
    built by `--features test-tools`): parity repair on the real Drive passed all 58 checks
    (see ARCHITECTURE.md, Known limitations) and backups all 26 (see Phase 5 above). Both left
    the LockTight folder exactly as it was, other files included.
- **2026-12-20:** From the owner's review after that:
  - **Page headings scroll away:** each page's icon and title scroll with the page and fade out
    under the window's top edge; list pages keep theirs in place. The sidebar seam is straight
    and pages use the whole width and height.
  - **Automatic upload** of Finder changes (README, ARCHITECTURE.md): on by default once a day
    at 12:00 PM; every 15 or 30 minutes, 1–12 hours or 1–14 days from a chosen start time; off
    switch; waits on hotspots and Low Data Mode unless allowed; holds a batch that would delete
    or replace more than 50 files (adjustable) for review. Checked end to end in the app with a
    test-only `test-stage` command that stages a file without mounting.
  - **Clean Up clears stray files**, not just orphans: duplicates under one name, odd-size
    uploads and file lists older than those kept go to the Drive trash. It still touches only
    files whose names decode with this vault's keys, and the preview counts the others it
    leaves alone.
  - **What Google Sees explains each file:** its kind, a sentence on what it's responsible for,
    the files a blob holds, the blobs a parity file protects. Worked out from the catalog;
    nothing is downloaded.
- **2026-12-20:** developer review, four fixes (details in DESIGN.md §19):
  - **Approval:** a Finder upload's token covers the commit id, every staged change and every
    destination, and is checked again under the write lock; open and sync never publish;
    **Resume Upload** reviews an unfinished upload; the scheduled upload's limit uses the real
    plan.
  - **Restore:** `openat` walking with no links followed, a private temp file checked by SHA-512,
    a no-replace rename unless overwrite is on, temp files cleaned up after a crash.
  - **One writer:** a designated writer recorded in the catalog, a local write lock shared by the
    app, mount and CLI, new Macs read-only until a confirmed takeover; repair uploads and checks
    before it trashes, with a journal; the file list can be restored from this Mac's copy.
  - **Credentials and tests:** credentials only to Google's HTTPS addresses, the upload address
    checked, test overrides only in test builds, the release app runs only its own signed helper
    with a fixed environment, live damage tests on a separate account and this run's objects.
- **2026-12-20:** speed and Keep Offline, from the owner's questions:
  - **Keep Offline has no cap:** pinned data no longer counts toward the SSD cache limit; a
    free-space check leaves 5 GB free.
  - **Three internet speed modes** replace Standard and Slow: Slow Internet (2 downloads, 1
    upload, no read-ahead), Normal (4 and 2, read-ahead up to 64 MiB) and Fast (16 and 8,
    read-ahead up to 256 MiB, for 1 Gbps). The app explains each on an Internet Speed page.
  - **Parallel transfers:** blob uploads through an encrypted spool on the Mac, parity uploads
    in parallel, read-ahead that grows, parallel pin downloads. Google's limit of 750 GB of
    uploads a day per account still applies.
- **2026-12-20:** a lost Internet connection is waited out for up to 15 minutes by uploads,
  restores, checks and backups (the app says so); Finder reads still fail after about a minute.
  Release checklist added (docs/RELEASE.md).
- **2026-12-21:** measured on the real Google Drive: 8.0 MiB/s up and 23.6 MiB/s down on a line of
  about 22 and 26 MiB/s. Uploads now use HTTP/1.1 with one connection each, downloads HTTP/2. Fixed
  three gaps in how lost and slow connections were handled (DESIGN.md §12).
- **2026-12-21:** seven edge cases fixed (DESIGN.md §20): Finder tags are kept, a file that changes
  while uploading is stored as it was at one moment, the Mac stays awake during jobs, names that
  differ only in case are both restored, LockTight's folder stays out of Time Machine, unreadable
  files are left out and named, and a vault from a newer version asks for an update.
- **2026-12-21:** Pause, Resume and Stop for every upload and backup, and a break in automatic
  uploads for an hour, until tomorrow or until resumed (DESIGN.md §12 and §14).
- **2026-12-21:** Pause, Resume, Stop and Finder tags checked on the real Google Drive with a
  throwaway vault, 24 of 24 (`scripts/live-pause-test.py`).
- **2026-12-21:** memory fixed (DESIGN.md §13): an open, idle vault uses 6 MB instead of about
  1 GB, and 55 MB instead of 2 GB after a 700 MB upload. The passphrase check is as strong as
  before.
- **2026-12-22:** measured on gigabit Ethernet: Fast mode moves data at about 720 Mbps up and 665
  Mbps down on a line of 902 and 777 Mbps (DESIGN.md §8). All requests now share a budget below
  Google's limit and pause together when Google asks (DESIGN.md §12). The app can create or recover
  a second vault. A dropped connection, a crash, Clean Up of what it left and automatic upload were
  checked on the real Google Drive (`scripts/live-outage-test.py`, 23 of 23).
- **2026-12-22:** a 600 MB file across three 256 MiB blobs checked on the real Google Drive, 9 of 9
  (`scripts/live-bigfile-test.py`).
- **2026-12-22:** four additions (DESIGN.md §12 and §14). Google's weekly sign-out is shown and fixed
  in the app. An upload starts only with room for it plus 1 GiB. Uploads and backups wait out a lost
  connection of any length and continue from the blob that was cut off. Vaults can have a name.
- **2026-12-23:** license chosen: Apache 2.0 with the Commons Clause (`LICENSE`). Anyone may use and
  change LockTight, but not sell it. The app build copies the file into the app.
- **2026-12-23:** security audit of LockTight's own code, with 12 fixes and a test for each kind of
  attack. New failsafe: LockTight always leaves 5 GiB free on this Mac's disk, and the app says so
  when space is low (DESIGN.md §19). Checked afterwards by the owner: the mount smoke test passed, and
  `scripts/live-outage-test.py` passed 23 of 23 on the real Google Drive.
- **2026-12-23:** prepared as a beta for other people. A setup guide in the app and in
  [SETUP.md](SETUP.md), based on Google's personal mode; the window opens by itself on the first start;
  a clear message when the Drive API is off; license notices; an installer (`scripts/build-dmg.sh`);
  and a README that says the project was built with AI (DESIGN.md §12 and §14).
- **2026-12-23:** second review by a second developer, of commit `dc6ac3c`, with 11 findings. All are
  changed, each with a test (DESIGN.md §19). The main ones: a lost Finder edit can no longer empty a file
  in the vault; a file list that Drive lost can be put back after a restart; a new vault takes no files
  until its recovery kit is confirmed; an upload sends exactly the version that was reviewed;
  `verify --full` reads only from storage; a batch of Finder changes is one version or none. Testing the
  changes found one more problem, in the moment an upload ends, which is fixed too.
- **2026-12-23:** third review, of commit `ec1b1a8`, with 8 findings. All are changed, each with a test
  (DESIGN.md §19). The main ones: a Finder edit made before an update can no longer reach another file; an
  edit that was cut off is held back in every case; a file that is left out leaves nothing in the
  encrypted blobs; a vault takes no files unless this Mac has a record that its recovery words were shown;
  and "locked" is shown only when the process with the keys has ended.
- **2026-12-23:** fourth review, of commit `322c135`, with 21 findings. All are changed, each with a test
  (DESIGN.md §19). The main ones: a refused move changes nothing; a waiting Finder edit never replaces a newer
  version unasked; the automatic upload takes only complete files; Delete Vault asks about changes that were
  never uploaded; replaced recovery words are reported as stopped only if that is known; Clean Up does what
  its preview showed; a backup checks that its folder is the right one, and "latest" never means another
  version.
- **2026-12-24:** release review, of the source with those 21 changes before it was committed, with 4 findings. All are
  changed, each with a test (DESIGN.md §19). An incomplete backup never costs an older copy; a flush is not the end of a
  save; a deleted folder never takes along what came into it later; "latest" is shown before it replaces files. The
  review also asked for tests of power cuts, sleep and the app's windows. These and random histories of backups and of
  the Finder folder found 22 more problems, which are changed too. A package for an outside cryptographer is in
  [CRYPTO_REVIEW.md](CRYPTO_REVIEW.md).
- **2026-12-24 to 26:** tests in unusual situations, asked for by the owner. Files on this Mac that are damaged or set back in time, late
  lists and lost answers of Google Drive, disks that are full or pulled out, several programs and Macs at once, names in
  other spellings, 100,000 files, and files of more than 4 GiB. They found about 130 problems. All are changed but one that
  did not come back (DESIGN.md §19). The main ones: a damaged file list on this Mac can no longer reach the vault; Finder
  changes and backups survive damage to LockTight's own notes; a Mac that was set back does not delete newer backups; a file
  opens in Finder while its data is moved; and an upload into a large vault needs a tenth of the memory. The two small
  files that a new Mac needs first, the settings and the newest file list, now have two copies each, and each upload looks
  after them.
- **2026-12-26:** a vault whose files are gone for good can be removed from this Mac, asked for by the owner (DESIGN.md §16 and
  §19): **Remove from This Mac…** in the app and `locktight forget`. It changes nothing in storage, and first shows what only
  this Mac still has. Delete Vault now finishes a deletion that was cut off, and asks before it goes on without the newest
  file list.
- **2026-12-26:** a last round of tests before the owner uses LockTight every day. The Finder test showed that the folder could
  stop for 3 seconds while LockTight asked macOS which files are open, and that an automatic upload could give a wrong
  reason. Both are changed (DESIGN.md §19). The dropped-connection, pause and big-file tests passed on the real Google Drive,
  and Google sent a checksum after each upload. So did the sleep test, in which the Mac slept for 6 minutes during an upload
  and a download.
- **2026-12-26:** version 1.0.0, build 1. The owner named this state v1, before starting to use LockTight every day. It is still
  a beta: the outside review of the encryption is open.
- **2026-12-27:** improvements after version 1, asked for by the owner (DESIGN.md §14 and §19). The automatic lock waits for copies and
  downloads, and gives notice before. What is kept offline is remembered at once. LockTight offers to open at login, shows Korean
  names in old zip files, and can save a problem report without names.
- **2026-12-28 and 29:** the project is on GitHub, and **Local Sharing** is built (LOCAL_SHARING.md, DESIGN.md §14 and §19): folders of
  the open vault for a phone or another computer in the same network. It is off by default, and has not met other devices yet.
- **2026-12-30:** automatic uploads can start some time after the last change, asked for by the owner (DESIGN.md §14). The update from
  build 1 is tested with the installer that people have, and needs no migration (DESIGN.md §19). The new version passed three live
  tests on the real Google Drive.
- **2026-12-30, after the release of version 1.1.0:** GNOME Files and Infuse opened a shared folder in a real network. Finder on
  another Mac cannot without TLS 1.2, so the owner decided for a switch that allows it. It is off by default (DESIGN.md §14).
  This is version 1.1.1, build 3.
