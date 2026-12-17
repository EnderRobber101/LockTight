# LockTight architecture (Phases 1–2)

This describes what is built: the Rust core (`crates/locktight-core`) and the CLI
(`crates/locktight-cli`). The source of truth for intent is the project plan
(`pqc_gdrive_mac_final_plan.md`). Places where the implementation deliberately differs from it
are listed in [Deltas from the plan](#deltas-from-the-plan).

## Goals in one paragraph

Store files in your own Google Drive so that Google, or anyone who later obtains a copy of the
data, learns nothing about them. That covers file names, sizes, counts, folder structure and
contents, and it still has to hold against a future quantum computer. The Drive folder holds
only identically sized 256 MiB random-looking blobs, one encrypted catalog and two small
control files.

## Components

| Module | Responsibility |
|---|---|
| `crypto` | Key hierarchy, AES-256-GCM frame cipher, hybrid KEM (ML-KEM-1024 + X25519), hybrid signatures (ML-DSA-87 + Ed25519), Argon2id, BIP-39 recovery seed |
| `format` | Blob geometry, blob header, streaming `BlobBuilder` (parallel frame encryption) |
| `packer` | Reads files, splits into 4 MiB chunks, compresses in parallel, packs into blobs, streams uploads with bounded concurrency, seeds the Active Tail |
| `reader` | Range-read planner (coalesces nearby extents into ≤16 MiB slices), parallel fetch + decrypt, streaming SHA-512 verification, atomic file writes |
| `catalog` | SQLite schema and queries (nodes, extents, blobs, snapshots, meta) |
| `snapshot` | Encrypted, signed, size-padded catalog snapshot format |
| `vaultfile` | `vault.json` (on Drive) and the local passphrase-wrapped key file |
| `vault` | Commands (put/get/rm/undelete/mv/mkdir/verify/status), commit protocol, Drive sync, tail cache |
| `maintenance` | GC and Locality-First Best-Fit defrag |
| `lease` | Single-writer lease (`lock.json`) |
| `preflight` | The Pre-Flight Diff shown before every mutation |
| `backend/{local,drive,faulty}` | Storage backends: a local folder (stands in for Drive), Google Drive v3, and a fault injector for tests |

## Key hierarchy

```
24-word recovery kit (BIP-39, 256-bit seed)            ← paper, never stored
  └─ HKDF → ML-KEM-1024 seed + X25519 secret  (recovery keypair)
        public half → vault.json on Drive
        └─ opens recovery_envelope in vault.json ──► MK (256-bit master key)

passphrase ──Argon2id (1 GiB, t=3, p=4)──► KEK ──wraps──► MK   (local key file, this Mac only)

MK ─HKDF-SHA-512─┬─ blob key       salt = blob_id            info "locktight/blob/v1"
                 ├─ catalog key    salt = per-snapshot salt  info "locktight/catalog/v1" ‖ vault_id
                 ├─ config MAC key                            info "locktight/config-mac/v1"
                 └─ signing keys   ML-DSA-87 + Ed25519 seeds  info "locktight/sig/…/v1"
```

* **Recovery-kit-only model** (decision of 2026-12-16). Drive never holds anything derived from
  the passphrase, so getting the Drive data doesn't enable an offline passphrase-guessing attack.
  A new Mac needs the 24 words. The passphrase only unlocks the key file on a Mac that already
  has it.
* **Hybrid KEM combiner** (X-Wing style): the KEK is HKDF over both shared secrets and is bound
  to both ciphertexts, both recipient public keys and the AAD. Breaking one primitive (X25519 to
  a quantum computer, or a future flaw in ML-KEM) is not enough.
* **Signing keys are derived from MK.** Verification never trusts a public key read from Drive.
* KDF labels are fixed protocol constants. Renaming the app does not change them.

## Blob format

```
header (64 B, cleartext, AAD of every frame):
  "LTB1" | suite u16 | flags u16 | blob_id [16] | zero [40]
frames: AES-256-GCM, 64 KiB plaintext + 16 B tag each,
        nonce = 0u32 ‖ frame_index u64,  AAD = header ‖ frame_index
```

The last frame is shortened so the blob is exactly `blob_size` bytes. For 256 MiB that is 4,094
full frames plus one frame of 65,488 bytes, a plaintext capacity of 268,369,872 bytes. Unused
capacity is zero-filled *before* encryption, so a half-empty blob is indistinguishable from a
full one. Each blob has a fresh random `blob_id` (a UUIDv4, which is also its Drive file name),
hence a unique key, so the fixed nonce scheme is safe. Any byte of any file can be read by
fetching just the frames that cover it (HTTP Range).

**Data layout inside blobs.** Files are cut into 4 MiB chunks. Each chunk is compressed with zstd
independently, and only if that saves at least 3% and the extension isn't a known-compressed
format (jpg, mp4, zip…). Chunks are appended back to back, and a chunk may straddle a blob
boundary (`ZSTD_CONT`, or two independent `NONE` pieces). The catalog's `extents` table maps
`(node, file_offset)` to `(blob_id, blob_offset, stored_len, compression)`. Every file also
records its SHA-512, checked on every download.

## Active Tail

Exactly one partially filled blob may exist (`ACTIVE_TAIL`). Its plaintext is cached on this Mac
(`tail.bin`, verified by SHA-512 against `state.json`). A new upload is handled like this:

1. A new blob with a fresh `blob_id` is *seeded* with the old tail's plaintext, copied byte for
   byte. Offsets are unchanged, so existing extents only get their `blob_id` updated.
2. The new data is appended. Full blobs are sealed and the remainder becomes the new tail.
3. The old tail is marked `PENDING_GC` and deleted from Drive only after the new catalog
   snapshot is safely uploaded.

Nothing is re-downloaded. If `tail.bin` is missing, only the used frames are fetched.

The cost of this design is that every commit that touches the tail uploads a full 256 MiB blob.
Batching many files into one `put` amortises it. Phase 3's write-back staging batches Finder
writes for the same reason.

## Catalog snapshots

```
header (128 B, cleartext, authenticated):
  "LTC1" | suite | flags | version u64 | parent u64 | created_at | salt [32] |
  padded_len u64 | vault_id [16] | zero
body:  AES-256-GCM frames over  zstd_len u64 ‖ zstd(SQLite) ‖ zero padding
sig:   Ed25519 (64 B) ‖ ML-DSA-87 (4,627 B)  over SHA-512(header ‖ body)
```

`padded_len = max(1 MiB, next_power_of_two(content))`, so the size reveals only a coarse bucket.
Two snapshots are kept on Drive (`snap_<version>.bin`).

## Commit protocol (crash safety)

Every mutating command runs:

1. **Lease:** write `lock.json` (holder = random install id, nonce, expiry), wait the settle
   time, re-read and confirm it's still ours. A background task refreshes it every lease/3.
2. **Sync down:** reconcile with the newest snapshot on Drive (see below).
3. **Upload data:** pack and upload new blobs. A crash here leaves only unreferenced blobs
   (removed by `gc`).
4. **Local commit:** one SQLite transaction, `version + 1`, plus a fresh random `commit_id`.
5. **Publish:** upload the encrypted, signed snapshot, refusing if Drive already has a version
   ≥ ours that we didn't write.
6. **Clean up:** delete `PENDING_GC` blobs and snapshots beyond the retention count.

**Sync-down rules.** `l` is the local version, `r` the newest on Drive, `uploaded` the newest
version this Mac knows it published.

| Situation | Action |
|---|---|
| `r > l` | Download, verify signature and vault id, replace local catalog. Error if `r` is below this Mac's high-water mark (rollback). |
| `r < l`, `uploaded < l` | Our commit never got published (crash between 4 and 5): upload it now. |
| `r < l`, `uploaded = l` | Error: snapshots on Drive were removed or rolled back. |
| `r = l`, `uploaded < l` | Download Drive's v`r` and compare `commit_id`. **Same:** it is ours (crash after upload, before recording it). **Different:** another Mac published while ours never reached Drive, so adopt theirs. Our unpublished commit is discarded and its blobs become orphans for `gc`. |

The last row closes a hole found while building the chaos tests. Without it, a Mac that
crashed before publishing could later build on its own divergent catalog and silently drop the
other Mac's changes.

Plans (`plan_put`, `plan_rm`, `plan_gc`, `plan_defrag`) record the catalog version they were
made against. Execution refuses if the catalog moved in between, so the Pre-Flight Diff the
user approved is exactly what runs.

## Deletion, GC and defrag

* `rm` is a soft delete. All nodes deleted together share one **unique** deletion stamp, so
  `undelete` restores exactly that batch even if several deletes happened in the same second.
  Overwrites soft-delete the previous version the same way.
* `gc [--older-than 30d]` purges soft-deleted nodes. It deletes blobs no extent references any
  more, and **orphans**: blobs on Drive the catalog doesn't know (left by crashes). Orphans are
  deleted only if they were in the approved plan and the catalog hasn't changed since.
* `defrag [--threshold 0.2] [--path P]` rewrites sealed blobs whose reclaimable share (dead data
  plus padding) exceeds the threshold. It always folds in the Active Tail and can also make a
  folder contiguous. Chunks are re-packed **Locality-First Best-Fit**: grouped by folder, whole
  folders that fit in the remaining space go first. Before committing, every affected file is
  read back through the new layout and its SHA-512 verified **inside the open transaction**. On
  any mismatch it rolls back and deletes the new blobs. Soft-deleted files count as live, so
  `undelete` still works after a defrag.

## What Google (or anyone with the Drive data) can see

* That you use LockTight, plus the vault id, the number of 256 MiB blobs (your stored volume to
  within 256 MiB) and when writes happen.
* The catalog snapshot's size bucket (a power of two, minimum 1 MiB) and the number of commits.
* Nothing about file names, sizes, counts, types, folder structure or contents.

What they **cannot** do without the 24 words or the MK:

* Decrypt anything: AES-256-GCM, with the MK sealed by ML-KEM-1024 + X25519.
* Modify, reorder or swap blobs undetected. Every frame is authenticated and bound to its
  `blob_id`, and every file is SHA-512 checked.
* Forge a catalog. It is encrypted under an MK-derived key and signed with MK-derived ML-DSA-87
  + Ed25519.
* Roll this Mac back to an older catalog without it being reported (local high-water mark).

What they **can** do: delete or withhold data (keep backups), and roll a **brand-new** Mac back
to an older snapshot (a fresh Mac has no high-water mark to compare against).

**Trusted Mac assumption (from the plan).** The local catalog (`catalog.db`) and the tail cache
are plaintext on disk, protected by macOS FileVault and folder permissions (0700/0600). The MK
on disk is wrapped with Argon2id. In memory, key material is `mlock`ed and zeroized on drop.

## Google Drive client

* REST v3 with your own OAuth client, PKCE loopback sign-in, scope `drive.file`, and the refresh
  token kept in the Keychain. See [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md).
* Blob uploads use **resumable sessions** in 32 MiB chunks (multiples of 256 KiB, as Drive
  requires). After a lost response the client asks the session how many bytes Drive actually
  has (`Content-Range: bytes */N`) and resumes from there. It never blindly re-sends.
* Downloads are HTTP `Range` requests. If a server ignores `Range`, the client slices locally.
* 429, 5xx and `rateLimitExceeded` errors are retried with exponential backoff and jitter. A 401
  triggers one token refresh.
* Folder creation is safe against lost responses: look again before re-creating, and lookups
  use `orderBy=createdTime` so every Mac picks the same folder if a duplicate ever exists.
* Blobs are spread across 256 shard folders (`blobs/00`…`ff`) to keep listings fast.

## Tests

| Suite | What it proves |
|---|---|
| unit tests (11) | Frame cipher round-trip and tamper detection, hybrid KEM, hybrid signatures, recovery-word checksum, blob geometry, catalog tree ops, snapshot round-trip and padding, vault.json + key file, best-fit ordering |
| `roundtrip` | End-to-end put/get/overwrite/rm/undelete/verify/unlock/recover on the local backend |
| `chaos` | 4 seeds × 120 ops by default (set `CHAOS_OPS` for more). Random puts, overwrites, deletes, undeletes, moves, GC, defrag and reopens against a backend that injects 3% transient failures and random **crashes** (every call fails from a random point). After every step, contents are compared bit for bit with a model, and a crashed operation must leave exactly the before- or after-state. At the end there are no orphans or pending blobs, and a fresh Mac recovers everything from the 24 words. 20 seeds at 200–300 ops (4,400 operations, 114 simulated crashes) were run during development, all passing. |
| `multimac` | Lease exclusion and forced takeover. An unpublished commit loses to another Mac's snapshot with the same version number. An uploaded-but-unrecorded snapshot is recognised as our own. A pending commit is published by the next write. |
| `fake_drive` | The real `DriveBackend` against an in-process fake of Drive v3 that injects 5xx/429/403 errors, **responses lost after the server applied the request**, partially persisted chunks, ignored `Range` headers and revoked tokens. Covers a full vault lifecycle, a second Mac finding and recovering the vault with no cached layout, each failure mode in isolation, and the PKCE loopback sign-in including a forged redirect. |
| `large` (ignored) | Production 256 MiB blobs with a 650 MB file: exactly 3 blobs of exactly 256 MiB, bit-exact restore. |

Measured on the development Mac (M5 Pro, release build, local backend):

* AES-256-GCM over one 256 MiB blob: 55 ms encrypt (4.9 GB/s), 8 ms parallel decrypt.
* 650 MB put (read, hash, compression check, encrypt, write): **824 MB/s**. Get with SHA-512
  verification: **1,322 MB/s**. A full verify: 1,950 MB/s.
* So on a 1 Gbps link (~118 MB/s) the network, not the CPU, is the limit.

## Deltas from the plan

| Plan | Implementation | Why |
|---|---|---|
| Catalog snapshot size unspecified | Padded to power-of-two buckets ≥ 1 MiB | Otherwise the snapshot size leaks the file count |
| Whole-file zstd | Independent 4 MiB zstd chunks | Random access (Phase 3 Finder reads), parallel compression, bounded memory |
| Signatures for catalog integrity | Signatures **plus** a local high-water mark | A valid but *old* signed snapshot is a rollback; only local state can detect it |
| Single-writer via `snapshot_version` | `lock.json` lease + newer-snapshot check + per-commit id | Version numbers alone can't tell two Macs' "v7" apart |
| Upload per change | Uploads batched per command, tail seeded locally | Limits the 256 MiB-per-commit cost |
| Drive scope not specified | `drive.file` and a visible `LockTight/` folder | Least privilege, non-sensitive scope (no Google review) |
| "Audited PQC libraries" | RustCrypto `ml-kem` 0.3 / `ml-dsa` 0.1 (pure Rust, FIPS 203/204, **not independently audited**) behind `crypto.rs` | Builds and runs everywhere today. Swapping to `aws-lc-rs` (FIPS-validated ML-KEM) is contained to one module. Recommended before storing irreplaceable data. |
| Recovery by passphrase or kit | Recovery kit only | Decided by the owner: nothing passphrase-crackable on Drive |
| NFSv3 mount (Phase 3) | Not built yet. Planned hardening: one-shot MOUNT plus HMAC'd file handles | Phase 3 |

## Known limitations / next steps

* **Live Google Drive is untested**: everything Drive-specific was verified against the fake
  server. First live run: follow [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md), then try a
  small `put`/`get`/`verify --full`.
* Real 1 Gbps throughput on Drive is not yet measured (`--upload-concurrency`,
  `--download-concurrency`).
* Each commit that touches the Active Tail uploads 256 MiB (design trade-off, see above).
* Phase 3: hardened NFSv3 mount, RAM/SSD caches, Standard/Slow Internet modes. Phase 4: SwiftUI
  menu-bar app.
