# LockTight architecture (Phases 1–4)

This describes what is built: the Rust core (`crates/locktight-core`), the Finder mount
(`crates/locktight-mount`, Phase 3), the CLI (`crates/locktight-cli`) and the Mac app (`app/`,
Phase 4). The source of truth for intent is the project plan
(`pqc_gdrive_mac_final_plan.md`). Places where the implementation deliberately differs from it
are listed in [Deltas from the plan](#deltas-from-the-plan).

## Goals in one paragraph

Store files in your own Google Drive so that Google, or anyone who later obtains a copy of the
data, learns nothing about them. That covers file names, sizes, counts, folder structure and
contents, and it still has to hold against a future quantum computer. The Drive folder holds
only identically sized 256 MiB random-looking blobs (data and parity, indistinguishable), one
encrypted catalog and two small control files.

## Components

| Module | Responsibility |
|---|---|
| `crypto` | Key hierarchy, AES-256-GCM frame cipher, hybrid KEM (ML-KEM-1024 + X25519), hybrid signatures (ML-DSA-87 + Ed25519), Argon2id, BIP-39 recovery seed |
| `format` | Blob geometry, blob header, streaming `BlobBuilder` (parallel frame encryption) |
| `packer` | Reads files, splits into 4 MiB chunks, compresses in parallel, packs into blobs, streams uploads with bounded concurrency, seeds the Active Tail |
| `reader` | Range-read planner (coalesces nearby extents into ≤16 MiB slices), parallel fetch + decrypt, streaming SHA-512 verification, atomic file writes |
| `catalog` | SQLite schema and queries (nodes, extents, blobs, snapshots, meta) |
| `snapshot` | Encrypted, signed, size-padded catalog snapshot format |
| `names` | Keyed, random-looking file names (AES-256 PRP): only the vault can tell what each file is |
| `vaultfile` | Vault config (`vault.json` on the Mac, sealed to the recovery kit on Drive) and the local passphrase-wrapped key file |
| `vault` | Commands (put/get/rm/undelete/mv/mkdir/verify/status), commit protocol, Drive sync, tail cache |
| `maintenance` | GC and Locality-First Best-Fit defrag |
| `parity` | GF(2⁸) arithmetic, the RAID-6 Reed–Solomon code (P and Q), incremental fold/unfold, rebuild of one or two lost blobs, parity masking, the per-command parity transaction |
| `stripes` | Keeps parity in step with put, gc and defrag: the open stripe's cache on this Mac, parity upload under fresh names, catalog bookkeeping, the parity audit |
| `check` | The resumable Full Check (`locktight check`): data-use plan, pause/continue, rate limit, sampling, streaming file hashes, parity comparison, the saved report |
| `repair` | `locktight repair`: finds damage (listing + last check), rebuilds from the stripe, verifies, re-uploads |
| `control_files` | The settings and the file list on storage: finds every copy, and replaces a damaged one safely |
| `kit` | The recovery kit's text file, and its confirmation before a vault takes files |
| `writer` | The designated writer, takeover, and putting back a file list that storage lost |
| `lease` | Single-writer lease, encrypted on Drive |
| `preflight` | The Pre-Flight Diff shown before every mutation, including files left out because they cannot be read |
| `progress` | Progress counters, and `JobControl`: the pause, continue and stop switch of a running upload |
| `attrs` | Finder tags and other extended attributes, and the `._name` companion files macOS uses for them on the mount |
| `stable` | Reads a file as it was at one moment: compares size and time before and after, and reads from an APFS clone when they differ |
| `restore_names` | Names for restored files that the disk would see as the same (`report (2).txt`) |
| `power` | Asks macOS not to sleep from idleness while data moves |
| `memory` | The program's allocator: blocks of 1 MiB and more go back to macOS as soon as they are freed |
| `local_blob` | Reads the Active Tail's plaintext from `tail.bin`, with a checksum for each MiB |
| `backend/{local,drive,faulty}` | Storage backends: a local folder (stands in for Drive), Google Drive v3, and a fault injector for tests |

The Finder mount (`locktight-mount`):

| Module | Responsibility |
|---|---|
| `mount` | Start and stop: build the filesystem, run the NFS server on 127.0.0.1, call `mount_nfs`, unmount (with fallbacks), background tasks, crash leftovers |
| `fs` | The merged view (catalog + staged changes) and every NFS operation: lookup, read, write, create, mkdir, symlink, rename, remove, setattr, readdir; HMAC'd file handles; pins and discard |
| `stage` | The staging overlay: a SQLite table of changed items plus their data files on the SSD, and which of them are incomplete |
| `place` | One mount per folder and per vault, with a lock held as long as the mount runs |
| `commit` | Turns staged changes into the Pre-Flight Diff, catalog operations and uploads, and then back into a clean overlay that keeps every file id the Mac holds |
| `data` | Random-access reads: page lookup in RAM, the Active Tail, the SSD cache, then Drive; read-ahead and folder prefetch |
| `cache` | The RAM cache (byte-capped LRU) and the SSD page cache (ciphertext pages, SQLite index, LRU, pins, idle eviction) |
| `zip` | Zip Central Directory parsing (ZIP64 too), stored and deflated entries read in place |
| `ino` | File id layout: catalog nodes, staged items, zip entries |
| `control` | The control socket the CLI and the app use while mounted (status, changes, commit, upload, upload pause, resume and stop, check, repair, pin, mode, cache, sync, unmount), with background jobs and their live progress |
| `actor` | Runs the vault (whose futures are not `Send`) on its own thread |

## Key hierarchy

```
24-word recovery kit (BIP-39, 256-bit seed)            ← paper, never stored
  └─ HKDF → ML-KEM-1024 seed + X25519 secret  (recovery keypair)
        public half → names and seals the vault config on Drive
        └─ opens the sealed config on Drive ──► config + MK (256-bit master key)

passphrase ──Argon2id (1 GiB, t=3, p=4)──► KEK ──wraps──► MK   (local key file, this Mac only)

MK ─HKDF-SHA-512─┬─ blob key       salt = blob_id            info "locktight/blob/v1"
                 ├─ catalog key    salt = per-snapshot salt  info "locktight/catalog/v1" ‖ vault_id
                 ├─ config MAC key                            info "locktight/config-mac/v1"
                 ├─ name key       (AES-256 PRP for names)    info "locktight/names/v1"
                 ├─ lease key      salt = per-write salt      info "locktight/lock/v1" ‖ vault_id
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

## What is on Google Drive

Everything lives in **one flat folder**, `My Drive/LockTight/`, with no subfolders. Every file
has a name that looks like a random UUID, and every byte of every file is ciphertext or random:
no magic numbers, no JSON, no version numbers, no vault ids. Google sees only:

| File | Size | Readable to Google |
|---|---|---|
| Blobs | exactly 256 MiB | nothing |
| Parity (2 per group of up to 40 blobs) | exactly 256 MiB | nothing; indistinguishable from blobs |
| Catalog snapshots (2 kept) | a power of two, at least 1 MiB | nothing |
| Vault config | exactly 1 MiB | nothing |
| Lease | exactly 1 MiB | nothing |

`locktight inspect` prints this list as Google sees it, plus what each file is (decoded locally).

**Keyed names.** `name = UUID-format(AES-256_k(prefix ‖ kind ‖ payload))`. One AES block is a
pseudorandom permutation, so names look random and never collide. The vault decrypts names to
recognise its own files: blobs (payload random; the 16-byte name *is* the `blob_id`), snapshots
(payload = version), the lease, parity objects (payload random, fresh on every upload). The key comes from MK, so several vaults can share the folder
without seeing each other's files. The config's name uses a key derived from the recovery public
key instead, so the 24 words alone find it.

**Vault config on Drive:** `ML-KEM-1024 ct ‖ X25519 ephemeral key ‖ AES-256-GCM(padded JSON)`,
sealed to the recovery key. It holds the parameters and the master key. Each Mac keeps a plain
copy (`vault.json`, Trusted Mac) and never needs the sealed one again after setup.

**Lease on Drive:** `salt ‖ AES-256-GCM(HKDF(MK, salt), padded JSON {install id, nonce, expiry})`.

## Blob format

```
header (64 B, AAD of every frame):
  blob_id [16]  (= the file name)
  AES-256-GCM(blob key, nonce index = u64::MAX, AAD = blob_id):
      "LTB1" | suite u16 | flags u16 | zero [24]          (32 B + 16 B tag)
frames: AES-256-GCM, 64 KiB plaintext + 16 B tag each,
        nonce = 0u32 ‖ frame_index u64,  AAD = header ‖ frame_index
```

The last frame is shortened so the blob is exactly `blob_size` bytes. For 256 MiB that is 4,094
full frames plus one frame of 65,488 bytes, a plaintext capacity of 268,369,872 bytes. Unused
capacity is zero-filled *before* encryption, so a half-empty blob is indistinguishable from a
full one. Each blob has a fresh `blob_id` (a keyed name, see above, which is also its file
name), hence a unique key, so the fixed nonce scheme is safe. Header fields use a nonce index
no frame can reach. Any byte of any file can be read by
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
header (128 B, authenticated):
  salt [32] ‖ AES-256-GCM(catalog key, AAD = salt):
      "LTC1" | suite | flags | version u64 | parent u64 | created_at | vault_id [16] | zero
body:   AES-256-GCM frames over  zstd_len u64 ‖ zstd(SQLite) ‖ zero padding
sig:    AES-256-GCM of Ed25519 (64 B) ‖ ML-DSA-87 (4,627 B), signed over SHA-512(header ‖ body)
filler: random bytes up to the file size
```

The file size is a power of two of at least 1 MiB (the same class as the config and lease), so
it reveals only a coarse bucket and not the file type. The body length is a function of the file
size, so no length field is stored in the clear. Two snapshots are kept on Drive.

## Commit protocol (crash safety)

Every mutating command runs:

0. **Local lock and writer check:** take `vaults/<id>/write.lock` (`flock`), shared by the
   mount, the CLI and every job, so a second operation fails with "busy" before writing. Only the
   designated writer recorded in the catalog may continue; a Mac set up from the recovery kit is
   read-only until `writer take-over` (see "Single writer" below).
1. **Lease:** write the encrypted lease (holder = random install id, nonce, expiry), wait the settle
   time, re-read and confirm it's still ours. A background task refreshes it every lease/3. A lease that
   ran out, for example while the Mac slept, counts again only after it was renewed and read back.
2. **Sync down:** reconcile with the newest snapshot on Drive (see below).
3. **Upload data:** pack and upload new blobs. Each one is compared with the size and the SHA-256 that
   Google reports for the stored file; a copy that arrived wrong is removed and sent again. If there is no
   checksum in Google's answer, only the size is compared. A crash here leaves only unreferenced blobs
   (removed by `gc`).
4. **Local commit:** one SQLite transaction, `version + 1`, plus a fresh random `commit_id`.
5. **Publish:** upload the encrypted, signed snapshot, refusing if Drive already has a version
   ≥ ours that we didn't write. It is always sent as a file of its own, never over one that is there.
   Before it is sent again, and once more after it arrived, LockTight looks at what storage has. If another
   Mac published the same or a newer version meanwhile, ours is taken back (`tests/sleep.rs`).
6. **Clean up:** delete `PENDING_GC` blobs and snapshots beyond the retention count.

**Sync-down rules.** `l` is the local version, `r` the newest on Drive, `uploaded` the newest
version this Mac knows it published.

| Situation | Action |
|---|---|
| `r > l` | Download, verify signature and vault id, replace local catalog. Error if `r` is below this Mac's high-water mark (rollback). |
| `r < l`, `uploaded < l` | Our commit never got published (crash between 4 and 5). Opening and `sync` only report it (`PendingWork`); `resume` publishes it after its own preview and token. |
| `r < l`, `uploaded = l` | Error: snapshots on Drive were removed or rolled back. |
| `r = l`, `uploaded < l` | Download Drive's v`r` and compare `commit_id`. **Same:** it is ours (crash after upload, before recording it). **Different:** another Mac published while ours never reached Drive, so adopt theirs. Our unpublished commit is discarded and its blobs become orphans for `gc`. |

The last row closes a hole found while building the chaos tests. Without it, a Mac that
crashed before publishing could later build on its own divergent catalog and silently drop the
other Mac's changes.

Plans (`plan_put`, `plan_rm`, `plan_gc`, `plan_defrag`) record the catalog version they were
made against. Execution refuses if the catalog moved in between, so the Pre-Flight Diff the
user approved is exactly what runs.

**Finder upload approval** (`locktight-mount/src/commit.rs`). The preview token is the first
8 bytes of a SHA-512 over the commit id, every field of every staged row and the identity of every
destination (node id, type, size, mtime, SHA-512, deleted state, or empty). `commit_staged` checks
it before any lock, then takes `hold_write` (lock, lease, read-only sync), re-prepares, and checks
the token and the scheduled upload's `max_replaced_or_deleted` limit again. Any difference →
`Error::Stale` and nothing is written. A new file over an existing vault file is listed as
Overwritten.

**Single writer** (`writer.rs`, `write_gate.rs`). The catalog meta key `writer` holds the install
id of the one Mac that writes. `create` claims it; `recover` marks the install new, so it starts
read-only (`Error::ReadOnly`). `take_over_writer(token, other_mac_stopped)` needs the owner's
confirmation and is refused while another holder's lease is live, even with `--force-unlock`. The
lease refresher marks the lease lost if the record is no longer ours, `confirm()` runs before
publishing, and `release` clears only our own record. `plan_catalog_recovery` /
`recover_catalog_from_local` put this Mac's catalog back when the current one on Drive is damaged or
missing. `CatalogRecovery` opens the vault for this from the Mac's files alone, because an ordinary unlock
refuses then. What goes back is `snapshot.last`, the signed snapshot as it was published, byte for byte and
under its own version. If that copy is missing, the working catalog is signed again.

**Control files** (`control_files.rs`). The sealed config and the current snapshot are replaced by creating
an object of its own next to the damaged one, reading it back by its id, and then trashing the damaged one by
its id. Readers try every copy and use one that verifies.

**Recovery kit** (`kit.rs`). Until `confirm_recovery_kit(words)` has opened the sealed config from storage
with the words, every change that adds files fails with `Error::KitPending`. What counts is a record in
`state.json` that names the vault and its current config (`KitState::Confirmed`). A missing, damaged or
older `state.json` has none, so the state is `Unknown` and the vault takes no files. It still opens, can
be read and restored, and `kit confirm` settles it. A setup that stopped half-way is `Unfinished`.
`new_recovery_kit` makes new words and a second config object sealed to them. The earlier config stays
until one of the two is confirmed, so working words are never replaced without a proof of the new ones.
It is refused for a confirmed kit, and needs `--replace` while the state is unknown.

The names of all settings files that were ever made for a vault are also in the encrypted catalog
(`recovery_kits`: names, whether the list is complete, and the catalog version made for it). `kit new`
publishes that list under the lease before it writes the new file. So a lost `state.json` does not hide an
earlier kit. A confirmation first checks the new settings, then moves exactly the recorded files to the
trash, and lists the folder again to see that they are gone. It returns `EarlierWords`: `none`, `stopped` or
`unconfirmed`. The last one means that a recorded file is still there, that this Mac is not the writer, or
that the list is not complete and there is an unknown file that could be a settings file. That file is left
alone.

**Previews and approvals** (`approval.rs` in the mount, `writer.rs`, `repair.rs`). A preview that is kept
until it is approved gets a random number, and a newer preview makes it worthless. A plan that is made
again on approval is compared as a whole with a hash of everything it said and of the vault's commit.
The hash of Restore File List includes every missing object and every file it affects.

## Deletion, GC and defrag

* `rm` is a soft delete. All nodes deleted together share one **unique** deletion stamp, so
  `undelete` restores exactly that batch even if several deletes happened in the same second.
  A path alone means the most recent deletion there. The app names an item by its lasting identity and its
  deletion stamp (`DeletedId`), so another version at the same path is never restored in its place.
  `restore_first` names the outermost deleted folder that has to come back before it.
* **Changes to the file list alone** (`mkdir`, `mv`, `undelete`) are an `EditPlan`: made, shown, and applied
  only to the version of the vault that it was made for.
* **One place each** (`one_place_each`): an upload in which two different things would get one path is
  refused before anything is sent. Folders with one name become one. Names that differ only in how accents
  are written count as one, unless they lie side by side on a disk that tells them apart.
  Overwrites soft-delete the previous version the same way.
* `gc [--older-than 30d]` purges soft-deleted nodes. It deletes blobs no extent references any
  more, and **orphans**: blobs on Drive the catalog doesn't know (left by crashes). Orphans are
  deleted only if they were in the approved plan and the catalog hasn't changed since.
* It also moves **strays** to the Drive trash (`classify_leftovers` in `maintenance.rs`), each a
  file whose name decodes with this vault's keys:
  * *Duplicate:* a second file under the name of a blob or parity file the catalog records with
    another Drive id, while the recorded copy is there (Drive allows two files with one name).
  * *Odd size:* a blob or parity name the catalog doesn't know, not exactly one blob long.
  * *Old snapshot:* a catalog snapshot older than the retained ones, once this Mac's newest is
    uploaded.

  Names that don't decode (another vault's, a backup's, the user's files) are only counted and
  shown as "left alone"; so are the recovery-sealed config, the lease and anything already queued
  for deletion. Strays are re-classified under the lease just before trashing, and the plan
  token covers them, so the preview is exactly what happens.
* `defrag [--threshold 0.2] [--path P]` rewrites sealed blobs whose reclaimable share (dead data
  plus padding) exceeds the threshold. It always folds in the Active Tail and can also make a
  folder contiguous. Chunks are re-packed **Locality-First Best-Fit**: grouped by folder, whole
  folders that fit in the remaining space go first. Before committing, every affected file is
  read back through the new layout and its SHA-512 verified **inside the open transaction**. On
  any mismatch it rolls back and deletes the new blobs. Soft-deleted files count as live, so
  `undelete` still works after a defrag. Blobs without parity are rewritten too. If the open stripe loses all its
  old members, it stays with the new ones: the old parity is on this Mac, so taking them out downloads nothing.
* Clean Up with repacking plans the repacking on the catalog as it will be after the removal
  (`plan_defrag_after`, in a transaction that is always rolled back). The token covers every piece that is
  moved, the bytes and the parity transfers. After the removal it is planned again, and left out if it is
  not the approved work (`repack_left_out`).
* GC and defrag **delete** garbage blobs and old snapshots outright; they do not go to the Drive
  trash. Two commands use the trash instead (`Backend::trash`; the local backend uses
  `LockTight/.trash`), so the user can restore what they removed for 30 days:
  * `destroy` first lists what is only on this Mac (`pending::inventory`, which reads the staging database
    and changes nothing). With `--save-unsent-to` it copies that and compares every copy; with
    `--discard-unsent` it goes on; without either it ends with status 7. Then it takes the lease, and trashes every file whose name decodes with this vault's
    keys plus the config sealed to its recovery kit: blobs and snapshots first, then the
    config, then the lease (after its refresher has stopped). Only then is the vault removed
    from this Mac, so an interrupted run can be finished by running it again. Restoring the
    files from the trash and running `recover` with the 24 words brings back what had been uploaded.
  * `drive old-folders --trash` trashes folders that the pre-release layout
    (`LockTight/vault-<id>/blobs/..`) left inside the LockTight folder. The current layout
    never makes subfolders, and `drive.file` hides folders the user made, so only leftovers
    are listed.

## Parity, check and repair (Phase 2.5)

**Code.** Sealed blobs are grouped into *stripes* (shown to users as "groups") of up to `k = 40`
blobs, each with `m = 2` parity objects: `P = ⊕ Dᵢ` and `Q = ⊕ gⁱ·Dᵢ` over GF(2⁸) (polynomial
0x11D, `g = 2`), byte by byte over the blobs' stored ciphertext. Any `m` lost blobs of a stripe
can be rebuilt: one from P (or Q), two from P and Q together. Empty positions of a partly filled
stripe are virtual zero blobs, never stored. Per vault: `init --parity K+M`, `parity K+M|off`.

**Kept current without re-reading data.** The packer feeds every upload chunk of a new blob into
the open stripe's parity as it streams (`P ⊕= B`, `Q ⊕= gⁱ·B`). The open stripe's parity lives
unmasked on this Mac (`<vault>/parity/open-{p,q}.bin`), recorded in the local state with the
catalog's parity object ids and SHA-512s; it is trusted only when both match. Without a valid
copy, new blobs start a new stripe and the old one is closed, so nothing is downloaded. The
Active Tail is not covered (it changes on every write); when the final blob of a put stays the
tail, it is folded back out. At the end of a command the changed parity is uploaded under fresh
keyed names, recorded in the same catalog commit as the data, and the replaced objects are
queued in `pending_deletes` and deleted once the snapshot is uploaded. `gc` and `defrag` take
leaving blobs out of their stripe the same way (download the blob, check every frame tag, fold
it out); a stripe that loses all members is dropped without any download.

**Masking.** Before upload, parity is XOR-ed with AES-256-CTR under
`HKDF(MK, salt = parity object id, "locktight/parity/v1")`. Without this, a one-member stripe's
P would be a byte-exact copy of its blob. The catalog records each parity object's SHA-512
(parity has no frame tags of its own).

**Full Check (`check`).** Downloads every object in stripe order. Each blob's frames are
decrypted in memory and failures recorded per frame; clean blobs are folded into scratch parity
and compared with the stripe's stored P and Q. File SHA-512s are computed from chunks as their
blobs pass, in any order: the serialized hash state and out-of-order pieces are saved with the
progress. Progress is saved after each object, so Ctrl-C, `check --pause` from another
terminal, or quitting pauses it, and running it again continues; a vault change in between adds
new objects and drops removed ones. `--sample 5%`, `--max-rate`, `--restart`. Nothing is
changed. The report (`<vault>/check/report.json`) lists damaged blobs and frames, damaged
parity, and the affected files by path.

**Repair (`repair`).** Damage comes from the listing (missing or wrong-size objects) and the
last check. Per stripe, `plan_rebuild` picks which members and parity to read; when only frames
are damaged, only those byte ranges are read from the other members (a few MiB, not 10 GiB).
Members used to rebuild parity are checked frame by frame on the way. Every rebuilt blob must
pass its header and every frame tag, and every file with bytes in it must match its SHA-512,
before anything is uploaded. A rebuilt blob is byte-identical to the original (deterministic
encryption from its id), so it is uploaded under its original name after the damaged copy is
moved to the trash; parity and extents stay valid. Rebuilt parity gets a fresh name and the old
object goes to the trash. A lost Active Tail is re-uploaded from this Mac's copy. More damage
than a stripe's parity covers leaves that stripe untouched and lists the affected files.

## Finder mount (Phase 3)

`locktight mount` serves the vault over NFSv3 from inside the `locktight` process and mounts it
with macOS's built-in NFS client. No kernel extension and no macFUSE are needed.

**Hardening.**
* **Listener:** the server listens only on `127.0.0.1`, on a random port.
* **Mountpoint:** set to `0700`, owned by the user. The root of the mount is also reported as
  `0700`.
* **One mount per session:**
  * Each session has a fresh random 256-bit export path. MOUNT answers only while LockTight's
    own mount call runs, and EXPORT lists nothing.
  * File handles are the file id plus an HMAC-SHA512 tag under a per-session key, so handles
    from an earlier session, or forged ones, get STALE.
* **Caller check:** RPCs are accepted only from the user's uid, or from root (`mount_nfs` is
  setuid root). AUTH_UNIX credentials are self-declared, so this keeps out honest clients of
  other users; the export path and handle MACs are the real protection.
* **Name in Finder:** LockTight calls `mount(2)` itself with the kernel's XDR mount arguments
  (`crates/locktight-mount/src/nfs_args.rs`), giving the server the name "LockTight" apart from
  its address (127.0.0.1) and a fixed "mounted from" of `LockTight:/<mount folder name>`. Finder
  then shows "LockTight" in its sidebar and as the volume name, instead of "127.0.0.1" and the
  secret export path (OrbStack does the same). If the kernel refuses that call, `mount_nfs` is
  used instead: same behavior, shown as 127.0.0.1.
* **Options:** `soft,intr` with tuned timeouts, so a stuck server cannot hang Finder forever.
  `locallocks` keeps advisory locks on the Mac (earlier versions also passed `nolocks`, which
  `mount_nfs` let win, so file locking was off).
* **Vendored library:** the patches live in `vendor/nfsserve` and are listed in its README.

**Writes are staged; uploads are explicit.**
* **Where changes go:** creating, writing, renaming, deleting, `chmod` and `touch` go to the
  staging overlay (`stage/` in the vault's folder on this Mac) at SSD speed. Nothing goes to
  Drive yet.
* **Partial writes:** a partial write to a vault file first downloads it and checks its SHA-512
  (copy-on-write). Truncating a file to zero needs no download.
* **Restarts:** staged changes survive unmounts, crashes of LockTight and restarts. `changes` shows them
  as a Pre-Flight Diff (added, overwritten, deleted, renamed or moved, folders created).
* **On the disk** (`unsynced`): a WRITE is answered as unstable. A COMMIT runs `fsync` on the file and
  records that together with its row. A row is marked before its contents change, and the mark goes away once
  both are on the disk. When the overlay opens, a row that still has the mark, or one whose contents are
  missing or have another length, is *incomplete*: reads fail, `commit` leaves it out, and the vault's
  version stays. `keep-incomplete` and `discard` settle it. Closing the vault settles every edit first, so
  a mark that is left always means that something stopped in the middle. New names, moves and deletions reach
  the disk within two seconds.
* **Complete or not** (`unsaved`): a COMMIT only says that bytes are durable. macOS also sends one in the
  middle of a save, and NFSv3 has no close. So a file counts as finished only when macOS says that no app has
  it open for writing any more, or when macOS let go of the volume. Until then it is unfinished, also after a
  stop in the middle. Scheduled commits leave it out and name the app that has it open.
* **The bytes on the disk** (`seals`): with a settled row goes what the disk says about its file (device,
  file number, size, dates). If that is different when the overlay opens, something other than LockTight
  changed the file, and the row is held (`HELD_CHANGED`).
* **Replacing** (`Overlay::replace`): the item that gives way and the one that takes its place change in one
  database transaction, after every check. Files are removed only after it.
* **Conflicts** (`hold_conflicts`): a row that would replace a vault item it was not made from is held
  (`HELD_CONFLICT`, `HELD_PLACE`). `keep-incomplete` notes which version the person agreed to replace. A
  later version is asked about again.
* **Already uploaded** (`twins`): when LockTight was stopped after a version was published and before it noted
  that, the waiting rows are the vault's own files. They are recognized by their contents. The place has to be
  the same too, and that means the same folders and not only the same path (`same_folder`).
* **An unfinished version** (`attached`): when an upload stops after step 4 and before step 5, the rows stay,
  because they may have the only copies. Each now stands for the item that it became, so another edit, a move
  or a deletion is one of that item. If another Mac's version takes the place of the unfinished one, each row
  stands again for what it stood for before (`leave_gone`).
* **Deleted folders:** something may have come into a folder since it was deleted here. Then the folder stays,
  with only that in it, and the person is told.
- **Which item an edit belongs to:** every row notes the lasting identity (`node_uid`) of the item it
  stands for and of its folder. The catalog gives an identity to every item of an older file list the first
  time it is opened, worked out from the vault, the commit and the item, so every copy gets the same ones.
  `uids_through` tells whether an older version changed the list since; then all are made again. A row
  from a version that kept no identities is held until the person decides (`hold_unproven`).
* **Commit:**
  1. Sync down (refuse if another Mac changed the vault since the preview).
  2. Check the preview token: any edit after the preview makes the commit refuse. The token covers the
     device, file number, size and dates of every staged file. They are compared once more after the file is
     cloned, so the clone has the bytes that were approved.
  3. Upload new and changed files.
  4. Publish one catalog version with the files, folder operations, renames and deletions together.
* **What is left out** (`Places::close` in `commit.rs`): a held row, what is in a held folder, the deletion of
  what it would replace, and every row that needs a place which stays taken. This is worked out until nothing
  more is added, so swaps and chains go as a whole or stay as a whole.
* **Scheduled commits** (`prepare_for` with `QUIET`, 30 s) also leave out files that are being saved, are
  unfinished, or would become empty. A commit by hand takes them and names them in the preview.
* **New folder, old name:** a new folder with the name of a deleted one becomes one with it if something in
  there is left out of the upload. If the stored one was moved and that move waits, the new one waits too.
* **Clutter:** `.DS_Store`, `._*` AppleDouble files and the other macOS clutter names stay on
  this Mac and are never uploaded. Some programs move the old version of a file among them while they save. An
  upload at that moment leaves the file in the vault, unless something else has taken its place.
* **After a commit:** each committed item becomes a plain catalog item. The file id the client
  already holds is kept through an alias table, so open files and Finder windows don't see
  "stale file handle". An id that macOS has seen never becomes another item's. The catalog gives a number out
  again after a purge, or when an unfinished version is dropped for another Mac's; such an item gets a new
  file id (`State::renumber`). Ids are translated only while the state is locked, and an operation starts over if
  the catalog changed under it. While Clean Up or a repair moves data, a read that finds nothing is answered
  with "try again later" (`NFS3ERR_JUKEBOX`).

**Reads.**
* **Lookup order:** RAM cache, then the Active Tail copy on this Mac, then the SSD page cache,
  then Drive (ranged downloads of up to 16 pages, deduplicated, limited by the download
  concurrency).
* **Pages:**
  * A page is 16 frames, 1 MiB of plaintext. The SSD cache stores pages exactly as they are on
    Drive (ciphertext with GCM tags), so the cache is encrypted at rest under the vault's keys.
  * A cached page that fails authentication is dropped and downloaded again.
  * Blob ids are never reused for different bytes, so a page cached by (blob, page) can never go
    stale.
* **Speed modes** (`speed.rs`): Slow Internet, Normal and Fast set downloads at once (2, 4, 16),
  uploads at once (1, 2, 8) and how far read-ahead may grow. Downloads go through an adjustable
  `Limiter`, so a change applies to Finder reads at once. The vault actor copies the mode's
  limits into the vault's settings before each job, so uploads, parity uploads, restores and
  checks follow it from the next job.
* **Normal and Fast:** sequential read-ahead starts at 16 MiB and doubles while the file is read
  in order, up to 16 MiB per download stream (64 MiB in Normal, 256 MiB in Fast). On reaching the
  end of a file, the next siblings by name are prefetched (up to 64 MiB or 64 files) so folder
  copies stream. Idle RAM is released after 10 minutes. SSD pages not used for 7 days are
  evicted.
* **Slow Internet:** only the requested pages are downloaded. There is no read-ahead, prefetch or
  time-based eviction; LRU applies only when the cache is full.
* **Pins:** `pin` downloads a file or folder's pages now, as many at a time as the mode allows,
  and keeps them out of eviction. Pinned pages do not count toward the SSD cache limit. Before
  pinning, the pages still missing are compared with the disk's free space, and 5 GiB is always
  left free. After each sync, new files under pinned folders are downloaded too, with the same
  check.

**Connections.** `upload_client()` sends blobs over HTTP/1.1, one connection each, and
`Progress::watch` gives up after 3 minutes without movement. `http_client()` does everything else
over one shared HTTP/2 connection with keep-alive pings (15 s of silence, then 20 s to answer).

**Lost connections.** Connection failures (`Error::Network`) are told apart from server errors. An answer cut off part way counts as one too.
Jobs wait for the connection for up to `RetryPolicy::offline_patience` (15 minutes), trying again
at least every 20 seconds; server errors get 8 tries. Finder reads and the periodic sync use
`RetryPolicy::interactive()`, which does not wait. App uploads, commits and backups use
`RetryPolicy::patient()` while their `JobControl` is open: they wait without a limit, for the
connection or for a new sign-in, and can be stopped. `send_object` sends one object again when Google
dropped its upload session (`Error::UploadLost`), after removing a stored copy. While anything waits, `backend::offline_since()`
is set and the mount reports it in the job's status.

**Sign-out.** `invalid_grant` becomes `Error::SignedOut`. `backend::signed_out_since()` is set and the
mount reports it as `signed_out_since`; the CLI exits with status 3. The refresh token is read from
its store again before each try, so a sign-in in another process is picked up.

**Room.** `Vault::check_room` compares `about.get` with the most an upload can take plus 1 GiB
(`storage::SPARE`) before anything is written, and gives `Error::NoRoom`.

**Parallel uploads.** With more than one upload at a time, the packer writes each sealed blob,
already encrypted, to `upload-spool/` in the vault's folder and uploads it from there, at most
uploads + 1 blobs at once. It is used only when the disk has room for that plus 1 GiB; otherwise
blobs stream one at a time. Parity files upload with the same limit.

**Zip browsing.**
* **Where the contents appear:** next to each `NAME.zip`, a read-only folder
  `NAME.zip.contents` lists its contents. The zip file itself stays an ordinary file, so copying
  it copies the real archive.
* **How it's read:** the Central Directory is found with one read of the last 64 KiB. ZIP64 is
  supported. Stored entries are read in place, and deflated ones are inflated on demand with 1
  MiB pages cached.
* **What's hidden:** unsafe names (`..`, absolute paths) are skipped. Encrypted or unsupported
  entries return "permission denied".
* **Turning it off:** `--no-zip-folders` hides the folders.

**Other Macs and crashes.**
* **Sync:** the mount pulls other Macs' changes every 10 minutes and on `sync`. Staged changes
  are reconciled with the new catalog:
  * A staged edit to a file another Mac deleted becomes a new file.
  * A staged delete or move of an item that is gone is dropped.
  * An item whose folder vanished moves to the root as "NAME (conflict N)".
  * An edit whose file has a newer version, and anything that would replace an item it was not made from,
    is held.
* **Writing while mounted:** CLI commands that change the vault refuse to run while it is
  mounted, so the mount's catalog copy is never out of step with its own Mac.
* **Crash leftovers:** if the process dies, the kernel keeps a dead mount. The next `mount`
  finds it in the kernel's mount table, which reads nothing on the mount and so cannot hang. It
  recognises it as ours (NFS from 127.0.0.1 with a 64-hex export), force-unmounts it in about 10
  s and mounts again.
* **Unmounting:** tries `unmount(2)`, then `umount`, then `diskutil unmount`. The last works
  through Disk Arbitration, so it succeeds even when macOS's Network Volumes privacy setting
  keeps the calling app from touching the mount. The tools run as child processes with a time limit (5
  seconds, or 45 for a volume without a process) and are ended after it. The volume's `fsid` is compared
  before each try, and the kernel's mount table alone says whether it is gone.

**macOS privacy.** macOS treats the mount as a network volume. Finder can open it freely. Any
other app, such as Terminal, LLM tools or editors, needs the "Network Volumes" permission under
Privacy & Security → Files & Folders, and macOS asks the first time. Without it, reads fail with
"Operation not permitted" before they reach LockTight.

## Mac app (Phase 4)

A thin SwiftUI client (`app/`). Every vault, crypto and Drive operation stays in the Rust CLI,
which the app bundles at `Contents/Helpers/locktight`. The app never holds key material beyond
the moment it passes a secret on.

| Part | Responsibility |
|---|---|
| `LockTightKit/CLI` | Runs the bundled CLI. Secrets go through a stdin pipe (`--stdin-secrets`: `NAME=value` lines and an empty line), never through arguments, the environment or files. Replies come from `--json`. |
| `LockTightKit/MountDaemon` | The unlocked vault: `locktight --stdin-secrets mount --app` as a child process. The daemon reports `mounted` / `unmounted` events as JSON lines on stdout. Its stdin stays open after the secret, and EOF locks: lock, quit or an app crash all close the pipe, and the daemon unmounts (forcing it after 2 s if Finder holds files) and exits. |
| `LockTightKit/ControlClient` | JSON lines over the mount's Unix control socket (same user only). Uploads, commits, checks and repairs run as background jobs in the daemon; the app polls `status` (every 2 s, 1 s while a job runs) for progress and the last job's result. |
| `LockTightKit/QuickUnlock` | Touch ID (below). |
| `LockTightKit/Policy` | Auto-lock rules, cache size choices, recovery-word confirmation, the QR code. |
| `LockTight` (app) | Menu bar extra, main window (Overview, Finder Changes, Upload, Offline Files, Check & Repair), Settings, first-run setup and the recovery kit. |

**Plans and tokens.** Anything that changes the vault is previewed first (`changes`,
`upload_plan`, `repair_plan`), and the preview's token, the first 8 bytes of the SHA-512 of the
Pre-Flight Diff, must come back with the request that runs it. If anything changed in between,
the daemon refuses ("no longer current"). Tokens use the full 64-bit range, and the app's JSON
handling keeps all 64 bits (tested).

**Touch ID.** `locktight quick-unlock enable` (with the passphrase) adds a second slot to this
Mac's key file. The slot holds the master key sealed with AES-256-GCM under a random 256-bit
quick key, bound to the vault id. The app seals that quick key to a Secure Enclave P-256 key:
- **Access control:** the enclave key is created with `.privateKeyUsage` and `.biometryCurrentSet`.
  Every use needs a fingerprint, and adding or removing one retires the key.
- **Sealing:** an ephemeral P-256 key agrees with the enclave key (ECDH), HKDF-SHA256 derives an
  AES-256-GCM key, and the quick key is sealed with the vault id as associated data.
- **Storage:** the result is `app/quick-<vault>.json` (mode 0600), holding the enclave key's
  opaque handle (usable only by this Mac's Secure Enclave), the ephemeral public key and the
  sealed box.

Unlocking with Touch ID unseals the quick key and passes it to the daemon as `QUICK_KEY`.
Turning Touch ID off removes both the file and the key-file slot, so an old copy of the file
opens nothing. The passphrase slot is never affected.

**Locking.**
- **Auto-lock:** 15 minutes to 24 hours, or never, counted from unlocking.
- **Sleep** (`SleepLock` in `Policy.swift`): `afterJob` (the default) locks before the Mac sleeps unless a
  job runs, and then locks when the job has ended after waking up. `now` always locks and stops the job.
  `never` does nothing. Locking before sleep blocks the `willSleep` notification for up to 15 seconds.
  It sends `{"cmd":"unmount","now":true}`: the mount stops its job, unmounts by force if needed, and ends
  its process within 12 seconds whatever it waits for. The app then waits for the process itself
  (`VaultProcess`, known by its pid and start time), because only its end takes the keys out of memory. A
  process the app started is killed if it does not end. For one from Terminal, or if even that fails, the
  phase stays `.locking` with `lockProblem` set: the app says that the vault may not be locked, and tries
  again on `didWake` and every 10 seconds. A lookup that fails gives `unknown`, which never counts as
  ended.
- **A volume that stays listed** (`volumeLeft`): the daemon reports `volume_left` when it ended and macOS
  still lists the volume. The vault is locked then. The app says both, and the next mount removes the volume.
- **Jobs:** if an upload, check or repair is running, the timed lock waits until it ends, because locking
  stops the job.
- **Quit:** quitting asks first if a job would stop, then locks before exiting.
- **Other mounts:** a mount started in Terminal is shown as unlocked and is locked through its
  control socket.

**Recovery kit.** After `init --json`, the app shows the 24 words and a QR code of them, offers
printing (one page, through the macOS print system, which the screen warns about), asks the user
to confirm they wrote them down, asks for three random words back, and then runs `kit confirm`. The vault
takes no files before that. The words are not stored and cannot be shown again. If the app is closed in
between, `vaults` reports `"kit": "unfinished"`, and the lock screen offers **Finish Setting Up**
(`kit new`). With `"unknown"` (a vault from an older version) the vault opens, and `KitCard` asks for the
words through the control socket (`confirm_kit`, or `new_kit` if nobody has them). Automatic uploads wait
until then.

## Encrypted backups (Phase 5)

Backups of chosen Mac folders, separate from the vault (plan §12). Code:
`crates/locktight-core/src/backup/` (`key.rs` key file, `db.rs` the Mac's index, `mod.rs` runs,
`restore.rs` restores, `place.rs` and `target.rs` where a backup is), CLI `locktight backup …`, app `BackupModel.swift` and `BackupsView.swift`.

* **Key:** a random 32-byte seed, shown as 24 BIP-39 words and as 52 Crockford base32 characters
  with a checksum. It derives a hybrid ML-KEM-1024 + X25519 key pair, plus naming and signing keys
  (ML-DSA-87 + Ed25519). The Backup ID (`XXXX-XXXX`) is a hash of the public key. Optional:
  the file is locked with a passphrase (Argon2id).
* **What the Mac keeps:** the public key, the naming and signing keys, and an index (SQLite) of
  every version: paths, sizes, modification times, SHA-512s and where each piece is. It cannot
  decrypt any backup. The settings object on the target is sealed to the public key and padded
  to 1 MiB; its name is derived from the key, so the key file alone finds it.
* **A run:** each run makes a fresh random key K_run, sealed to the public key. Files whose size,
  modification time, change time and identity on the disk match the last version are not read
  (`--compare-contents` reads them all). Files that are only in iCloud are kept by size and date, and
  counted. New paths whose SHA-512 matches a
  stored file (moves and copies) are not uploaded. The rest are cut into pieces up to 64 MiB,
  compressed with zstd 19 (already-compressed files stored as they are), small files packed
  together, and written into 256 MiB blobs with keyed names. The version's index is signed and
  uploaded last; a run that stops before then leaves nothing a restore would use.
* **The version's index file** is a power of two in size, at least 1 MiB. `run` is the version number as a
  big-endian u64, and `id` is the Backup ID as text. "Sealed" means one AES-256-GCM frame (index 0) under a
  key that is used once:
  ```
  run envelope: ML-KEM-1024 ciphertext (1,568 B) ‖ X25519 key (32 B) ‖ sealed K_run (48 B)
                AAD = "locktight/backup/run-key/v1" ‖ id ‖ run
  sealed index: key = HKDF(K_run, salt = run, "locktight/backup/index/v1"), the same AAD
      length u32 BE ‖ signature ‖ zstd(JSON) ‖ zero padding
  signature:    Ed25519 (64 B) ‖ ML-DSA-87 (4,627 B), context "locktight/backup/index-signature/v1",
                over run ‖ id ‖ SHA-512(JSON)
  ```
* **Freeing space:** after a version is dropped, blobs less than half used are emptied by writing
  their live pieces again from the Mac's own files (checked against their SHA-512 first). The Mac
  never downloads a backup to repack it.
* **Spot check:** each run downloads a random 5% of the blobs and compares them with the SHA-512
  recorded at upload. A damaged blob's files are written again from the Mac in the same run. Files that
  only an older version had, and that are gone from the Mac, are named in the run's notes.
* **Versions:** two are kept (this week's and last week's), plus one pinned version if chosen. A
  new version must finish before the oldest is removed.
* **Missing folders:** a folder that is not there, that is empty all at once or that cannot be read keeps its last copy
  in every new version. The objects of an earlier key go to the trash only when the new backup has every file of
  them and was checked in storage. `backup delete-old` does it earlier and first lists what only they have.
* **Where it is** (`place.rs`): the target is stored as a full path. Before a run or a removal, the place
  has to hold what the Mac's index says is there. A folder that is missing, empty or holds something else
  stops the run. A folder on this Mac is created only when a backup is set up. `set-target` accepts a new
  place after it has found this backup's files there; `--start-again` accepts only one without them.
* **Its own output:** the `LockTight` folder inside a target is never backed up, however its path is
  written. A folder to back up that lies inside it is refused.
* **One key, several backups:** a second backup with the same key in the same place is refused, because the
  settings file has one name per key.
* **Removal:** `delete` uses the index and the listing, covers earlier keys of the set, lists again
  afterwards, and forgets the backup only when nothing of it is left. Otherwise it stays on record as
  "delete pending".
* **Restore:** needs only the target and the key file (or the typed words). It checks the
  version index's signature and rejects a version whose name and contents disagree (swapped or
  rolled back), then checks every restored file's SHA-512. `latest` and `previous` are worked out from the
  names of all versions, also of those that cannot be opened, and never fall back to another one. Paths
  that are not in the version stop the restore before the first file, unless `--partial` is given.
* **Safety rules:** a run refuses until the key file has been checked once. The key file is
  saved readable only by the user and left out of Time Machine, never overwrites an older key
  file, and is refused in a cloud-synced folder unless `--allow-synced` is given.
* **App:** weekly (Sunday 03:00) or daily runs, on mains power and, for Google Drive, an ordinary
  network. A missed run happens at the next chance; a failed one waits an hour. Progress streams
  from the CLI as JSON lines.

## What Google (or anyone with the Drive data) can see

* That you use LockTight, plus the number of 256 MiB blobs (your stored volume to
  within 256 MiB) and when writes happen.
* The catalog snapshot's size bucket (a power of two, minimum 1 MiB) and the number of commits.
* Nothing about the names, sizes, number, types, folders or contents of your files.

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
* Every request takes its quota units from a shared budget first (`backend/pace.rs`, at most
  325,000 units in any minute). A rate limit answer pauses all requests of the process together.
* 429, 5xx and `rateLimitExceeded` errors are retried with exponential backoff and jitter. A 401
  triggers one token refresh.
* Folder creation is safe against lost responses: look again before re-creating, and lookups
  use `orderBy=createdTime` so every Mac picks the same folder if a duplicate ever exists.
* The LockTight folder is found among the folders LockTight itself created (wherever the user
  has moved it), and its id is cached. A flat folder is fine at this scale: Drive allows 500,000
  items per folder, which at 256 MiB per blob is about 120 TiB, four times the largest Google One
  plan.
* **Coexistence with your other files** ([PLAN.md §9](PLAN.md#9-coexistence-with-the-users-other-google-drive-files)):
  everything LockTight creates lives in `My Drive/LockTight/`. `drive.file` makes every other
  file invisible to it, so Google enforces this, not just our code. GC deletes only blobs its
  catalog references, plus orphans whose name decrypts as *this vault's* blob and that are
  **exactly one blob in size**. Other vaults' files and user files are never touched. The
  `local:` backend follows the same rules.

## What Google Sees

`Vault::inspect_entries` lists the folder and explains each file from the catalog alone (nothing
is downloaded): `kind` (blob, tail, parity, catalog, lease, recovery, orphan, stray, queued,
other), a short label, and a `role` sentence. Blobs carry the paths of up to 50 files with data
in them (extents → nodes → `path_of`), the file and deleted-file counts and live bytes; parity
files list the blobs of their group and blobs the parity files that protect them. The mount's
`inspect` request returns these entries; the app shows them in a table with a detail panel.

## Automatic upload

The app (not the mount) schedules uploads of staged Finder changes: `AutoUploadSchedule` in
`LockTightKit/AutoUpload.swift` turns "every N minutes/hours/days from HH:MM" into daily times
(minute and hour steps repeat from the start time within each day; day steps count calendar days
from the day the schedule was set). `tick()` checks every 10 s: when the last scheduled time is
after the last one handled, the vault is unlocked, nothing else is running and the network isn't
metered (unless allowed), it asks the mount for the Pre-Flight Diff (`changes`) and commits it
with that plan's token. A batch that would delete or replace more than the set number of files
is held for review with a notification instead. A failure retries after 15 minutes. The request has
`scheduled` set, so files that are not surely complete are left out. The answer names them (`waiting`), and
`being_saved` says how many of them are worth another try after 15 minutes.

`autoUploadsPausedUntil` holds a break: until that time neither these uploads nor scheduled
backups start. `tick()` clears it when the time is up, and an upload time missed meanwhile then
counts as due.

## Pausing and stopping an upload

* The job's owner calls `JobControl::open` before the upload and `end` after it. The upload calls
  `checkpoint` before each 32 MiB piece (smaller blobs: before each blob). `close`, just before
  the catalog commit, is the point of no return.
* **Mount:** `upload_pause`, `upload_resume` and `upload_stop` on the control socket. `status.job`
  carries `can_pause`, `pausing`, `paused` and `stopping`; `last_job.stopped` tells a stop from a
  failure.
* **Backups:** `locktight backup run --json` reads `pause`, `resume` and `stop` lines from its
  input. If the input ends during a pause, the backup stops.
* **CLI:** `locktight upload pause`, `resume` and `stop` act on the mounted vault's upload.
* A stop deletes the blobs the upload had finished. If the connection is gone, Clean Up finds them
  as strays. A backup's are removed by its next run.

## Tests

| Suite | What it proves |
|---|---|
| unit tests | Frame cipher round-trip and tamper detection, hybrid KEM, hybrid signatures, recovery-word checksum, blob geometry and encrypted header, keyed names, catalog tree ops, snapshot round-trip, sizes and tamper detection, sealed config + key file, best-fit ordering |
| `roundtrip` | End-to-end put/get/overwrite/rm/undelete/verify/unlock/recover on the local backend. Two vaults share one flat folder with stray user files (one UUID-named and exactly blob-sized): GC in one vault touches nothing else, and each vault's words recover only that vault. **Damage attribution:** one flipped frame makes `check` and `verify --full` name exactly the one file with bytes in it, and the other file still reads. **Control files:** the sealed vault settings file (flipped or deleted) and the newest catalog snapshot (flipped) are each noticed by this Mac's quick `verify`. A new Mac refuses with a message naming `repair`, and leaves nothing half set up. `repair` re-uploads a fresh copy from this Mac, after which the new Mac recovers and reads the files. |
| `chaos` | 4 seeds × 120 ops by default (set `CHAOS_OPS` for more). Random puts, overwrites, deletes, undeletes, moves, GC, defrag and reopens against a backend that injects 3% transient failures and random **crashes** (every call fails from a random point). After every step, contents are compared bit for bit with a model, and a crashed operation must leave exactly the before- or after-state. At the end there are no orphans or pending blobs, and a fresh Mac recovers everything from the 24 words. 20 seeds at 200–300 ops (4,400 operations, 114 simulated crashes) were run during development, all passing. |
| `multimac` (9) | A recovered Mac is read-only until it takes over from a stopped writer; a second operation on the same Mac fails before writing; the lease never overwrites another holder; an unpublished commit waits for a reviewed `resume`, or loses to the new writer's catalog; a missing current catalog is recovered from this Mac's copy; an uploaded-but-unrecorded snapshot is recognised as our own. |
| `approval` (mount, 3) | A stale Finder preview writes nothing and the fresh preview names the replacement; a scheduled upload over its limit is refused before writing; opening leaves an unfinished upload pending until resumed. |
| `safe_restore` (3) + `safe_write` unit tests (5) | Export and backup restore never follow links, never replace a file they were not asked to (even one that appears mid-restore), stay inside the chosen folder, keep existing folders' metadata, and leave no partial plaintext after a failure. |
| `fake_drive` | The real `DriveBackend` against an in-process fake of Drive v3 that injects 5xx/429/403 errors, **responses lost after the server applied the request**, partially persisted chunks, ignored `Range` headers, answers cut off part way and revoked tokens. Emulates `drive.file` visibility. Covers a full vault lifecycle, a second Mac finding and recovering the vault from the words alone with no cached folder id, each failure mode in isolation, the PKCE loopback sign-in including a forged redirect, and **coexistence**: a Drive full of ordinary files and decoys (a user folder named "LockTight", UUID-named and blob-sized files) plus two vaults sharing the folder survives put/rm/GC/defrag untouched. **Credentials:** with production endpoint rules, a fake server on this Mac receives no request at all, and an upload address on another origin is refused before the first chunk. `destroy` trashes exactly one vault's files (nothing deleted, the other vault and the user's files untouched) and restoring the trash brings it back; `drive old-folders` finds and trashes only pre-release leftover folders. Both lifecycle tests then check **what Google can see**: exactly one folder and no subfolders; UUID-like names only; blob or power-of-two sizes only; no readable markers, no JSON, no vault ids; byte entropy above 7.99 bits/byte for every file. |
| `parity` | Phase 2.5 against real damage to a local mock Drive: every sealed blob covered and a clean full check compares every group; one and two missing blobs per group rebuilt byte-exactly with the predicted downloads; three losses reported with affected files and nothing changed; one repair interrupted at about 24 points, each leaving the old references or a checked replacement that the next repair finishes; two flipped bytes found by `check` as frames 0 and 3, rebuilt from just those ranges, the damaged copy in the trash; damaged and missing parity detected and recomputed; the Active Tail restored from this Mac; a check paused at 40% and resumed without re-downloading (and resumed again after a put in between); a 25% sample; single parity. `chaos` additionally runs the full parity audit (recompute every group from its members) after every step, with parity settings 3+2, 4+1, 40+2 and 3+1 across seeds. |
| `edge_cases` (9) | Extended attributes kept through upload, move and restore; a file rewritten while it is read is stored as it was at one moment, and one that never holds still is left out and named; unreadable files and folders left out and named; names that differ only in case or accents restored side by side; a newer format number refused with a clear message; an upload and a backup paused, continued and stopped, with nothing left behind after a stop; a stop while the connection is down. |
| `vault_name` | A vault is named, renamed and unnamed; the name reaches a recovered Mac and is not readable on Drive; a read-only Mac cannot change it. |
| `awake` | macOS's own list of power assertions (`pmset`) names LockTight only while data moves. |
| `tags` (mount, 4) | Companion files become attributes on commit; they follow the vault when another Mac changes it, unless they were changed here; removing the last tag is a change; a stopped upload keeps every change staged. |
| `large` (ignored) | Production 256 MiB blobs with a 650 MB file: exactly 3 blobs of exactly 256 MiB, bit-exact restore. |
| `reaudit` (core 13, mount 11) | The findings of the second developer review, one or more tests each (DESIGN.md §19 has the list): lost contents never empty a file, a lost file list put back by a new process, no files before the recovery kit is confirmed, uploads bound to the reviewed version, checks that read from storage, control files replaced safely, a mixed batch as one version, and requests in the moment an upload ends. |
| `third_review` (core 8, mount 9) | The findings of the third developer review (DESIGN.md §19 has the list), with a vault that version `dc6ac3c` made, kept in `tests/fixtures` |
| `fourth_review_backup` (34), `fourth_review_vault` (29), `fourth_review_commands` (4), `fourth_review_delete` (5), and in the mount `fourth_review` (14), `fourth_review_pending` (5), `fourth_review_requests` (7) | The findings of the fourth developer review (DESIGN.md §19 has the list) |
| `release_review` (core 18, CLI 3) and new cases in the mount's `fourth_review` | The findings of the release review: missing folders and earlier keys never cost the only copy of a file, "latest" never replaces newer files unasked, a flush is not the end of a save, a deleted folder never takes along what came later |
| `sleep` (3) | A Mac sleeps at each point of an upload while another one takes over: it never replaces what the other one published, goes on if nobody did, and renews a lease that ran out before it counts |
| `chaos_backup` | Random changes of files, damage and loss of stored blobs, and runs that are cut off. After every run the backup is restored with only the key file and compared. 4 histories by default, 160 in development |
| `chaos_mount` | Random Finder changes with uploads by hand and by schedule, uploads that stop half-way, a second Mac that takes over, and restarts. The folder and the vault are compared with a model. 2 histories by default, 2,500 on the final code in development |
| `chaos_found` (9) | One small test for each problem that `chaos_mount` found (DESIGN.md §19) |
| `decoders` (5) | Damaged, cut, mixed and mistyped file lists, settings, blobs, key files and recovery kits are refused or give the right contents, and nothing crashes |
| `one_key` (used by the chaos, parity and backup tests) | The storage records a hash of everything it is given. No key ever encrypts two contents |
| `scripts/power-loss-test.py` with the mount's `power_loss` | Copies of a disk image taken at random moments, with only what reached the disk, open and are complete |
| `scripts/gui-test.sh` | The app's real windows, used by the texts on them: 5 stories |
| `format_v1` (3) and `FormatTests` (Swift, 3) | A vault, a backup and a key file kept from version 1 of the format open with every later build. Apple's CryptoKit, a separate implementation, opens the same settings, file list and backup index. |
| `locked_memory` | Everything still works when macOS refuses to lock keys in memory, and nothing claims that they are locked. |
| mount unit tests | File id layout, RAM LRU and SSD pins, read runs, zip directory parsing and DOS dates, overlay persistence, which mounts count as ours, the kernel mount-table lookup |
| `outage` | A simulated connection cut during uploads and restores. A 1.5 second cut is waited out (the job reports that it is waiting, and the data is exact). A cut longer than the job's patience stops it with a network error: nothing is published, a restore leaves no partial or temporary file, the same job then runs again, and Clean Up removes the blobs the cut-off upload had finished. Finder reads (`RetryPolicy::interactive`) and server errors are not waited out. |
| `throughput` | A simulated connection with a fixed speed and delay per request. One large file downloads at least 4 times faster over 16 connections than over one, and 8 blobs upload at least 2.5 times faster 8 at a time (measured: 10.7 and 3.2 times). With a limit of one, at most one request ever runs. |
| `hostile` (mount, 7) | Clients that vanish, a message that claims 2 GB, a list that claims more than it has, 64 silent connections, copies refused while the Mac still has room (small files and rewriting in place still work), positions past the end, crafted ZIP64 files. |
| `overlay` (mount) | The mount's filesystem driven as the NFS server drives it, on a local mock Drive. Reads match the vault, and the SSD cache holds no plaintext. **Zip browsing:** stored and deflated entries, ranged reads, read-only. **Finder-style edits:** create, write, `.DS_Store`, nested mkdir, a move into a new folder, deleting a non-empty then an empty folder, a copy-on-write partial write, truncate and rewrite, a three-way name swap, symlink, `touch`, and refusing to move a folder into itself. The exact Pre-Flight Diff. A stale preview refused. After commit: every expected file reads back from the vault and deleted items are gone, `.DS_Store` stayed local, file ids held before the commit still read the new data, and a fresh mount shows the same tree. Staged changes survive a restart, and discarding one item or everything works. Slow mode downloads only the requested page where Normal mode reads ahead. Pinned data survives a full eviction, is read with zero downloads and does not count toward the cache limit. The cache unit tests also check that kept-offline pages stay outside the limit, and `speed` that the download limit holds and can change while downloads run. **Tampering:** every SSD cache page flipped → the next read downloads fresh copies and returns the right bytes, and the bad pages are replaced. A blob damaged on Drive while mounted → reads of the damaged range return an I/O error, never wrong bytes; other ranges read correctly; nothing damaged is cached. |
| `scripts/feature-tests.sh` | The real CLI on a throwaway local vault (1 MiB blobs, 4+2 parity), 173 checks in about 3 minutes. Every everyday command, `check` pause and continue, passphrase change, and a second Mac recovering. **What Google could see:** names, sizes, no markers, entropy. **About 20 kinds of damage on Drive:** flipped bits, deleted, truncated, swapped and replaced blobs, damaged parity, more loss than parity covers, the Active Tail, catalog rollback, tampering and swaps, the settings file, the lease, stray files, an emptied folder. **On this Mac:** the tail copy, the catalog database, the key file. Each case checks that the damage is noticed, that no wrong bytes are ever returned, and that repair restores everything bit for bit. Steps in [TESTING.md](TESTING.md). |
| app unit tests | `cd app && swift test` (72 with the integration tests). The helper's environment is fixed (no `DYLD_*`, a fixed PATH, `LOCKTIGHT_*` only in development builds), and a helper that is a link or sits in an unsigned bundle is not trusted. The write-safety replies (pending upload, writer, resume, takeover and catalog recovery plans) decode. JSON shapes of every reply decode, 64-bit tokens survive both ways, requests encode snake_case with unset fields left out, CLI error messages, secrets can't inject extra lines, the auto-lock rules (timer from unlock, postponed by a running job), recovery-word confirmation and cleanup, the QR code, and the Touch ID store (round trip, file mode 0600, no key in the file, bound to the vault id, a tampered box refused, malformed keys refused). |
| app `IntegrationTests` | The real CLI and a real hidden mount, driven exactly as the app drives them: `init --json`, a wrong passphrase failing before mounting with the CLI's message, quick unlock enabled and the key sealed and unsealed, unlock with it, live status, an upload previewed and run (a stale token refused), pin and unpin, mode and cache changes, a Full Check, an empty repair plan, lock by closing stdin (unmounted event, clean exit, mount gone), `verify`, and after `quick-unlock disable` the old key refused. About 8 s. |
| `scripts/app-plumbing-test.sh` | 110 checks of the CLI side of the bridge in shell, including limits on an open vault's memory (25 MB idle, 100 MB after a 300 MB upload): an upload paused, continued and stopped, `--stdin-secrets`, `--json` replies, quick-unlock enable/disable, `mount --app` events, socket upload, check pause and continue, repair plan, lock refused during a job and EOF locking. |
| `scripts/app-selftest.sh` | The built app binary (`LockTight --selftest`) runs its own model against a throwaway vault: starts locked, a wrong passphrase refused with a clear message, unlock, live status, the auto-lock timer, Slow mode applied live, lock, mount gone. |
| `scripts/app-signin-test.sh` | The app's model with stand-ins for Google and the browser: it notices the sign-out at launch, a due upload waits, another account is refused, signing in starts the upload, and a failed one stays due. Needs development builds. |
| `LockTight --snapshot DIR` | Renders every screen with sample data to PNG, for checking layouts without clicking through the app. |
| `scripts/mount-smoke-test.sh` | The same through macOS's real NFS client: `ls`, `cmp`, `cp`, `mv`, `rmdir`, `rm`, `>>`, `ln -s`, zip contents, commit, unmount, read back and `verify --full`. Also checks that the mount reports the Mac's free space minus 5 GiB. Needs the Network Volumes permission for the terminal app that runs it. |

Measured on the development Mac (M5 Pro, release build, local backend):

* AES-256-GCM over one 256 MiB blob: 55 ms encrypt (4.9 GB/s), 8 ms parallel decrypt.
* 650 MB put (read, hash, compression check, encrypt, write): **824 MB/s** without parity,
  **284 MB/s with 40+2 parity** (the same put then also writes 512 MiB of P and Q and re-encrypts
  the Active Tail to fold it back out). Get with SHA-512 verification: **1,062–1,322 MB/s**. A
  full verify: 1,834–1,950 MB/s.
* Full Check of 5 × 256 MiB objects (3 blobs, P, Q) with every frame, file hash and parity
  comparison: 1.6 s. Rebuilding one missing 256 MiB blob from its group: 0.65 s.
* So on a 1 Gbps link (~118 MB/s) the network, not the CPU, is the limit.

## Deltas from the plan

| Plan | Implementation | Why |
|---|---|---|
| Catalog snapshot size unspecified | Padded to power-of-two buckets ≥ 1 MiB | Otherwise the snapshot size leaks the file count |
| Whole-file zstd | Independent 4 MiB zstd chunks | Random access (Phase 3 Finder reads), parallel compression, bounded memory |
| Signatures for catalog integrity | Signatures **plus** a local high-water mark | A valid but *old* signed snapshot is a rollback; only local state can detect it |
| Single-writer via `snapshot_version` | Encrypted lease + newer-snapshot check + per-commit id | Version numbers alone can't tell two Macs' "v7" apart |
| Blobs sharded in `blobs/00`–`ff`, `catalog/snap_<v>.bin`, cleartext blob/catalog headers | One flat folder, keyed random names, every header encrypted | Owner's requirement (2026-12-16): one folder, everything on Drive encrypted |
| Upload per change | Uploads batched per command, tail seeded locally | Limits the 256 MiB-per-commit cost |
| Drive scope not specified | `drive.file` and one visible `LockTight/` folder | Least privilege, non-sensitive scope (no Google review) |
| "Audited PQC libraries" | RustCrypto `ml-kem` 0.3 / `ml-dsa` 0.1 (pure Rust, FIPS 203/204, **not independently audited**) behind `crypto.rs` | Builds and runs everywhere today. Swapping to `aws-lc-rs` (FIPS-validated ML-KEM) is contained to one module. Recommended before storing irreplaceable data. |
| Recovery by passphrase or kit | Recovery kit only | Decided by the owner: nothing passphrase-crackable on Drive |
| Parity with `reed-solomon-simd` | In-house RAID-6 Reed–Solomon (P/Q), parity masked before upload, repaired blobs keep their name | Incremental updates need explicit per-position coefficients; masking stops a one-member group's parity from duplicating its blob; identical rebuilt bytes keep parity and extents valid |
| Commit on mount writes | Changes are staged and uploaded by an explicit `commit` after the Pre-Flight Diff | Each upload costs at least one 256 MiB blob, so batching is the user's call; staging survives restarts |
| Peer-UID verification | uid check on RPC credentials (user or root) plus a one-shot random export and HMAC'd handles | AUTH_UNIX is unauthenticated; the export path and handle MACs are what actually keep other local users out |
| `.zip` files exposed as virtual subfolders | A sibling `NAME.zip.contents` folder | The zip itself stays a real file, so copying it copies the archive |
| Packed project folders as browsable folders with zstd | Not needed: every file is stored as independent 4 MiB zstd chunks and is directly browsable | The vault never packs folders into archives |
| SSD cache pages 1–4 MiB, pinned files optionally compressed | 1 MiB pages stored as the original ciphertext | Encrypted at rest for free; data is already compressed before encryption |
| Idle at 25–50 MB | An open vault idles at 6 MB plus about 19 MB for the app; about 55 MB plus the app after a large upload | The C compression library's freed memory (about 43 MB) stays with macOS |
| RAM cache default by Mac memory size | 1 GiB default; Settings offers 256 MB–4 GB | A fixed default is predictable; the dropdown covers small and large Macs |
| Mount pinned to the Finder sidebar, unmount on lock or quit | The app mounts at `~/LockTight`, which macOS lists under Locations in Finder's sidebar; lock, quit and an app crash all unmount | Adding a Favorites entry needs a deprecated API; the Locations entry appears and disappears with the vault |
| Touch ID unlock | A second key-file slot (random quick key) sealed to a Secure Enclave key that needs the current fingerprints | The passphrase never has to be stored anywhere; changing fingerprints retires Touch ID instead of keeping a stale key |
| Re-auth timeout | Counted from unlocking; a running job postpones the lock until it ends (for sleep, the owner can choose to lock at once) | Locking stops uploads and checks |
| SwiftUI app talks to the Rust daemon over XPC | The app runs the CLI as a child process: secrets over stdin, a Unix control socket for everything else | Same isolation without a privileged helper; EOF on stdin makes the mount lock itself if the app dies |

## Known limitations / next steps

* Live Google Drive was tested on 2026-12-16/17 (about 7.9 MiB/s up, 50 MiB/s down on the
  owner's connection). Parity repair had its own live run on 2026-12-20
  (`scripts/live-repair-test.sh vault`, 58 checks; its later safety rules have only run against a stand-in for
  Google): a throwaway vault with 1 MiB blobs and 4+2
  parity was damaged on Drive 11 ways (bit flips in a blob and its header, a blob removed or
  truncated, two blobs swapped within and across groups, a blob overwritten with another blob or
  random bytes, parity damaged or removed). `check` found each one, `repair` rebuilt it from
  parity, and every file came back bit-exact. Three damaged blobs in one group were refused
  without wrong bytes or partial files. Delete Vault then left the folder exactly as before.
* `gc` removing a blob downloads its stripe's parity unless that stripe is the open one cached
  on this Mac. `gc --keep-dead-blobs` skips those downloads and leaves dead blobs on Drive
  until the next `defrag`.
* Each commit that touches the Active Tail uploads 256 MiB (design trade-off, see above).
* Mount: a power cut can lose the last seconds of what was being saved. The file is then marked
  incomplete and held back. An app that closes a file between the steps of one save looks finished after each step. Staged files are unencrypted on the SSD, like any file the user saves.
* Mount: folder copies in Finder also copy the read-only `NAME.zip.contents` folders. Use
  `--no-zip-folders` if that matters.
* Mount: the run through macOS's real NFS client is a script (`scripts/mount-smoke-test.sh`),
  because the development app lacks the Network Volumes permission. The owner ran it in
  Terminal and it passed (read, edit, commit, unmount and verify).
* App: signed ad hoc (no developer certificate). macOS asks for Keychain access again after
  every rebuild, and Gatekeeper warns when the app is copied to another Mac.
* App: Touch ID has not been tried with a real fingerprint, because none is enrolled on the
  development Mac. Without one, the Settings switch stays off with the reason shown.
* App: its logic is tested end to end against the real CLI and in the built binary
  (`--selftest`), and its screens were checked from rendered snapshots. The Backups window was
  clicked through in the running app (set up, key check, three runs, skipped names, pinning,
  schedule, restore). `scripts/gui-test.sh` uses the vault, backup and Finder pages in the real windows. A person has not
  tried every page yet.
* Backups (Phase 5) passed on the live Google Drive before the two developer reviews
  (`scripts/live-repair-test.sh backup`, 26 checks). Since then they have only run against a local
  stand-in and a disk folder.
* Backups: the files of a key that was replaced are deleted after the first complete run under
  the new key, so until then both keys open their own versions.
