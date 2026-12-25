# LockTight: package for an independent cryptographic review

**No independent review has been done.** LockTight's code, its tests and this document were written with
an AI model. The same AI cannot review them independently. This document gives an outside cryptographer
what they need to start: what to look at, the exact constructions, the open questions and how to run the
tests.

Until such a review is done, treat LockTight as unreviewed software. Keep another copy of anything that
cannot be replaced.

## 1. What to review

The cryptography is in a small part of the code. Line counts leave out the tests.

| File in `crates/locktight-core/src/` | Lines | What it does |
|---|---|---|
| `consts.rs` | 87 | Sizes and all key-derivation labels |
| `crypto.rs` | 718 | Every primitive, the hybrid KEM, the hybrid signature, Argon2id, random numbers, key memory |
| `format.rs` | 468 | Blob layout and framing, and `BlobBytes`, which encrypts a blob piece by piece |
| `snapshot.rs` | 195 | The encrypted, signed file list |
| `vaultfile.rs` | 255 | Sealed settings, key file on the Mac |
| `names.rs` | 139 | Encrypted file names |
| `parity.rs`, `parity_key` and `mask_xor` | 50 | The mask over parity files |
| `lease.rs`, `LockCodec` | 40 | The encrypted lease |
| `backup/key.rs` | 398 | Backup key file |
| `passphrase.rs` | 70 | The rule for a new passphrase, and the spellings of one that is typed |
| `backup/mod.rs`, `backup/restore.rs`, parts | 300 | Run keys, version lists |

The rest of the code decides when to call these. Section 5 lists the rules it has to keep.

Out of scope: the Mac itself. LockTight trusts the Mac and FileVault. The local file list, the newest
small files and Finder changes that wait for an upload are plaintext on the Mac's disk, in folders that
only the owner can read. The checksums in LockTight's own files on the Mac (`home.rs`, `checked_db.rs`) are plain
SHA-512 values. They find accidents and do not protect against a person. The full threat model is in
[DESIGN.md](DESIGN.md), section 3.

## 2. What we would like answered

1. **The hybrid KEM.** Is the combiner in section 4.2 sound? It is close to X-Wing, but it is not X-Wing.
2. **No sender authentication.** Settings are sealed to the recovery public key. Someone who knows that
   public key and can write to the Drive folder could plant settings with a master key of their own. A new
   Mac that recovers from the 24 words would accept them. The public key is only inside the encrypted
   settings and on the owner's Macs. Is that enough, or should the settings be bound to the recovery secret?
3. **Key commitment.** AES-256-GCM does not commit to its key. Each ciphertext has one intended key and
   there is no choice of keys by a password over the network. Is there a place where this matters?
4. **Random IDs.** A blob's key comes from its ID, and an ID has 64 random bits. For a million blobs
   (256 TB) the chance that any two share an ID is about 1 in 2^25. If it happened, two blobs would use one
   key and the same nonces. Is that margin acceptable? No code checks a new ID against the existing ones.
5. **Parity.** Parity is computed over ciphertext and then masked with AES-256-CTR. Does it tell someone
   with only the Drive data which blobs belong together? We believe that the mask hides it.
6. **Deterministic ML-DSA.** Signing uses the deterministic variant. An attacker who could cause faults on
   the Mac is out of scope. Do you agree with that choice?
7. **Rollback.** A Mac that has used the vault notices an older file list. A new Mac cannot. Is there a
   simple improvement that needs no server?
8. **The libraries.** The Rust post-quantum libraries (section 6) have no independent audit that we know
   of. Is a change to Apple's CryptoKit, which has the same algorithms from macOS 26, worth it?
9. **Memory.** Keys are held in locked memory where macOS allows it, and overwritten when dropped. This is
   best effort. Copies inside the libraries and on the stack can remain. Is anything obvious missed?

## 3. Keys

```
24 words (BIP-39 as an encoding of 32 random bytes; no BIP-39 passphrase or PBKDF2)
  HKDF(seed, salt = "", "locktight/recovery/ml-kem-1024/v1") -> 64-byte ML-KEM seed
  HKDF(seed, salt = "", "locktight/recovery/x25519/v1")      -> X25519 secret

MK, 32 random bytes, made once per vault
  blob key         HKDF(MK, salt = blob_id (16),  "locktight/blob/v1")
  file list key    HKDF(MK, salt = 32 random,     "locktight/catalog/v1" || vault_id)
  lease key        HKDF(MK, salt = 32 random,     "locktight/lock/v1" || vault_id)
  parity mask key  HKDF(MK, salt = parity_id (16), "locktight/parity/v1")
  name key         HKDF(MK, salt = vault_id,      "locktight/names/v1")
  settings MAC key HKDF(MK, salt = vault_id,      "locktight/config-mac/v1")
  ML-DSA-87 seed   HKDF(MK, salt = vault_id,      "locktight/sig/ml-dsa-87/v1")
  Ed25519 seed     HKDF(MK, salt = vault_id,      "locktight/sig/ed25519/v1")
```

HKDF is HKDF-SHA-512 everywhere. Outputs are 32 bytes unless noted. `||` joins bytes.

MK is stored in two ways:

- **On Drive**, inside the settings, sealed to the recovery key pair (section 4.2). Nothing on Drive comes
  from the passphrase, so nobody can guess passphrases against the Drive data.
- **On each Mac**, in the key file: `AES-256-GCM(Argon2id(passphrase, 32-byte salt), MK)` with 1 GiB,
  3 passes and 4 lanes. The associated data is `"locktight/local-wrap/v1" || vault_id`. With Touch ID there
  is a second slot, `AES-256-GCM(random key, MK)` with `"locktight/quick-unlock/v1" || vault_id`. That
  random key is sealed by the Secure Enclave and is not in the file.

A passphrase is used as the UTF-8 bytes that were typed. If they do not open the key file and the same letters have
another Unicode form (NFC or NFD), that form is tried too. So one typed passphrase means up to three runs of Argon2id.
A new passphrase is stored under the bytes as typed.

## 4. Constructions

### 4.1 AES-256-GCM frames

Every AEAD use is one function, `FrameCipher`:

```
nonce = 4 zero bytes || index (u64, big-endian)
AAD   = prefix || index (u64, big-endian)
```

`seal_once` is a single frame with index 0 under a key that is used once. Two indexes are kept apart from
the data: `u64::MAX` for encrypted header fields and `u64::MAX - 1` for an encrypted signature.

**Blob** (256 MiB): `blob_id (16) || frame(MAX, AAD prefix = blob_id, 32 bytes of fields)` make the 64-byte
header. Then frames 0, 1, 2 and so on of 64 KiB plaintext, with the whole header as AAD prefix. Unused space is
zeros and is encrypted too.

**File list:** `salt (32) || frame(MAX, AAD prefix = salt, 80 bytes of fields)` make the 128-byte header.
Then frames of `zstd length || zstd(SQLite) || zeros`, with the header as AAD prefix. Then
`frame(MAX - 1, signature)`. Then random bytes up to a power of two. The signature covers
`SHA-512(header || ciphertext of all frames)`. The random bytes at the end are not authenticated and not
read.

**Lease:** `salt (32) || seal_once(lease key, "locktight/lock-object/v1", padded JSON)`.

### 4.2 Hybrid KEM (`hybrid_seal`)

```
(ct, ss1) = ML-KEM-1024.Encaps(ek)
eph       = 32 random bytes;  ss2 = X25519(eph, pk)      an all-zero result is refused
KEK = HKDF(ikm  = ss1 || ss2,
           salt = "locktight/hybrid-kem/v1",
           info = ct || eph_public || pk || SHA-512(ek) || aad)
out = ct (1,568) || eph_public (32) || seal_once(KEK, aad, plaintext)
```

Used for: the settings on Drive (`aad = "locktight/config-object/v1"`), MK inside the settings
(`"locktight/vault-mk/v1" || vault_id`), a backup's settings (`"locktight/backup/settings/v1"`) and the key of
each backup run (`"locktight/backup/run-key/v1" || backup ID || run number`).

After opening, the settings are checked with `HMAC-SHA-512(settings MAC key, JSON without the MAC)`.

### 4.3 Hybrid signature

`Ed25519 (64 bytes) || ML-DSA-87 (4,627 bytes)`. Both must verify.

- Ed25519 signs `SHA-512(len(ctx) as u64 || ctx || message)`. Verification is `verify_strict`.
- ML-DSA-87 signs the message with `ctx` as its context, deterministically.

Contexts: `"locktight/catalog-signature/v1"` and `"locktight/backup/index-signature/v1"`. The file list's
signing keys come from MK, so no public key from Drive is ever trusted. A backup's signing keys are made at
random and are in its sealed settings.

### 4.4 Names

`name = AES-256(name key, "LTname1" || kind (1) || payload (8))`, one block, written like a UUID. The payload
is 8 random bytes for blobs and parity, the version for a file list and 0 for the lease. The settings use a
key derived from the recovery public key, so the 24 words find them. A blob's name is its `blob_id`.

### 4.5 Parity mask

Reed-Solomon parity (P and Q over GF(2^8)) of ciphertext blobs, XORed with the AES-256-CTR keystream of the
parity mask key. The counter is 128 bits, big-endian, from 0. Each upload of parity gets a new random ID and so
a new key. Parity has no tag of its own. Its SHA-512 is in the signed file list.

### 4.6 Backups

The Mac keeps only the public key of the backup, so it can write backups and cannot read them. Each run makes
a random 32-byte run key, sealed with `hybrid_seal`. The run key takes the place of MK for that run's blobs. The
version list is `seal_once(HKDF(run key, salt = run number, "locktight/backup/index/v1"), ...)` over
`padded(signature || zstd(JSON))`. The byte layout is in [ARCHITECTURE.md](ARCHITECTURE.md), "Encrypted
backups".

The key file holds the seed as 24 words and as 52 characters, or, with a passphrase,
`AES-256-GCM(Argon2id(passphrase, 16-byte salt), seed)` with `"locktight/backup/key-file/v1"`. A 20-bit
checksum in the file catches typing errors. It is not a protection against a person.

## 5. Rules the rest of the code has to keep

**One key never encrypts two different contents.** The nonces are counters, so this is the rule that
matters most. How it is kept:

| What | Why the key is new |
|---|---|
| Blob | A new random `blob_id` for every blob. A blob that grows is written again under a new ID. |
| Parity | A new random ID for every upload. |
| File list, lease | A new 32-byte salt for every write. |
| Sealed settings, run keys | A new ML-KEM ciphertext and X25519 key each time. |
| Key file | A new salt for every passphrase, a new random key for Touch ID. |

Three places encrypt again under an ID that exists. All produce the same bytes:

- `format.rs`, `BlobBytes`: a blob is in memory as plaintext and is encrypted piece by piece while it is sent. A piece
  is made only when every frame in it is full or the blob takes nothing more (`next_full`, `seal`), so no frame is
  encrypted before its contents are final. If an upload starts over, or the SHA-512 of the stored bytes is needed, the
  pieces are made again from the same plaintext. This is new since 2026-12-25 and deserves a close look.
- `repair.rs`, `upload_rebuilt`: writes the newest small files again from this Mac's copy. The copy has to
  match the length and SHA-512 on record.
- `parity.rs`, `unfold_new_blob`: encrypts the last blob again to take it back out of the parity. It uploads
  nothing.

A resumed upload sends the same bytes again. When a backup's settings or a version's list is damaged on storage, it is
written again with new keys (`backup/mend.rs`).

The tests watch this rule. The storage in `tests/one_key/mod.rs` records a hash of everything it is given, also
in uploads that fail later, and stops the test if one ID or one salt appears with two contents. It is used in
the randomized vault, backup and repair tests.

**Nothing is used before it is authenticated.** A frame is decrypted into a buffer and handed on only after its
tag is right. When a whole file is read, its SHA-512 from the signed file list is checked too. The file list's
signature is checked before the SQLite file is opened.

**Sizes from files are limited.** Argon2id settings from a file are refused above 8 GiB, 64 passes or 64 lanes.

## 6. Libraries

From `Cargo.lock`. All are used without changes.

| For | Crate | Version |
|---|---|---|
| ML-KEM-1024 | `ml-kem` | 0.3.8 |
| ML-DSA-87 | `ml-dsa` | 0.1.3 |
| X25519, Ed25519 | `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek` | 3.0.0, 3.0.0, 5.1.0 |
| AES-256-GCM, AES-256 | `aes-gcm`, `ghash`, `aes` | 0.11.1, 0.6.0, 0.9.4 |
| HKDF, HMAC, SHA-2, SHA-3 | `hkdf`, `hmac`, `sha2`, `sha3` | 0.13.0, 0.13.0, 0.11.3, 0.12.0 |
| Argon2id | `argon2` | 0.6.0 |
| Words | `bip39` | 3.0.0 |
| Random numbers | `getrandom` (macOS system generator) | 0.4.4 |
| Comparing, wiping | `subtle`, `zeroize` | 2.6.1, 1.9.2 |

HTTPS to Google is a separate layer with its own libraries. LockTight does not rely on it to keep files
secret.

## 7. What has been tested, and what that shows

| Check | Shows | Does not show |
|---|---|---|
| `app/Tests/LockTightKitTests/FormatTests.swift` | Apple's CryptoKit, with no LockTight code, opens a kept vault's settings, its signed file list and a backup's version list from the format alone. ML-KEM-1024, ML-DSA-87, X25519, Ed25519, HKDF and AES-GCM agree with a second implementation. | That the design is sound |
| `crates/locktight-core/tests/format_v1.rs` | Every build opens the same kept files | |
| Unit tests in `crypto.rs`, `format.rs`, `snapshot.rs`, `vaultfile.rs`, `names.rs`, `parity.rs` | Round trips, and that changed, swapped or cut data is refused | |
| `tests/one_key/mod.rs` in the randomized tests | No key met two contents in the tested histories | That it cannot happen |
| `chaos.rs`, `chaos_backup.rs` | Wrong data never came back after random failures and damage | Attacks by a person who chooses the damage |
| `local_damage.rs`, `local_damage_backup.rs` | Damaged files on this Mac never led to a wrong list or version on storage | A person who changes them on purpose |
| `decoders.rs` | Changed, cut, mixed and mistyped input for every decoder was refused or gave the right contents, over a million rounds in all | What a fuzzer that is guided by code coverage would find |

There is no formal proof, no side-channel test, no coverage-guided fuzzing and no test against the official
NIST vectors in this repository.

## 8. How to run it

```bash
cargo test -p locktight-core --lib
```

```bash
cargo test -p locktight-core --test format_v1 --test decoders --test chaos --test chaos_backup
```

A longer random run with a chosen seed:

```bash
CHAOS_SEED=1234 CHAOS_OPS=500 cargo test -p locktight-core --test chaos chaos_seed_1 -- --nocapture
```

The CryptoKit tests need macOS 26 or later:

```bash
cd app && swift test --filter FormatTests
```

The kept files are in `crates/locktight-core/tests/fixtures/v1`. `fixture.json` holds their keys. They
protect nothing.

## 9. Reporting

Please report a weakness to the owner in private first, with the commit you looked at. Formats have a version
number (`suite = 1`, `format = 1`), so a construction can be replaced without breaking existing vaults.
