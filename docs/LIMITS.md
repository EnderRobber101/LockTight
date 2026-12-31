# Google Drive & LockTight Limits

LockTight has **no daily upload or download cap of its own**. When your vault is stored on Google
Drive, your real-world limits come from Google Drive's quotas combined with how LockTight packs,
encrypts, caches, and verifies data.

*(Vaults stored on a local disk or external drive have none of Google's quotas—they are limited
only by your disk speed and free space.)*

## At a Glance (Normal Daily Use, Default `40+2` Parity)

| Limit | Real-world capacity with LockTight | Notes |
|---|---|---|
| **Daily uploads** | **~700 GB / day** (~665 GiB) of incompressible files | Google's cap is **750 GB / day** per account; `40+2` parity adds 5% plus small commit overhead. Compressible files (docs, code) can fit even more. |
| **Daily downloads** | **~1 TiB / day** (~1,024 GB) of fresh uncached data | Google Cloud project egress is ~**1 TiB / day**. Re-reading cached/offline files uses **0** Drive quota. |
| **Mixing uploads & downloads** | **Separate daily caps** | Uploading does **not** shrink your daily download budget, and downloading does **not** shrink your 750 GB upload limit. |
| **API request rate** | **325,000 quota units / minute** per user | Rolling 60-second window; **no fixed daily request-count cap**. LockTight paces itself automatically. |

---

## 1. Daily Upload Limit

Google caps uploads (and copies) at **750 GB per 24 hours per Google account**. How much of your
own data fits inside that 750 GB depends on how you upload:

| Situation | Effective daily uploads | Why |
|---|---|---|
| **One big bulk upload** (videos, photos, `.zip`) | **~714 GB / day** | `40+2` parity adds **+5%** (`512 MiB` per `10 GiB`), plus ~0.02% AES-GCM frame tags and a small catalog snapshot. |
| **Compressible files** (code, text, docs, raw DBs) | **> 750 GB / day** (often 1–2+ TB raw) | LockTight compresses chunks with `zstd` before packing, so 750 GB of blobs holds more raw data. |
| **Normal daily auto-upload** (1–5 uploads/day) | **~710 GB / day** | Fixed per-upload overhead is small (typically `< 1 GB/day`). |
| **Many tiny separate uploads all day** (e.g. *After changes* set to 2–5 min) | Lower efficiency | Every file-modifying commit rewrites the **256 MiB Active Tail**, even for a 1 KB edit. |

### What counts toward your 750 GB/day upload budget

1. **Active Tail rewrite (`+256 MiB` per upload):** Every upload that adds or modifies a file
   uploads a fresh 256 MiB Active Tail blob so Google cannot infer edit sizes. Batching edits
   (daily uploads, or a 15–60 minute wait on *After changes*) keeps this overhead tiny.
2. **Open parity group update (`+512 MiB` per upload that seals a blob):** When an upload fills and
   seals one or more 256 MiB blobs, LockTight updates the open 40-blob parity group locally and
   uploads fresh `P` and `Q` parity (`2 × 256 MiB`) **once per upload command**.
   - Uploading 10 GiB in **1 batch** sends `512 MiB` of parity (+5%).
   - Uploading 10 GiB as **40 separate 256 MiB uploads** sends `40 × 512 MiB = 20 GiB` of parity (+200%).
   - Tiny edits that stay inside the Active Tail do **not** trigger parity uploads.
3. **Shared across your whole Google account:** **Clean Up (defrag)** repacks, **Encrypted
   Backups**, normal Google Drive uploads outside LockTight, and a second Mac on the same Google
   account all share the same 750 GB/day cap.

**Speed note:** In **Fast** mode (8 parallel uploads), LockTight reached ~32.5 MiB/s on gigabit
(~117 GiB/hr), which can reach 750 GB in about 6 hours. On slower connections or in **Normal** /
**Slow** speed modes, your upload bandwidth is usually the practical limit first.

---

## 2. Daily Download Limit

Google does not publish a single hard per-user daily download limit like the 750 GB upload cap, but
Google Drive API documentation notes ~**1 TiB / day** of project egress (and Google applies
undisclosed anti-abuse caps on extreme download volume).

| Situation | Effective daily reads | Why |
|---|---|---|
| **Big sequential downloads, restores, or watching whole videos** | **~1 TiB / day** | Nearly **1:1** efficiency (up to 16 MiB per HTTP `Range` request, ~0.02% tag overhead). |
| **Compressible files** (code, docs, logs) | **> 1 TiB / day** (often 2–4+ TiB raw) | LockTight downloads `zstd`-compressed bytes and decompresses on your Mac. |
| **Re-reading cached or offline files** (Finder or Local Sharing) | **Unlimited (0 Drive bytes)** | Served from your Mac's **SSD page cache** (10 GiB default), **Keep Offline** pins, or local **Active Tail** (`tail.bin`). |
| **Skimming / skipping around lots of videos** (Fast mode) | **~300–700 GiB / day** | Sequential read-ahead grows up to **256 MiB** in **Fast** mode (**64 MiB** in Normal, **0** in Slow), fetching unread pages ahead of where you stop. |
| **Many cold tiny files** | Higher amplification per file | Minimum download unit is **1 MiB** (one cached page), though neighboring small files in the same 1 MiB page are cached for free. |

### Other operations that use download quota

- **Full Check:** Downloads every data blob and parity blob (~105% of vault size with `40+2`
  parity). It is **resumable**, so multi-TiB vaults can be verified across multiple days. *(Quick
  Check only samples a small slice.)*
- **Parity Repair:** Rebuilding a damaged blob in a full `40+2` group downloads up to 40 sibling
  blobs plus 1–2 parity blobs (~10–10.5 GiB per repaired group).
- **Clean Up (defrag):** Downloads fragmented blobs being repacked (>20% wasted space), plus parity
  if not cached locally.

**Tip to save download quota:** Use **Normal** or **Slow** under **Internet Speed** when browsing or
skimming media to reduce read-ahead, and pin frequently used files with **Keep Offline**.

---

## 3. API Requests, Quota Units & Why One File Makes Hundreds of Requests

If you check Google Cloud Console and see **hundreds of API requests** after downloading a single
large file (for example, ~200–350 requests for a 2.6 GB file + a few edits), that is completely
normal:

- **Downloads are split into ≤ 16 MiB `Range` requests:** LockTight caches data in **1 MiB pages**
  so random access (scrubbing a video or opening one file inside a 256 MiB blob) is instant without
  fetching the whole 256 MiB blob. Sequential reads batch up to **16 MiB per request**, so a 2.6 GiB
  file takes at least **~167 download requests** (and more if an app seeks around or crosses 256 MiB
  blob boundaries).
- **Uploads are split into 32 MiB resumable chunks:** Each 256 MiB blob upload is **1 session init +
  8 × 32 MiB PUTs = 9 requests**, allowing interrupted uploads to resume cleanly without starting
  over.
- **Metadata checks:** Unlocking, catalog sync, write leases, and refreshing the Storage card
  (`about.get`) each add a few lightweight requests.

### What are "quota units," and how much headroom do you have?

Google Drive API rate-limits requests using **quota units**—a point weight per request type—inside a
**rolling 60-second window** (there is **no fixed daily request-count cap** as long as you stay
within the per-minute rate):

| Request type | Cost |
|---|---|
| Download chunk (`Range` GET, up to 16 MiB) | **200 units** |
| List files in Drive | **100 units** |
| Upload chunk (32 MiB) / change / delete | **50 units** |
| Small status / metadata read | **5 units** |

Your allowance is **325,000 units per minute per user** (and **1,000,000 units/min per project**
across all users; with your own personal OAuth client, only the 325,000/min limit applies).

While the **1-minute unit pool is shared** between uploads, downloads, and listings, real-world
headroom is huge:

| Activity | Approx. usage | Headroom left over |
|---|---|---|
| Idle / light browsing | ~0–500 units / min | **> 99.8% free** |
| Full gigabit upload (~32.5 MiB/s) | ~3,000 units / min | **~99% free** |
| Full gigabit download (~53 MiB/s) | ~40,000–90,000 units / min | **~72%–88% free** |
| Maxing **both** gigabit upload + download together | ~100,000 units / min | **~69% (~225,000 units/min) still free** |

LockTight also includes a built-in rate pacer (`pace.rs`) that tracks this 325,000 units/minute
budget automatically and pauses all transfers cleanly with exponential backoff if Google ever
returns `429` or `rateLimitExceeded`.

---

## 4. Other Practical Limits to Keep in Mind

- **5 GiB free-disk floor on your Mac:** Staging, Keep Offline, and Local Sharing uploads refuse to
  fill your Mac's disk past 5 GiB of free space.
- **One writer Mac at a time:** Multiple Macs can open the same vault, but only the designated
  writer Mac can upload changes; other Macs stay read-only until promoted.
- **Weekly Google sign-out (OAuth *Testing* mode):** If your personal Google Cloud OAuth app is left
  in *Testing* status, Google signs LockTight out every 7 days (pausing automatic uploads until you
  sign back in). Publishing your OAuth consent screen removes the 7-day expiry
  ([GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md)).
- **More technical details:** See [DESIGN.md](DESIGN.md#decision-stay-inside-googles-limits-owner-2026-12-22)
  for the rate-pacer design, blob geometry, and parity math.
