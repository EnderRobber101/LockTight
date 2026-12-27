# LockTight

Post-quantum encrypted storage on your own Google Drive, for macOS.

LockTight encrypts the contents, names and folder structure of your files. Files are packed into
256 MiB blobs with random names, so Google does not see the name, size or number of your files. It
does see how much is stored, a few smaller helper files, and when LockTight uploads
([what still leaks](docs/DESIGN.md#what-still-leaks)). Keys use ML-KEM-1024 + X25519 (hybrid,
quantum-resistant), the file list is signed with ML-DSA-87 + Ed25519, and data is encrypted with
AES-256-GCM.

> **Status: beta.** No outside expert has reviewed the encryption yet, and the post-quantum libraries it
> uses are not independently audited. Do not let LockTight hold the only copy of anything important.

## Install

**[docs/SETUP.md](docs/SETUP.md) is the setup guide**, from the download to your first encrypted file.
In short:
1. Open the installer (`LockTight-….dmg`) and drag LockTight onto Applications, or
   [build it yourself](#build).
2. Connect your Google Drive. You make your own small Google Cloud project for this, which is free.
   The app shows the four steps.
3. Create a vault and write down its 24-word recovery kit.

LockTight needs a Mac with Apple silicon and macOS 14 or later.

## What it does

- **Encrypted storage** on your Google Drive, with parity that can rebuild damaged files and a Full
  Check that finds them.
- **A folder in Finder.** Changes stay on your Mac until they are uploaded, by you or on a schedule.
- **A menu bar app** with Touch ID, automatic locking, offline files and a storage overview
  ([below](#the-mac-app)).
- **Encrypted backups** of chosen Mac folders, with their own key file ([below](#backups)).

**If the connection drops:** uploads and backups started in the app wait as long as it takes, say so,
and continue from the last byte Google confirmed. The same happens when Google asks you to sign in
again. Restores, checks and commands in Terminal wait up to 15 minutes, then stop without publishing
anything half done, and can simply be run again. Opening a file in Finder does not wait: it gives an error after about a minute.

## How this was made: use of AI

LockTight was built with AI. **An LLM wrote the code, the tests and the
documentation**. The owner of the project planned it, made the design decisions, and
tested the app on a real Mac and a real Google Drive.

What that means for its security:
- A second developer has reviewed the project five times. The first review reported four problems. The
  second (2026-12-23, of commit `dc6ac3c`) found that three of the four fixes were incomplete, and
  reported 11 findings. The third (of commit `ec1b1a8`) reported 8 findings, four of them serious, and the fourth
  (of commit `322c135`) 21. The fifth, a release review of 2026-12-24, ran the changes for these and reported 4 more
  problems, three of which could lose data. All have been changed since, and each has a test. The reviewer has
  not checked these last changes yet.
- Tests with random histories, power cuts and sleep then found 22 more problems. A second round (2026-12-24 to 26)
  tried damaged files on the Mac, every failure that Google documents, full disks, several programs at once and other
  unusual situations. It found about 130 more, some of which could lose data. All but one, which did not come back, are
  changed, and nearly all have a test ([the list](docs/DESIGN.md#tests-in-unusual-situations-2026-12-24-to-26)). That
  so many were left after five reviews is a reason to keep another copy of anything that cannot be replaced.
- The security audit of 2026-12-23 was done by the same AI that wrote the code. It found and fixed 12
  problems, but it does not count as an independent review.
- The encryption uses published algorithms from existing libraries. The way LockTight combines them,
  the file formats and the parity code are its own, and those need an outside review the most.

## For security reviewers

- **Start with** the [threat model](docs/DESIGN.md#3-threat-model), the
  [cryptography](docs/DESIGN.md#5-cryptography), the
  [audit findings](docs/DESIGN.md#19-fixes-from-the-developer-review-and-the-security-audit) and the
  [known limits](docs/DESIGN.md#20-known-limitations-and-open-items). For the cryptography there is a
  [package for reviewers](docs/CRYPTO_REVIEW.md).
- **The code that matters most:** `crypto.rs`, `format.rs`, `names.rs`, `vault.rs`, `backend/drive.rs`
  and `backup/` in `crates/locktight-core/src`, the local file server in `crates/locktight-mount/src`,
  and LockTight's changes to `vendor/nfsserve` (listed in its README and marked in the source).
- **To run the tests:** see [Tests](#tests). None of them needs a Google account, except the
  `scripts/live-*` ones.
- **To match an app to its source:** hold the pointer over the version in **Settings → General**. It
  shows the commit the app was built from.

## Build

Requires Rust 1.89 or later (developed with 1.100) on macOS.

```bash
cargo build --release
cp target/release/locktight /usr/local/bin/    # optional
```

That is the command-line tool alone. For the app, and for an installer to give to others:

```bash
scripts/build-app.sh        # build/LockTight.app
scripts/build-dmg.sh        # the same, and build/LockTight-VERSION-build-NUMBER.dmg
```

## The Mac app

Requires Xcode (developed with Xcode 27) and macOS 14 or later.

```bash
scripts/build-app.sh
```

```bash
open build/LockTight.app
```

`build-app.sh` builds the CLI and the app, puts the CLI inside the app
(`Contents/Helpers/locktight`) and signs both ad hoc, so no Apple developer account is needed.

LockTight lives in the menu bar (a lock icon), with no Dock icon. The first run walks you
through connecting Google Drive and creating a vault, or recovering one from your 24 words.
- **Passphrase rule:** a new passphrase (vault or backup key file) needs at least 8 characters,
  a capital letter and a symbol. A checklist under the fields ticks off each one as you type,
  and the CLI checks the same rule.
- **Recovery kit:** write the 24 words down, **Print…** them, or **Save as Text File…** (a USB
  drive is best; the file is readable only by you and left out of Time Machine, and LockTight
  warns before saving into iCloud Drive, Google Drive or Dropbox). To recover on another Mac,
  type the words or use **Import Text File…** on that file.

After that:
- **Unlock** with your passphrase or Touch ID. The vault appears in Finder at `~/LockTight`.
- **Forgot Your Passphrase?** on the lock screen sets a new one with the 24 words. Everything else on this Mac
  stays, also changes that were not uploaded yet.
- **If the vault's files are gone,** LockTight says so when you unlock: its folder is not there, such as with a disk that
  is not connected, or nothing of the vault is in it any more, because another Mac deleted the vault. If they are gone for
  good, **Remove from This Mac…** takes the vault off this Mac and changes nothing in storage. It first lists what only
  this Mac still has, and can copy that to a folder.
- **Lock** from the menu, automatically after 15 minutes to 24 hours (counted from unlocking), or
  when the Mac sleeps. An upload, check or repair that is running finishes first, so the vault can stay
  unlocked while the Mac sleeps, with its keys in memory. To lock at once every time, choose **Lock, and
  stop a running job** in **Settings → General**. macOS then waits up to 15 seconds while LockTight locks.
  LockTight shows the vault as locked only when the process that holds the keys has ended. If it cannot
  confirm that in time, it says so and tries again when the Mac wakes. Quitting the app also locks. If
  the app crashes, the mount locks itself.
- **Recovery words, once:** a vault takes no files from a Mac before someone has shown there that they
  have its 24 words. A new vault asks for three of them. A vault from an older version of LockTight opens
  as usual and asks for all 24 once. If you do not have them, you can get new ones there. The earlier
  words work until you have confirmed the new ones. Then LockTight makes them stop, and says so if it
  cannot confirm that.

Everything the CLI does for day-to-day use is in the main window. Its sidebar has three groups:

**Files**
- **Overview:** the vault, **Check for Changes from Other Macs**, **Open in Finder**, anything
  not uploaded yet, and a **Storage** card: room left on Google Drive (with what sits in the
  Drive trash), the vault's size there, wasted space with a **Clean Up…** button, and the last
  Full Check. When Drive is getting full, a warning appears there and in the menu, with a
  notification.
- **Finder Changes:** the Pre-Flight Diff of what you changed in Finder; uploads exactly that.
  **Automatic upload** does it for you in case you forget (staged changes wait on this Mac,
  protected only by its own disk encryption, until they're uploaded). It is on by default, once
  a day at 12:00 PM. In **Settings → Uploads** (or **Schedule…** on this page) pick every 15 or 30
  minutes, 1–12 hours, or 1–14 days, and the time it starts from: "every 6 hours from 12:00 PM"
  means 12 AM, 6 AM, 12 PM and 6 PM. It waits on phone hotspots and in Low Data Mode unless you
  allow those, and if a batch would delete or replace more than 50 files (adjustable) it waits
  for you to review instead. It takes only files that are surely complete: one that an app still has
  open for writing, or that would become empty, waits, and the app names it. LockTight must be unlocked; a time
  missed while it was locked, asleep or offline is made up at the next chance. **Pause Automatic Uploads** holds them for an hour,
  until tomorrow morning, or until you resume them. Scheduled backups wait too.
- **Room on Drive:** an upload starts only if Google Drive has room for it plus 1 GiB. Otherwise
  nothing is sent, and LockTight says how much to free. If the storage does not say how much room it has,
  the preview tells you that this cannot be checked.
- **Upload:** takes files dropped on it straight from where they are. No second copy fills the Mac: for
  large files LockTight makes an APFS clone for a moment, which shares the file's space. Two files that
  would get the same place in the vault are refused before anything is sent. Anything passed over because
  of its name or kind (such as `.DS_Store` or `._` names) is listed with its path. A folder with such a
  name is passed over with everything in it.
- **Pause, Resume and Stop** are under the progress bar of every upload and backup, in the window
  and in the menu bar. Pause keeps what was sent and continues from there; LockTight stays
  unlocked meanwhile. Stop removes what was sent, and the next upload starts over. Your files and
  changes stay on the Mac either way. A batch of Finder changes becomes one new version of the vault or
  none, so a stopped upload leaves no half of it behind.
- **Cut-off edits:** if the Mac loses power while a file is being saved in the LockTight folder,
  part of that file can be missing. LockTight does not upload it, keeps the version in the vault, and
  lists it under **Finder Changes**, where you keep what is left or discard the edit.
- **Recovered files:** if the list of changes that wait on this Mac is damaged, LockTight uses its second copy.
  Files without an entry come back in a folder **Recovered Files** with the date, and are not uploaded unasked.
- **Offline Files:** keeps chosen files and folders in the encrypted SSD cache, also after they are renamed,
  moved or saved again. The page names what could not be downloaded yet and tries it again.
- **Recently Deleted:** files and folders you deleted, newest first, each with **Restore**, until
  Clean Up removes them for good. **Restore** brings back exactly the version in that row. If its folder
  is deleted too, restore the folder first, or use **Restore into Top Folder**.

**Health**
- **Check & Repair:** the Full Check (with a data-use notice, pause and continue) and parity
  repair.
- **Clean Up:** frees Drive space (what `gc` and `defrag` do). Pick which deleted files to remove
  (all, or older than 7 or 30 days) and whether to repack blobs that are mostly empty or have no parity, see a preview, then
  confirm. The preview shows the repacking as it is after the removal. If it would be other work by the
  time it runs, it is left out and LockTight says so. Removing deleted files for good asks once more. It
  also clears **stray files**: blobs
  left by an interrupted upload are deleted, and other leftovers (a second copy under one name,
  an upload of an odd size, file lists older than the two kept) go to the Drive trash. It only
  ever touches this vault's own files in `My Drive/LockTight`, recognized by names made with its
  keys; the preview says how many other files in that folder it leaves alone.

**Protection**
- **Backups:** the encrypted folder backups (below), as a page of the window. If a scheduled backup cannot run for
  3 days (14 for a weekly one), a notification says why.
- **Account & Security:** where the vault is stored and **Sign In Again…** for Google, **Change
  Passphrase…**, Touch ID, the **Parity** setting (Off, 40+1, 40+2 or 20+2; it applies to blobs
  uploaded from then on), the recovery kit, and **Delete Vault…** (moves every vault file to the
  trash after you type the vault's short ID and your passphrase). Google Drive empties its trash
  after 30 days. On a disk the trash is the folder `LockTight/Trash`, which takes up space until you
  delete it. Changes that were never uploaded do not go to the trash. If there are any, LockTight lists them first and offers to save
  copies in a folder. It does the same with files that storage has lost and this Mac still has.
- **What Google Sees:** every file in `My Drive/LockTight` as Google sees it (a random name and
  a size), with what each one is, worked out on this Mac: data blob, newest small files, parity,
  file list, write lock, recovery seal, leftover, or not this vault's. Select one to see what it's
  responsible for: which of your files a blob holds and how full it is, which blobs a parity
  file protects (click one to jump to it), whether a file list is the one in use.

**Internet Speed** explains the three modes and switches between them: **Slow Internet** (2
downloads and 1 upload at a time, nothing fetched ahead), **Normal** (4 and 2, read-ahead up to
64 MB) and **Fast** (16 and 8, read-ahead up to 256 MB, to fill a 1 Gbps line). The menu bar has
the same choice without the explanations.

**Offline Files** have no size limit of their own: they do not count toward the SSD cache.
LockTight checks the Mac's free space first, and keeps nothing offline that would leave less than 5 GB. The
same limit holds when you copy files into the LockTight folder: a copy that does not fit is refused, and the
app shows what helps. Only files up to 16 MB can still be saved below it, until 1 GB is left.

**Settings** has the auto-lock time, the automatic upload schedule, Touch ID, the internet speed,
and the SSD and memory cache sizes. The only CLI-only command left for normal use is `drive old-folders`, a one-off
tidy-up for test vaults made before the one-folder layout.

**LockTight's own files** are never part of an upload or a backup, also not when you choose a folder around them,
such as your home folder. That covers its data folder, a vault that is open in Finder, and the `LockTight` folder on a
disk that a vault or a backup uses.

Two things macOS asks once:
- **Keychain:** the first time LockTight uses Google Drive after a rebuild, macOS asks whether
  `locktight` may use the "app.locktight.LockTight" Keychain item. Click **Always Allow**. Each
  rebuild changes the ad-hoc signature, so it asks again. After **Deny** LockTight says that macOS did
  not let it use the sign-in. Try again and click **Always Allow**; no new sign-in is needed.
- **Touch ID** needs at least one fingerprint in System Settings → Touch ID & Password. Until
  then the Touch ID switch in Settings is off, with the reason shown.

## Quick start without Google (local folder stands in for Drive)

```bash
locktight init --backend local:$HOME/LockTightTestDrive
locktight put ~/Documents/Taxes --to /
locktight ls -l /Taxes
locktight get /Taxes ~/Desktop/restored
locktight status
```

## With Google Drive

In the app, the first page shows the steps ([docs/SETUP.md](docs/SETUP.md)). In Terminal, make the
client file as [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) says, then:

```bash
locktight drive login --client-secret ~/Downloads/client_secret_*.json
locktight init                     # prints your 24-word recovery kit: write it down
```

On another Mac: `locktight drive login` with the **same** client file, then `locktight recover`.

## Commands

Every command that changes files or folders in the vault first prints a **Pre-Flight Diff** and asks
before doing anything. `--yes` skips the question (the diff is still printed); `--dry-run` only shows it.
Without an answer, for example in a script without `--yes`, nothing changes and the exit status is 1.

Some commands work in another way:
- `destroy`, `writer take-over` and `backup delete` say in words what they will do, and ask. They have no
  `--dry-run`.
- `name NEW`, `parity K+M`, `drive old-folders --trash` and `backup config` act at once.
- `init`, `recover`, `kit`, `passwd` and `drive login` ask for what they need and have no preview.
- `keep-incomplete`, `pin`, `unpin`, `mode`, `cache` and `unmount` change only this Mac, at once. `discard`
  also changes only this Mac, and asks.

| Command | What it does |
|---|---|
| `init [--backend drive\|local:PATH] [--parity 40+2] [--save-kit FILE]` | Create a vault and print the 24-word recovery kit (`--save-kit` also writes it to a text file) |
| `kit confirm [--kit-file FILE]` / `kit new [--save-kit FILE]` | A new vault takes no files until you show that you have its 24 words. `init` asks for three of them; `kit confirm` does it later, and `kit new` makes new words if the setup was cut off. A confirmation says whether earlier words stopped working |
| `recover [--backend …] [--kit-file FILE]` | Set up this Mac from the recovery kit: typed, or read from the kit's text file (the 24 words find the vault) |
| `storage` | Room left on Google Drive, the vault's size, wasted space, the last Full Check, and a warning when Drive is filling up |
| `name [NEW]` | Show or change the vault's name (`init --name` sets it from the start). It is encrypted on Drive |
| `inspect` | Show exactly what Google sees in the `LockTight` folder, and what each file is |
| `destroy [-y] [--save-unsent-to FOLDER \| --discard-unsent] [--without-list]` | Move all of this vault's files to the trash and remove it from this Mac. Google Drive keeps them for 30 days. On a disk they are in the folder `LockTight/Trash` until you delete it. Until then you can put them back and run `recover`. Changes that were never uploaded do not go to the trash. If there are any, they are listed, nothing is deleted, and the exit status is 7. The same goes for files that storage has lost and this Mac still has. `--save-unsent-to` copies them first, `--discard-unsent` deletes them too. If storage has lost the newest file list, nobody could bring the files back from the trash. Then `-y` needs `--without-list` as well |
| `forget [-y] [--save-to FOLDER \| --discard] [--no-passphrase] [--signed-out]` | Remove a vault from this Mac when its files are gone for good: the disk is lost, another Mac deleted the vault, or its Google account does not exist any more. It changes nothing in storage, and refuses while the vault's files are there. What only this Mac still has is listed first, nothing is removed, and the exit status is 7. `--save-to` copies it to a folder first, `--discard` removes it too. Files of the vault are encrypted, so copying them needs the passphrase. `--no-passphrase` goes on without it. If this Mac is signed out of Google, nobody can look whether the files are still there. Then it stops with exit status 3, and `-y` needs `--signed-out` as well |
| `drive login \| status \| space` | Connect your own Google OAuth client; `space` shows the Google account's storage (free, used, in the trash) |
| `drive old-folders [--trash]` | Find folders an earlier LockTight version left in `My Drive/LockTight`, and move them to the Drive trash |
| `vaults` / `status` | Vaults on this Mac / statistics for one |
| `ls [PATH] [-l] [--deleted]` | List a folder |
| `put SRC… [--to DIR]` | Copy files/folders in (unchanged files are skipped, changed ones overwritten). If only the permissions, the date or the tags changed, only the file list is updated |
| `get PATH DEST [--force]` | Copy out, verifying the SHA-512 of every file. New folders get their saved permissions and dates |
| `rm PATH… [-r]` / `undelete PATH` | Soft delete / restore the most recently deleted item at that path (until `gc`) |
| `mkdir PATH` / `mv SRC DST` | Folders and renames (catalog only, no contents are sent) |
| `gc [--older-than 30d]` | Purge deleted files and free Drive space |
| `defrag [--threshold 0.2] [--path DIR]` | Repack fragmented blobs, verified before commit |
| `verify [--full]` | Check every blob and parity object exists (`--full`: download every file from storage and hash it) |
| `check [--sample 5%] [--max-rate 5MiB] [--restart] [--pause]` | Full Check of every blob, file and parity object, with a data-use notice first. Ctrl-C pauses; run it again to continue |
| `repair [--catalog-from-mac]` | Rebuild missing or damaged blobs and parity from the rest of their group. Each rebuilt object is uploaded and checked before the damaged copy goes to the trash, and an interrupted repair is finished or undone next time. `--catalog-from-mac` puts back the file list this Mac last published when the one on Drive is damaged or missing. If the signed copy that was on Drive is gone from this Mac too, the working file list is signed again, and the preview says which of the two it is. It works while the vault cannot be opened |
| `resume` | Finish an upload an interruption left unpublished, after showing what it will publish or remove. Opening and syncing never do this on their own |
| `writer status` / `writer take-over --other-mac-stopped` | Which Mac may change the vault. A Mac set up from the recovery kit starts read-only; taking over needs you to confirm LockTight has stopped on the other Mac |
| `parity [K+M\|off]` | Show or change parity (default 40+2: any 2 lost blobs per group of 42 rebuildable, 5% extra space) |
| `passwd` | Change this Mac's passphrase |

**Finder mount (Phase 3).** While a vault is mounted, the commands above that change it refuse
to run. You make changes in the folder instead and upload them with `commit`.

| Command | What it does |
|---|---|
| `mount [--at DIR] [--mode slow\|normal\|fast] [--ssd-cache 10GiB] [--ram-cache 1GiB] [--no-zip-folders]` | Show the vault as a folder (default `~/LockTight`). Runs until Ctrl-C or `unmount` |
| `unmount [--now]` | Unmount it, which locks the vault. Changes not yet uploaded are kept on this Mac for the next mount. `--now` also stops a running job, and the vault's process ends within 12 seconds |
| `changes [--automatic]` | The Pre-Flight Diff of everything changed in the folder and not uploaded yet. `--automatic` shows what a scheduled upload would do now, and what it would leave out |
| `commit [-y] [--dry-run]` | Show that diff and upload the changes |
| `keep-incomplete PATH` | Keep an edit that LockTight holds back, so that `commit` uploads it: one that was cut off, one that an older version made, or one that would replace a newer version in the vault (`changes` lists them, with the reason) |
| `discard [PATH] [-y]` | Throw away changes not yet uploaded (everything, or one item and what is below it) |
| `pin PATH` / `unpin PATH` / `pins` | Keep a file or folder on this Mac for offline use (downloads it now), stop keeping it, list what is kept |
| `mode slow\|normal\|fast` | Change the internet speed while mounted (`--slow` and `standard` still work) |
| `cache [--ssd 20GiB] [--ram 2GiB] [--clear]` | Show cache use, or change sizes, or empty the caches (pinned data stays and does not count toward the SSD size) |
| `sync` | Pull changes other Macs made (the mount also does this every 10 minutes) |
| `status` | While mounted, shows the mount: no passphrase needed |

Exit status: 0 when it worked, 1 when it did not or when nobody answered a question, 2 for a wrong option. These say
more: 3 when Google signed LockTight out, 4 when storage lost the newest file list, 5 when the recovery words are not
confirmed yet, 6 when a vault was locked at once, 7 when `destroy` or `forget` found something that is only on this Mac, 8
when a passphrase is needed and none was given (of a backup key file, or for `forget`), 9 when the folder or disk with the
vault is not there, and 10 when storage has no file of the vault any more.

Global options: `--vault ID`, `--home DIR`, `--upload-concurrency N` (default 4),
`--download-concurrency N` (default 8), `--zstd-level N` (default 6), `--force-unlock`.

Environment variables for scripting: `LOCKTIGHT_PASSPHRASE`, `LOCKTIGHT_NEW_PASSPHRASE`,
`LOCKTIGHT_RECOVERY_WORDS`, `LOCKTIGHT_KEY_PASSPHRASE` (of a backup key file), `LOCKTIGHT_HOME`,
`LOCKTIGHT_LOG=debug`. Environment variables are
visible to other processes of your user, so prefer the prompts for real use. The variables that
point at a test Drive server or a token file exist only in builds with `--features test-tools`;
the normal build keeps the Google sign-in in the Keychain and talks only to Google.

## Backups

Backups copy chosen Mac folders to Google Drive (the same `LockTight` folder) or to a disk. They
have their own key file, separate from the vault's 24 words, and the Mac can write backups but
not open them. Restoring always needs the key file.

```bash
locktight backup init --folder ~/Documents          # saves "LockTight Backup Key.txt" in ~/Downloads
locktight backup verify-key "/Volumes/USB/LockTight Backup Key.txt"   # after moving it to a USB drive
locktight backup run
locktight backup restore --key-file "/Volumes/USB/LockTight Backup Key.txt" --to ~/Restored
```

| Command | What it does |
|---|---|
| `backup init --folder DIR… [--target drive\|local:DIR] [--key-folder DIR] [--with-passphrase]` | Set up a backup and save its key file |
| `backup verify-key FILE [--trash-downloads-copy]` | Check the key file; runs refuse until this has worked once |
| `backup run [--compare-contents]` | Back up now. `--compare-contents` reads every file again, instead of trusting its size, dates and identity on the disk |
| `backup status` / `list` | Show the backup / list backups on this Mac |
| `backup set-target PLACE [--start-again] [-y]` | Say where the backup's files are now, if its folder was moved. `--start-again` begins a new backup in an empty place, with the same key and folders |
| `backup config [--add-folder] [--remove-folder] [--add-exclude] [--remove-exclude] [--schedule weekly\|daily]` | Change what is backed up and when |
| `backup pin VERSION` / `unpin` | Keep one version beyond the usual two |
| `backup versions --key-file FILE` | List the versions the key file opens |
| `backup restore --key-file FILE [--version latest\|previous\|N] [--to DIR] [--overwrite] [--partial] [PATHS…]` | Restore files, checking each one's SHA-512. `latest` and `previous` never fall back to another version: if that one cannot be opened, the command says so. If a path is not in the version, nothing is restored, unless `--partial` is given |
| `backup new-key [--key-folder DIR]` | Make a new key file; the next run uploads everything again under it. The backup of the earlier key stays until the new one has every file of it that is still on this Mac, and as long as a version of it is pinned |
| `backup delete-old` | Move the backup of an earlier key to the trash now. It first lists what only that one has, also files that you deleted since, and names a version that you pinned |
| `backup delete [-y]` | Move every file of the backup to the trash and stop backing up. Google Drive keeps them for 30 days. On a disk they are in the folder `LockTight/Trash` until you delete it. Vaults, other backups and your own files are not touched. If a file could not be found or removed, the backup stays on record and `delete` can be run again |
| `backup forget [-y]` | Remove this Mac's record of the backup (nothing on the target is touched; the key file still restores it) |

`--key-file -` asks for the key (words or characters), or takes it from the `LOCKTIGHT_BACKUP_KEY` environment
variable.
A backup into a folder on a disk never contains its own `LockTight` folder. If that folder is not there,
or does not hold this backup, a run stops and says so. It never starts a second backup by itself.

In the app: the **Backups** page. Its **More** menu has **Stop Backing Up This Mac…** (keeps the
backups) and **Delete This Backup…** (moves them to the trash).

## Tests

```bash
cargo test --workspace                                      # everything, some minutes
CHAOS_OPS=500 cargo test -p locktight-core --test chaos     # longer chaos run
CHAOS_SEED=1234 CHAOS_OPS=300 cargo test -p locktight-core --test chaos -- --nocapture
cargo test --release -p locktight-core --test large -- --ignored --nocapture   # 650 MB, 256 MiB blobs
cargo test --release -p locktight-core --lib -- --ignored --nocapture          # AES-GCM benchmark
```

Many programs at once, and very many files (both need a build with `--features locktight-cli/test-tools`):

```bash
scripts/at-once-test.py                                     # 1 to 2 minutes
scripts/scale-test.py                                       # 100,000 files, some minutes
```

The Mac app:

```bash
(cd app && swift test)                 # app logic + an end-to-end run against the real CLI
scripts/app-plumbing-test.sh           # the CLI and socket features the app uses
scripts/app-signin-test.sh            # Google's sign-out, seen from the app (needs test tools)
scripts/gui-test.sh                   # the app's real windows, 11 stories (needs test tools)
scripts/build-app.sh && scripts/app-selftest.sh   # the built app's own unlock/status/lock
app/.build/debug/LockTight --snapshot /tmp/lt-snap   # render every screen to PNG
```

What each suite proves is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#tests).
Step-by-step instructions for the two end-to-end scripts are in [docs/TESTING.md](docs/TESTING.md):
- `scripts/mount-smoke-test.sh` tests the Finder mount.
- `scripts/feature-tests.sh` runs every command, then damages a throwaway vault about 20 ways to
  check that LockTight notices and repairs.
- `scripts/live-repair-test.sh vault|backup` does the same against the real Google Drive with
  throwaway data, on a separate Google test account (`LIVE_TOKEN_FILE`) and in a Drive folder of its
  own. It damages only objects the run created, with the hidden `test-damage` command of
  `cargo build --release -p locktight-cli --features test-tools`, then moves them to the Drive
  trash. `LIVE_TARGET=local:/path` dry-runs it on a folder.
- `scripts/live-repair-selftest.sh` tests that script against a stand-in for Google: that it stops when
  an account or a listing is not clear, and leaves other files alone.

- `scripts/live-bigfile-test.py` uploads a 600 MB file to the real Google Drive with a throwaway
  vault, restores it on a simulated new Mac and compares the two.
- `scripts/live-pause-test.py` tests Pause, Resume, Stop and Finder tags on the real Google Drive with
  a throwaway vault, which goes to the Drive trash afterwards.
- `scripts/live-outage-test.py` drops only LockTight's own connection during an upload and a restore on
  the real Google Drive, kills an upload half-way and runs Clean Up, then lets the app upload a
  Finder change by itself. Run it in Terminal, because macOS lets Terminal write into the mount. The
  throwaway vault goes to the Drive trash.
- `scripts/live-speed-test.sh [MIB]` measures uploads and downloads on the real Google Drive with a
  throwaway vault, then moves it to the Drive trash. It uses your normal sign-in and damages
  nothing.

### Trying the Finder mount

```bash
scripts/mount-smoke-test.sh
```

This script tests the whole mount end to end through macOS's own NFS client:
1. It creates a throwaway vault on a local stand-in for Drive, in a temporary folder.
2. It mounts the vault, hidden from Finder's sidebar.
3. It reads the files, and edits them with `cp`, `mv`, `rm`, `ln` and `>>`.
4. It commits, unmounts, then reads everything back and verifies it.

It touches nothing else, and deletes everything when it finishes.

The first time a terminal app reads a mounted network folder, macOS asks whether to allow it.
Click Allow, or turn the app on under System Settings → Privacy & Security → Files & Folders →
Network Volumes. Finder itself needs no permission.

## Layout

```
crates/locktight-core   engine: crypto, blob format, packer, reader, catalog, Drive client, GC/defrag
crates/locktight-mount  Phase 3: the NFSv3 Finder mount, staging overlay, RAM/SSD caches, zip browsing
crates/locktight-cli    the `locktight` command
app/                    Phase 4: the SwiftUI menu bar app (LockTightKit library + LockTight app)
vendor/nfsserve         NFSv3 server library (BSD-3-Clause), vendored with LockTight's hardening patches
scripts/                build-app.sh (the app), build-dmg.sh (the installer), the test scripts (see Tests)
docs/                   SETUP.md for users; design, architecture, plan, testing and release notes
```

Local data lives in `~/Library/Application Support/LockTight/` (key file, catalog, tail cache;
folder mode 0700). The mount adds two folders inside each vault's folder there:
- `cache/` holds the encrypted page cache.
- `stage/` holds changes not yet uploaded. These are unencrypted, like any file on your Mac. The Drive refresh token is kept in the macOS Keychain.

The app adds `app/` there: the Touch ID unlock key, sealed to this Mac's Secure Enclave.

## License

LockTight is under the [Apache License 2.0 with the Commons Clause](LICENSE).
- **Allowed:** using it, at home or at work, changing it, and sharing it with or without changes.
- **Not allowed:** selling it. That includes charging for a product or service, such as hosting or
  support, whose value comes mostly from LockTight.

This summary is only a guide. The [LICENSE](LICENSE) file is what counts.

Because of the rule against selling, LockTight is "source available" and not "open source".
`vendor/nfsserve` keeps its own BSD 3-Clause license. The app also contains other people's libraries:
their licenses are inside it, under **Settings → General → Third-Party Notices**.
