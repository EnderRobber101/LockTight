# Building and Using LockTight

Detailed instructions for building LockTight from source, using the macOS menu bar app,
running the command-line tool, and managing encrypted folder backups.

For first-time installation and Google Drive setup, start with [SETUP.md](SETUP.md).

---

## Building from source

Requires **Rust 1.89 or later** (developed with 1.100) on macOS (Apple silicon, macOS 14 or later).

### Command-line tool only

```bash
cargo build --release
cp target/release/locktight /usr/local/bin/    # optional
```

### Mac app and DMG installer

Requires Xcode (macOS 14 or later):

```bash
scripts/build-app.sh        # builds build/LockTight.app
scripts/build-dmg.sh        # builds build/LockTight.app and build/LockTight-VERSION-build-NUMBER.dmg
open build/LockTight.app
```

`scripts/build-app.sh` builds the CLI and SwiftUI app, bundles the CLI inside the app
(`Contents/Helpers/locktight`), strips debug symbols, and signs both ad hoc with the hardened
runtime (no Apple Developer account required).

To match a built app to its source commit, hover over the version in **Settings → General**.

---

## The Mac app

LockTight lives in the menu bar (a lock icon) with no Dock icon. The first run walks you through
connecting Google Drive and creating a vault, or recovering an existing vault from your 24 words.

- **Passphrase rule:** A new passphrase (vault or backup key file) needs at least 8 characters,
  a capital letter, and a symbol. A live checklist ticks off each requirement as you type, and the
  CLI enforces the same rule.
- **Recovery kit:** Write the 24 words down, **Print…** them, or **Save as Text File…** (a USB
  drive is best; the file is readable only by you and excluded from Time Machine, and LockTight
  warns before saving into iCloud Drive, Google Drive, or Dropbox). To recover on another Mac,
  type the words or use **Import Text File…**.
- **Unlock:** Unlock with your passphrase or Touch ID. The vault appears in Finder at `~/LockTight`.
- **Forgot Your Passphrase?** On the lock screen, reset your passphrase using your 24 words. Local
  state and uncommitted Finder changes stay intact.
- **Missing vault files:** If storage cannot be found (e.g. disconnected disk) or another Mac deleted
  the vault, **Remove from This Mac…** removes local state without touching storage, first listing
  and offering to export anything that only exists on this Mac.
- **Locking:** Lock from the menu bar, automatically after 15 minutes to 24 hours (counted from
  unlocking), or on sleep. By default, a running upload, check, or repair finishes first (so keys can
  remain in memory during sleep until it finishes). To lock immediately every time, choose **Lock,
  and stop a running job** in **Settings → General**. Quitting the app locks the vault; if the app
  crashes, the mount daemon locks itself.
- **Recovery word confirmation:** A vault refuses new files on a Mac until you confirm its 24 words
  there (3 words for a new vault; all 24 once when opening an older vault).

### Connection drops

Uploads and backups started in the app wait as long as needed, show status, and resume from the last
byte Google confirmed (including when Google asks you to sign in again). Restores, checks, and
Terminal commands wait up to 15 minutes before stopping cleanly without publishing partial state,
and can be re-run safely. Opening a file in Finder times out with an error after about a minute.

### Main window sections

#### Files
- **Overview:** Vault status, **Check for Changes from Other Macs**, **Open in Finder**, pending
  local changes, and a **Storage** card (free space on Drive including Drive trash, vault size,
  reclaimable wasted space with **Clean Up…**, and last Full Check).
- **Finder Changes:** Shows the Pre-Flight Diff of local Finder edits and uploads exactly that.
  **Automatic upload** is enabled by default (daily at 12:00 PM; configurable in **Settings →
  Uploads** for every 15/30 min, 1–12 hours, or 1–14 days). Or choose **When: After changes**: it then uploads
  when nothing has changed for a set time (2 minutes to 4 hours), and every new change starts that time
  again. New and changed files send at least 256 MB with each upload, so a longer wait uses less data.
  Automatic upload waits on metered/Low Data Mode
  networks unless allowed, pauses for review if a batch deletes/replaces more than 50 files
  (configurable), and skips files currently open for writing or truncated. **Pause Automatic
  Uploads** holds automatic uploads and scheduled backups for an hour, until morning, or until
  resumed.
- **Room on Drive:** Uploads require space for the batch plus 1 GiB free on Drive before starting.
- **Upload:** Drop files/folders directly from disk without copying them into staging (uses APFS
  clones briefly for large files). Rejects duplicate destination paths and lists skipped macOS
  clutter (`.DS_Store`, `._*`, etc.).
- **Pause, Resume, and Stop:** Available under every upload/backup progress bar. Pause retains
  uploaded bytes and resumes later; Stop discards partial uploads cleanly without publishing a
  half-finished vault version.
- **Cut-off edits & recovered files:** Edits interrupted by power loss are held back under **Finder
  Changes** so you can keep or discard them. If the local staging list is damaged, LockTight falls
  back to its backup copy and places unindexed files in a **Recovered Files** folder rather than
  uploading them silently.
- **Offline Files:** Keeps selected files/folders in the encrypted SSD cache across renames, moves,
  and edits. Offline files do not count toward the SSD cache cap, but LockTight leaves at least
  5 GB free on disk.
- **Local Sharing:** Opens chosen folders on your phone, your tablet, or another computer in the
  same network or VPN (see [Local Sharing](#local-sharing) below). Off until you turn it on.
- **Recently Deleted:** Lists soft-deleted items newest first with **Restore** or **Restore into Top
  Folder**, until removed by Clean Up.

#### Health
- **Check & Repair:** Full Check (with data-use notice, pause, and resume) and Reed–Solomon parity
  repair. If a repair finds more damage on the way, it leaves that group as it is and lists it. Preview the
  repair again: it then includes what was found.
- **Clean Up:** Purges deleted files (`gc` — all, or older than 7/30 days), optionally repacks
  fragmented/unprotected blobs (`defrag`), and clears stray/leftover vault files in `My
  Drive/LockTight` without touching non-LockTight files.

#### Protection
- **Backups:** Manage encrypted folder backups (see [Backups](#backups) below).
- **Account & Security:** Storage location, **Sign In Again…**, **Change Passphrase…**, Touch ID,
  **Parity** setting (`Off`, `40+1`, `40+2`, `20+2`), recovery kit tools, and **Delete Vault…**
  (moves all vault files to Drive trash / local `LockTight/Trash` after confirming vault short ID
  and passphrase, first offering to copy any unsent local files).
- **What Google Sees:** Inspects every file in `My Drive/LockTight` (random name + size) and
  decodes locally what each object is (data blob, tail, parity, catalog, lease, recovery seal,
  leftover, or foreign file).

#### Internet Speed & Settings
- **Internet Speed:** **Slow Internet** (2 downloads / 1 upload, no read-ahead), **Normal** (4 / 2,
  up to 64 MB read-ahead), and **Fast** (16 / 8, up to 256 MB read-ahead).
- **Settings:** Auto-lock timer, open at login, automatic upload (at set times or after changes), Touch ID, internet speed,
  SSD and RAM cache caps, and a local **Save Problem Report…** (stripped of file, vault, and
  account names).

### Self-exclusion & macOS permissions

- **LockTight's own files** (its Application Support folder, mounted vault folder, and any target
  `LockTight` folder on disk) are always excluded from uploads and backups.
- **Keychain prompt:** After each rebuild (new ad-hoc signature), macOS prompts once to allow
  `locktight` access to the `app.locktight.LockTight` Keychain item — click **Always Allow**.
- **Touch ID:** Requires at least one enrolled fingerprint in **System Settings → Touch ID &
  Password**.
- **Firewall and Local Network:** Only for Local Sharing. If the firewall of macOS is on, macOS can
  ask whether LockTight may accept incoming connections. If it keeps LockTight from accepting them,
  the page **Local Sharing** says so. macOS asks for the Local Network permission only if you turn on
  Bonjour.

---

## Local Sharing

Open folders of the vault on a phone, a tablet, or another computer. The device has to be in the
same network as this Mac, or in the same VPN (Tailscale, NetBird). Sharing works only while the vault
is unlocked, and nothing goes through Google for it. The connection is always encrypted (WebDAV over
HTTPS, with TLS 1.3 unless you allow [older encryption](#finder-and-other-programs-with-older-encryption)).

### Share a folder

1. Open **Local Sharing** in the main window and click **Share a Folder…**.
2. Choose the folder. The whole vault works too, but then devices see every file.
3. Choose what devices can do:
   - **Read Only:** open and copy the files.
   - **Read and Write:** also add, change, move, and delete files. The changes wait under **Finder
     Changes** like your own, until they are uploaded.
   - **Drop-Box:** only put new files in. Devices cannot see what is in the folder, and cannot replace
     anything.
4. Keep the suggested name, user name, and password, or type your own. Every folder has its own
   login. Do not use the passphrase of your vault here.
5. Click **Share Folder**, then turn on the switch at the top of the page.

### Connect a device

**Connect a Device…** next to a folder shows its address, the login, a QR code of the address, and
the steps for each kind of device:

| Device | What to use |
|---|---|
| iPhone, iPad | Scan the code with the camera and open it in Safari, to view and download files. To play films, use an app such as Infuse. To add files, use an app for WebDAV |
| Mac | An app for WebDAV, such as Cyberduck, or Safari to view and download files. Finder can connect only after you have allowed older encryption on this Mac (see below) |
| Windows | WinSCP or Cyberduck. The Explorer does not accept a certificate that a Mac made itself |
| Linux | GNOME Files: **Network** (**Other Locations** in older versions), with an address that begins with `davs://`. Dolphin of KDE needs `webdavs://` |
| Android | A file manager or an app that knows WebDAV, or a browser for reading |

Many apps ask for the parts of the address. The sheet shows them too: server, port, and path. The
protocol is WebDAV with HTTPS.

The first time, two things happen:

- **The device warns about the certificate.** This Mac made it itself, so no authority has signed it.
  Compare the fingerprint with the one under **Address and security**. If it is the same, nobody is in
  between, and you can accept it.
- **The device is turned away.** It then shows up under **Devices**. Click **Allow** there, and try
  again on the device. To let in all devices of your home network at once, use **Allow All Devices
  in…** under **Who may connect**.

### Finder and other programs with older encryption

Shared folders use TLS 1.3. Some programs only have the older TLS 1.2, and LockTight turns them away at
first:

- Finder on a Mac, with **Go → Connect to Server…** (macOS 27.3 still needs TLS 1.2)
- VLC 3 on a Mac
- some apps on older devices, such as a TV with Android 9 or earlier

Under **Devices** they are marked **Older encryption**. To let them in, turn on **Allow older encryption
(TLS 1.2)** under **Address and security**.

**The issue with it:** TLS 1.2 is still regarded as safe today, but it does not protect against quantum
computers. Somebody who records a connection now could read it later with one: the files that were opened,
and the login of the folder. So turn it on only if you need it, and only in a network that you trust.

- LockTight says this before it allows TLS 1.2. If you choose **Don't show again** there, it does not ask the
  next time. This counts only together with **Allow TLS 1.2**, and **Cancel** changes nothing.
- The **(i)** next to the switch always shows the issue and the examples. Rest the mouse on it, or click it.
- Infuse, Safari, GNOME Files, rclone, Cyberduck, and WinSCP have TLS 1.3 and do not need the switch. They keep
  using TLS 1.3 when it is on. TLS 1.3 can protect against quantum computers if the program supports it.
  In a test GNOME Files did, and Infuse 8.5 did not.
- When you turn the switch off, connections with TLS 1.2 end at once.
- Finder cannot use a Drop-Box, because it does not put files into a folder that it cannot read.

### When sharing ends

- Locking the vault, quitting LockTight, and sleep end every connection at once. **Turn Off** in the
  menu bar does the same.
- After the next unlock, sharing is off. To change that, choose **Share Again After Unlocking**.
- **When no device uses it** can turn sharing off after 30 minutes, 1 hour, or 4 hours.
- A copy or a film on another device counts as use of the vault, so the automatic lock waits for it.
- **Keep this Mac awake while sharing is on** needs a vault that never locks by itself.
- If you move, rename, or delete a shared folder, only that folder stops being shared, and the page
  says why.

### Good to know

- **Address:** The port is 8443, and 8444 for a second vault. You can change it under **Address and
  security**. Every device then needs the new address.
- **A new address of this Mac:** If the router gives this Mac another address, sharing goes on with it.
  The page offers **Update Certificate…**, because the certificate does not name the new address yet.
  Each device then asks about the certificate once more.
- **Passwords:** They never change on their own. **Edit…** shows them again. After 5 wrong tries a device
  has to wait 5 minutes.
- **Reading only:** If another Mac writes to this vault, or the recovery words are not confirmed yet,
  devices can only read, and a Drop-Box is off.
- **Files in use:** A file that a program on this Mac is writing cannot be replaced or deleted from
  another device at that moment.
- **Changes from other devices** show up in Finder on this Mac within 2 seconds.
- **On another Mac:** Finder tags that are set there are not kept. macOS can also lose a change to a part
  of a file on a WebDAV server, without an error. Saving whole files and copying are fine. For databases
  and disk images, work on a copy.
- **Large files:** If a file is too big for the disk of this Mac, Finder and `cp` on another Mac may not
  say so. Look whether it arrived.
- **Settings:** Folders, passwords, and allowed devices are encrypted in `sharing.enc` on this Mac. They
  are never uploaded, so another Mac with the same vault has its own.

### If a device cannot connect

1. Check that it is in the same network. Guest networks often keep devices apart from each other.
2. Look under **Devices**. If it is there, click **Allow** and try again. If it says **Older encryption**, use
   another program or [allow TLS 1.2](#finder-and-other-programs-with-older-encryption).
3. If it is not there, the firewall of this Mac may keep it out. The page says so if it does, and
   **Open Firewall…** takes you to **System Settings → Network → Firewall → Options**. Set `locktight` to
   **Allow incoming connections** there. After an update of LockTight, macOS can ask about this again.
4. On an iPhone or iPad, an app needs the permission **Settings → Privacy & Security → Local Network**.
5. Look at the page **Local Sharing**. It says if the port is used by another program, or if this Mac is
   not in a network.

The design, the security rules, and what was tested are in [LOCAL_SHARING.md](LOCAL_SHARING.md).

---

## Command-line quick start

### Local folder backend (no Google account needed)

```bash
locktight init --backend local:$HOME/LockTightTestDrive
locktight put ~/Documents/Taxes --to /
locktight ls -l /Taxes
locktight get /Taxes ~/Desktop/restored
locktight status
```

### Google Drive backend

Follow [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md) to download your Desktop OAuth client JSON,
then:

```bash
locktight drive login --client-secret ~/Downloads/client_secret_*.json
locktight init                     # prints your 24-word recovery kit — write it down
```

On another Mac, run `locktight drive login` with the **same** client JSON, then `locktight recover`.

---

## CLI command reference

Every command that modifies vault files first prints a **Pre-Flight Diff** and asks for
confirmation. Pass `--yes` to confirm non-interactively (diff is still printed), or `--dry-run` to
preview only. Without confirmation in a non-interactive shell, nothing changes (exit status `1`).

Exceptions:
- `destroy`, `writer take-over`, and `backup delete` describe their effect and prompt (no `--dry-run`).
- `name NEW`, `parity K+M`, `drive old-folders --trash`, and `backup config` apply immediately.
- `init`, `recover`, `kit`, `passwd`, and `drive login` prompt for required inputs directly.
- `keep-incomplete`, `pin`, `unpin`, `mode`, `cache`, and `unmount` affect only this Mac immediately;
  `discard` affects only this Mac and prompts.

### Vault commands

| Command | What it does |
|---|---|
| `init [--backend drive\|local:PATH] [--parity 40+2] [--save-kit FILE]` | Create a vault and print the 24-word recovery kit (`--save-kit` also writes it to a text file) |
| `kit confirm [--kit-file FILE]` / `kit new [--save-kit FILE]` | Confirm the 24 recovery words (required before uploading), or generate replacement words if setup was interrupted |
| `recover [--backend …] [--kit-file FILE]` | Set up this Mac from a recovery kit (typed or imported from file) |
| `storage` | Show Drive free space, vault size, wasted space, last Full Check, and capacity warnings |
| `name [NEW]` | Show or change the encrypted vault name (`init --name` sets it initially) |
| `inspect` | Show every object in `My Drive/LockTight` as Google sees it and what each object is |
| `destroy [-y] [--save-unsent-to FOLDER \| --discard-unsent] [--without-list]` | Move all vault objects to trash and remove local state (lists/protects unsent local changes first; exit status `7` if any exist) |
| `forget [-y] [--save-to FOLDER \| --discard] [--no-passphrase] [--signed-out]` | Remove local state for a vault whose remote storage is permanently gone (changes nothing in storage; exit status `7` if local-only data exists) |
| `drive login \| status \| space` | Connect your BYO Google OAuth client, check auth status, or view Drive quota |
| `drive old-folders [--trash]` | Find and optionally trash folders left by older pre-release layouts |
| `vaults` / `status` | List local vaults / show statistics for the active vault |
| `ls [PATH] [-l] [--deleted]` | List folder contents |
| `put SRC… [--to DIR]` | Upload files/folders (skips unchanged files; updates metadata-only changes in catalog) |
| `get PATH DEST [--force]` | Download and verify SHA-512 of every file |
| `rm PATH… [-r]` / `undelete PATH` | Soft-delete / restore most recently deleted item at path (until `gc`) |
| `mkdir PATH` / `mv SRC DST` | Create folders or rename/move entries (catalog-only) |
| `gc [--older-than 30d]` | Permanently purge soft-deleted files and free storage space |
| `defrag [--threshold 0.2] [--path DIR]` | Repack fragmented blobs, verified before commit |
| `verify [--full]` | Check all blobs and parity objects exist (`--full` downloads and hashes everything) |
| `check [--sample 5%] [--max-rate 5MiB] [--restart] [--pause]` | Full integrity check with data-use notice; resumable after Ctrl-C |
| `repair [--catalog-from-mac]` | Rebuild damaged/missing blobs or parity from Reed–Solomon parity, or restore a missing remote catalog from this Mac's copy |
| `resume` | Finish or clean up an interrupted upload after previewing changes |
| `writer status` / `writer take-over --other-mac-stopped` | View or transfer single-writer lease ownership between Macs |
| `parity [K+M\|off]` | Show or change parity setting (default `40+2`: ~5% overhead, survives any 2 lost blobs per group of 42) |
| `passwd` | Change this Mac's vault passphrase |

### Finder mount commands

While a vault is mounted, direct vault-mutating CLI commands refuse to run; make changes inside the
mounted folder and upload with `commit`.

| Command | What it does |
|---|---|
| `mount [--at DIR] [--mode slow\|normal\|fast] [--ssd-cache 10GiB] [--ram-cache 1GiB] [--no-zip-folders]` | Mount the vault as a local folder (default `~/LockTight`) until Ctrl-C or `unmount` |
| `unmount [--now]` | Unmount and lock the vault (staged edits stay on disk). `--now` cancels any running job and exits within 12 s |
| `changes [--automatic]` | Show Pre-Flight Diff of staged Finder edits (`--automatic` shows what a scheduled upload would include/skip) |
| `commit [-y] [--dry-run]` | Preview and upload staged Finder edits |
| `keep-incomplete PATH` | Approve a held-back edit (cut-off or conflicting) so `commit` uploads it |
| `discard [PATH] [-y]` | Discard staged edits (all, or under `PATH`) |
| `pin PATH` / `unpin PATH` / `pins` | Keep files/folders cached offline, unpin them, or list pinned items |
| `mode slow\|normal\|fast` | Change transfer/read-ahead speed mode while mounted |
| `cache [--ssd 20GiB] [--ram 2GiB] [--clear]` | View, resize, or clear RAM/SSD caches (pinned offline files are preserved) |
| `sync` | Pull remote changes from other Macs (also runs automatically every 10 minutes) |
| `status` | Show live mount status (no passphrase needed while mounted) |

### Exit codes, global flags, and environment variables

- **Exit codes:** `0` success, `1` error or declined prompt, `2` invalid CLI usage, `3` Google sign-out,
  `4` remote catalog lost/rolled back, `5` recovery words unconfirmed, `6` locked immediately (`--now`),
  `7` unsent/local-only files found during `destroy`/`forget`, `8` missing passphrase, `9` storage folder
  or disk missing, `10` vault files missing from storage.
- **Global options:** `--vault ID`, `--home DIR`, `--upload-concurrency N` (default `4`),
  `--download-concurrency N` (default `8`), `--zstd-level N` (default `6`), `--force-unlock`.
- **Environment variables:** `LOCKTIGHT_PASSPHRASE`, `LOCKTIGHT_NEW_PASSPHRASE`,
  `LOCKTIGHT_RECOVERY_WORDS`, `LOCKTIGHT_KEY_PASSPHRASE`, `LOCKTIGHT_HOME`, `LOCKTIGHT_LOG=debug`.
  Prefer interactive prompts or `--stdin-secrets` over environment variables for real secrets. Test
  override variables only exist in builds compiled with `--features test-tools`.

---

## Backups

Backups copy chosen Mac folders to Google Drive (inside `My Drive/LockTight`) or a local disk using
a separate backup key file. The Mac can write new backups without being able to decrypt/open older
ones; restoring always requires the backup key file.

```bash
locktight backup init --folder ~/Documents                              # saves "LockTight Backup Key.txt" in ~/Downloads
locktight backup verify-key "/Volumes/USB/LockTight Backup Key.txt"     # after moving key to USB
locktight backup run
locktight backup restore --key-file "/Volumes/USB/LockTight Backup Key.txt" --to ~/Restored
```

| Command | What it does |
|---|---|
| `backup init --folder DIR… [--target drive\|local:DIR] [--key-folder DIR] [--with-passphrase]` | Initialize a backup and save its key file |
| `backup verify-key FILE [--trash-downloads-copy]` | Verify the backup key file (required before first backup run) |
| `backup run [--compare-contents]` | Run a backup (`--compare-contents` hashes every file instead of relying on size/mtime/inode) |
| `backup status` / `list` | Show backup status / list configured backups on this Mac |
| `backup set-target PLACE [--start-again] [-y]` | Point to a moved backup folder, or start a fresh backup in an empty target with the same key |
| `backup config [--add-folder] [--remove-folder] [--add-exclude] [--remove-exclude] [--schedule weekly\|daily]` | Update backup folders, exclusions, or schedule |
| `backup pin VERSION` / `unpin` | Pin a version so retention keeps it beyond the default two versions |
| `backup versions --key-file FILE` | List versions readable by the key file |
| `backup restore --key-file FILE [--version latest\|previous\|N] [--to DIR] [--overwrite] [--partial] [PATHS…]` | Restore and verify SHA-512 checksums (`--partial` allows restoring when some requested paths are absent) |
| `backup new-key [--key-folder DIR]` | Rotate to a new backup key file |
| `backup delete-old` | Trash backups under an older rotated key after listing unique/pinned items |
| `backup delete [-y]` | Move all backup objects to trash and stop backing up (leaves vaults and local files untouched) |
| `backup forget [-y]` | Remove this Mac's local backup record without touching remote backup files |

Use `--key-file -` to enter the backup key interactively or via `LOCKTIGHT_BACKUP_KEY`. In the Mac
app, manage backups on the **Backups** page.

---

## Local data layout

Local state lives in `~/Library/Application Support/LockTight/` (directory mode `0700`, excluded
from Time Machine):
- Per-vault keyfile, local SQLite catalog (`catalog.db`), and active tail (`tail.bin`).
- `cache/`: encrypted SSD page cache.
- `stage/`: uncommitted Finder changes (stored unencrypted on disk until uploaded, relying on macOS
  FileVault).
- `sharing.enc`: settings of Local Sharing for this Mac (folders, passwords, allowed devices, and the
  certificate), encrypted with the vault's key. Never uploaded.
- `app/`: Secure Enclave sealed handle for Touch ID quick unlock.
- Google Drive OAuth refresh token: stored in the macOS Keychain.
