# Testing LockTight

## Automated test suites

### Rust engine, CLI, and mount

```bash
cargo test --workspace                                      # full unit & integration suite
CHAOS_OPS=500 cargo test -p locktight-core --test chaos     # longer randomized chaos run
CHAOS_SEED=1234 CHAOS_OPS=300 cargo test -p locktight-core --test chaos -- --nocapture
cargo test --release -p locktight-core --test large -- --ignored --nocapture   # 650 MB, 256 MiB blobs
cargo test --release -p locktight-core --lib -- --ignored --nocapture          # AES-GCM benchmark
```

Concurrency and scale scripts (require `cargo build --release -p locktight-cli --features test-tools`):

```bash
scripts/at-once-test.py                                     # concurrent clients (1–2 minutes)
scripts/scale-test.py                                       # 100,000 files (several minutes)
```

### Mac app

```bash
(cd app && swift test)                                      # app logic + end-to-end CLI tests
scripts/app-plumbing-test.sh                                # CLI and control-socket plumbing
scripts/app-signin-test.sh                                  # simulated Google sign-out (needs test-tools)
scripts/gui-test.sh                                         # live UI window stories (needs test-tools)
scripts/build-app.sh && scripts/app-selftest.sh             # built app unlock/status/lock self-test
scripts/upgrade-test.py                                     # the released build 1 is replaced by the built app
app/.build/debug/LockTight --snapshot /tmp/lt-snap          # render every screen to PNG
```

### End-to-end and live Google Drive scripts

What each suite verifies is summarized in [ARCHITECTURE.md](ARCHITECTURE.md#tests):
- `scripts/mount-smoke-test.sh`: end-to-end Finder mount test on a local folder stand-in.
- `scripts/sharing-mount-test.py`: Local Sharing through macOS's own WebDAV client, on this Mac only. A relay takes over
  the encryption, because this client asks a person about the certificate.
- `scripts/upgrade-test.py [OLD.dmg]`: updates a throwaway installation of an earlier release to the new version, and compares
  everything. Without a name it takes `build/LockTight-1.0.0-build-1.dmg`, the installer from the GitHub release `v1`. Run it
  before every release, once with each released installer.
- `scripts/feature-tests.sh`: exercises every CLI command and ~20 simulated damage/repair cases.
- `scripts/live-repair-test.sh vault|backup`: runs live damage/repair tests against a dedicated
  Google test account (`LIVE_TOKEN_FILE`) using a `--features test-tools` build (or `LIVE_TARGET=local:/path` for a local dry run).
- `scripts/live-repair-selftest.sh`: tests the safety guards of `live-repair-test.sh` against a local mock server.
- `scripts/live-bigfile-test.py`: uploads a 600 MB file to a throwaway Drive vault and verifies restore on a simulated second Mac.
- `scripts/live-pause-test.py`: tests Pause, Resume, Stop, and Finder tags on a throwaway Drive vault.
- `scripts/live-outage-test.py`: tests connection drops, interrupted uploads, Clean Up, and automatic upload on a throwaway Drive vault.
- `scripts/live-changes-test.py`: tests an upload that starts some time after the last change, with the app itself, on a throwaway Drive vault.
- `scripts/live-speed-test.sh [MIB]`: benchmarks upload/download throughput against a throwaway Drive vault.

---

## Step-by-step manual walkthroughs

Two scripts test LockTight end to end with the real `locktight` command. Each one:
- builds a throwaway vault in a temporary folder, with a local folder standing in for Google
  Drive;
- never touches your Google Drive, `~/LockTight` or any real vault;
- deletes everything when it finishes, even if a test fails.

## 1. The Finder mount smoke test (about 2 minutes)

This checks that the vault works as a real folder through macOS. The script mounts the vault,
reads files, then edits them: copy, move, delete, append and symlink. It commits the changes,
unmounts, and checks every file afterwards.

1. **Open Terminal.** Press ⌘ Space, type `Terminal`, press Return.
2. **Go to the project folder.** Type `cd ` (with a space), drag the project folder from Finder
   into the Terminal window, and press Return. For example:
   ```bash
   cd ~/Projects/LockTight
   ```
3. **Start the test.** Paste this and press Return:
   ```bash
   scripts/mount-smoke-test.sh
   ```
4. **If macOS asks** *"Terminal" would like to access files on a network volume*, click
   **Allow**. The test vault counts as a network volume to macOS. Finder never asks.
5. **Wait for the last line.** Success looks like this:
   ```
   PASS: mount, read, edit, commit, unmount and verify all worked.
   ```

**If it doesn't pass:**
- **It says macOS blocked this terminal app:** you probably clicked *Don't Allow* earlier. Open
  System Settings → Privacy & Security → Files & Folders → Terminal, turn on **Network
  Volumes**, then repeat step 3.
- **It says `FAIL:`:** select all the Terminal output, copy it, and share it with an LLM or in an issue report. The
  script prints the last lines of the mount's log for exactly this purpose.
- **It seems stuck:** wait up to 4 minutes. The script then stops by itself and says so. You can also press Ctrl-C. The script still unmounts and
  cleans up. Then run this before trying again, to confirm nothing is left mounted (an empty
  result means nothing is):
  ```bash
  mount | grep -E "LockTight:/|127.0.0.1"
  ```

## 2. Feature and tamper tests (about 3 minutes)

This runs every command, then deliberately damages the stand-in Drive folder and this Mac's
files in about 20 different ways. For each kind of damage it checks three things:
- LockTight notices.
- It never hands back wrong data.
- It repairs what parity and this Mac's copies can repair.

```bash
scripts/feature-tests.sh
```

Each check prints ✓ or ✗, and the last line is the total, for example
`Result: 191 passed, 0 failed`. `KEEP=1 scripts/feature-tests.sh` keeps the temporary folder so
you can look at what the "Drive" folder holds.

What it covers:

| Area | Scenarios |
|---|---|
| Everyday commands | put/get, skipping unchanged files, overwrite, mkdir, mv, rm, undelete, gc, defrag, status, parity, check (full, 50% sample, Ctrl-C pause and continue), passphrase change, recovery on a second Mac, a wrong recovery word |
| What Google could see | random names only, no subfolders, fixed sizes, no file names, contents, vault id, JSON or zip/SQLite markers anywhere, randomness of every file; on the Mac: private folder, no recovery words or passphrase in any file |
| Damage on Drive | a flipped bit in a blob, in a blob header, in parity; a blob deleted, truncated, replaced with random bytes or with a copy of another blob; two blobs swapped (same and different groups); parity deleted; 3 blobs of one group lost (more than parity covers); the Active Tail damaged; the catalog rolled back, tampered with, or swapped; the vault settings file damaged or deleted; the lock file damaged; your own files dropped in the folder; the whole folder emptied |
| Damage on this Mac | the Active Tail copy, the catalog database, the key file |

## 3. The automated test suite

```bash
cargo test --workspace
```

This runs all Rust tests in some minutes, including the crash and fault-injection "chaos"
tests. What each suite proves is in [ARCHITECTURE.md](ARCHITECTURE.md#tests).

### Random histories, as many as you like

The suite runs only a few random histories of each kind. A number chooses one, and the same number gives the same
steps again. If one fails, the log names every step.

```bash
CHAOS_SEED=7 CHAOS_OPS=300 cargo test --release -p locktight-core --test chaos -- --nocapture
```
```bash
CHAOS_SEED=7 CHAOS_OPS=40 cargo test --release -p locktight-core --test chaos_backup -- --nocapture
```
```bash
CHAOS_SEED=7 CHAOS_OPS=300 cargo test --release -p locktight-mount --test chaos_mount -- --nocapture
```

They cover the vault, the backups and the Finder folder. `CHAOS_FULL=1` makes the first one check parity after every
step. `CHAOS_LOG=1` makes the last one print the whole state.

Put the name of a kind behind `--` to run only that one:

| Name | What is different | In |
|---|---|---|
| `chaos_seed_1`, `backup_seed_1`, `mount_seed_1` | The normal one: a folder stands in for Google Drive | `chaos`, `chaos_backup`, `chaos_mount` |
| `drive_seed_1` | LockTight's real Google Drive client with a stand-in for Google that loses answers, drops uploads and is late with its lists | `chaos`, `chaos_backup` |
| `full_mac_1` | Another program fills this Mac's disk now and then (a small disk image) | all three |
| `full_storage_1` | The same for the disk that holds the vault or the backup | `chaos`, `chaos_backup` |

For many histories at once, build the test one time and start its program with different numbers. About five at the same
time are a good load for one Mac.

### Longer runs of the other suites

These are off by default, because they take minutes. Each is a variable in front of `cargo test --release`.

| Variable | Suite | What it does |
|---|---|---|
| `DAMAGE_ROUNDS=20` | `local_damage*` | Damages each file of LockTight on this Mac more often, each time in another place |
| `KILL_ROUNDS=200` | `local_damage_work` | Ends a check and a repair at more moments, without a warning |
| `EVERY_CUT=1` | `local_damage_work` | Cuts off each kind of work at every single request |
| `PULLS=48` | `unplugged` | Pulls out the disk more often |
| `AT_ONCE_SECS=30` | `at_once` | Lets programs change and read one vault for longer |
| `OFFLINE_SEEDS=1..200` | `offline_files` | More random histories of what is kept offline, with `OFFLINE_STEPS` steps each |
| `SEEDS=100` | `leave` | More random vaults of which only a part is still on this Mac. `FROM=200` starts with another number |
| `RUST_MIN_STACK=524288` | any | Gives each thread a quarter of its normal stack. Something large on the stack ends the program then |

`cargo test --release -p locktight-mount --test large -- --ignored --nocapture` uses files of more than 4 GiB. It takes about
a minute and 20 GB of the disk for a moment.

### Many commands at once, and a large vault (about 5 minutes)

```bash
cargo build --release -p locktight-cli --features test-tools
```
```bash
scripts/at-once-test.py
```
```bash
scripts/scale-test.py
```

The first one runs many commands at the same time on one vault and one backup. The second one makes a vault with 100,000
small files and shows how long each command takes and how much memory it needs. Both use only throwaway data.

### Power cuts (about 2 minutes)

```bash
cargo build --release -p locktight-cli --features test-tools
```
```bash
scripts/power-loss-test.py
```

LockTight works on small disk images. At random moments each image is copied with only what has reached the disk by
then. Every copy is opened as after a restart of the Mac and checked. This uses only throwaway data. If a part fails,
the last line names its number, and `SEED=<number> scripts/power-loss-test.py` uses the same files and damage again. The
moments of the cuts differ.

### Local Sharing with macOS's own client (about 1 minute)

```bash
cargo build --release -p locktight-cli
```
```bash
scripts/sharing-mount-test.py
```

The script shares a folder of a throwaway vault on this Mac only (127.0.0.1) and mounts it with the WebDAV client that
Finder uses. Then it works with it as people do: copies, folders, Finder tags, saving like Mac apps do, a read-only and
an upload-only folder, 500 files, and switching sharing off during a copy. After each change it looks into the vault. One part
checks the older encryption TLS 1.2, with the switch for it off and on. The last line has the number of checks. macOS may ask whether the Terminal may access files on a network volume. Click
**Allow**.

## 4. The Mac app

### Automatic check (about 1 minute)

1. In Terminal, go to the project folder (for example):
   ```bash
   cd ~/Projects/LockTight
   ```
2. Build the app (about 1 minute the first time):
   ```bash
   scripts/build-app.sh
   ```
3. Run its self-test:
   ```bash
   scripts/app-selftest.sh
   ```
4. The last line should be `PASS: app self-test`.

The self-test runs the app's own unlock, status and lock logic against a throwaway vault in a
temporary folder, with no window. It never touches your Drive or `~/LockTight`.

### The app's own windows (about 5 minutes)

```bash
cargo build --release -p locktight-cli --features test-tools
```
```bash
scripts/gui-test.sh
```

This opens the real windows of a debug build, fully transparent, and uses them by the texts on them: a vault from
the first start to its deletion, a second Mac, Finder changes that were not uploaded, backups, uploads that
are paused, stopped or cut off, damage and repair, a forgotten passphrase, places that are missing, changes that are
held back, vaults whose files are gone, the timer of the automatic lock, and Local Sharing with a second program that
stands in for a phone. Each of the fifteen parts prints its steps, and the last line is `PASS` with the number of parts and
steps.

### Touch ID (about 3 minutes, needs a person)

No test can press a finger on the sensor. With at least one fingerprint in System Settings → Touch ID & Password:

1. In LockTight, open Settings and turn on **Touch ID**. Enter the vault passphrase. The switch stays on.
2. Lock the vault, and unlock it with Touch ID. The files are there.
3. Lock it again, and cancel the Touch ID window. LockTight stays locked and offers the passphrase.
4. Add or remove a fingerprint in System Settings. LockTight must now ask for the passphrase, because the stored
   key works only with the fingerprints that were there before.

### Local Sharing with real devices (about 15 minutes, needs a person)

Nobody has done these steps yet with Safari on a phone or with a second Mac. GNOME Files on a computer with Linux and the app
Infuse passed (2026-12-30, [LOCAL_SHARING.md](LOCAL_SHARING.md) section 11). Use a trial vault as in the next part, so nothing
mixes with your real one. You need a phone in the same Wi-Fi, and another Mac if you have one.

1. Make a folder `Shared` in `~/LockTight` and put some pictures, a PDF and a film into it.
2. In the window, open **Local Sharing**, click **Share a Folder…**, choose `Shared`, keep **Read Only** and click **Share
   Folder**. Turn on the switch at the top. If macOS asks whether LockTight may accept incoming connections, click **Allow**.
   If it does not let any device in, the page says so, and **Open Firewall…** takes you to the setting.
3. Click **Connect a Device…** and scan the code with the camera of the phone. The page does not open yet. The phone shows
   up in the sheet on the Mac. Click **Allow** there, and open the page on the phone again.
4. Safari warns about the certificate. Compare its fingerprint with the one in the sheet, and go on. Enter the user name and
   the password.
5. Open a picture, the PDF and the film. Jump to the middle of the film.
6. While the film plays, click **Block & Disconnect** next to the phone under **Devices**. The film stops as soon as what
   the phone has already loaded is over. Click **Allow** again.
7. Click **Edit…** next to the folder and choose **Read and Write**. Add the address in an app for WebDAV on the phone.
   Upload a photo, rename it and delete it. After each step look into `~/LockTight/Shared` and **Finder Changes**.
8. On the other Mac, open the address in Finder with **Go → Connect to Server…**. It fails, and LockTight marks that Mac with
   **Older encryption** under **Devices**. Turn on **Allow older encryption (TLS 1.2)** under **Address and security**, read the note
   and allow it. Try again in Finder, compare the fingerprint of the certificate, and enter the login. Copy a folder there and back,
   and change a text file in it. Then turn the switch off. Finder loses the folder at once.
9. Lock the vault while something is being copied. The copy ends with an error, and no half file is in the vault after the
   next unlock.
10. Turn on **Announce it in the local network (Bonjour)**. macOS asks once whether LockTight may find devices in the local
    network.
11. With Tailscale or NetBird: turn off Wi-Fi on the phone and open the address that the sheet shows for the VPN.

### Trying it yourself, without Google Drive (about 10 minutes)

This uses a separate data folder and a local folder standing in for Drive, so nothing mixes with
a real setup.

1. Start the app with its own data folder (keep this Terminal window open):
   ```bash
   LOCKTIGHT_HOME=$HOME/LockTightTrial build/LockTight.app/Contents/MacOS/LockTight
   ```
2. A lock appears in the menu bar. Click it, then **Set Up LockTight…**.
3. Open **Testing without Google Drive**, click **Use a Folder…**, make a new folder (for example
   `LockTightTrialDrive` in your home folder) and choose it.
4. Click **Create a New Vault** and choose a passphrase. The checklist under the fields ticks off
   each rule (8+ characters, a capital letter, a symbol, both fields match); **Create Vault**
   stays off until all four are ticked. The recovery kit appears; for this trial the words
   protect only test data. Click **Save as Text File…** and save it in a throwaway folder (try
   iCloud Drive first to see the warning, then cancel). Tick the box, click **Continue**, type
   the three words it asks for, and click **Finish**. LockTight unlocks and `~/LockTight` opens
   in Finder.
5. Try each part:
   - Copy a few files into `~/LockTight` in Finder. The menu shows "Finder changes not
     uploaded"; click **Review…**, check the list, then **Upload These Changes**.
   - In the LockTight window, **Upload**: drop a file from your Desktop, check the preview,
     click **Upload**.
   - **Offline Files**: drop a file from `~/LockTight`.
   - **Check & Repair**: **Full Check…**, read the notice, **Start Check**.
   - **Recently Deleted**: delete a file in `~/LockTight` and upload that change; it appears
     here. Click **Restore** and it's back in Finder. Delete a folder with a file in it that you deleted
     before: the file's row now says that the folder comes first.
   - **Clean Up**: delete another file and upload, then **Preview Clean Up…** lists it. Click
     **Clean Up** and confirm; Overview → Storage shows the space freed.
   - **What Google Sees**: random names and sizes, with what each file is on the right. Click a
     data blob: the panel lists the files it holds. Click a parity file, then one of the blob
     names under "Protects these…": the table jumps to that blob.
   - **Automatic upload**: in **Finder Changes**, click **Schedule…** and set **Every** to 15
     minutes. Copy a file into `~/LockTight`; at the next quarter hour it uploads on its own
     (Overview's version goes up, Finder Changes empties) and Settings → Uploads shows "Last
     automatic upload". Set it back to once a day afterwards.
   - **Upload after changes**: in **Settings → Uploads**, set **When** to **After changes** and the wait to 2 minutes. Save a
     file in `~/LockTight`, and save it again a minute later. Finder Changes says when it uploads "if nothing changes until
     then", and the second save moves that time. Two minutes after it, the file goes up once. Set **When** back to
     **At set times** afterwards.
   - **Pause and Stop**: upload a file of a few GB. Under the progress bar click **Pause** (it
     says "Paused" once the pieces on their way have arrived), then **Resume**; it continues from
     the same percentage. Upload another one, click **Stop…**, then **Stop**: the vault's version
     stays the same and the changes are still in Finder Changes.
   - **Pause Automatic Uploads**: on **Finder Changes**, choose **For 1 Hour**. The line says until
     when. Click **Resume** to end it early.
   - **Finder tags**: give a file in `~/LockTight` a red tag and upload. Lock, unlock, and the tag
     is still there.
   - **Account & Security**: change the **Parity** setting and click **Apply**; try **Change
     Passphrase…** (it needs the current one). Open **Delete Vault…** to see it, then
     **Cancel**.
   - **Overview → Check for Changes from Other Macs** says "Up to date".
   - **Internet Speed**: click each mode's card. The card shows "In use", the line at the bottom
     shows its downloads and uploads at a time, and the menu bar picker follows.
   - **Settings** (from the menu): auto-lock time, cache sizes, internet speed. Touch ID needs a
     fingerprint in System Settings → Touch ID & Password first.
   - **Settings → General → Save Problem Report…**: save it and open the file. It has versions and settings, and no
     names.
   - **The automatic lock** (takes 15 minutes): in Settings → General choose **15 minutes**. After 10 minutes a
     notification says that LockTight locks soon. Click **Stay Unlocked**, and the time starts again. Set it back to 1 hour
     afterwards.
   - **Overview → Storage**: room left on the disk holding the trial folder, the vault's size,
     wasted space and the last check (after the Full Check above: "everything intact").
   - **Lock** from the menu: `~/LockTight` disappears. Unlock again with the passphrase.
   - **A disk that is missing**: lock, rename the folder `LockTightTrialDrive` in Finder, and unlock. The window
     says **The vault's folder is not there**. Click **Remove from This Mac…** to read what it does, then
     **Cancel**. Give the folder its name back and unlock again.
   - To try **Import Text File…**: quit, start the app again with another data folder
     (`LOCKTIGHT_HOME=$HOME/LockTightTrial2`), choose the same trial folder, **Recover with My
     Recovery Kit**, **Import Text File…** and pick the saved kit. The 24 words fill in.
6. Try backups (**Backups** in the window's sidebar, or menu → **Backups**). Use throwaway folders, not your real Documents:
   - Make three folders, for example `~/LockTightTrialFiles` (put a few files in it),
     `~/LockTightTrialDisk` and `~/LockTightTrialUSB`.
   - In **Folders to back up**, remove Documents with the ⊖ button and add
     `LockTightTrialFiles`. Choose **A folder on a disk** and pick `LockTightTrialDisk`. For the
     key file, click **Change…** and pick `LockTightTrialUSB`. Click **Set Up Backup**.
   - **Back Up Now** stays off until the key is checked: click **Verify Key File…** and choose
     `LockTight Backup Key.txt` in `LockTightTrialUSB`.
   - **Back Up Now**. Change a file and back up again: version 2 appears. Try **Keep This
     Version**, the schedule menu, and adding a name to skip.
   - **Restore Files…**: choose the key file, **Show Versions**, change **Restore into** to a new
     folder, and **Restore**. The restored files should match the originals.
   - To try a key file with a passphrase: **Make a New Backup Key…**, turn on **Also protect the key file with a passphrase**, and
     check the new file. The app asks for the passphrase.
   - To try **Forgot Your Passphrase?**: lock the vault, click it in the window, and use the kit you saved in step 4.
7. Quit from the menu (**Quit** locks first).
8. Remove the trial:
   ```bash
   rm -rf ~/LockTightTrial ~/LockTightTrial2 ~/LockTightTrialDrive ~/LockTightTrialFiles ~/LockTightTrialDisk ~/LockTightTrialUSB
   ```

If macOS asks whether LockTight may access files on a network volume (for example when you
choose files in Offline Files), click **Allow**: that is how macOS treats the `~/LockTight`
mount.

If something looks wrong, a screenshot of the window or menu and the Terminal window's output
are the most useful things to send.

## 5. Live tests on your Google Drive (optional, about 15 minutes)

These repeat the damage tests against the real Google Drive with throwaway data. They upload about 25
MiB in all. This is what keeps your own files safe:
- **A separate Google test account**, never your main sign-in. Google must name both accounts, and they
  must differ. If either answer is missing, the script stops. The damage tool asks again before every
  damage.
- **A folder of its own.** Each run makes a folder named `LockTight Test …` and never opens `LockTight`.
- **Only its own files.** The script notes the id of every file it creates when Google returns it. The
  damage tool refuses every other file.
- **It stops when a listing fails**, and moves what it made to the Drive trash at the end.

`scripts/live-repair-selftest.sh` checks all of this against a stand-in for Google (22 checks, about a
minute and a half, no Google account needed).

1. In the Google Cloud console, add the test account as a test user of your OAuth app (APIs &
   Services → OAuth consent screen → Test users).
2. Build the command-line tool with its test-only commands:
   ```bash
   cargo build --release -p locktight-cli --features test-tools
   ```
3. Sign the test account in to a token file. A browser window opens: choose the **test** account.
   ```bash
   LOCKTIGHT_TOKEN_FILE=~/locktight-test-account.token target/release/locktight drive login
   ```
4. The vault test: damages blobs and parity 11 ways, checks that every kind is found and
   repaired (or, past what parity covers, refused without wrong data), then deletes the vault.
   ```bash
   LIVE_TOKEN_FILE=~/locktight-test-account.token scripts/live-repair-test.sh vault
   ```
5. The backup test: two versions, restores (also as a "new Mac" with only the key file), a blob
   removed and a byte flipped on Drive, then **Delete This Backup**.
   ```bash
   LIVE_TOKEN_FILE=~/locktight-test-account.token scripts/live-repair-test.sh backup
   ```

The pause test is separate. It damages nothing, so it uses this Mac's own sign-in: pause, stop,
resume and Finder tags with a throwaway vault, about 5 minutes and 450 MiB of uploads. The vault
goes to the Drive trash at the end.

```bash
scripts/live-pause-test.py
```

The test of uploads after changes runs the app itself, without a window and with a wait of 2 minutes. The settings of your
own app are not used. It takes about 3 minutes and uploads about 20 MiB with a throwaway vault, which goes to the Drive trash
at the end. Run it in Terminal, because it saves files in the mounted folder.

```bash
scripts/live-changes-test.py
```

The sleep test needs you to put the Mac to sleep. It starts a slow upload and a slow download, asks you to choose Apple
menu → Sleep and to wake the Mac some minutes later, and then checks that both end well. If the Mac sleeps for more
than 15 minutes, it also tests a write lock that ran out. It uploads about 350 MiB with a throwaway vault, which goes to the
Drive trash at the end.

```bash
scripts/live-sleep-test.py
```

To compare the accounts, the damage script reads your main sign-in once, so macOS may ask whether
`locktight` may use the Google sign-in in your keychain: click **Always Allow**. Each test passes
when the last line says `0 failed`. Delete `~/locktight-test-account.token` when you are done.

