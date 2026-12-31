# Setting up LockTight

From the download to your first encrypted file. It takes about 10 minutes, and you do it once.

LockTight is a **beta**. Its encryption has not been reviewed by an outside expert yet, so keep a
second copy of anything important.

**You need:**
- a Mac with Apple silicon (M1 or later) and macOS 14 or later;
- a Google account with free space in Google Drive;
- pen and paper, or a USB drive, for your recovery kit.

## 1. Install the app

1. Open the installer (its name starts with `LockTight-` and ends in `.dmg`) and drag **LockTight** onto
   **Applications**.
2. Eject the disk, then open LockTight from Applications.
3. The first time, macOS says that Apple could not verify LockTight. It is not signed with a paid
   Apple developer account, so macOS cannot check who made it.
   - Click **Done**. Do not move it to the Trash.
   - Open **System Settings → Privacy & Security** and scroll down.
   - Next to the message about LockTight, click **Open Anyway** and confirm.

If you do not want to trust a download, build the app from this source code. macOS does not ask then:

```bash
scripts/build-app.sh
```

To check that a download is complete and unchanged, compare its SHA-256 with the one published next
to it:

```bash
shasum -a 256 ~/Downloads/LockTight-*.dmg
```

## 2. Connect Google Drive

LockTight opens a window with these four steps and a button for each page.

LockTight signs in through a small Google Cloud project that belongs to **you**. No LockTight server
sits in between, and nobody else can reach your account. It is free, and Google does not ask for a
payment card.

1. **Create your Google project.** Open [Google's setup page for personal
   use](https://console.cloud.google.com/auth/overview/personal) with the Google account whose Drive
   you want to use. Choose **Desktop app**, agree to Google's terms and click **Continue**.
2. **Download the file.** Click **Download JSON** before you close Google's window, because Google
   offers it only once. Keep a copy with your recovery kit: every Mac you use needs this same file.
3. **Turn on Google Drive.** Open the
   [Google Drive API page](https://console.cloud.google.com/apis/library/drive.googleapis.com). Check
   that your new project is selected at the top (Google names it `personal-mode-app`), then click
   **Enable**.
4. **Choose the file in LockTight.** Click **Choose File…** and pick the file whose name starts with
   `client_secret`. Your browser opens. Use the same Google account and allow access.

LockTight asks for one permission: to see and change **only the files it created itself**. It cannot
read anything else in your Drive.

If Google's page does not work for your account, [GOOGLE_OAUTH_SETUP.md](GOOGLE_OAUTH_SETUP.md) has
another way and a list of common problems.

## 3. Create your vault

1. Click **Create a New Vault**. A name is optional, and Google cannot see it.
2. Choose a passphrase with at least 8 characters, a capital letter and a symbol. It unlocks the vault
   on this Mac only.
3. LockTight shows your **recovery kit: 24 words**. Write them down, print them, or save them as a text
   file on a USB drive. LockTight then asks for three of them, to be sure you have them. The vault
   takes no files before that. If you close the app in between, unlock again and click **Finish Setting
   Up**: you get new words, and the earlier ones stop working once you confirm the new ones.

> **The 24 words are the only way to open your vault on another Mac.** If this Mac is lost and you
> do not have them, nobody can open your files, including the people who made LockTight. Anyone who
> has the words and can reach your Google Drive can read everything, so keep them private.

## 4. Add your files

- **In Finder:** open the **LockTight** folder in your home folder and copy files into it. They wait on
  your Mac until they are uploaded: once a day at 12:00 PM, or when you click **Upload** in the menu
  bar. **Settings → Uploads** has other times, and **After changes**: LockTight then uploads by itself some
  time after your last change.
- **In the app:** open **Upload** and drop files on the page. They go to Google Drive right away.

Click the lock icon in the menu bar to open LockTight, upload, or lock the vault.

**LockTight locks by itself** one hour after you unlock it, and when the Mac sleeps. Five minutes before, a notification
says so, and you can click **Stay Unlocked**. The lock icon in the menu bar shows the minutes that are left. Save what
you have open in the LockTight folder by then. An upload or a copy that is running finishes first, also when the Mac
goes to sleep in between. **Settings → General** has other times, and a choice to lock at once instead. If LockTight
says **The vault may not be locked yet**, wait a moment or restart the Mac.

**Allow notifications** when macOS asks. LockTight also tells you when an upload or a backup fails. If they are turned off, the
Overview page has a button that opens the right page of System Settings.

**Let LockTight open when you log in.** It asks you once on the Overview page. Uploads and backups on a schedule run only
while LockTight is open.

In Google Drive you see one folder, `LockTight`, with files that have random names. Do not rename,
move or delete them. **What Google Sees** in the app shows what each one is.

## 5. Add another Mac

1. Install LockTight and open it.
2. In **Connect Google Drive**, skip to step 4 and choose **the same file** as on your first Mac. With a
   file from another project, LockTight cannot see your vault.
3. Click **Recover with My Recovery Kit** and enter the 24 words, or import the text file.

One Mac at a time can change the vault. The others can read it until you make one of them the main
Mac.

## 6. Open files on other devices (optional)

Your phone, your tablet or another computer can open folders of the vault while it is unlocked. The
device has to be in the same network as this Mac, or in the same VPN. Open **Local Sharing** in the app,
click **Share a Folder…** and then **Connect a Device…**. [USAGE.md](USAGE.md#local-sharing) explains each
step.

## Updating

Quit LockTight, open the new installer and drag the app onto Applications. macOS asks again whether to
open it, and whether `locktight` may use its Keychain item. Click **Always Allow**. If you clicked **Deny**
by mistake, unlock the vault again: macOS then asks once more. Your vault and settings stay, and so do
changes that were not uploaded yet. There is nothing to convert, also if you update from the first
release (1.0.0, build 1). If you have another Mac with LockTight, you can update it later.

**Updating from a version before 2026-12-24:** LockTight asks once for the 24 recovery words of each
vault. Your files open as usual, but the vault takes no new ones before that. Click **Enter My Words…** on
the Overview page, or **I Don't Have Them…** to get new words. Finder changes that were waiting for an
upload can be listed under **Finder Changes** as held back, if the older version did not note exactly
which file each one belongs to. Look at each one and click **Keep My Edit** or **Discard My Edit…**. It is
simpler to upload all changes before you update.

## Removing LockTight

1. Upload or copy out anything you still need.
2. To delete the vault too, use **Account & Security → Delete Vault…**. Its files go to the trash of
   your Google Drive. If the vault is on a disk, they go to the folder `LockTight/Trash` there. Delete that
   folder to get the space back.
3. Quit LockTight and move the app to the Trash.
4. To remove what it kept on this Mac, delete `~/Library/Application Support/LockTight`. **Finder
   changes that were not uploaded are in there too.**
5. To end its access to Google, remove it at <https://myaccount.google.com/permissions>.

## Questions

- **What are the daily Google Drive upload and download limits?** Under normal use (default `40+2`
  parity), you can upload about **700 GB/day** and download about **1 TiB/day** of uncached data.
  The upload and download daily caps are separate, and Google's API rate limit (325,000 quota
  units/min) leaves plenty of headroom even at gigabit speeds. See [LIMITS.md](LIMITS.md) for the
  full breakdown, why one large file makes hundreds of API requests, and how frequent small uploads
  affect your daily budget.
- **Google signed LockTight out.** Click **Sign In with Google** in the app. Nothing is lost, and what
  waited continues.
- **"One step is left".** Google Drive is not turned on for your project yet. Do step 2.3, wait a
  minute and click **Check Again**.
- **"The newest file list is missing".** Someone or something removed or replaced it on Drive. Click
  **Restore File List…**. This Mac kept a copy and puts it back.
- **"One Finder edit was cut off".** The Mac lost power while a file was being saved. Open **Finder
  Changes** and keep what is left, or discard the edit to go back to the version in the vault.
- **An app other than Finder cannot open files in the LockTight folder.** Allow it in **System Settings
  → Privacy & Security → Files & Folders → Network Volumes**.
- **macOS asks whether LockTight or `locktight` may accept incoming connections.** This is for Local Sharing, if the
  firewall of this Mac is on. Click **Allow** if you want to use it. Everything else works without it.
- **"Move LockTight to Applications".** The app still runs from the installer window. Quit LockTight, drag it onto
  Applications and open it from there.
- **Something went wrong, and I want to report it.** Open **Settings → General** and click **Save Problem Report…**. The
  text file has versions, settings and what went wrong when, and no names of your files. LockTight does not send it
  anywhere.
- **I forgot my passphrase.** Open LockTight's window, click **Forgot Your Passphrase?**, enter your 24 words
  and choose a new one. Changes that were not uploaded yet stay on this Mac.
- **"The vault's folder is not there".** Connect the disk or the server that has the vault, and unlock again. If
  the disk is lost or broken, click **Remove from This Mac…**. LockTight first lists what only this Mac still
  has, and can copy that to a folder.
- **"The vault's files are not there any more".** Another Mac deleted the vault, or somebody emptied the
  `LockTight` folder. Look in the trash, put the files back and unlock again. If they are gone for good,
  click **Remove from This Mac…**.
- **My Google account does not exist any more.** On the lock screen, click **Google Account Gone for Good?**.
  If you also forgot the passphrase, click **Forgot Your Passphrase?** and then **Vault's Files Gone for Good?**.
- **A folder "Recovered Files" appeared in the LockTight folder.** The list of changes that wait for their upload was
  damaged, and these are contents that it had. Move back what you need, and delete the rest.
