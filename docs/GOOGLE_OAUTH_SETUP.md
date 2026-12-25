# Connecting LockTight to Google Drive

LockTight talks to Google Drive with **your own** Google Cloud OAuth client ("Bring Your Own
Client"). Nobody else's server sits between your Mac and Google, and no LockTight developer can
access your account. Setup takes about 10 minutes and is free.

LockTight asks only for the `drive.file` scope. With it, LockTight can see and change **only the
files it created itself**. It cannot read anything else in your Drive.

This page has the details. The short version, with the rest of the setup, is in
[SETUP.md](SETUP.md), and the app shows the same steps on its first page.

> Google changes its console from time to time. If a menu name below does not match, look for the
> closest one. Last checked against Google's help pages on 2026-12-23.

There are two kinds of project:

| | Personal mode | Ordinary project in Testing |
|---|---|---|
| Steps | One page and one switch | About five pages |
| Who can sign in | Only the Google account that made it | Up to 100 accounts you list |
| Sign in again | Not every 7 days | Every 7 days |
| Warning when signing in | No | Usually ("Google hasn't verified this app") |

Use personal mode unless it does not work for your account. **You cannot change the kind later**, and
LockTight only sees files made with the same project. To change an existing vault to another project,
make a new vault and copy the files over.

LockTight's maker has not yet run a vault on a personal mode project. The table follows
[Google's description](https://support.google.com/cloud/answer/15544987).

## 1. Personal mode

1. Open <https://console.cloud.google.com/auth/overview/personal> with the Google account whose Drive
   you want to use.
2. Google makes a project by itself (`personal-mode-app`), or lets you choose one.
3. **Application type:** choose **Desktop app**. Leave the box for AI agents empty.
4. Agree to the terms and click **Continue**.
5. Click **Download JSON** in the window that appears. Google does not offer it again.
6. Open <https://console.cloud.google.com/apis/library/drive.googleapis.com>, check that the same
   project is selected at the top, and click **Enable**.

Continue with [Sign in from LockTight](#3-sign-in-from-locktight).

## 2. An ordinary project

1. **Create the project:** <https://console.cloud.google.com/projectcreate>. Any name works. No
   billing account is needed.
2. **Turn on the API:** <https://console.cloud.google.com/apis/library/drive.googleapis.com>, then
   **Enable**.
3. **Set up the sign-in page:** open <https://console.cloud.google.com/auth/overview>, click **Get
   Started**, and enter an app name and your email. Choose **External** (a personal Gmail account
   cannot choose Internal).
4. **Add yourself:** under **Audience → Test users**, add your own Google address.
5. **Add the permission (optional):** under **Data Access → Add or Remove Scopes**, add
   `https://www.googleapis.com/auth/drive.file`. Do not add the broader `drive` scope.
6. **Create the client:** under **Clients → Create Client**, choose **Desktop app** and any name. Click
   **Download JSON** right away.

In Testing, Google ends the sign-in after 7 days. LockTight then says **Google signed LockTight out**.
Click **Sign In with Google**, and what waited continues. Your vault is not affected.

**To end the weekly sign-in,** the project has to be **In production**. The **Publish app** button needs
a public home page and a privacy policy, both on a domain under **Authorized domains** (for example a
free GitHub Pages site). Do not upload a logo, because a logo needs Google's review. The `drive.file`
permission alone does not. Sign in once more after publishing: **Account & Security → Sign In
Again…**.

## 3. Sign in from LockTight

**In the app:** click **Choose File…** on the first page and pick the file. Its name looks like
`client_secret_1234-abc.apps.googleusercontent.com.json`.

**In Terminal:**

```bash
locktight drive login --client-secret ~/Downloads/client_secret_*.json
```

LockTight opens your browser at Google's sign-in page. After you allow access, the browser says that
LockTight is connected. What is stored where:

* The client file is copied to `~/Library/Application Support/LockTight/drive/oauth_client.json`
  (mode 0600).
* The sign-in itself (the refresh token) is in the **macOS Keychain** (service
  `app.locktight.LockTight.google-drive`).

The sign-in uses PKCE and a one-time address on `127.0.0.1`, so the code from Google never leaves your
Mac. To check it: `locktight drive status`.

**Keep a copy of the file with your recovery kit.** It is not a password, but there is no reason to
share it. Google deletes a client that was not used for six months, and sends an email 30 days before.

## 4. Create your vault

In the app, click **Create a New Vault**. In Terminal:

```bash
locktight init
```

You choose a passphrase (it protects the key on this Mac only) and LockTight prints a
**24-word recovery kit**. Write it down on paper. It is the only way to open the vault on another
Mac, or if this Mac is lost. Your Drive then gets one visible folder:

```
My Drive/LockTight/
    7f3c9a1e-…   256 MiB     encrypted blob
    c41d0b77-…   1 MiB       encrypted catalog snapshot (or a larger power of two)
    0e9b52f8-…   1 MiB       vault config, sealed to your recovery kit
    a6d1e3c4-…   1 MiB       encrypted write lease
```

Google sees only random-looking names and sizes. Names, headers and contents are all encrypted,
so only LockTight on your Mac can tell which file is which. `locktight inspect` shows the list
as Google sees it, plus what each file is. You may move the `LockTight` folder elsewhere in your
Drive, but don't rename it.

The rest of your Drive is untouched: LockTight can only see the files it created (that is what
`drive.file` means), and every one of them stays inside this one folder. Your ordinary files,
folders and Google Docs keep working exactly as before.

**If you use Google Drive for desktop:** in *Mirror files* mode it would download every 256 MiB
blob to your Mac. Use *Stream files*, or exclude the `LockTight` folder from mirroring.

Don't edit, rename or move the files inside it. A file moved out of the folder is invisible to
LockTight, and deleting one destroys data.

## 5. Adding a second or replacement Mac

`drive.file` access belongs to the **Google Cloud project**, not to your Google account. A Mac
using a client from a *different* project sees an empty Drive. So on the new Mac, choose the **same**
file in the app, and then **Recover with My Recovery Kit**. In Terminal:

```bash
locktight drive login --client-secret /path/to/the-same-client_secret.json
locktight recover            # asks for the 24 words, then a new passphrase for this Mac
```

If you lost the file, create a new Desktop client **in the same project** (**Clients → Create
Client**). It sees the same files.

## Revoking access

<https://myaccount.google.com/permissions> → your app → **Remove access**. LockTight then stops
being able to reach Drive until you sign in again (**Sign In with Google** in the app, or
`locktight drive login`). Your vault data stays in Drive.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| *Google signed LockTight out* after a week | The project is in **Testing** (7 days per sign-in). Click **Sign In with Google** in the app. Section 2 says how to end it. |
| *One step is left*, or *Google Drive is not turned on for your Google Cloud project yet* | Enable the Google Drive API in the project your file is from, wait a minute, and click **Check Again**. |
| Google says `client_user_mismatch` | A personal mode project only accepts the Google account that made it. Sign in with that one. |
| *this is not the Google account that this Mac uses for LockTight* | You chose another Google account in the browser. Nothing was changed. Sign in again with the one you used before. |
| *Google hasn't verified this app* on the sign-in page | Expected for your personal client. Choose **Continue** (or *Advanced → Go to LockTight*). |
| `this is a web client` error on login | You downloaded a *Web application* client. Create a **Desktop app** client in the same project. |
| `recover` says *no LockTight vaults found* | You're signed in with a client from a different Cloud project, or a different Google account. |
| *another Mac is changing this vault right now* | Another Mac uploads, or was stopped in the middle of an upload. Wait until it is done, 15 minutes at the most. In Terminal, `--force-unlock` skips the wait. Use it only if you are sure that nothing runs on that Mac. |
| Sign-in page says *Access blocked: app has not completed verification* | Your account isn't in **Test users** and the app isn't published. Do step 4 of section 2. |

## Testing without Google

Everything except the actual network calls can be tried against a local folder that stands in
for Drive:

```bash
locktight init --backend local:/tmp/fake-drive
```
