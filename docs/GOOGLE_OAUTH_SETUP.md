# Connecting LockTight to Google Drive

LockTight talks to Google Drive with **your own** Google Cloud OAuth client ("Bring Your Own
Client"). Nobody else's server sits between your Mac and Google, and no LockTight developer can
access your account. Setup takes about 10 minutes and is free.

LockTight asks only for the `drive.file` scope. With it, LockTight can see and change **only the
files it created itself**. It cannot read anything else in your Drive.

> Google reorganises the Cloud Console from time to time. If a menu name below doesn't match,
> look for the closest equivalent. The concepts (project, Drive API, consent screen, Desktop
> client) have stayed the same for years.

## 1. Create a Google Cloud project

1. Open <https://console.cloud.google.com/> while signed in with the Google account whose Drive
   you want to use.
2. Use the project picker at the top, then **New project**. Any name works (e.g. `LockTight`).
   No billing account is needed.

## 2. Enable the Google Drive API

**APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.

## 3. Configure the consent screen

Go to **Google Auth Platform** (older consoles call it **APIs & Services → OAuth consent screen**):

1. **Branding:** set an app name (e.g. `LockTight (personal)`) and your email as the support
   and developer contact.
2. **Audience:** choose **External** (a personal Gmail account cannot pick Internal). Add your
   own Google address under **Test users**.
3. **Data access → Add or remove scopes:** add
   `https://www.googleapis.com/auth/drive.file` ("See, edit, create, and delete only the
   specific Google Drive files you use with this app"). Do not add the broader `drive` scope.
4. **Publish the app** (Audience → Publishing status → **Publish app** / "In production").

   This step matters. While an External app is in **Testing**, Google issues refresh tokens that
   **expire after 7 days**, and LockTight would ask you to sign in again every week. `drive.file`
   is a *non-sensitive* scope, so publishing needs no Google review. You may still see an
   "unverified app" notice on the sign-in page. That is expected for a personal client: choose
   *Advanced → Go to LockTight (unsafe)*. It is your own app.

## 4. Create the Desktop OAuth client

**Clients → Create client** (older: **Credentials → Create credentials → OAuth client ID**):

* Application type: **Desktop app**
* Name: anything (e.g. `LockTight Mac`)

Click **Download JSON**. You get a file like `client_secret_1234-abc.apps.googleusercontent.com.json`.
Keep it private (it isn't a password, but there is no reason to share it), and **keep a copy
with your recovery kit**: every Mac must use a client from this same project (see step 7).

## 5. Sign in from LockTight

```bash
locktight drive login --client-secret ~/Downloads/client_secret_*.json
```

LockTight opens your browser at Google's sign-in page. Approve access. The browser then shows
"LockTight is now connected to Google Drive". What gets stored where:

* The client JSON is copied to `~/Library/Application Support/LockTight/drive/oauth_client.json`
  (mode 0600).
* The refresh token is stored in the **macOS Keychain** (service `app.locktight.LockTight.google-drive`).

The sign-in uses PKCE and a one-time loopback address on `127.0.0.1`, so the authorization code
never leaves your Mac. Check with:

```bash
locktight drive status
```

## 6. Create your vault

```bash
locktight init
```

You choose a passphrase (it protects the key on this Mac only) and LockTight prints a
**24-word recovery kit**. Write it down on paper. It is the only way to open the vault on another
Mac, or if this Mac is lost. Your Drive then gets one visible folder:

```
My Drive/LockTight/vault-<id>/
    vault.json        public recovery key + master key sealed with ML-KEM-1024 + X25519
    lock.json         which Mac currently holds the write lease
    catalog/          encrypted, signed, size-padded catalog snapshots
    blobs/00..ff/     encrypted blobs, every one exactly 256 MiB, random names
```

Don't edit or move these files by hand. Moving them out of the folder makes them invisible to
LockTight (`drive.file`). Deleting them destroys data.

## 7. Adding a second or replacement Mac

`drive.file` access belongs to the **Google Cloud project**, not to your Google account. A Mac
using a client from a *different* project sees an empty Drive. So on the new Mac:

```bash
locktight drive login --client-secret /path/to/the-same-client_secret.json
locktight recover            # asks for the 24 words, then a new passphrase for this Mac
```

If you lost the JSON, create a new Desktop client **in the same project** (step 4). It sees the
same files.

## Revoking access

<https://myaccount.google.com/permissions> → your app → **Remove access**. LockTight then stops
being able to reach Drive until you run `locktight drive login` again. Your vault data stays in
Drive.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `refreshing the Google access token failed (400) … invalid_grant` after a week | The app is still in **Testing**. Publish it (step 3.4), then run `locktight drive login` again. Tokens issued during Testing keep their 7-day expiry. |
| `this is a web client` error on login | You downloaded a *Web application* client. Create a **Desktop app** client. |
| `recover` says *no LockTight vaults found* | You're signed in with a client from a different Cloud project, or a different Google account. |
| `lease held by install … for ~N more min` | Another Mac is writing (or crashed while writing). Wait, or pass `--force-unlock` if you are sure that Mac is gone. |
| Sign-in page says *Access blocked: app has not completed verification* | Your account isn't in **Test users** and the app isn't published. Do step 3.2 or 3.4. |

## Testing without Google

Everything except the actual network calls can be tried against a local folder that stands in
for Drive:

```bash
locktight init --backend local:/tmp/fake-drive
```
