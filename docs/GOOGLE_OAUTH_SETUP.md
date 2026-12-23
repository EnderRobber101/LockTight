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
4. **Choose: stay in Testing, or publish.**

   *Testing (simplest, fine to start with):* nothing else to do, as long as your address is in
   **Test users**. Google issues refresh tokens that **expire after 7 days** for External apps in
   Testing, so about once a week LockTight says **Google signed LockTight out**. Choose **Sign In
   with Google** in the app, and what waited continues. Your vault and data are unaffected.

   *In production (no weekly sign-in):* the **Publish app** button stays greyed out until the
   **Branding** page has an app name, support email, **application home page** and
   **privacy policy link**. Both links must be public pages on a domain listed under
   **Authorized domains**, for example a free GitHub Pages site (`yourname.github.io`) or a
   domain you own. Do **not** upload a logo: with a logo, Google requires verification. Without
   one, and with only the non-sensitive `drive.file` scope, publishing needs no review. You may
   still see an "unverified app" notice when signing in. Choose *Advanced → Go to LockTight*:
   it is your own app. Tokens issued while in Testing keep their 7-day expiry, so sign in once more
   after publishing: **Account & Security → Sign In Again…** in the app.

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
being able to reach Drive until you sign in again (**Sign In with Google** in the app, or
`locktight drive login`). Your vault data stays in Drive.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| *Google signed LockTight out* after a week | The app is in **Testing** (7-day tokens). Choose **Sign In with Google** in the app or run `locktight drive login`, or publish the app (step 3.4). |
| *this Google account does not hold the LockTight folder this Mac uses* | You chose another Google account in the browser. Sign in again with the one you used before. |
| *Google hasn't verified this app* on the sign-in page | Expected for your personal client. Choose **Continue** (or *Advanced → Go to LockTight*). |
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
