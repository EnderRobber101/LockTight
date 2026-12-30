# Privacy Policy

*Last updated: December 29, 2026*

LockTight is a local macOS application that encrypts your files before storing them in your own
Google Drive (or a local folder). Your privacy is built into the design: LockTight has no developer
servers and does not collect your personal data.

## 1. No Developer Servers or Telemetry

- LockTight runs entirely on your Mac.
- The developer does **not** operate any cloud server, analytics service, crash-reporting server,
  or telemetry endpoint for LockTight.
- LockTight never sends your files, filenames, encryption keys, passphrases, recovery words, OAuth
  tokens, or usage data to the developer or any third party.

## 2. Google Drive Data Accessed

When you connect LockTight to Google Drive using your Google Cloud OAuth client, LockTight requests
only the least-privilege scope:

- **`https://www.googleapis.com/auth/drive.file`** — allows LockTight to create, read, update, and
  delete **only** the folders and files that LockTight itself creates inside your Google Drive
  (inside `My Drive/LockTight`).

LockTight cannot view, read, modify, or delete any other files in your Google Drive.

In addition to storing and reading your encrypted vault/backup files, LockTight uses the Google
Drive API to:
- Read your Google Drive storage quota (free, used, and trash size) so it can warn when space is
  low before uploading.
- Read an opaque Google Drive account permission ID (not your email address) to prevent accidentally
  mixing up two Google accounts on the same Mac.

All network requests go directly from your Mac to Google's official HTTPS endpoints
(`www.googleapis.com`, `oauth2.googleapis.com`, and `accounts.google.com`).

**Local Sharing** is optional and off by default. If you turn it on, devices that you allow can open the
folders that you choose, directly from your Mac over your local network or VPN. Nothing of this passes
through Google, the developer, or any other server. LockTight keeps the addresses of these devices in
memory until the vault is locked. The addresses that you allow or block are stored encrypted on your Mac.

## 3. Local Storage and Security

- **Encryption:** File contents, filenames, and folder trees are encrypted locally on your Mac
  before being uploaded to Google Drive.
- **Google sign-in tokens:** Your OAuth refresh token is stored locally in the macOS Keychain
  (`app.locktight.LockTight.google-drive`) and never leaves your Mac except when renewing an access
  token directly with Google (`oauth2.googleapis.com`).
- **Local app state:** Vault metadata, encrypted caches, and uncommitted Finder changes are stored
  locally in `~/Library/Application Support/LockTight/` (mode `0700`, excluded from Time Machine).
- **Touch ID quick unlock:** Optional Touch ID unlock keys are sealed locally to your Mac's Apple
  Secure Enclave.
- **Problem reports:** If you manually click **Save Problem Report…**, LockTight writes a local
  plain-text diagnostic file to a location you choose. It is never uploaded automatically and
  excludes file names, folder names, vault names, account names, passphrases, and keys.

## 4. Google API Services User Data Policy (Limited Use)

LockTight's use and transfer of information received from Google APIs adheres to the
[Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy),
including the **Limited Use** requirements:

- Google Drive data is accessed solely to provide client-side encrypted storage and backup
  functionality directly on your device.
- Google user data is never transferred to third parties, sold, used for advertising, or used to
  train AI/ML models.

## 5. Managing and Deleting Your Data

You remain in complete control of your data at all times:

- **Delete remote vault/backup files:** Use **Account & Security → Delete Vault…** or **Delete This
  Backup…** in LockTight (which moves the encrypted objects to Google Drive Trash), or delete the
  `LockTight` folder directly in Google Drive.
- **Delete local data:** Quit LockTight and remove `~/Library/Application Support/LockTight/`.
- **Revoke Google access:** Revoke LockTight's OAuth permission at any time from your Google
  Account settings at [myaccount.google.com/permissions](https://myaccount.google.com/permissions).

## 6. Contact

Questions or privacy concerns can be reported through the project's GitHub repository:
[github.com/EnderRobber101/LockTight/issues](https://github.com/EnderRobber101/LockTight/issues).
