# Terms of Service

*Last updated: December 28, 2026*

By downloading, building, or using LockTight, you agree to these terms.

## 1. Experimental, Unfinished Software — Use at Your Own Risk

LockTight is an **experimental, unfinished beta** project that is still under development. Its
custom file formats, hybrid cryptographic composition, parity repair logic, and post-quantum
libraries have **not** undergone an independent third-party security or cryptography audit.

LockTight is provided **"AS IS"** and **"AS AVAILABLE"**, without warranty of any kind—express or
implied—including, without limitation, any warranties of merchantability, fitness for a particular
purpose, data durability, security, or non-infringement.

## 2. Full User Responsibility & Google Drive Caution

**You assume all risk and all liability for using LockTight.** If any issue, bug, unexpected
behavior, account problem, or data loss occurs, it is solely your responsibility:

- **Know what you are doing and judge carefully:** LockTight is not fully developed yet. Because it
  connects directly to your **Google Drive** (creating, uploading, modifying, and trashing files in
  `My Drive/LockTight`), you must understand how it works, carefully review all prompts and
  Pre-Flight Diffs, and use your own judgment before connecting it to a real Google account or
  important files. Consider testing with a local folder backend or a secondary test account first.
- **Data loss is possible:** Do not store the only copy of important or irreplaceable files in
  LockTight. You are solely responsible for maintaining independent backups of your data.
- **Keys and recovery:** LockTight is strictly client-side encrypted. You are solely responsible for
  safeguarding your passphrases, 24-word recovery kit, and backup key files. If you lose them,
  neither the developer nor Google can recover your encrypted files.
- **Third-party services:** When connecting LockTight to Google Drive via your Google Cloud
  project, you are solely responsible for complying with Google's Terms of Service, Google API
  terms, storage quotas, and all applicable laws.

## 3. Sole User Liability & Limitation of Developer Liability

To the maximum extent permitted by applicable law, **all liability arising from downloading,
building, configuring, or using LockTight rests exclusively with you (the user).** In no event
shall the developer, the LockTight authors, or contributors be liable for any direct, indirect,
incidental, special, exemplary, or consequential damages—including loss or corruption of data,
unintended deletion or modification of files, loss of access to encrypted files, Google Drive quota
or account issues, or business interruption—arising out of or related to your use of or inability to
use LockTight, even if advised of the possibility of such damages.

## 4. Software License

Use, modification, and distribution of LockTight are governed by the
[Apache License 2.0 with the Commons Clause](https://github.com/EnderRobber101/LockTight/blob/main/LICENSE):

- **Allowed:** Using, modifying, and sharing LockTight for personal or internal work use.
- **Not allowed:** Selling LockTight, or offering a paid product or service whose value derives
  substantially from LockTight.

Third-party dependencies (including `vendor/nfsserve` under BSD 3-Clause and the libraries listed
in the app's Third-Party Notices) remain subject to their respective licenses.

## 5. Changes to These Terms

These terms may be updated as the project evolves. Any updates will be published on this page and
tracked in the public GitHub repository at
[github.com/EnderRobber101/LockTight](https://github.com/EnderRobber101/LockTight).
