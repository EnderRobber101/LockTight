# Local Network Sharing (WebDAV over HTTPS)

> **Status: Built, and tried with two other devices.** The engine (`crates/locktight-share`), its
> connection to the unlocked vault (`crates/locktight-mount`) and the **Local Sharing** page of the
> Mac app are there. They were tested on one Mac: with macOS's own WebDAV client behind a relay, the
> engine of Safari, and the app's real windows. Then GNOME Files on a computer with Linux and the app
> Infuse were tried in a real network. **Finder on another Mac needs a switch,** because macOS has no
> TLS 1.3 for WebDAV (section 10). A share in a window of Finder, Safari on an iPhone, Tailscale, NetBird
> and Bonjour still have to be tried (section 11).
>
> Sections 1 to 9 are the design as it was decided. Section 10 has what was built in another way, and
> why. How to use it is in [USAGE.md](USAGE.md#local-sharing).

## 1. Goal

Keep LockTight's core security model unchanged—files stay end-to-end encrypted on Google Drive, and
the Mac still mounts the vault locally over loopback-only NFSv3 (`~/LockTight`)—while adding an
**optional, toggleable, encrypted, and password-protected WebDAV-over-HTTPS share** so trusted
devices (phones, tablets, other computers) on your local network or private VPN subnets
(**Tailscale / NetBird**) can browse, stream, or upload files while the vault is unlocked.

## 2. Protocol Selection

| Protocol | Build Difficulty | Root Needed? | LAN Security | Decision |
|---|---|---|---|---|
| **WebDAV over HTTPS** | Low–Medium | No (e.g. `:8443`) | Strong (TLS 1.3 + auth) | **Chosen protocol** — single unprivileged port, HTTP Range streaming, native macOS Finder (`⌘K`), Linux, and wide iOS/Android app support |
| **SFTP (SSH2)** | Low–Medium | No (e.g. `:2222`) | Excellent | Possible future option, but not built into stock iOS Files or Windows Explorer |
| **SMB (SMB3)** | Very High | Yes (port 445) | Strong | **Not planned** — no mature encrypted Rust SMB3 server crate; port 445 requires root and conflicts with macOS `smbd`; re-exporting NFS via `smbd` risks hanging vault lock/unmount |
| **NFS (v3)** | Trivial | No | Very Weak | **Rejected for LAN** — unencrypted and trivially spoofable UIDs (`AUTH_UNIX`) |
| **FTP / FTPS** | Easy–Medium | No | None / Good | **Rejected** — plain FTP is cleartext; FTPS needs passive port ranges, has poor seeking/streaming, and lacks native OS support |

## 3. Share Model: Whole Vault & Multiple Scoped Folder Shares

Multiple independent shares are served over a single per-vault HTTPS listener (e.g.,
`https://<host>:8443/<slug>/`):

| Field | Finalized Decision |
|---|---|
| **Port** | **Fixed configurable port per vault** (default `8443`, editable in the Sharing UI; future additional vaults default to `8444`, `8445`, etc.) so client bookmarks remain stable across unlocks while preserving per-vault daemon isolation |
| **Share slug** | Mounted at `/<slug>/` (e.g., `/media/`, `/inbox/`, `/vault/`) |
| **Vault root folder** | `/` (whole vault) or any specific folder inside the vault (e.g., `/Movies`, `/Phone Drops`) |
| **Permissions (per share)** | **Read-Only** *(default)*, **Read / Write**, or **Drop-box (upload-only)** (upload new files only; cannot list, overwrite, or delete existing files) |
| **Read-only vault guard** | If this Mac is not the current vault writer (`this_mac_writes == false`) or the 24 recovery words are unconfirmed (`kit == .unfinished`), Read/Write shares are automatically downgraded to Read-Only and Drop-box shares are disabled, with a clear UI banner explaining why |
| **Credentials (per share)** | Set in the LockTight app; persisted locally and **never changed unless changed/rotated by the user**. Completely separate from the vault passphrase |
| **Per-share toggle & path pinning** | Independent **On / Off** toggle per share. Shares stay pinned to their **exact vault path**—if the pinned folder is moved, renamed, or deleted, only that share is automatically disabled and highlighted with a yellow/amber warning explaining why |
| **Master lock behavior** | User-configurable setting with two choices: **Always reset to Off when vault locks** *(default)* or **Stay enabled whenever the vault is unlocked** |
| **Idle auto-off timer** | Optional timer to auto-disable Local Sharing after inactivity (e.g., `30 min`, `1 h`, `4 h`, or **Never**) |

### Example setup
- `/media/` → `/Movies & Photos`, **Read-Only**, dedicated login for phones/TVs.
- `/inbox/` → `/Phone Drops`, **Drop-box** or **Read / Write**, dedicated login for uploading from a phone without exposing the rest of the vault.
- `/vault/` → `/`, toggled on temporarily when needed from another computer.

## 4. Network Reachability, Access Control & Discovery

### Supported Networks & Interface Binding
- **Default:** Listen on **all local & VPN interfaces**, covering local LAN (`192.168.x.x`,
  `10.x.x.x`, `172.16.x.x–172.31.x.x`, `.local`, IPv6 link-local/ULA) and **Tailscale / NetBird**
  subnets (RFC 6598 CGNAT `100.64.0.0/10`, `utun*`/`wt*` interfaces, and MagicDNS/NetBird hostnames).
- **Optional interface picker:** Users can also narrow binding to specific interfaces (e.g., home
  Wi-Fi `en0` or Tailscale `utun*` only).
- **Public-IP safety guard:** Publicly routable internet IPs are rejected automatically (even in
  Blocklist mode) unless explicitly added to the Allowlist.
- The Sharing page displays all reachable URLs grouped by network (Local Wi-Fi, Tailscale, NetBird).

### IP Access Control (Allowlist / Blocklist)
Two user-selectable firewall modes enforced before authentication:
1. **Allowlist mode *(Default)*:** Block every IP except explicitly allowed IPs or CIDR subnets
   (e.g., `192.168.1.42`, `100.80.12.5`, `100.64.0.0/10`).
2. **Blocklist mode *(Optional)*:** Allow connections on local/VPN ranges except explicitly blocked
   IPs or CIDR subnets.

One-click onboarding: when an unlisted device tries to connect in Allowlist mode, it is immediately
rejected and appears in the Connections table with a one-click **Allow IP** button—no manual IP
lookup needed.

### Network Discovery (Bonjour / mDNS)
- **Toggleable setting (Default: Off):** *"Advertise on local network (Bonjour)"*.
- When **Off**, LockTight stays completely silent on mDNS.
- When **On**, advertises `_webdavs._tcp.local.` so Bonjour-aware Linux file managers and
  iOS/Android/macOS WebDAV apps can auto-discover the server on local Wi-Fi. *(Note: macOS Finder's
  Network sidebar primarily shows SMB servers; Macs connect via `⌘K` with the URL. Tailscale/NetBird
  subnets do not forward mDNS multicast and always connect directly by IP/hostname.)*

## 5. Connection Monitor, Blocking & Scalable Log UI

All connection and attempt tracking runs in memory inside `locktight mount` (never uploaded or
written into `problems.log`) and is queried paginated over `m.sock`:

- **Grouped per-IP rows** (cleaner than interleaved raw logs):
  - Client IP address + network label (`LAN`, `Tailscale/VPN`, etc.)
  - Current status badge (`Active`, `Allowed`, `Blocked`, `Auth failed`)
  - **Attempt count** (total connection/request attempts from that IP)
  - **Last attempt timestamp** (relative time + exact date/time)
  - One-click row actions: **Allow IP** (when blocked) or **Block & Disconnect** (when active/allowed)
- **Expandable details per IP:** Expanding a row shows that IP's recent individual attempts
  (timestamp, share slug, outcome), bounded to a per-IP ring buffer (last 50 events per IP).
- **Sorting:**
  - **Last connection attempt** (newest first)
  - **By IP / Subnet** using true numeric IPv4/IPv6 ordering (`IpAddr` integer order so
    `192.168.1.9` sorts before `192.168.1.10` and subnets group naturally)
- **Pagination & DoS cap (1,000+ IPs):**
  - Paginated at **50 IPs per page** on the Rust daemon side so SwiftUI never renders thousands of
    rows at once and `m.sock` payloads stay small.
  - Filter tabs (`All`, `Active`, `Blocked`) and a **Clear Log** button.
  - Hard LRU memory cap in Rust (e.g., 10,000 unique IPs) to prevent OOM from LAN scans or floods.

## 6. TLS Certificates, Credentials & Confinement

### TLS (Self-Signed Certificate)
- **Mandatory HTTPS (TLS 1.3):** Plain HTTP is never served.
- **Per-Mac self-signed certificate:** Generated automatically on first enable with SANs covering
  the Mac's `.local` hostname, LAN IPs, and Tailscale/NetBird IPs.
- LockTight displays the certificate's **SHA-256 fingerprint** in the Sharing page for one-time
  verification on clients.
- **Stable across DHCP IP changes:** Keep the same certificate when the Mac's DHCP IP changes (so
  clients using `.local` or Tailscale/NetBird don't see false "certificate changed!" warnings), and
  display a non-intrusive banner with a one-click **Update Certificate** button whenever a new IP
  is detected.
- *(Optional future enhancement: allow supplying a custom/Tailscale `*.ts.net` certificate.)*

### Vault-Key Encrypted Storage & Backward Compatibility
- **Local-only encrypted file:** All sharing config (shares, passwords, port, interface selection,
  ACL rules, lock/idle preferences, TLS key/cert) lives in a new optional local file
  `vaults/<id>/sharing.enc` encrypted at rest with **AES-256-GCM** using a dedicated HKDF-SHA-512
  subkey (`KDF_LOCAL_SHARING = b"locktight/local-sharing/v1"`) derived from the vault's master key.
- **Never uploaded to Google Drive** and unreadable while the vault is locked.
- **Zero `v1` compatibility risk:** No on-Drive format, `config.json`, `keyfile.json`, or
  `catalog.db` schema is changed; vaults from `v1` (`1.0.0 build 1`) open seamlessly with sharing
  off by default.
- While unlocked, the Sharing page masks passwords (`••••••••`) with **Show / Copy Password** and
  QR code support without triggering extra macOS Keychain prompts on rebuilds.

### Confinement & Upload Safety (`ScopedFs`)
- **Path confinement:** Resolves every request strictly under the share's `root_path`; rejects
  `..`, NUL bytes, and encoded traversal.
- **WebDAV `MOVE` / `COPY` `Destination` header:** Validates that both source and `Destination`
  stay inside the *same* authenticated share's `root_path`.
- **Symlinks:** Refuses to read or traverse any symlink target pointing outside the share's
  `root_path`.
- **Drop-box mode:** Allows `PUT` (new files only—returns `409`/`412` on existing paths) and
  `MKCOL`; denies `GET`, `PROPFIND` listing, `DELETE`, `MOVE`, and `COPY`.
- **Atomic uploads & disk-space floor:** Buffer each WebDAV `PUT` to a temporary file inside
  staging and publish into `stage/` only after the full HTTP body completes cleanly. Delete partial
  temp files immediately on disconnect, enforce LockTight's 5 GB free-disk floor, and handle macOS
  clutter (`.DS_Store`, `._*`) safely so Finder WebDAV copies do not abort.
- **No share enumeration & brute-force protection:** Requests to `/` or unknown slugs return
  `401`/`404` without listing shares; constant-time credential checks + per-IP rate limiting /
  lockout after repeated auth failures.
- **Instant kill switch:** Turning off Local Sharing, blocking an IP, toggling a share off, locking
  the vault, quitting, or sleeping immediately aborts affected connections and stops the listener.

## 7. Auto-Lock, Sleep & Vault Lifecycle

```text
                    ┌──────────────────────┐
  macOS Finder ───▶ │  NFSv3 (127.0.0.1)   │───┐
                    └──────────────────────┘   │    ┌──────────────────────┐
                                               ├──▶ │  VaultFs             │ ──▶ Cache / Stage / Drive
                    ┌──────────────────────┐   │    │  (decrypt, cache,    │
  LAN / VPN    ───▶ │  WebDAV / HTTPS      │───┘    │   stage, Activity)   │
  (TLS 1.3 + ACL)   │  via ScopedFs        │        └──────────────────────┘
                    └──────────────────────┘
```

- **Activity & auto-lock:** Active WebDAV downloads/streams and uploads feed into `Activity`
  (`activity.rs`), delaying auto-lock and idle sleep just like Finder copies. Idle mounted clients
  (not transferring data) do **not** delay auto-lock.
- **Sleep behavior:** Manual Mac sleep or lid close locks the vault and cuts LAN connections
  immediately.
- **Optional keep-awake toggle (when vault auto-lock is set to Never):** Offer an opt-in
  *"Prevent idle sleep while Local Sharing is active"* switch using LockTight's existing IOKit
  `IOPMAssertion` (`power.rs`). Clearly note in the UI that macOS hardware still forces sleep if a
  MacBook lid is closed without external display + AC power (clamshell mode).
- **Staging & Pre-Flight Diff:** Completed writes from Read/Write or Drop-box shares appear in
  **Finder Changes** and pass through Pre-Flight Diff and bulk-delete safeguards before uploading
  to Google Drive.

## 8. Mac App UI

- **Main Window sidebar page (`Local Sharing`):**
  - Master toggle, lock-behavior option (*Reset to Off on lock* vs. *Stay on whenever unlocked*),
    idle auto-off timer (*30 min / 1 h / 4 h / Never*), and optional keep-awake toggle (when
    auto-lock = Never).
  - **Connection Details card:** Editable port (default `8443`), interface selector (*All local &
    VPN* or specific interfaces), copyable URLs grouped by network (LAN, Tailscale, NetBird), TLS
    SHA-256 fingerprint (+ **Update Certificate** banner if a new IP is detected), Bonjour toggle
    (default Off), and per-share QR code.
  - **Shares list:** Add/edit/remove shares (exact-path folder picker, URL slug, Read-Only /
    Read-Write / Drop-box, persistent username & password with Show/Copy/Rotate, individual
    **On / Off** toggle, and amber/yellow auto-disable warning when a pinned folder is moved/missing).
  - **Access Control card:** *Allowlist only (default)* vs. *Blocklist*, managing IPs and CIDR subnets.
  - **Connections & Attempts table:** Paginated (50/page), sortable by *Last attempt* or numeric
    *IP / subnet*, filterable (*All / Active / Blocked*), expandable per-IP attempt history, and
    one-click **Allow IP** / **Block & Disconnect** buttons.
- **Menu bar popover:** Compact indicator when Local Sharing is active (share/client count) with a
  one-click **Turn Off Sharing** button.

## 9. Phased Implementation Plan & Pre-Build Checklist

### Pre-Build Checklist
1. **Verify dependencies before adding crates:** Audit minimal Rust crates needed (`tokio-rustls`,
   `rcgen`, `ipnet`, `hyper`/`dav-server` or minimal WebDAV handler) and confirm MSRV >= 1.89 and
   license compatibility (`scripts/make-notices.py`).
   *Result:* nothing new was added. `hyper`, `tokio-rustls`, `ipnet`, `socket2`, `url` and `aws-lc-rs` were in the app
   already. There is no crate for certificates and none for WebDAV (section 10).
2. **macOS build & test environment:** Phase 1's pure-Rust logic (`ScopedFs`, ACL, paginated IP
   tracker, `sharing.enc` crypto, WebDAV server tests) can be built and unit-tested cleanly on
   Linux or macOS; Phase 2 (SwiftUI page, Bonjour `NetService`, `NSLocalNetworkUsageDescription`
   in `Info.plist`, full `mount` integration, and real iPhone/Finder/Tailscale testing) runs on
   macOS.
3. **Compatibility tests:** Confirm `format_v1.rs` and `FormatTests.swift` remain untouched and
   green (`docs/RELEASE.md` policy).

### Phase 1 — Rust Engine, Security & Control Protocol (`crates/locktight-core`, `crates/locktight-mount`, `crates/locktight-cli`)
- Add `KDF_LOCAL_SHARING` constant in `consts.rs` and encrypted `sharing.enc` persistence (strictly
  local, `0600` permissions).
- Implement `ScopedFs` wrapper over `VaultFs` with path-traversal, symlink, `Destination` header,
  Drop-box, read-only vault, atomic temp `PUT`, 5 GB disk floor, and Finder clutter handling.
- Implement IP ACL (`Allowlist` default / `Blocklist`, CIDR matching, public-IP guard) and bounded
  per-IP LRU connection/attempt tracker with numeric `IpAddr` sorting and 50/page pagination.
- Implement TLS 1.3 WebDAV HTTPS listener (self-signed cert with SANs + SHA-256
  fingerprint, written with `aws-lc-rs`, interface binding, constant-time auth + brute-force lockout, instant shutdown).
- Extend `control.rs` and `Mount` with sharing control requests + status fields, and write
  exhaustive automated tests (hostile traversal/symlink/`MOVE` escapes, Drop-box enforcement, ACL
  blocking, brute-force throttling, interrupted `PUT` cleanup, 1,000+ IP pagination/sorting, and
  instant disconnect on lock).

### Phase 2 — SwiftUI Mac App & macOS Integration (`app/`, `scripts/build-app.sh`)
- Add `NSLocalNetworkUsageDescription` to `Info.plist` in `scripts/build-app.sh`.
- Add `LockTightKit` models and control-client methods for sharing config, shares, ACL, paginated
  IP log, and certificate status.
- Build the Main Window **Local Sharing** sidebar page (shares, connection URLs, QR code, TLS
  fingerprint, interface picker, ACL editor, 50/page IP table) and Menu Bar quick status/Off toggle.
- Add opt-in Bonjour `_webdavs._tcp` advertisement (default Off) and idle/keep-awake integration.
- Add `LockTightKitTests`, `GuiStories` / `Snapshot` coverage, and real-device verification with
  macOS Finder (`⌘K`), iOS WebDAV app, and Tailscale/NetBird.

## 10. What was built in another way, and why

### Decisions

| Design | Built | Why |
|---|---|---|
| Certificate made with the crate `rcgen` | LockTight writes it itself with `aws-lc-rs` (`cert.rs`): ECDSA P-256, valid for 820 days, for a server only | `aws-lc-rs` is in the app anyway, and one kind of certificate is all that is needed. Apple's systems accept [at most 825 days](https://support.apple.com/en-us/103769). macOS, OpenSSL and `rustls` check it in the tests |
| `/` and unknown names return `401`/`404` | `/` returns `404`. A name that is no share returns `401`, exactly like a real share before the login | Nobody can find out which names exist |
| Drop-box denies `PROPFIND` | It answers for the folder itself, and never with what is in it | Apps for WebDAV ask for the folder first when they connect |
| TLS 1.3 is mandatory | TLS 1.3, and TLS 1.2 after the owner has turned on **Allow older encryption (TLS 1.2)** | Finder on another Mac and VLC 3 for Mac have no TLS 1.3. This was found on 2026-12-30, and the owner decided for the switch. It is off by default (see below). Plain HTTP is still never served |
| Finder can use every share | Finder can use Read-Only and Read/Write shares, after that switch is on | A Drop-box needs another app: macOS opens a share for writing only if it offers locks. It then also reads, renames and deletes what it writes, which a Drop-box does not allow |
| Clutter of macOS is handled safely | On Read/Write shares, `._name`, `.DS_Store` and the like are held in memory only, until nobody has used them for 10 minutes. They are not listed and never reach the vault | macOS sometimes reads such a file again right after it made it. If it is gone by then, the whole copy ends with an error |
| Each `PUT` is checked when it arrives | What LockTight would refuse, it refuses already when the client asks for a lock | macOS does not tell a program about an upload that failed. It does tell it about a lock that was refused |
| Not in the design | A file that a program on this Mac is writing cannot be replaced or deleted from another device (`423`), also not together with its folder | One of the two would lose its changes |
| Not in the design | A file that is replaced from another device keeps its Finder tags. Tags that another Mac sends are not kept | The tags come as `._name` files, and the design counts those as clutter |
| Not in the design | Contents from another device always get another file time than the old ones had. macOS keeps what it knows about the vault's folder for 1 to 2 seconds only (before: 5 to 60) | macOS notices new contents by the time of a file. Without this, Finder on this Mac could go on showing the old ones |
| All local and VPN networks by default | Networks that only this Mac and its virtual machines are in have to be chosen by hand | No other device is in them |
| `100.64.0.0/10` is a VPN network | Only on a VPN connection of this Mac. Elsewhere it counts as the internet | Internet providers give such addresses to their customers |
| Any CIDR range can be allowed | Ranges wider than `/16` (IPv4) or `/48` (IPv6) are refused, except the private ranges themselves | One wrong digit could let in half of the internet |
| **Allow IP** | There is also one button that allows every device of a network, by IPv4 and IPv6 together | A device can come in by both, and nobody can tell which one it takes |
| MagicDNS and NetBird names are shown | Addresses and the `.local` name of this Mac are shown | LockTight would have to ask a server for the other names |
| Fixed port per vault | A port that another program has on any address of this Mac is refused, also if other addresses are free | Devices could reach the other program under one address and LockTight under the next |
| Keep-awake with `power.rs` | The app keeps the Mac awake | It knows whether the vault locks by itself |
| **Instant kill switch** | From that moment nothing more is read from the vault. What macOS has already taken over, at most some megabytes of the same file, can still arrive for a quarter of a second | The device has to hear that this is the end. If a connection is broken off without this, almost half of the devices that load a file at full speed do not notice it, and then they wait for minutes |
| QR code per share | The code has the address only and never the password. A browser gets a plain list of the folder | The camera of a phone opens a code in the browser. The list has no scripts, and no file can run any |
| Not in the design | The page says if the firewall of macOS turns every device away | The device only hears that the connection is refused, and LockTight hears nothing. The firewall can be asked without a password. Only its "blocked" counts, because it also says "permitted" about programs that it does not know |
| Not in the design | Other devices are not told how much is in the whole vault | A share is only one folder of it |

### Limits

Every client is a stranger until it has signed in, so nothing that one sends can grow without an end.

| What | At most |
|---|---|
| Connections | 24 from one address, 96 in all. A silent one ends after 60 seconds, a handshake after 10 |
| Wrong logins in 5 minutes | From one address 5 for one share and 10 for all shares. 100 from all addresses together. Then `429` for 5 minutes |
| Path inside a share | 4,096 bytes |
| Headers of a request | about 64 KB |
| XML of a request | 64 KB, 300 elements, 16 levels, no DTD |
| Conditions in an `If` header | 100 |
| Locks | 1,000, for 10 minutes each |
| Files of macOS in memory | 1 MiB each, 8 MiB together |
| An upload that stops moving | given up after 2 minutes |
| Free space on this Mac | 5 GiB always stay free |
| Shares | 100 |

A long list of files is sent in pieces, so it is never in memory as a whole.

### TLS 1.2, if the owner allows it

**What is worse with it.** TLS 1.2 has no key exchange that withstands a quantum computer, and it will not get one
([RFC 9851](https://www.rfc-editor.org/rfc/rfc9851)). Somebody who records a connection now could read it later, with the
files and the login of the share. The certificate is not encrypted on the way either, and it names this Mac and its
addresses. Apart from that, TLS 1.2 is still regarded as safe with the ciphers below.

**What stays as it is.**

- The list of allowed devices, the logins, the limits and the certificate. Plain HTTP is never served.
- A device that has TLS 1.3 uses it, also while the switch is on. Nobody in between can bring it down to TLS 1.2, because the
  server marks such an answer and the device notices it
  ([RFC 8446, section 4.1.3](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3)).
- TLS 1.2 is only spoken with ECDHE and with AES-GCM or ChaCha20-Poly1305. So whoever steals the key of the certificate cannot
  open older recordings with it. TLS 1.1 and older are never accepted.

**How the owner learns about it.**

- A note names the issue before TLS 1.2 is allowed. It can be switched off with **Don't show again**.
- The (i) next to the switch shows the issue and for which programs the switch is, when the mouse rests on it or when it is clicked.
  It stays when the note does not come any more.
- A device that was turned away because of this is listed under **Devices** with the reason. The steps for a Mac say
  what the switch makes possible, and name Finder first when it is on.

**When it is turned off,** all connections with TLS 1.2 end at once, and the others go on. A handshake that has already begun
leads nowhere.

**In the settings** it is `allow_tls12`. The settings of version 1.1.0 do not have it, which counts as off. Version 1.1.0 ignores
it and accepts TLS 1.3 only.

### What clients do

These things were found with the real programs. LockTight cannot change them.

- **Some programs have no TLS 1.3.** macOS's own WebDAV client, which Finder uses, is one of them, and VLC 3 for Mac is another
  (both tried on macOS 27.3). They are turned away until the owner allows TLS 1.2. Then both get as far as their question about the
  certificate, which only a person can answer. The next three points are about macOS's client too. They were
  found through a relay that takes over the encryption.
- **macOS can lose a change of a part of a file.** This happens if a program has read a file on the share by memory mapping
  (as `cmp` does) and then changes only a part of it. Apple's own Apache server on this Mac has the same problem, so
  it is a mistake in macOS. Saving a whole file, copying and replacing always arrive. For databases
  and disk images, work on a copy on that Mac.
- **macOS does not say that an upload failed,** unless the program asks (`fsync`). So `cp` ends without an error when a file
  is too big for the disk of this Mac. Most other reasons are told when the lock is refused.
- **`df` shows no free space.** macOS never asks a WebDAV server about it.
- **GNOME Files wants `davs://`** in the place of `https://`, and Dolphin of KDE wants `webdavs://`. The sheet of the
  app shows the address for GNOME under **Linux**.
- **Many apps ask for the parts of the address,** such as Infuse. The sheet of the app shows the server, the port and the
  path. The protocol has to be WebDAV with HTTPS. The path is needed, because `/` opens nothing.
- **Not every app has the post-quantum key exchange.** GNOME Files used X25519MLKEM768, and Infuse 8.5 used `secp384r1`. Both
  spoke TLS 1.3. LockTight takes the best one that the device offers.
- **Windows Explorer does not accept a certificate that a Mac made itself**
  ([Microsoft](https://techcommunity.microsoft.com/t5/microsoft-sharepoint-blog/troubleshooting-explorer-view-and-mapped-drives-to-sharepoint/ba-p/1185909)).
  [WinSCP](https://winscp.net/eng/docs/tls) and [Cyberduck](https://docs.cyberduck.io/protocols/webdav/) can, by
  their own documentation. Both also name TLS 1.3 there. Neither was tried.

## 11. Tests, and what still has to be tried

| Suite | What it proves |
|---|---|
| `crates/locktight-share/tests/settings.rs` | An update from version 1.1.0 keeps the folders, the passwords, the allowed devices and the certificate. It opens settings that the released version wrote |
| `crates/locktight-share/tests/certificate.rs` | macOS, OpenSSL and `rustls` accept the certificate for its names and its time, and for nothing else |
| `crates/locktight-share/tests/engine.rs`, `local_sharing.rs` | Every request over real TLS on 127.0.0.1: ranges, uploads that are cut off, a full disk, Drop-box, locks, moves, guessing passwords, limits, the key exchange, TLS 1.2 without and with the switch, and that every connection ends when it should and every device hears of it |
| `crates/locktight-mount/tests/sharing.rs` | The settings are encrypted and only on this Mac. Lock, sleep, networks that come and go, a port that is taken, a folder that is moved, damaged settings |
| `crates/locktight-mount/tests/sharing_vault.rs` | What other devices change waits as Finder changes, in one step or not at all, also with a full disk and with programs on this Mac that use the same files |
| `scripts/sharing-mount-test.py` | macOS's own WebDAV client behind a relay that takes over the encryption: copies, folders, tags, saving as Mac apps do, 500 files, and switching sharing off during a copy. One part uses TLS 1.2, with the switch off and on. The relay is there because macOS asks a person about the certificate |
| `SharingTests.swift` and the story `sharing` of `scripts/gui-test.sh` | The app's page, its sheets and the menu bar, with a stand-in for a device |

**Tried with real devices (2026-12-30),** in the same network and on one throwaway vault:

| Device | What worked |
|---|---|
| A computer with Linux, GNOME Files (gvfs 1.62) | Opening folders, playing a sound and jumping in it, and saving a change to a text file. A file of 300 MB in both directions, the same to the last byte. Renaming and deleting. A Read-Only share refused to save. A Drop-box took a new folder, and showed nothing of what is in it |
| Infuse 8.5 on another device | The list of the films, and playing one |

The firewall of the Mac had kept out the first device, and nothing in LockTight said so. Since then the page does.

**Still to try, by a person:**

1. An iPhone or iPad: scan the code, accept the certificate in Safari, and open a film. Then an app for WebDAV that adds files.
2. Another Mac: Finder, with TLS 1.2 allowed on this Mac. macOS asks about the certificate there. Then Cyberduck and Safari.
3. A device in Tailscale or NetBird.
4. **Announce it in the local network (Bonjour)**. macOS asks once for the Local Network permission.
5. The question of macOS's firewall whether LockTight may accept connections, answered with **Allow**.
6. On Linux: a folder with files in it.
