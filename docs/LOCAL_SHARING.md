# Local Network Sharing (WebDAV over HTTPS)

> **Status: Planned / Design Draft** — Not implemented yet. This document defines the planned
> architecture, security controls, and UI for optional local-network and VPN-subnet sharing.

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

Multiple independent shares are served over a single HTTPS listener (e.g.,
`https://<host>:8443/<slug>/`):

| Field | Design Decision |
|---|---|
| **Share slug** | Mounted at `/<slug>/` (e.g., `/media/`, `/inbox/`, `/vault/`) |
| **Vault root folder** | `/` (whole vault) or any specific folder inside the vault (e.g., `/Movies`, `/Phone Drops`) |
| **Permissions (per share)** | **Read-Only** *(default)*, **Read / Write**, or **Drop-box (upload-only)** (can upload new files only; cannot list, overwrite, or delete existing files) |
| **Credentials (per share)** | Set in the LockTight app; persisted locally and **never changed unless changed/rotated by the user**. Completely separate from the vault passphrase |
| **Per-share toggle** | Independent **On / Off** toggle for each share. Shares stay pinned to their exact vault path—if the folder is moved, renamed, or deleted, only that share is automatically disabled and highlighted with a yellow/amber warning explaining why |
| **Master lock behavior** | User-configurable setting with two options: **Always reset to Off when vault locks** *(default)* or **Stay enabled whenever the vault is unlocked** |
| **Idle auto-off timer** | Optional timer to auto-disable Local Sharing after a period of inactivity (e.g., 30 min, 1 h, 4 h, or **Never**) |

### Example setup
- `/media/` → `/Movies & Photos`, **Read-Only**, dedicated login for phones/TVs.
- `/inbox/` → `/Phone Drops`, **Drop-box** or **Read / Write**, dedicated login for uploading from a phone without exposing the rest of the vault.
- `/vault/` → `/`, toggled on temporarily when needed from another computer.

## 4. Network Reachability, Access Control & Discovery

### Supported Networks
- **Local LAN** (`192.168.x.x`, `10.x.x.x`, `172.16.x.x–172.31.x.x`, `.local`, IPv6 link-local/ULA)
- **Tailscale & NetBird VPN subnets** (RFC 6598 CGNAT `100.64.0.0/10`, `utun*`/`wt*` interfaces, and MagicDNS/NetBird hostnames)
- The Sharing tab displays all reachable URLs grouped by network (e.g., Local Wi-Fi, Tailscale, NetBird).

### IP Access Control (Allowlist / Blocklist)
Two user-selectable firewall modes enforced at the TLS/HTTP connection layer before auth:
1. **Allowlist mode *(Default)*:** Block every IP except explicitly allowed IPs or CIDR subnets
   (e.g., `192.168.1.42`, `100.80.12.5`, `100.64.0.0/10`).
2. **Blocklist mode *(Optional)*:** Allow connections on bound local/VPN networks except explicitly
   blocked IPs or CIDR subnets.

One-click onboarding: when an unlisted device attempts to connect in Allowlist mode, it is
immediately rejected and appears in the connection log with a one-click **Allow IP** button so the
user does not have to hunt for the device's IP manually.

### Network Discovery (Bonjour / mDNS)
- **Toggleable setting (Default: Off):** *"Advertise on local network (Bonjour)"*.
- When **Off**, LockTight stays completely silent on mDNS.
- When **On**, advertises `_webdavs._tcp.local.` so Bonjour-aware Linux file managers and
  iOS/Android/macOS WebDAV apps can auto-discover the server on local Wi-Fi. *(Note: macOS Finder's
  Network sidebar primarily shows SMB servers; Macs connect via `⌘K` with the URL. Tailscale/NetBird
  subnets do not forward mDNS multicast and always connect directly by IP/hostname.)*

## 5. Connection Monitor, Blocking & Scalable Log UI

All connection and attempt tracking runs inside `locktight mount` (in memory only, never uploaded
or written into `problems.log`) and is queried paginated over `m.sock`:

- **Grouped per-IP rows** (cleaner than raw interleaved log lines):
  - Client IP address + network label (e.g. `LAN`, `Tailscale/VPN`)
  - Current status badge (`Active`, `Allowed`, `Blocked`, `Auth failed`)
  - **Attempt count** (total requests / connection attempts from that IP)
  - **Last attempt timestamp** (relative time + exact date/time)
  - One-click row actions: **Allow IP** (when blocked) or **Block & Disconnect** (when active/allowed)
- **Expandable details per IP:** Clicking a row expands to show that IP's recent individual
  attempts (timestamp, requested share/path, result), capped to a per-IP ring buffer (e.g., last 50
  events per IP).
- **Sorting options:**
  - **Last connection attempt** (newest first)
  - **By IP / Subnet** using true numeric IPv4/IPv6 ordering (`IpAddr` bytes, so `192.168.1.9`
    sorts before `192.168.1.10` and subnets group naturally)
- **Filtering & pagination for large lists (1,000+ IPs):**
  - Paginated in pages of **50 IPs** (requested page-by-page over the control socket so SwiftUI
    never lays out thousands of rows at once).
  - Filter tabs (`All`, `Active`, `Blocked`) and a **Clear Log** button.
  - Hard memory cap in the Rust daemon (e.g., LRU limit of 10,000 unique IPs) to prevent memory
    exhaustion from LAN scanners or floods.

## 6. TLS Certificates & Security Model

### TLS (Option A: Simple Self-Signed Certificate)
- **Mandatory HTTPS (TLS 1.3):** Plain HTTP is never served.
- **Per-Mac self-signed certificate:** Generated automatically on first enable (with SANs covering
  the Mac's `.local` hostname, LAN IPs, and Tailscale/NetBird IPs).
- LockTight displays the certificate's **SHA-256 fingerprint** in the Sharing tab so users can
  verify it on first connect (accept once in phone/Mac/Linux WebDAV clients).
- *(Optional future enhancement: allow supplying a custom/Tailscale `*.ts.net` certificate for
  warning-free access in browsers and stock Windows Explorer without installing a custom Root CA.)*

### Confinement & Auth Hardening
- **`ScopedFs` adapter over `VaultFs`:**
  - Resolves every request strictly inside the share's `root_path`; rejects `..`, NUL bytes, and
    encoded traversal.
  - **WebDAV `MOVE` / `COPY` `Destination` header:** Strictly validates that both source and
    destination stay within the *same* authenticated share's `root_path`.
  - **Symlinks:** Refuses to read or traverse any symlink target pointing outside the share's
    `root_path`.
  - **Drop-box mode:** Allows `PUT` (new files only—refuses overwriting existing files with `409` /
    `412`) and `MKCOL`; denies `GET`, `PROPFIND` listing, `DELETE`, `MOVE`, and `COPY`.
- **Share credential storage:** Share passwords are stored locally in the vault's data folder
  encrypted at rest with **AES-256-GCM** using a dedicated subkey derived from the vault's master
  key via HKDF-SHA-512 (never uploaded to Google Drive, and completely unreadable while the vault
  is locked). While unlocked, the Sharing tab masks passwords (`••••••••`) with **Show / Copy
  Password** and QR code support without triggering extra macOS Keychain prompts on rebuilds.
- **No share enumeration:** Requests to `/` or unknown share slugs return `401`/`404` without
  revealing which shares exist.
- **Brute-force protection:** Constant-time credential verification plus per-IP rate limiting /
  temporary lockout after repeated failed logins.
- **Instant kill switch:** Disabling Local Sharing, blocking an IP, toggling a share off, locking
  the vault, quitting, or sleeping immediately aborts affected connections and stops the listener
  (zero root or leftover OS daemons).

## 7. Integration with `locktight-mount` & Vault Lifecycle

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

- **Staging & Pre-Flight Diff:** Writes from Read/Write or Drop-box shares go into the vault's
  normal `stage/` overlay—showing up in **Finder Changes** and obeying Pre-Flight Diff and
  bulk-delete guards before uploading to Google Drive.
- **Activity & open-write tracking:** Active WebDAV transfers/streams feed into `Activity` so
  auto-lock waits for active transfers; in-progress HTTP `PUT` uploads are tracked cleanly so
  scheduled uploads never grab half-written files.
- **Control socket (`control.rs`):** Extended with sharing commands (start/stop listener, manage
  shares, update ACL mode/IPs, disconnect/block client, fetch paginated IP log).
- **macOS permission:** Requires `NSLocalNetworkUsageDescription` in `Info.plist` for macOS Local
  Network privacy prompts.

## 8. Mac App UI: Dedicated Sharing Tab

All sharing controls and connection details live together in a dedicated **Sharing** page/tab:
- **Master toggle** + lock-behavior option (*Reset to Off on lock* vs. *Stay on whenever unlocked*) +
  **Idle auto-off timer** (*30 min / 1 h / 4 h / Never*)
- **Connection Details card:** Copyable URLs (LAN, Tailscale/NetBird), port, TLS SHA-256
  fingerprint, Bonjour discovery toggle (default Off), and optional QR code per share
- **Shares list:** Add/edit/remove shares (folder picker, URL slug, Read-Only / Read-Write /
  Drop-box, username & password management, and an individual **On / Off toggle** per share; shares
  whose pinned folder was moved/renamed/deleted are auto-disabled and highlighted with an amber/yellow
  warning badge and message)
- **Access Control card:** Switch between *Allowlist only (default)* and *Blocklist*, manage
  allowed/blocked IPs & CIDR subnets
- **Connections & Attempts card:** Paginated (50/page) per-IP table with sorting (*Last attempt* /
  *IP & subnet*), filters (*All / Active / Blocked*), expandable per-IP attempt history, and
  one-click **Allow IP** / **Block & Disconnect** actions
- **Menu bar indicator:** Shows when Local Sharing is active (active client/share count) with a
  quick **Turn Off Sharing** action

