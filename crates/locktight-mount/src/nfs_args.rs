//! macOS NFS mount arguments in the kernel's XDR format (`NFS_ARGSVERSION_XDR` in
//! `<nfs/nfs.h>`), the format `/sbin/mount_nfs` builds.
//!
//! LockTight calls `mount(2)` with these itself instead of running `mount_nfs` for one reason:
//! `mount_nfs` names the server after the address it connects to, so Finder showed the vault as
//! "127.0.0.1" in its sidebar and named the volume after the secret export path. These
//! arguments give the server a name ("LockTight") separately from its address, and a fixed
//! "mounted from" string, so Finder shows "LockTight" and the mount folder's name. The export
//! path stays secret: the kernel uses it only for the MOUNT call to LockTight's own server.

/// Mount attribute numbers (`NFS_MATTR_*`). Attributes are encoded in this order.
const FLAGS: u32 = 0;
const NFS_VERSION: u32 = 1;
const READ_SIZE: u32 = 3;
const WRITE_SIZE: u32 = 4;
const READDIR_SIZE: u32 = 5;
const FILE_CACHE_MIN: u32 = 7;
const FILE_CACHE_MAX: u32 = 8;
const FOLDER_CACHE_MIN: u32 = 9;
const FOLDER_CACHE_MAX: u32 = 10;
const LOCK_MODE: u32 = 11;
const SOCKET_TYPE: u32 = 14;
const NFS_PORT: u32 = 15;
const MOUNT_PORT: u32 = 16;
const REQUEST_TIMEOUT: u32 = 17;
const SOFT_RETRY_COUNT: u32 = 18;
const FS_LOCATIONS: u32 = 21;
const MNTFLAGS: u32 = 22;
const MNTFROM: u32 = 23;

const ARGSVERSION_XDR: u32 = 88;
const XDRARGS_VERSION_0: u32 = 0;
const MATTR_BITMAP_LEN: usize = 2;
/// `NFS_MFLAG_*` bits.
const MFLAG_SOFT: u32 = 0;
const MFLAG_INTR: u32 = 1;
const LOCK_MODE_LOCAL: u32 = 2;

/// VFS mount flags (`MNT_*` in `<sys/mount.h>`).
pub const MNT_NOSUID: u32 = 0x0000_0008;
pub const MNT_NODEV: u32 = 0x0000_0010;
pub const MNT_DONTBROWSE: u32 = 0x0010_0000;

pub struct Params<'a> {
    /// The address the kernel connects to.
    pub address: &'a str,
    /// Port of the NFS server, which also answers the MOUNT protocol.
    pub port: u16,
    /// The export path (without the leading slash).
    pub export: &'a str,
    /// The server's name, as Finder shows it.
    pub server_name: &'a str,
    /// What the mount table and Finder show as "mounted from", e.g. `LockTight:/LockTight`.
    pub mntfrom: &'a str,
    pub mntflags: u32,
    pub read_size: u32,
    pub write_size: u32,
    pub readdir_size: u32,
    /// How many seconds macOS relies on what it knows about a file or a folder before it asks
    /// again: at least, and at most (`acregmin`, `acregmax`, `acdirmin`, `acdirmax`).
    pub attr_cache: (u32, u32),
    /// Initial RPC timeout, in tenths of a second (mount_nfs's `timeo`).
    pub timeo_tenths: u32,
    /// Retransmissions before a soft mount gives up (`retrans`).
    pub retrans: u32,
}

#[derive(Default)]
struct Xdr(Vec<u8>);

impl Xdr {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn string(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }
    fn bitmap(&mut self, words: &[u32]) {
        self.u32(words.len() as u32);
        for w in words {
            self.u32(*w);
        }
    }
}

/// The buffer to pass as `mount(2)`'s data argument for file system type "nfs" (NFS v3, TCP,
/// soft, interruptible, local advisory locks).
pub fn build(p: &Params) -> Vec<u8> {
    let mut mattrs = [0u32; MATTR_BITMAP_LEN];
    let mut set = |b: u32| mattrs[(b / 32) as usize] |= 1 << (b % 32);
    let mut a = Xdr::default();

    set(FLAGS);
    let flags = (1 << MFLAG_SOFT) | (1 << MFLAG_INTR);
    a.bitmap(&[flags]); // which flags are given
    a.bitmap(&[flags]); // their values
    set(NFS_VERSION);
    a.u32(3);
    set(READ_SIZE);
    a.u32(p.read_size);
    set(WRITE_SIZE);
    a.u32(p.write_size);
    set(READDIR_SIZE);
    a.u32(p.readdir_size);
    let (min, max) = p.attr_cache;
    for (which, seconds) in [
        (FILE_CACHE_MIN, min),
        (FILE_CACHE_MAX, max),
        (FOLDER_CACHE_MIN, min),
        (FOLDER_CACHE_MAX, max),
    ] {
        set(which);
        a.u32(seconds);
        a.u32(0); // nanoseconds
    }
    set(LOCK_MODE);
    a.u32(LOCK_MODE_LOCAL);
    set(SOCKET_TYPE);
    a.string("tcp");
    set(NFS_PORT);
    a.u32(p.port as u32);
    set(MOUNT_PORT);
    a.u32(p.port as u32);
    set(REQUEST_TIMEOUT);
    a.u32(p.timeo_tenths / 10); // seconds
    a.u32((p.timeo_tenths % 10) * 100_000_000); // nanoseconds
    set(SOFT_RETRY_COUNT);
    a.u32(p.retrans);
    set(FS_LOCATIONS);
    a.u32(1); // one location
    a.u32(1); // one server
    a.string(p.server_name);
    a.u32(1); // one address
    a.string(p.address);
    a.u32(0); // no server info
    a.u32(1); // path: one component
    a.string(p.export);
    a.u32(0); // no location info
    set(MNTFLAGS);
    a.u32(p.mntflags);
    set(MNTFROM);
    a.string(p.mntfrom);

    let mut out = Xdr::default();
    out.u32(ARGSVERSION_XDR);
    out.u32(0); // total length, filled in below
    out.u32(XDRARGS_VERSION_0);
    out.bitmap(&mattrs);
    out.u32(a.0.len() as u32);
    out.0.extend_from_slice(&a.0);
    let len = (out.0.len() as u32).to_be_bytes();
    out.0[4..8].copy_from_slice(&len);
    out.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(b: &[u8], i: usize) -> u32 {
        u32::from_be_bytes(b[i * 4..i * 4 + 4].try_into().unwrap())
    }

    #[test]
    fn header_and_lengths_match_the_kernel_layout() {
        let b = build(&Params {
            address: "127.0.0.1",
            port: 50123,
            export: "ab",
            server_name: "LockTight",
            mntfrom: "LockTight:/LockTight",
            mntflags: MNT_NODEV | MNT_NOSUID,
            read_size: 1 << 20,
            write_size: 1 << 20,
            readdir_size: 65536,
            attr_cache: (1, 2),
            timeo_tenths: 100,
            retrans: 12,
        });
        assert_eq!(b.len() % 4, 0);
        assert_eq!(word(&b, 0), 88);
        assert_eq!(word(&b, 1) as usize, b.len());
        assert_eq!(word(&b, 2), 0);
        assert_eq!(word(&b, 3), 2); // bitmap words
        let bits = (word(&b, 4) as u64) | ((word(&b, 5) as u64) << 32);
        for a in [
            0, 1, 3, 4, 5, 7, 8, 9, 10, 11, 14, 15, 16, 17, 18, 21, 22, 23,
        ] {
            assert!(bits & (1 << a) != 0, "attribute {a}");
        }
        assert_eq!(bits.count_ones(), 18);
        assert_eq!(word(&b, 6) as usize, b.len() - 28); // attributes fill the rest
        // FLAGS: two one-word bitmaps of SOFT|INTR, then the NFS version.
        assert_eq!(
            (word(&b, 7), word(&b, 8), word(&b, 9), word(&b, 10)),
            (1, 3, 1, 3)
        );
        assert_eq!(word(&b, 11), 3);
        // The sizes, then the four times in seconds and nanoseconds, then the kind of locks.
        assert_eq!((word(&b, 12), word(&b, 14)), (1 << 20, 65536));
        let times: Vec<u32> = (15..23).map(|i| word(&b, i)).collect();
        assert_eq!(times, [1, 0, 2, 0, 1, 0, 2, 0]);
        assert_eq!(word(&b, 23), LOCK_MODE_LOCAL);
        let tail = String::from_utf8_lossy(&b);
        assert!(tail.contains("LockTight:/LockTight"));
        assert!(tail.contains("127.0.0.1"));
    }
}
