//! Finder tags, comments, custom icons and other extended attributes of a file or folder.
//!
//! They are kept in the encrypted catalog, next to the name and the dates, and set again when
//! the item is restored. On the Finder mount macOS keeps them in a small companion file named
//! `._<name>` (AppleDouble), because NFS has no place for them; [`Attrs::from_apple_double`] and
//! [`Attrs::to_apple_double`] translate between the two.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// The most one item may add to the catalog, which is uploaded with every change. A tag is about
/// 100 bytes; a large custom icon can be more than this and is then left out.
pub const MAX_PER_ITEM: usize = 256 * 1024;

const FINDER_INFO: &str = "com.apple.FinderInfo";
const RESOURCE_FORK: &str = "com.apple.ResourceFork";

/// Attributes macOS keeps for itself: they cannot be set by an app, describe this Mac only, or
/// change every time a file is opened.
fn is_system(name: &str) -> bool {
    matches!(
        name,
        "com.apple.provenance"
            | "com.apple.macl"
            | "com.apple.rootless"
            | "com.apple.lastuseddate#PS"
            | "com.apple.decmpfs"
    ) || [
        "com.apple.system.",
        "com.apple.fileprovider",
        "com.apple.file-provider",
        "com.apple.fs.",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

/// Extended attributes by name. Empty for most files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs(BTreeMap<String, Vec<u8>>);

impl serde::Serialize for Attrs {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use base64::Engine;
        let e = base64::engine::general_purpose::STANDARD;
        s.collect_map(self.0.iter().map(|(k, v)| (k, e.encode(v))))
    }
}

impl<'de> serde::Deserialize<'de> for Attrs {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use base64::Engine;
        let e = base64::engine::general_purpose::STANDARD;
        let m = BTreeMap::<String, String>::deserialize(d)?;
        let mut out = BTreeMap::new();
        for (k, v) in m {
            out.insert(k, e.decode(v).map_err(serde::de::Error::custom)?);
        }
        Ok(Attrs(out))
    }
}

/// What [`Attrs::read`] found.
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub attrs: Attrs,
    /// Some attributes were too large to keep (see [`MAX_PER_ITEM`]).
    pub too_large: bool,
}

impl Attrs {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(|v| v.as_slice())
    }

    fn size(&self) -> usize {
        self.0.iter().map(|(k, v)| k.len() + v.len()).sum()
    }

    /// Add one attribute, unless macOS keeps it for itself or it says nothing (an all-zero
    /// FinderInfo, or the blank resource fork macOS writes on network disks). Returns false if
    /// it does not fit.
    pub fn insert(&mut self, name: &str, value: Vec<u8>) -> bool {
        let says_nothing = match name {
            FINDER_INFO => value.iter().all(|b| *b == 0),
            RESOURCE_FORK => value.is_empty() || is_blank_fork(&value),
            _ => false,
        };
        if says_nothing || is_system(name) {
            return true;
        }
        if self.size() + name.len() + value.len() > MAX_PER_ITEM {
            return false;
        }
        self.0.insert(name.to_string(), value);
        true
    }

    /// The attributes of the file or folder at `path` (a symbolic link is not followed). A disk
    /// without extended attributes has none.
    #[cfg(target_os = "macos")]
    pub fn read(path: &Path) -> Found {
        let mut found = Found::default();
        let Ok(p) = CString::new(path.as_os_str().as_bytes()) else {
            return found;
        };
        // SAFETY: a null buffer asks for the size; the second call fills at most that much.
        let n =
            unsafe { libc::listxattr(p.as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW) };
        if n <= 0 {
            return found;
        }
        let mut names = vec![0u8; n as usize];
        let n = unsafe {
            libc::listxattr(
                p.as_ptr(),
                names.as_mut_ptr().cast(),
                names.len(),
                libc::XATTR_NOFOLLOW,
            )
        };
        if n <= 0 {
            return found;
        }
        names.truncate(n as usize);
        for raw in names.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let (Ok(name), Ok(c)) = (std::str::from_utf8(raw), CString::new(raw)) else {
                continue;
            };
            if is_system(name) {
                continue;
            }
            let get = |buf: *mut u8, len: usize| {
                // SAFETY: valid path and name; `buf` holds `len` bytes, or is null with len 0.
                unsafe {
                    libc::getxattr(
                        p.as_ptr(),
                        c.as_ptr(),
                        buf.cast(),
                        len,
                        0,
                        libc::XATTR_NOFOLLOW,
                    )
                }
            };
            let len = get(std::ptr::null_mut(), 0);
            if len < 0 {
                continue;
            }
            if len as usize > MAX_PER_ITEM {
                found.too_large = true;
                continue;
            }
            let mut v = vec![0u8; len as usize];
            let got = get(v.as_mut_ptr(), v.len());
            if got < 0 {
                continue;
            }
            v.truncate(got as usize);
            found.too_large |= !found.attrs.insert(name, v);
        }
        found
    }

    #[cfg(not(target_os = "macos"))]
    pub fn read(_path: &Path) -> Found {
        Found::default()
    }

    /// Set the attributes on an open file or folder. Best effort: a disk that cannot hold them
    /// (or refuses one) still gets the file itself. Returns how many could not be set.
    #[cfg(target_os = "macos")]
    pub fn apply(&self, fd: RawFd) -> usize {
        let mut failed = 0;
        for (name, v) in &self.0 {
            let Ok(c) = CString::new(name.as_bytes()) else {
                failed += 1;
                continue;
            };
            // SAFETY: a descriptor the caller owns, a NUL-terminated name and a valid buffer.
            let r = unsafe { libc::fsetxattr(fd, c.as_ptr(), v.as_ptr().cast(), v.len(), 0, 0) };
            failed += usize::from(r != 0);
        }
        failed
    }

    #[cfg(not(target_os = "macos"))]
    pub fn apply(&self, _fd: RawFd) -> usize {
        self.0.len()
    }

    // ------------------------------------------------------------------------ AppleDouble

    /// Read a `._<name>` companion file. `None` if it is not one (or is cut short).
    pub fn from_apple_double(d: &[u8]) -> Option<Attrs> {
        let u32at = |o: usize| Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?));
        let u16at = |o: usize| Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?));
        if u32at(0)? != AD_MAGIC || u32at(4)? != AD_VERSION {
            return None;
        }
        let mut out = Attrs::default();
        for i in 0..u16at(24)? as usize {
            let e = 26 + i * 12;
            let (id, off, len) = (u32at(e)?, u32at(e + 4)? as usize, u32at(e + 8)? as usize);
            let body = d.get(off..off.checked_add(len)?);
            match id {
                AD_FINDER_INFO => {
                    if let Some(info) = d.get(off..off + 32) {
                        out.insert(FINDER_INFO, info.to_vec());
                    }
                    // The other attributes follow the 32 bytes of Finder information.
                    if off != AD_INFO_AT || len <= 32 || u32at(AD_ATTR_AT) != Some(AD_ATTR_MAGIC) {
                        continue;
                    }
                    let mut at = AD_ENTRIES_AT;
                    for _ in 0..u16at(AD_ATTR_AT + 34)? {
                        let (voff, vlen) = (u32at(at)? as usize, u32at(at + 4)? as usize);
                        let nlen = *d.get(at + 10)? as usize;
                        let name = d.get(at + 11..at + 11 + nlen)?;
                        let name = std::str::from_utf8(name).ok()?.trim_end_matches('\0');
                        out.insert(name, d.get(voff..voff.checked_add(vlen)?)?.to_vec());
                        at += entry_len(nlen);
                    }
                }
                AD_RESOURCE_FORK => {
                    out.insert(RESOURCE_FORK, body?.to_vec());
                }
                _ => {}
            }
        }
        Some(out)
    }

    /// The `._<name>` companion file holding these attributes, laid out as macOS writes it.
    pub fn to_apple_double(&self) -> Vec<u8> {
        let rest: Vec<(&String, &Vec<u8>)> = self
            .0
            .iter()
            .filter(|(k, _)| *k != FINDER_INFO && *k != RESOURCE_FORK)
            .collect();
        let entries: usize = rest.iter().map(|(k, _)| entry_len(k.len() + 1)).sum();
        let data_start = AD_ENTRIES_AT + entries;
        let data_len: usize = rest.iter().map(|(_, v)| v.len()).sum();
        let total = data_start + data_len;
        let blank;
        let fork: &[u8] = match self.0.get(RESOURCE_FORK) {
            Some(f) => f,
            None => {
                blank = blank_fork();
                &blank
            }
        };
        let mut o = Vec::with_capacity(total + fork.len());
        let w32 = |o: &mut Vec<u8>, v: usize| o.extend_from_slice(&(v as u32).to_be_bytes());
        let w16 = |o: &mut Vec<u8>, v: usize| o.extend_from_slice(&(v as u16).to_be_bytes());
        w32(&mut o, AD_MAGIC as usize);
        w32(&mut o, AD_VERSION as usize);
        o.extend_from_slice(b"Mac OS X        ");
        w16(&mut o, 2);
        for (id, off, len) in [
            (AD_FINDER_INFO, AD_INFO_AT, total - AD_INFO_AT),
            (AD_RESOURCE_FORK, total, fork.len()),
        ] {
            w32(&mut o, id as usize);
            w32(&mut o, off);
            w32(&mut o, len);
        }
        let mut info = [0u8; 32];
        if let Some(f) = self.0.get(FINDER_INFO) {
            let n = f.len().min(32);
            info[..n].copy_from_slice(&f[..n]);
        }
        o.extend_from_slice(&info);
        o.extend_from_slice(&[0; 2]);
        debug_assert_eq!(o.len(), AD_ATTR_AT);
        w32(&mut o, AD_ATTR_MAGIC as usize);
        w32(&mut o, 0);
        w32(&mut o, total);
        w32(&mut o, data_start);
        w32(&mut o, data_len);
        o.extend_from_slice(&[0; 12]);
        w16(&mut o, 0);
        w16(&mut o, rest.len());
        debug_assert_eq!(o.len(), AD_ENTRIES_AT);
        let mut voff = data_start;
        for (k, v) in &rest {
            let start = o.len();
            w32(&mut o, voff);
            w32(&mut o, v.len());
            w16(&mut o, 0);
            o.push((k.len() + 1) as u8);
            o.extend_from_slice(k.as_bytes());
            o.push(0);
            o.resize(start + entry_len(k.len() + 1), 0);
            voff += v.len();
        }
        for (_, v) in &rest {
            o.extend_from_slice(v);
        }
        debug_assert_eq!(o.len(), total);
        o.extend_from_slice(fork);
        o
    }
}

const AD_MAGIC: u32 = 0x0005_1607;
const AD_VERSION: u32 = 0x0002_0000;
const AD_RESOURCE_FORK: u32 = 2;
const AD_FINDER_INFO: u32 = 9;
/// Finder information starts here, after the header and its two entries.
const AD_INFO_AT: usize = 50;
/// The attribute header ("ATTR"), after the 32 bytes of Finder information and 2 of padding.
const AD_ATTR_AT: usize = 84;
const AD_ATTR_MAGIC: u32 = 0x4154_5452;
const AD_ENTRIES_AT: usize = 120;

/// Bytes one attribute entry takes, for a name of `n` bytes including its NUL.
fn entry_len(n: usize) -> usize {
    (11 + n + 3) & !3
}

const BLANK_TEXT: &[u8] = b"This resource fork intentionally left blank   ";

fn is_blank_fork(f: &[u8]) -> bool {
    f.len() == 286 && f.windows(BLANK_TEXT.len()).any(|w| w == BLANK_TEXT)
}

/// The empty resource fork macOS puts in companion files that have none.
fn blank_fork() -> Vec<u8> {
    let mut f = vec![0u8; 286];
    let put = |f: &mut Vec<u8>, at: usize, v: &[u8]| f[at..at + v.len()].copy_from_slice(v);
    // Data at 256, map at 256, no data, a 30-byte map.
    for base in [0usize, 256] {
        put(&mut f, base, &256u32.to_be_bytes());
        put(&mut f, base + 4, &256u32.to_be_bytes());
        put(&mut f, base + 8, &0u32.to_be_bytes());
        put(&mut f, base + 12, &30u32.to_be_bytes());
    }
    put(&mut f, 16, BLANK_TEXT);
    // The map's type list and name list offsets, and "no types" (-1).
    put(&mut f, 256 + 24, &28u16.to_be_bytes());
    put(&mut f, 256 + 26, &30u16.to_be_bytes());
    put(&mut f, 256 + 28, &0xffffu16.to_be_bytes());
    f
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";

    fn sample(fork: bool) -> Attrs {
        let mut a = Attrs::default();
        a.insert(TAGS, b"bplist00-not-really".to_vec());
        a.insert("org.example.note", "héllo".as_bytes().to_vec());
        a.insert("org.example.empty", Vec::new());
        let mut info = vec![0u8; 32];
        info[9] = 0x0c;
        a.insert(FINDER_INFO, info);
        if fork {
            a.insert(RESOURCE_FORK, vec![7u8; 5000]);
        }
        a
    }

    /// Apple's own packer and unpacker for companion files.
    fn copyfile(from: &Path, to: &Path, flags: u32) {
        let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
        let r = unsafe {
            libc::copyfile(
                c(from).as_ptr(),
                c(to).as_ptr(),
                std::ptr::null_mut(),
                flags,
            )
        };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    }
    const XATTR: u32 = 1 << 2;
    const PACK: u32 = 1 << 22;
    const UNPACK: u32 = 1 << 23;

    #[test]
    fn set_and_read_back_without_the_systems_own() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        let f = std::fs::File::create(&p).unwrap();
        for fork in [false, true] {
            let a = sample(fork);
            assert_eq!(a.apply(f.as_raw_fd()), 0);
            let got = Attrs::read(&p);
            assert_eq!(got.attrs, a);
            assert!(!got.too_large);
        }
        let mut a = Attrs::default();
        assert!(a.insert("com.apple.provenance", vec![1]) && a.is_empty());
        assert!(a.insert(FINDER_INFO, vec![0; 32]) && a.is_empty());
        assert!(!a.insert("org.example.big", vec![1; MAX_PER_ITEM]) && a.is_empty());
        let json = serde_json::to_vec(&sample(true)).unwrap();
        assert_eq!(
            serde_json::from_slice::<Attrs>(&json).unwrap(),
            sample(true)
        );
    }

    #[test]
    fn companion_files_agree_with_apples_own_code() {
        let d = tempfile::tempdir().unwrap();
        for (i, fork) in [false, true].into_iter().enumerate() {
            let a = sample(fork);
            // Ours, unpacked by macOS.
            let ours = d.path().join(format!("ours{i}"));
            std::fs::write(&ours, a.to_apple_double()).unwrap();
            let out = d.path().join(format!("out{i}"));
            std::fs::write(&out, b"data").unwrap();
            copyfile(&ours, &out, XATTR | UNPACK);
            assert_eq!(Attrs::read(&out).attrs, a);
            // Packed by macOS, read by us.
            let theirs = d.path().join(format!("theirs{i}"));
            copyfile(&out, &theirs, XATTR | PACK);
            let bytes = std::fs::read(&theirs).unwrap();
            assert_eq!(Attrs::from_apple_double(&bytes), Some(a.clone()));
            assert_eq!(Attrs::from_apple_double(&a.to_apple_double()), Some(a));
        }
        assert_eq!(
            Attrs::from_apple_double(&Attrs::default().to_apple_double()),
            Some(Attrs::default())
        );
    }

    #[test]
    fn a_cut_or_foreign_companion_file_is_refused() {
        let whole = sample(true).to_apple_double();
        for n in 0..whole.len() {
            // Never a panic, and never the full set from a shortened file.
            assert_ne!(Attrs::from_apple_double(&whole[..n]), Some(sample(true)));
        }
        assert_eq!(Attrs::from_apple_double(b"hello"), None);
    }
}
