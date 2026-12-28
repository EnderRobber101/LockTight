//! Read-only browsing inside `.zip` files (plan §5 "Virtual Archive Access").
//!
//! The central directory is found from the end of the file (one tail read, plus one for the
//! directory itself), so listing a zip never downloads its contents. Stored entries are read in
//! place; deflated entries are inflated as a stream.

use locktight_core::spelling::{folded, is_odd, same, usual_forms};
use locktight_core::{Error, Result};
use std::collections::HashMap;

/// The end-of-central-directory record is within the last 64 KiB + 22 bytes.
pub const TAIL_LEN: u64 = 65_535 + 22;
/// Refuse to load central directories larger than this.
pub const MAX_CD: u64 = 256 * 1024 * 1024;
/// Refuse to show zips with more files and folders than this: each one takes memory.
pub const MAX_NODES: usize = 1_000_000;
/// Skip entries in folders nested deeper than this.
pub const MAX_DEPTH: usize = 256;
const _: () = assert!(MAX_NODES < crate::ino::ZIP_MAX_ENTRIES as usize);

const EOCD_SIG: u32 = 0x0605_4b50;
const EOCD64_LOC_SIG: u32 = 0x0706_4b50;
const EOCD64_SIG: u32 = 0x0606_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn bad(msg: &str) -> Error {
    Error::Invalid(format!("not a readable zip file: {msg}"))
}

/// Where the central directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Directory {
    Found {
        offset: u64,
        size: u64,
        entries: u64,
    },
    /// ZIP64: read the 56-byte record at this file offset and pass it to [`parse_eocd64`].
    Zip64At(u64),
}

/// Find the central directory from the last `tail.len()` bytes of a `file_size`-byte file.
pub fn find_directory(tail: &[u8], file_size: u64) -> Result<Directory> {
    if tail.len() < 22 {
        return Err(bad("too short"));
    }
    let tail_start = file_size - tail.len() as u64;
    let pos = (0..=tail.len() - 22)
        .rev()
        .find(|&i| {
            u32_at(tail, i) == EOCD_SIG && i + 22 + u16_at(tail, i + 20) as usize <= tail.len()
        })
        .ok_or_else(|| bad("no end-of-central-directory record"))?;
    let entries = u16_at(tail, pos + 10) as u64;
    let size = u32_at(tail, pos + 12) as u64;
    let offset = u32_at(tail, pos + 16) as u64;
    if entries == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
        if pos < 20 || u32_at(tail, pos - 20) != EOCD64_LOC_SIG {
            return Err(bad("ZIP64 locator missing"));
        }
        return Ok(Directory::Zip64At(u64_at(tail, pos - 20 + 8)));
    }
    if offset + size > tail_start + pos as u64 {
        return Err(bad("central directory overlaps its end record"));
    }
    Ok(Directory::Found {
        offset,
        size,
        entries,
    })
}

pub fn parse_eocd64(rec: &[u8]) -> Result<Directory> {
    if rec.len() < 56 || u32_at(rec, 0) != EOCD64_SIG {
        return Err(bad("bad ZIP64 end record"));
    }
    Ok(Directory::Found {
        entries: u64_at(rec, 32),
        size: u64_at(rec, 40),
        offset: u64_at(rec, 48),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZNode {
    pub name: String,
    pub parent: u32,
    pub dir: bool,
    /// In the order of their names.
    pub children: Vec<u32>,
    /// One of them has a name in neither of the two usual forms (see `spelling`).
    odd: bool,
    pub size: u64,
    pub csize: u64,
    /// 0 = stored, 8 = deflate (others are listed but not readable).
    pub method: u16,
    pub header_offset: u64,
    pub mtime: i64,
    pub encrypted: bool,
}

/// The tree of a zip's entries; node 0 is the root folder.
#[derive(Clone, Debug)]
pub struct ZipIndex {
    pub nodes: Vec<ZNode>,
    pub file_mtime: i64,
}

impl ZipIndex {
    pub fn empty(file_mtime: i64) -> ZipIndex {
        ZipIndex {
            nodes: vec![ZNode {
                name: String::new(),
                parent: 0,
                dir: true,
                children: Vec::new(),
                odd: false,
                size: 0,
                csize: 0,
                method: 0,
                header_offset: 0,
                mtime: file_mtime,
                encrypted: false,
            }],
            file_mtime,
        }
    }

    /// The entry `name` in folder `dir`, however its name is spelled. One with exactly this name
    /// comes first.
    pub fn child(&self, dir: u32, name: &str) -> Option<u32> {
        let d = self.nodes.get(dir as usize)?;
        let name_of = |c: &u32| self.nodes[*c as usize].name.as_str();
        let find = |name: &str| {
            let i = d.children.binary_search_by(|c| name_of(c).cmp(name)).ok()?;
            Some(d.children[i])
        };
        let odd = || d.children.iter().find(|c| same(name_of(c), name)).copied();
        find(name)
            .or_else(|| usual_forms(name).iter().find_map(|n| find(n)))
            .or_else(|| if d.odd { odd() } else { None })
    }
}

/// Builds a [`ZipIndex`]. The maps find a name in a folder without scanning the folder.
struct Builder {
    idx: ZipIndex,
    names: HashMap<(u32, String), u32>,
    /// Folders whose names can be spelled in several ways, by what the spellings have in common.
    /// A Mac takes them for one folder.
    alike: HashMap<(u32, String), u32>,
}

impl Builder {
    fn dir_for(&mut self, parent: u32, name: &str, mtime: i64) -> Result<Option<u32>> {
        if let Some(&c) = self.names.get(&(parent, name.to_string())) {
            return Ok(self.idx.nodes[c as usize].dir.then_some(c));
        }
        let alike = folded(name).map(|f| (parent, f));
        if let Some(&c) = alike.as_ref().and_then(|k| self.alike.get(k)) {
            return Ok(Some(c));
        }
        let id = self.add(ZNode {
            name: name.to_string(),
            parent,
            dir: true,
            children: Vec::new(),
            odd: false,
            size: 0,
            csize: 0,
            method: 0,
            header_offset: 0,
            mtime,
            encrypted: false,
        })?;
        self.alike.extend(alike.map(|k| (k, id)));
        Ok(Some(id))
    }

    fn add(&mut self, n: ZNode) -> Result<u32> {
        if self.idx.nodes.len() >= MAX_NODES {
            return Err(bad("too many files to show as a folder"));
        }
        let id = self.idx.nodes.len() as u32;
        self.names.insert((n.parent, n.name.clone()), id);
        let folder = &mut self.idx.nodes[n.parent as usize];
        folder.children.push(id);
        folder.odd |= is_odd(&n.name);
        self.idx.nodes.push(n);
        Ok(id)
    }
}

/// MS-DOS date and time (local time, treated as UTC) to Unix seconds.
fn dos_time(date: u16, time: u16) -> i64 {
    let y = 1980 + (date >> 9) as i64;
    let m = ((date >> 5) & 15).clamp(1, 12) as i64;
    let d = (date & 31).max(1) as i64;
    // Days from civil (Howard Hinnant).
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400
        + (time >> 11) as i64 * 3600
        + ((time >> 5) & 63) as i64 * 60
        + (time & 31) as i64 * 2
}

/// Parse the central directory into a tree. Unsafe names (`..`, absolute paths) are skipped.
pub fn parse_directory(
    cd: &[u8],
    entries: u64,
    file_size: u64,
    file_mtime: i64,
) -> Result<ZipIndex> {
    let mut b = Builder {
        idx: ZipIndex::empty(file_mtime),
        names: HashMap::new(),
        alike: HashMap::new(),
    };
    let korean = is_korean(raw_names(cd, entries));
    let mut i = 0usize;
    for _ in 0..entries {
        if i + 46 > cd.len() || u32_at(cd, i) != CDH_SIG {
            return Err(bad("damaged central directory"));
        }
        let flags = u16_at(cd, i + 8);
        let method = u16_at(cd, i + 10);
        let mtime_dos = (u16_at(cd, i + 14), u16_at(cd, i + 12));
        let mut csize = u32_at(cd, i + 20) as u64;
        let mut size = u32_at(cd, i + 24) as u64;
        let nlen = u16_at(cd, i + 28) as usize;
        let elen = u16_at(cd, i + 30) as usize;
        let clen = u16_at(cd, i + 32) as usize;
        let mut off = u32_at(cd, i + 42) as u64;
        let end = i + 46 + nlen + elen + clen;
        if end > cd.len() {
            return Err(bad("damaged central directory"));
        }
        let raw_name = &cd[i + 46..i + 46 + nlen];
        let extra = &cd[i + 46 + nlen..i + 46 + nlen + elen];
        let mut mtime = dos_time(mtime_dos.0, mtime_dos.1);
        // Extra fields: ZIP64 sizes/offset (0x0001) and Unix mtime (0x5455).
        let mut e = 0usize;
        while e + 4 <= extra.len() {
            let id = u16_at(extra, e);
            let len = u16_at(extra, e + 2) as usize;
            let body = &extra[e + 4..(e + 4 + len).min(extra.len())];
            if id == 0x0001 {
                let mut k = 0usize;
                let take = |v: &mut u64, k: &mut usize| {
                    if *v == 0xFFFF_FFFF && *k + 8 <= body.len() {
                        *v = u64_at(body, *k);
                        *k += 8;
                    }
                };
                take(&mut size, &mut k);
                take(&mut csize, &mut k);
                take(&mut off, &mut k);
            } else if id == 0x5455 && !body.is_empty() && body[0] & 1 == 1 && body.len() >= 5 {
                mtime = u32_at(body, 1) as i64;
            }
            e += 4 + len;
        }
        i = end;
        let name = entry_name(raw_name, korean && flags & UTF8_NAME == 0);
        let is_dir = name.ends_with('/');
        let parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.is_empty()
            || parts.len() > MAX_DEPTH
            || parts.contains(&"..")
            || name.starts_with('/')
        {
            continue;
        }
        if !is_dir && off.saturating_add(csize) > file_size {
            continue; // points outside the file
        }
        if method == 0 {
            size = size.min(csize); // stored as is: it can't hold more than its own bytes
        }
        let mut parent = 0u32;
        let (dirs, last) = if is_dir {
            (&parts[..], None)
        } else {
            (&parts[..parts.len() - 1], Some(parts[parts.len() - 1]))
        };
        let mut ok = true;
        for d in dirs {
            match b.dir_for(parent, d, mtime)? {
                Some(p) => parent = p,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        if let Some(n) = last {
            if b.names.contains_key(&(parent, n.to_string())) {
                continue;
            }
            b.add(ZNode {
                name: n.to_string(),
                parent,
                dir: false,
                children: Vec::new(),
                odd: false,
                size,
                csize,
                method,
                header_offset: off,
                mtime,
                encrypted: flags & 1 == 1,
            })?;
        }
    }
    let nodes = &mut b.idx.nodes;
    for i in 0..nodes.len() {
        let mut kids = std::mem::take(&mut nodes[i].children);
        kids.sort_by(|a, b| nodes[*a as usize].name.cmp(&nodes[*b as usize].name));
        nodes[i].children = kids;
    }
    Ok(b.idx)
}

/// The flag of an entry whose name is in UTF-8. Zips made on a Mac do not set it.
const UTF8_NAME: u16 = 1 << 11;

/// The names in the list, without those that the zip says are in UTF-8.
fn raw_names(cd: &[u8], entries: u64) -> impl Iterator<Item = &[u8]> {
    let mut i = 0usize;
    (0..entries)
        .map_while(move |_| {
            let h = cd.get(i..i + 46).filter(|h| u32_at(h, 0) == CDH_SIG)?;
            let len = |at| u16_at(h, at) as usize;
            let name = cd.get(i + 46..i + 46 + len(28))?;
            i += 46 + len(28) + len(30) + len(32);
            Some((u16_at(h, 8), name))
        })
        .filter_map(|(flags, name)| (flags & UTF8_NAME == 0).then_some(name))
}

/// How many letters of `text` are common Korean syllables, rare ones, and others, if it can be in
/// the Korean character set of Windows (code page 949). There each of them takes two bytes.
fn korean_letters(text: &[u8]) -> Option<(usize, usize, usize)> {
    let (mut common, mut rare, mut other) = (0, 0, 0);
    let mut bytes = text.iter();
    while let Some(first) = bytes.next() {
        if first.is_ascii() {
            continue;
        }
        *match (first, bytes.next()?) {
            (0xb0..=0xc8, 0xa1..=0xfe) => &mut common,
            (0xa1..=0xfe, 0xa1..=0xfe) => &mut other,
            (0x81..=0xc6, b'A'..=b'Z' | b'a'..=b'z' | 0x81..=0xfe) => &mut rare,
            _ => return None,
        } += 1;
    }
    Some((common, rare, other))
}

/// The folders and the file in an entry's name. Some programs write `\\` between them, and in a
/// Japanese or Chinese letter of two bytes the second can be that of `\\`.
fn parts(raw: &[u8]) -> Vec<&[u8]> {
    let (mut parts, mut from, mut second) = (Vec::new(), 0, false);
    for (i, b) in raw.iter().enumerate() {
        if *b == b'/' || (*b == b'\\' && !second) {
            parts.push(&raw[from..i]);
            from = i + 1;
        }
        second = !second && *b > 0x80;
    }
    parts.push(&raw[from..]);
    parts
}

/// Whether a zip has names in the Korean character set of Windows. Nothing in it says so. The
/// bytes of the common syllables are only lines and blocks in code page 437, which are in no name.
/// One answer for the whole zip, so that a folder has the same name for all its files.
fn is_korean<'a>(names: impl Iterator<Item = &'a [u8]>) -> bool {
    let (mut korean, mut all) = (0, 0);
    for name in names.filter(|n| std::str::from_utf8(n).is_err()) {
        for part in parts(name) {
            if let Some((common, rare, other)) = korean_letters(part) {
                korean += common;
                all += common + rare + other;
            } else {
                all += part.iter().filter(|b| !b.is_ascii()).count();
            }
        }
    }
    korean > 0 && korean * 2 >= all
}

/// The name of one folder or file in a zip that has Korean names, if this one is Korean too.
fn korean_name(raw: &[u8]) -> Option<String> {
    // A few Korean names look like UTF-8, but never like its longer letters.
    let utf8 =
        std::str::from_utf8(raw).is_ok_and(|t| t.is_ascii() || t.chars().any(|c| c >= '\u{800}'));
    let (common, rare, _) = korean_letters(raw).filter(|_| !utf8)?;
    if common > 0 || rare == 0 {
        from_korean(raw)
    } else {
        None
    }
}

/// Text in the Korean character set of Windows. macOS has the table for it.
#[cfg(target_os = "macos")]
fn from_korean(raw: &[u8]) -> Option<String> {
    use std::ffi::c_void;
    #[repr(C)]
    struct Range {
        at: isize,
        len: isize,
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            len: isize,
            encoding: u32,
            external: u8,
        ) -> *const c_void;
        fn CFStringGetLength(s: *const c_void) -> isize;
        fn CFStringGetCharacters(s: *const c_void, range: Range, to: *mut u16);
        fn CFRelease(o: *const c_void);
    }
    const CODE_PAGE_949: u32 = 0x0422;
    // SAFETY: the bytes are read during the call only; the buffer has room for the whole string;
    // the string is released once.
    unsafe {
        let len = raw.len() as isize;
        let s = CFStringCreateWithBytes(std::ptr::null(), raw.as_ptr(), len, CODE_PAGE_949, 0);
        if s.is_null() {
            return None;
        }
        let mut text = vec![0u16; CFStringGetLength(s) as usize];
        let len = text.len() as isize;
        CFStringGetCharacters(s, Range { at: 0, len }, text.as_mut_ptr());
        CFRelease(s);
        String::from_utf16(&text).ok()
    }
}

#[cfg(not(target_os = "macos"))]
fn from_korean(_: &[u8]) -> Option<String> {
    None
}

/// The second half of the character set that zip files have used from the start (IBM code page
/// 437), for names that are not in UTF-8.
const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

/// An entry's name, with `/` between folders (some programs write `\\`). Two different names must
/// stay different: the second of two that look the same would not be shown.
fn entry_name(raw: &[u8], korean: bool) -> String {
    if korean {
        let name = |p| korean_name(p).unwrap_or_else(|| entry_name(p, false));
        return parts(raw)
            .into_iter()
            .map(name)
            .collect::<Vec<_>>()
            .join("/");
    }
    if let Ok(name) = std::str::from_utf8(raw) {
        return name.replace('\\', "/");
    }
    let high: Vec<char> = CP437.chars().collect();
    // In Japanese and Chinese names a letter takes two bytes, and the second can be the one of `\\`.
    let mut second = false;
    raw.iter()
        .map(|b| {
            let first = !second && *b > 0x80;
            match (std::mem::replace(&mut second, first), b) {
                (false, b'\\') => '/',
                (_, 0..0x80) => *b as char,
                _ => high[*b as usize - 0x80],
            }
        })
        .collect()
}

/// Given the first 30 bytes of a local file header, the offset of the entry's data relative to
/// the header.
pub fn data_offset(lfh: &[u8]) -> Result<u64> {
    if lfh.len() < 30 || u32_at(lfh, 0) != LFH_SIG {
        return Err(bad("bad local file header"));
    }
    Ok(30 + u16_at(lfh, 26) as u64 + u16_at(lfh, 28) as u64)
}

/// A streaming raw-deflate decoder positioned somewhere in an entry.
pub struct Inflater {
    dec: flate2::Decompress,
    /// Compressed bytes consumed so far.
    pub in_pos: u64,
    /// Decompressed bytes produced so far.
    pub out_pos: u64,
    pub done: bool,
}

impl Default for Inflater {
    fn default() -> Self {
        Self::new()
    }
}

impl Inflater {
    pub fn new() -> Inflater {
        Inflater {
            dec: flate2::Decompress::new(false),
            in_pos: 0,
            out_pos: 0,
            done: false,
        }
    }

    /// Decode from `input` (compressed bytes starting at `in_pos`), appending at most `max_out`
    /// bytes to `out`.
    pub fn step(&mut self, input: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<()> {
        let mut consumed = 0usize;
        let target = out.len() + max_out;
        while out.len() < target && !self.done {
            out.reserve(target - out.len());
            let before_in = self.dec.total_in();
            let before_out = self.dec.total_out();
            let st = self
                .dec
                .decompress_vec(&input[consumed..], out, flate2::FlushDecompress::None)
                .map_err(|e| Error::Integrity(format!("inflate: {e}")))?;
            let ci = (self.dec.total_in() - before_in) as usize;
            let co = self.dec.total_out() - before_out;
            consumed += ci;
            self.in_pos += ci as u64;
            self.out_pos += co;
            if st == flate2::Status::StreamEnd {
                self.done = true;
            } else if ci == 0 && co == 0 {
                break; // needs more input
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small zip by hand: one stored file, one deflated file in a folder, an unsafe name.
    fn sample() -> (Vec<u8>, Vec<u8>) {
        use std::io::Write;
        let stored = b"hello stored".to_vec();
        let plain: Vec<u8> = (0..200_000u32)
            .flat_map(|i| (i % 97).to_le_bytes())
            .collect();
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&plain).unwrap();
        let deflated = enc.finish().unwrap();
        let entries: Vec<(&str, u16, Vec<u8>, usize)> = vec![
            ("a.txt", 0, stored.clone(), stored.len()),
            ("dir/b.bin", 8, deflated, plain.len()),
            ("../evil", 0, b"x".to_vec(), 1),
        ];
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, method, data, usize_) in &entries {
            let off = out.len() as u32;
            out.extend(LFH_SIG.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0u8; 4]); // time, date
            out.extend([0u8; 4]); // crc (not checked)
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((*usize_ as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(data);
            cd.extend(CDH_SIG.to_le_bytes());
            cd.extend([20, 0, 20, 0, 0, 0]);
            cd.extend(method.to_le_bytes());
            cd.extend([0u8; 4]);
            cd.extend([0u8; 4]);
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((*usize_ as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 8]); // extra len, comment len, disk, internal attrs
            cd.extend([0u8; 4]); // external attrs
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend(EOCD_SIG.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        (out, plain)
    }

    #[test]
    fn lists_and_reads_a_zip() {
        let (zip, plain) = sample();
        let size = zip.len() as u64;
        let tail = &zip[zip.len().saturating_sub(TAIL_LEN as usize)..];
        let Directory::Found {
            offset,
            size: cds,
            entries,
        } = find_directory(tail, size).unwrap()
        else {
            panic!("zip64?")
        };
        let idx = parse_directory(
            &zip[offset as usize..(offset + cds) as usize],
            entries,
            size,
            7,
        )
        .unwrap();
        let a = idx.child(0, "a.txt").unwrap();
        let dir = idx.child(0, "dir").unwrap();
        let b = idx.child(dir, "b.bin").unwrap();
        assert!(idx.child(0, "evil").is_none() && idx.child(0, "..").is_none());
        assert_eq!(idx.nodes[0].children.len(), 2);
        // Stored entry.
        let n = &idx.nodes[a as usize];
        let h = n.header_offset as usize;
        let d = h + data_offset(&zip[h..h + 30]).unwrap() as usize;
        assert_eq!(&zip[d..d + n.size as usize], b"hello stored");
        // Deflated entry, decoded in small steps with small inputs.
        let n = &idx.nodes[b as usize];
        let h = n.header_offset as usize;
        let d = h + data_offset(&zip[h..h + 30]).unwrap() as usize;
        let comp = &zip[d..d + n.csize as usize];
        let mut inf = Inflater::new();
        let mut out = Vec::new();
        while !inf.done {
            let s = inf.in_pos as usize;
            let e = (s + 1000).min(comp.len());
            inf.step(&comp[s..e], &mut out, 70_000).unwrap();
        }
        assert_eq!(out, plain);
        assert_eq!(inf.out_pos, plain.len() as u64);
    }

    #[test]
    fn dos_dates() {
        // 2020-02-29 12:34:56
        let date = ((2020 - 1980) << 9) | (2 << 5) | 29;
        let time = (12 << 11) | (34 << 5) | (56 / 2);
        assert_eq!(dos_time(date, time), 1_582_979_696);
    }

    /// A central directory of stored entries: (name, compressed size, size, header offset).
    fn directory<N: AsRef<[u8]>>(
        entries: impl Iterator<Item = (N, u32, u32, u32)>,
    ) -> (Vec<u8>, u64) {
        let (mut cd, mut n) = (Vec::new(), 0);
        for (name, csize, size, off) in entries {
            let name = name.as_ref();
            cd.extend(CDH_SIG.to_le_bytes());
            cd.extend([0u8; 16]);
            cd.extend(csize.to_le_bytes());
            cd.extend(size.to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 12]);
            cd.extend(off.to_le_bytes());
            cd.extend(name);
            n += 1;
        }
        (cd, n)
    }

    #[test]
    fn a_folder_with_very_many_files_opens_quickly() {
        let (cd, n) = directory((0..200_000).map(|i| (format!("d/file-{i}"), 1, 1, 0)));
        let t = std::time::Instant::now();
        let idx = parse_directory(&cd, n, 1000, 0).unwrap();
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
        let d = idx.child(0, "d").unwrap();
        assert_eq!(idx.nodes[d as usize].children.len(), 200_000);
        assert!(idx.child(d, "file-199999").is_some());
    }

    #[test]
    fn a_zip_cannot_make_millions_of_folders_out_of_few_bytes() {
        let deep = |i: usize| (0..200).map(|k| format!("{i}-{k}/")).collect::<String>() + "f";
        let (cd, n) = directory((0..6000).map(|i| (deep(i), 1, 1, 0)));
        assert!(parse_directory(&cd, n, 1000, 0).is_err());
        // Deeper than any real folder: that entry is left out, the others show.
        let far = "x/".repeat(MAX_DEPTH) + "f";
        let (cd, n) = directory([(far, 1, 1, 0), ("ok".into(), 1, 1, 0)].into_iter());
        let idx = parse_directory(&cd, n, 1000, 0).unwrap();
        assert_eq!(idx.nodes.len(), 2);
    }

    fn index<N: AsRef<[u8]>>(names: &[N]) -> ZipIndex {
        let (cd, n) = directory((0..).zip(names).map(|(i, n)| (n, 1, 1, i)));
        parse_directory(&cd, n, 1000, 0).unwrap()
    }

    /// Zips from Windows have names in the letters of the country, not in Unicode. All files are
    /// there, each in its folder, and each can be opened by the name that is shown.
    #[test]
    fn names_in_the_letters_of_a_country() {
        let names: [&[u8]; 7] = [
            // Two Korean names of one letter each.
            b"\xb0\xa1.txt",
            b"\xb3\xaa.txt",
            b"\xb3\xaa/\xb0\xa1.txt",
            // Japanese ones: the second byte is that of a backslash.
            b"\x95\x5c/\x83\x5c.txt",
            b"\x95\x5c/\x94\x5c.txt",
            // With backslashes between the folders, and an accent from the West.
            b"a\\\xb0\xa1\\b.txt",
            b"\x9abung.txt",
        ];
        let idx = index(&names);
        let files = idx.nodes.iter().filter(|n| !n.dir);
        let depth = |mut p: u32| {
            let mut d = 0;
            while p != 0 {
                (d, p) = (d + 1, idx.nodes[p as usize].parent);
            }
            d
        };
        let at: Vec<_> = files.map(|n| (n.header_offset, depth(n.parent))).collect();
        assert_eq!(at, [(0, 0), (1, 0), (2, 1), (3, 1), (4, 1), (5, 2), (6, 0)]);
        assert_eq!(idx.nodes[0].children.len(), 6);
        assert!(idx.child(0, "\u{dc}bung.txt").is_some());
        for (i, n) in idx.nodes.iter().enumerate().skip(1) {
            let forms = usual_forms(&n.name);
            for name in forms.iter().chain([&n.name]) {
                assert_eq!(idx.child(n.parent, name), Some(i as u32), "{name}");
            }
        }
    }

    /// Zips from Korean programs for Windows.
    #[test]
    fn korean_names_are_shown_in_korean() {
        let names = |of: &[&[u8]]| -> Vec<String> {
            let idx = index(of);
            let path = |mut i: u32| {
                let mut p = Vec::new();
                while i != 0 {
                    p.insert(0, idx.nodes[i as usize].name.clone());
                    i = idx.nodes[i as usize].parent;
                }
                p.join("/")
            };
            let files = (0u32..).zip(&idx.nodes).filter(|(_, n)| !n.dir);
            files.map(|(i, _)| path(i)).collect()
        };
        let korean: [&[u8]; 6] = [
            b"\xba\xb8\xb0\xed\xbc\xad 2019.txt",
            b"\xbb\xe7\xc1\xf8\\\xb0\xa1\xc1\xb7 a.jpg",
            // A star, a syllable that is not one of the common ones, and Chinese letters.
            b"\xbb\xe7\xc1\xf8/\xa1\xda \xc1\xdf\xbf\xe4.hwp",
            b"\x8cc\xb9\xe6\xb0\xa2\xc7\xcf.txt",
            b"\xd3\xde\xf9\xdb/\xc7\xd1\xb1\xdb.txt",
            // By itself this one would be `å.txt` in UTF-8.
            b"\xc3\xa5.txt",
        ];
        let shown = [
            "보고서 2019.txt",
            "사진/가족 a.jpg",
            "사진/★ 중요.hwp",
            "똠방각하.txt",
            "大韓/한글.txt",
            "책.txt",
        ];
        assert_eq!(names(&korean), shown);
        assert_eq!(names(&korean[5..]), ["å.txt"]);
        // Names from other places stay as they were, also in a zip with Korean ones.
        let others: [(&[u8], &str); 6] = [
            (b"\x9abung.txt", "Übung.txt"),
            (b"r\x82sum\x82.txt", "résumé.txt"),
            (b"\xb0\xa1/\x9abung.txt", "가/Übung.txt"),
            ("보과/가\u{301}.txt".as_bytes(), "보과/가\u{301}.txt"),
            ("보고서.txt".as_bytes(), "보고서.txt"),
            (b"plain/a.txt", "plain/a.txt"),
        ];
        for (raw, name) in others {
            assert_eq!(names(&[korean[0], korean[1], raw])[2], name);
        }
        // Japanese: `日本` and `テスト`.
        for other in [&b"\x93\xfa\x96{.txt"[..], b"\x83e\x83X\x83g.txt"] {
            assert!(!is_korean([other].into_iter()));
        }
        // Every letter is another one, and none is a separator.
        let mut seen = std::collections::HashSet::new();
        for (a, b) in (0x81..=0xfeu8).flat_map(|a| (0x41..=0xfeu8).map(move |b| (a, b))) {
            if korean_letters(&[a, b]).is_some()
                && let Some(t) = from_korean(&[a, b])
            {
                assert!(t.chars().count() == 1 && !t.is_ascii(), "{a:x} {b:x} {t}");
                assert!(seen.insert(t), "{a:x} {b:x}");
            }
        }
        assert!(seen.len() > 11_172 + 4000, "{}", seen.len());
        // Cut off in the middle of a letter.
        assert!(!is_korean([&b"\xb0\xa1\xb0"[..]].into_iter()));
    }

    /// `é` can be one letter, or `e` and an accent. A Mac takes both for the same.
    #[test]
    fn names_are_found_in_every_spelling() {
        let (one, two) = ("caf\u{e9}", "cafe\u{301}");
        for (there, asked) in [(one, two), (two, one)] {
            let idx = index(&[format!("{there}/{there}")]);
            let d = idx.child(0, asked).unwrap();
            assert_eq!(idx.nodes[d as usize].name, there);
            assert!(idx.child(d, asked).is_some());
        }
        // One folder, spelled in both ways, is one folder.
        let idx = index(&[
            format!("{one}/a"),
            format!("{two}/b"),
            format!("{two}/{one}/c"),
        ]);
        assert_eq!(idx.nodes[0].children.len(), 1);
        let d = idx.child(0, two).unwrap();
        assert_eq!(idx.nodes[d as usize].children.len(), 3);
        // Two files are two files.
        let idx = index(&[one, two]);
        let of = |name: &str| idx.nodes[idx.child(0, name).unwrap() as usize].header_offset;
        assert_eq!((of(one), of(two)), (0, 1));
        // A name that is in neither of the usual forms.
        let idx = index(&["e\u{301}\u{e9}"]);
        assert!(idx.child(0, "\u{e9}\u{e9}").is_some());
        assert!(idx.child(0, "e\u{301}e\u{301}").is_some());
    }

    #[test]
    fn a_stored_entry_is_no_larger_than_its_own_bytes() {
        let (cd, n) = directory([("f".to_string(), 10, 4_000_000_000, 0)].into_iter());
        let idx = parse_directory(&cd, n, 1000, 0).unwrap();
        assert_eq!(idx.nodes[1].size, 10);
    }
}
