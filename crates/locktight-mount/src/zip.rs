//! Read-only browsing inside `.zip` files (plan §5 "Virtual Archive Access").
//!
//! The central directory is found from the end of the file (one tail read, plus one for the
//! directory itself), so listing a zip never downloads its contents. Stored entries are read in
//! place; deflated entries are inflated as a stream.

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
    pub children: Vec<u32>,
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

    pub fn child(&self, dir: u32, name: &str) -> Option<u32> {
        self.nodes
            .get(dir as usize)?
            .children
            .iter()
            .copied()
            .find(|&c| self.nodes[c as usize].name == name)
    }
}

/// Builds a [`ZipIndex`]. The map finds a name in a folder without scanning the folder.
struct Builder {
    idx: ZipIndex,
    names: HashMap<(u32, String), u32>,
}

impl Builder {
    fn dir_for(&mut self, parent: u32, name: &str, mtime: i64) -> Result<Option<u32>> {
        if let Some(&c) = self.names.get(&(parent, name.to_string())) {
            return Ok(self.idx.nodes[c as usize].dir.then_some(c));
        }
        self.add(ZNode {
            name: name.to_string(),
            parent,
            dir: true,
            children: Vec::new(),
            size: 0,
            csize: 0,
            method: 0,
            header_offset: 0,
            mtime,
            encrypted: false,
        })
        .map(Some)
    }

    fn add(&mut self, n: ZNode) -> Result<u32> {
        if self.idx.nodes.len() >= MAX_NODES {
            return Err(bad("too many files to show as a folder"));
        }
        let id = self.idx.nodes.len() as u32;
        self.names.insert((n.parent, n.name.clone()), id);
        self.idx.nodes[n.parent as usize].children.push(id);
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
    };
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
        let name = String::from_utf8_lossy(raw_name).replace('\\', "/");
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
                size,
                csize,
                method,
                header_offset: off,
                mtime,
                encrypted: flags & 1 == 1,
            })?;
        }
    }
    Ok(b.idx)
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
    fn directory(entries: impl Iterator<Item = (String, u32, u32, u32)>) -> (Vec<u8>, u64) {
        let (mut cd, mut n) = (Vec::new(), 0);
        for (name, csize, size, off) in entries {
            cd.extend(CDH_SIG.to_le_bytes());
            cd.extend([0u8; 16]);
            cd.extend(csize.to_le_bytes());
            cd.extend(size.to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 12]);
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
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

    #[test]
    fn a_stored_entry_is_no_larger_than_its_own_bytes() {
        let (cd, n) = directory([("f".to_string(), 10, 4_000_000_000, 0)].into_iter());
        let idx = parse_directory(&cd, n, 1000, 0).unwrap();
        assert_eq!(idx.nodes[1].size, 10);
    }
}
