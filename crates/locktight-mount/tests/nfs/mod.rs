//! A small NFSv3 client that talks to LockTight's server over TCP, as macOS does. It encodes and
//! decodes by itself (RFC 1813, RFC 5531), so a mistake in the server's code cannot hide itself.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const OK: u32 = 0;
pub const NOENT: u32 = 2;
pub const IO: u32 = 5;
pub const EXIST: u32 = 17;
pub const NOTDIR: u32 = 20;
pub const ISDIR: u32 = 21;
pub const INVAL: u32 = 22;
pub const NAMETOOLONG: u32 = 63;
pub const NOTEMPTY: u32 = 66;
pub const STALE: u32 = 70;
pub const NOTSUPP: u32 = 10004;
pub const TOOSMALL: u32 = 10005;
pub const SERVERFAULT: u32 = 10006;

pub const REG: u32 = 1;
pub const DIR: u32 = 2;
pub const LNK: u32 = 5;

pub type Fh = Vec<u8>;

#[derive(Clone, Debug, PartialEq)]
pub struct Attr {
    pub kind: u32,
    pub mode: u32,
    pub nlink: u32,
    pub size: u64,
    pub fileid: u64,
    pub mtime: (u32, u32),
    pub ctime: (u32, u32),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub fileid: u64,
    pub name: String,
    pub cookie: u64,
}

pub struct Page {
    pub entries: Vec<Entry>,
    pub verifier: [u8; 8],
    pub end: bool,
}

/// The arguments of a call.
#[derive(Clone, Default)]
pub struct Args(pub Vec<u8>);

impl Args {
    pub fn new() -> Args {
        Args::default()
    }
    pub fn u32(mut self, v: u32) -> Args {
        self.0.extend(v.to_be_bytes());
        self
    }
    pub fn u64(mut self, v: u64) -> Args {
        self.0.extend(v.to_be_bytes());
        self
    }
    pub fn raw(mut self, b: &[u8]) -> Args {
        self.0.extend(b);
        self
    }
    pub fn opaque(self, b: &[u8]) -> Args {
        let mut a = self.u32(b.len() as u32);
        a.0.extend(b);
        a.0.resize(a.0.len().next_multiple_of(4), 0);
        a
    }
    /// `sattr3` with a mode, a size and a modification time, each if given.
    pub fn sattr(self, mode: Option<u32>, size: Option<u64>, mtime: Option<(u32, u32)>) -> Args {
        let mut a = match mode {
            Some(m) => self.u32(1).u32(m),
            None => self.u32(0),
        };
        a = a.u32(0).u32(0); // uid, gid
        a = match size {
            Some(s) => a.u32(1).u64(s),
            None => a.u32(0),
        };
        a = a.u32(0); // atime
        match mtime {
            Some((s, n)) => a.u32(2).u32(s).u32(n),
            None => a.u32(0),
        }
    }
}

/// A reply, read from the front.
pub struct Reply(pub Vec<u8>, pub usize);

impl Reply {
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let b = self.0[self.1..self.1 + n].to_vec();
        self.1 += n;
        b
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.bytes(4).try_into().unwrap())
    }
    pub fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.bytes(8).try_into().unwrap())
    }
    pub fn opaque(&mut self) -> Vec<u8> {
        let n = self.u32() as usize;
        let b = self.bytes(n);
        let pad = self.bytes(n.next_multiple_of(4) - n);
        assert!(pad.iter().all(|p| *p == 0));
        b
    }
    pub fn attr(&mut self) -> Attr {
        let (kind, mode, nlink) = (self.u32(), self.u32(), self.u32());
        self.bytes(8); // uid, gid
        let size = self.u64();
        self.bytes(8 + 8 + 8); // used, rdev, fsid
        let fileid = self.u64();
        self.bytes(8); // atime
        Attr {
            kind,
            mode,
            nlink,
            size,
            fileid,
            mtime: (self.u32(), self.u32()),
            ctime: (self.u32(), self.u32()),
        }
    }
    pub fn post_op_attr(&mut self) -> Option<Attr> {
        (self.u32() == 1).then(|| self.attr())
    }
    /// `wcc_data`: what changed around an item.
    pub fn wcc(&mut self) -> Option<Attr> {
        if self.u32() == 1 {
            self.bytes(8 + 8 + 8);
        }
        self.post_op_attr()
    }
    /// Nothing may be left over, and nothing may be missing.
    pub fn done(&self) {
        assert_eq!(self.1, self.0.len(), "the reply has another length");
    }
}

pub struct Nfs {
    pub s: TcpStream,
}

/// The server closed the connection, or answered with something that is not a reply to the call.
#[derive(Debug)]
pub struct Broken(pub String);

static XID: AtomicU32 = AtomicU32::new(100);

impl Nfs {
    pub async fn connect(port: u16) -> Nfs {
        let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.set_nodelay(true).unwrap();
        Nfs { s }
    }

    /// Send a call without waiting for the answer. Returns its number.
    pub async fn send(&mut self, procedure: u32, args: &Args) -> u32 {
        let xid = XID.fetch_add(1, Ordering::Relaxed);
        let mut m = Args::new();
        // A call, RPC 2, NFS version 3.
        for x in [xid, 0, 2, 100_003, 3, procedure] {
            m = m.u32(x);
        }
        // AUTH_UNIX as macOS sends it: stamp, machine, uid, gid and the other groups.
        let who = Args::new().u32(7).opaque(b"mac").u32(501).u32(20);
        let who = who.u32(2).u32(20).u32(12);
        let m = m.u32(1).opaque(&who.0).u32(0).u32(0).raw(&args.0);
        let mut all = (0x8000_0000 | m.0.len() as u32).to_be_bytes().to_vec();
        all.extend(m.0);
        self.s.write_all(&all).await.unwrap();
        xid
    }

    /// The next reply: its number and, if the call was accepted, what follows the RPC header.
    pub async fn next(&mut self) -> Result<(u32, Result<Reply, u32>), Broken> {
        let gone = |e: std::io::Error| Broken(e.to_string());
        let len = self.s.read_u32().await.map_err(gone)?;
        assert!(len & 0x8000_0000 != 0, "one piece");
        let mut b = vec![0; (len & 0x7fff_ffff) as usize];
        self.s.read_exact(&mut b).await.map_err(gone)?;
        let mut r = Reply(b, 0);
        let xid = r.u32();
        let (reply, accepted) = (r.u32(), r.u32());
        if (reply, accepted) != (1, 0) {
            return Err(Broken(format!("reply {reply}, accepted {accepted}")));
        }
        r.u32();
        r.opaque(); // verifier
        Ok(match r.u32() {
            0 => (xid, Ok(r)),
            why => (xid, Err(why)),
        })
    }

    /// One call and its reply. The inner error is the RPC layer's reason to refuse it.
    pub async fn try_call(&mut self, proc: u32, a: &Args) -> Result<Result<Reply, u32>, Broken> {
        let xid = self.send(proc, a).await;
        let (of, r) = self.next().await?;
        assert_eq!(of, xid, "the reply to another call");
        Ok(r)
    }

    /// One call: its NFS status and what follows.
    pub async fn call(&mut self, procedure: u32, args: &Args) -> (u32, Reply) {
        let r = self.try_call(procedure, args).await;
        let r = r.unwrap_or_else(|e| panic!("procedure {procedure}: {e:?}"));
        let mut r = r.unwrap_or_else(|e| panic!("procedure {procedure}: refused: {e}"));
        (r.u32(), r)
    }

    // ---- the procedures

    pub async fn getattr(&mut self, fh: &Fh) -> Result<Attr, u32> {
        let (st, mut r) = self.call(1, &Args::new().opaque(fh)).await;
        let a = (st == OK).then(|| r.attr());
        r.done();
        a.ok_or(st)
    }

    pub async fn setattr(
        &mut self,
        fh: &Fh,
        mode: Option<u32>,
        size: Option<u64>,
        mtime: Option<(u32, u32)>,
    ) -> Result<Attr, u32> {
        let a = Args::new().opaque(fh).sattr(mode, size, mtime).u32(0);
        let (st, mut r) = self.call(2, &a).await;
        let a = r.wcc();
        r.done();
        if st == OK { Ok(a.unwrap()) } else { Err(st) }
    }

    pub async fn lookup(&mut self, dir: &Fh, name: &str) -> Result<(Fh, Attr), u32> {
        self.lookup_raw(dir, name.as_bytes()).await
    }

    pub async fn lookup_raw(&mut self, dir: &Fh, name: &[u8]) -> Result<(Fh, Attr), u32> {
        let a = Args::new().opaque(dir).opaque(name);
        let (st, mut r) = self.call(3, &a).await;
        let found = (st == OK).then(|| (r.opaque(), r.post_op_attr().unwrap()));
        r.post_op_attr();
        r.done();
        found.ok_or(st)
    }

    pub async fn walk(&mut self, root: &Fh, path: &str) -> Result<(Fh, Attr), u32> {
        let mut at = (root.clone(), self.getattr(root).await?);
        for p in path.split('/').filter(|p| !p.is_empty()) {
            at = self.lookup(&at.0, p).await?;
        }
        Ok(at)
    }

    pub async fn access(&mut self, fh: &Fh, want: u32) -> Result<u32, u32> {
        let (st, mut r) = self.call(4, &Args::new().opaque(fh).u32(want)).await;
        r.post_op_attr();
        let got = (st == OK).then(|| r.u32());
        r.done();
        got.ok_or(st)
    }

    pub async fn readlink(&mut self, fh: &Fh) -> Result<String, u32> {
        let (st, mut r) = self.call(5, &Args::new().opaque(fh)).await;
        r.post_op_attr();
        let to = (st == OK).then(|| String::from_utf8(r.opaque()).unwrap());
        r.done();
        to.ok_or(st)
    }

    /// Bytes from `at` on, and whether this was the end of the file.
    pub async fn read(&mut self, fh: &Fh, at: u64, count: u32) -> Result<(Vec<u8>, bool), u32> {
        let a = Args::new().opaque(fh).u64(at).u32(count);
        let (st, mut r) = self.call(6, &a).await;
        r.post_op_attr();
        let got = (st == OK).then(|| {
            let (n, end) = (r.u32(), r.u32() == 1);
            let data = r.opaque();
            assert_eq!(data.len(), n as usize);
            (data, end)
        });
        r.done();
        got.ok_or(st)
    }

    /// The whole file, in pieces of `step`.
    pub async fn read_all(&mut self, fh: &Fh, step: u32) -> Result<Vec<u8>, u32> {
        let mut all = Vec::new();
        loop {
            let (data, end) = self.read(fh, all.len() as u64, step).await?;
            assert!(end || !data.is_empty(), "no progress at {}", all.len());
            all.extend(data);
            if end {
                return Ok(all);
            }
        }
    }

    /// WRITE, not stable, as macOS sends it. Returns the server's verifier.
    pub async fn write(&mut self, fh: &Fh, at: u64, data: &[u8]) -> Result<Vec<u8>, u32> {
        let a = Args::new().opaque(fh).u64(at).u32(data.len() as u32);
        let (st, mut r) = self.call(7, &a.u32(0).opaque(data)).await;
        r.wcc();
        let v = (st == OK).then(|| {
            assert_eq!(r.u32() as usize, data.len());
            r.u32();
            r.bytes(8)
        });
        r.done();
        v.ok_or(st)
    }

    /// An answer that has the new item's handle.
    fn made(st: u32, mut r: Reply) -> Result<(Fh, Option<Attr>), u32> {
        let new = (st == OK).then(|| {
            assert_eq!(r.u32(), 1, "no handle");
            (r.opaque(), r.post_op_attr())
        });
        r.wcc();
        r.done();
        new.ok_or(st)
    }

    /// CREATE, and an empty file if there is one (`O_CREAT | O_TRUNC`).
    pub async fn create(&mut self, dir: &Fh, name: &str) -> Result<Fh, u32> {
        let a = Args::new().opaque(dir).opaque(name.as_bytes()).u32(0);
        let (st, r) = self.call(8, &a.sattr(Some(0o644), Some(0), None)).await;
        Self::made(st, r).map(|m| m.0)
    }

    /// CREATE with `O_EXCL`.
    pub async fn create_new(&mut self, dir: &Fh, name: &str) -> Result<Fh, u32> {
        let a = Args::new().opaque(dir).opaque(name.as_bytes()).u32(2);
        let (st, r) = self.call(8, &a.u64(0x1234)).await;
        Self::made(st, r).map(|m| m.0)
    }

    pub async fn mkdir(&mut self, dir: &Fh, name: &str, mode: u32) -> Result<(Fh, Attr), u32> {
        let a = Args::new().opaque(dir).opaque(name.as_bytes());
        let (st, r) = self.call(9, &a.sattr(Some(mode), None, None)).await;
        Self::made(st, r).map(|m| (m.0, m.1.unwrap()))
    }

    pub async fn symlink(&mut self, dir: &Fh, name: &str, to: &str) -> Result<Fh, u32> {
        let a = Args::new().opaque(dir).opaque(name.as_bytes());
        let a = a.sattr(Some(0o755), None, None).opaque(to.as_bytes());
        let (st, r) = self.call(10, &a).await;
        Self::made(st, r).map(|m| m.0)
    }

    async fn removes(&mut self, procedure: u32, dir: &Fh, name: &str) -> Result<(), u32> {
        let a = Args::new().opaque(dir).opaque(name.as_bytes());
        let (st, mut r) = self.call(procedure, &a).await;
        r.wcc();
        r.done();
        if st == OK { Ok(()) } else { Err(st) }
    }

    pub async fn remove(&mut self, dir: &Fh, name: &str) -> Result<(), u32> {
        self.removes(12, dir, name).await
    }

    pub async fn rmdir(&mut self, dir: &Fh, name: &str) -> Result<(), u32> {
        self.removes(13, dir, name).await
    }

    pub async fn rename(&mut self, a: (&Fh, &str), b: (&Fh, &str)) -> Result<(), u32> {
        let args = Args::new().opaque(a.0).opaque(a.1.as_bytes());
        let args = args.opaque(b.0).opaque(b.1.as_bytes());
        let (st, mut r) = self.call(14, &args).await;
        r.wcc();
        r.wcc();
        r.done();
        if st == OK { Ok(()) } else { Err(st) }
    }

    /// READDIR: names only. This is what macOS uses for LockTight's folder.
    pub async fn readdir(
        &mut self,
        dir: &Fh,
        after: u64,
        verifier: [u8; 8],
        count: u32,
    ) -> Result<Page, u32> {
        let a = Args::new().opaque(dir).u64(after).raw(&verifier);
        let (st, r) = self.call(16, &a.u32(count)).await;
        assert!(
            st != OK || r.0.len() <= count as usize + 24,
            "{} bytes",
            r.0.len()
        );
        Self::page(st, r, false)
    }

    /// READDIRPLUS: with attributes and handles.
    pub async fn readdirplus(
        &mut self,
        dir: &Fh,
        after: u64,
        verifier: [u8; 8],
        (names, all): (u32, u32),
    ) -> Result<Page, u32> {
        let a = Args::new().opaque(dir).u64(after).raw(&verifier);
        let (st, r) = self.call(17, &a.u32(names).u32(all)).await;
        assert!(
            st != OK || r.0.len() <= all as usize + 24,
            "{} bytes",
            r.0.len()
        );
        Self::page(st, r, true)
    }

    fn page(st: u32, mut r: Reply, plus: bool) -> Result<Page, u32> {
        r.post_op_attr();
        if st != OK {
            r.done();
            return Err(st);
        }
        let verifier = r.bytes(8).try_into().unwrap();
        let mut entries = Vec::new();
        while r.u32() == 1 {
            let fileid = r.u64();
            let name = String::from_utf8(r.opaque()).unwrap();
            let cookie = r.u64();
            if plus {
                let a = r.post_op_attr().unwrap();
                assert_eq!(a.fileid, fileid);
                assert_eq!(r.u32(), 1);
                r.opaque();
            }
            entries.push(Entry {
                fileid,
                name,
                cookie,
            });
        }
        let end = r.u32() == 1;
        r.done();
        Ok(Page {
            entries,
            verifier,
            end,
        })
    }

    /// All entries of a folder, read as macOS does: it goes on after the last cookie that it got
    /// until the server says that this was the end.
    pub async fn list(&mut self, dir: &Fh, count: u32) -> Result<Vec<Entry>, u32> {
        let mut all: Vec<Entry> = Vec::new();
        let (mut after, mut verifier) = (0, [0; 8]);
        loop {
            let p = self.readdir(dir, after, verifier, count).await?;
            assert!(p.end || !p.entries.is_empty(), "no progress after {after}");
            for e in &p.entries {
                assert!(
                    !all.iter().rev().take(5000).any(|o| o.cookie == e.cookie),
                    "the listing starts over at {:?} after {} entries",
                    e.name,
                    all.len()
                );
                all.push(e.clone());
            }
            if p.end {
                return Ok(all);
            }
            (after, verifier) = (all.last().unwrap().cookie, p.verifier);
        }
    }

    pub async fn commit(&mut self, fh: &Fh) -> Result<Vec<u8>, u32> {
        let a = Args::new().opaque(fh).u64(0).u32(0);
        let (st, mut r) = self.call(21, &a).await;
        r.wcc();
        let v = (st == OK).then(|| r.bytes(8));
        r.done();
        v.ok_or(st)
    }
}
