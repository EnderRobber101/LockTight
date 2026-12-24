//! Which files on the mount an app has open for writing.
//!
//! NFS (version 3) does not say when an app closes a file. A flush (`COMMIT`, RFC 1813 §3.3.21)
//! only says that the bytes so far are safe, and an app can flush half a file and go on an hour
//! later. macOS knows which files are open, so LockTight asks it.
//!
//! What this cannot see: an app that crashed in the middle (its files are closed, too), one that
//! saves a file in several goes and closes it in between, and one that writes through memory that
//! it mapped before it closed the file.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// The files (by their number on the mount) that are open for writing, and in which app. An error
/// means that nobody knows.
pub type Probe = Arc<dyn Fn() -> io::Result<HashMap<u64, String>> + Send + Sync>;

/// How long macOS may take. It asks the file system of every open file, and one of these can be on
/// a server that does not answer.
const LIMIT: Duration = Duration::from_secs(3);

/// Asks about the volume `fsid`, for as long as `there` says that it is mounted.
pub fn probe(fsid: [i32; 2], there: impl Fn() -> bool + Send + Sync + 'static) -> Probe {
    let busy = Arc::new(AtomicBool::new(false));
    Arc::new(move || {
        if busy.swap(true, Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into()); // the last one is still waiting
        }
        let (tx, rx) = mpsc::channel();
        let done = busy.clone();
        let started = std::thread::Builder::new()
            .name("open files".into())
            .spawn(move || {
                let r = open_for_writing(fsid);
                done.store(false, Ordering::SeqCst);
                let _ = tx.send(r);
            });
        if let Err(e) = started {
            busy.store(false, Ordering::SeqCst);
            return Err(e);
        }
        let found =
            (rx.recv_timeout(LIMIT)).map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        // Files of a volume that was removed by force are open, but no longer on it.
        if !there() {
            return Err(io::ErrorKind::NotFound.into());
        }
        found
    })
}

/// `struct vnode_fdinfowithpath` of `<sys/proc_info.h>`, as far as it is needed.
#[repr(C)]
struct OpenFile {
    flags: u32,
    status: u32,
    offset: i64,
    kind: i32,
    guard: u32,
    dev: u32,
    mode: u16,
    links: u16,
    ino: u64,
    /// The rest of `struct vinfo_stat`.
    stat: [u64; 15],
    vtype: i32,
    pad: i32,
    fsid: [i32; 2],
    path: [u8; 1024],
}
const _: () = assert!(std::mem::size_of::<OpenFile>() == 1200);
const _: () = assert!(std::mem::offset_of!(OpenFile, fsid) == 24 + 144);

const PROC_UID_ONLY: u32 = 4;
const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
/// The kernel's own flag for "open for writing" in `fi_openflags`.
const FWRITE: u32 = 2;

/// Only this user's processes: the server refuses the others.
fn open_for_writing(fsid: [i32; 2]) -> io::Result<HashMap<u64, String>> {
    let mut found = HashMap::new();
    for pid in pids()? {
        for fd in vnode_fds(pid) {
            // SAFETY: plain numbers, for which zero is a value.
            let mut f: OpenFile = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<OpenFile>() as libc::c_int;
            // SAFETY: a buffer of that size.
            let n = unsafe {
                libc::proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, (&raw mut f).cast(), size)
            };
            // Closed in this moment: then it is not open.
            if n == size && f.fsid == fsid && f.flags & FWRITE != 0 {
                found.entry(f.ino).or_insert_with(|| app_name(pid));
            }
        }
    }
    Ok(found)
}

fn pids() -> io::Result<Vec<libc::pid_t>> {
    // SAFETY: no pointers.
    let uid = unsafe { libc::geteuid() };
    let mut room = 1024usize;
    loop {
        let mut l: Vec<libc::pid_t> = vec![0; room];
        let size = std::mem::size_of_val(&l[..]) as libc::c_int;
        // SAFETY: a buffer of that size.
        let n = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, l.as_mut_ptr().cast(), size) };
        if n <= 0 {
            return Err(io::Error::last_os_error());
        }
        if n < size {
            l.truncate(n as usize / std::mem::size_of::<libc::pid_t>());
            l.retain(|p| *p > 0);
            return Ok(l);
        }
        room *= 2; // full: there may be more
    }
}

/// The open files of a process (none if it has ended, or is another user's in part).
fn vnode_fds(pid: libc::pid_t) -> Vec<i32> {
    let mut room = 256usize;
    loop {
        let mut l: Vec<libc::proc_fdinfo> = Vec::with_capacity(room);
        let one = std::mem::size_of::<libc::proc_fdinfo>();
        let size = (room * one) as libc::c_int;
        // SAFETY: a buffer of that size, of which the kernel fills the first `n` bytes.
        let n = unsafe {
            let n = libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, l.as_mut_ptr().cast(), size);
            l.set_len((n.max(0) as usize / one).min(room));
            n
        };
        if n < size {
            let files = l
                .iter()
                .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_VNODE as u32);
            return files.map(|f| f.proc_fd).collect();
        }
        room *= 2;
    }
}

fn app_name(pid: libc::pid_t) -> String {
    let mut b = [0u8; 256];
    // SAFETY: a buffer with its size.
    let n = unsafe { libc::proc_name(pid, b.as_mut_ptr().cast(), b.len() as u32) };
    match String::from_utf8_lossy(&b[..(n.max(0) as usize).min(b.len())]).trim() {
        "" => "an app".into(),
        s => s.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn fsid_of(p: &std::path::Path) -> [i32; 2] {
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: zeroed plain numbers, and a NUL-terminated path.
        unsafe {
            let mut s: libc::statfs = std::mem::zeroed();
            assert_eq!(libc::statfs(c.as_ptr(), &mut s), 0);
            std::mem::transmute(s.f_fsid)
        }
    }

    #[test]
    fn finds_files_that_are_open_for_writing_and_no_others() {
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n);
        for n in ["read", "write", "closed", "other"] {
            std::fs::write(at(n), b"x").unwrap();
        }
        let ino = |n: &str| std::fs::metadata(at(n)).unwrap().ino();
        let _r = std::fs::File::open(at("read")).unwrap();
        let w = std::fs::OpenOptions::new()
            .append(true)
            .open(at("write"))
            .unwrap();
        // Another program has one open, too, and does nothing with it.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec 3>>\"$1\"; echo ready; read x", "sh"])
            .arg(at("other"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        io::BufRead::read_line(
            &mut io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let ask = probe(fsid_of(d.path()), || true);
        let t = std::time::Instant::now();
        let open = ask().unwrap();
        println!("asked macOS in {:?}", t.elapsed());
        assert!(open.contains_key(&ino("write")));
        assert!(!open.contains_key(&ino("read")) && !open.contains_key(&ino("closed")));
        assert!(!open[&ino("other")].is_empty());
        drop((w, child.stdin.take()));
        child.wait().unwrap();
        let open = ask().unwrap();
        assert!(!open.contains_key(&ino("write")) && !open.contains_key(&ino("other")));
        assert!(probe([1, 2], || true)().unwrap().is_empty());
        assert!(probe(fsid_of(d.path()), || false)().is_err());
    }
}
