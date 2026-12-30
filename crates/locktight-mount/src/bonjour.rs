//! Tells other devices in the local network where the shares are (Bonjour), if the person wants
//! that. It ends together with sharing, because it belongs to this process.
//!
//! macOS asks the person once whether LockTight may do this.

use std::ffi::{CString, c_char, c_void};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Encrypted WebDAV.
const TYPE: &std::ffi::CStr = c"_webdavs._tcp";
/// In the local network, and nowhere else.
const DOMAIN: &std::ffi::CStr = c"local.";

/// One share on one connection of this Mac.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub interface: String,
    /// What apps list.
    pub name: String,
    pub path: String,
    pub port: u16,
}

#[derive(Default)]
pub struct Announcer(Mutex<Now>);

#[derive(Default)]
struct Now {
    services: Vec<Service>,
    running: Option<Announcement>,
    pretend: bool,
}

struct Announcement {
    /// The thread ends when something comes in here, or when this is dropped.
    stop: UnixStream,
    thread: JoinHandle<()>,
    problem: Arc<AtomicI32>,
}

impl Announcer {
    /// For tests: nothing is announced, and macOS does not ask.
    pub fn pretend(&self) {
        self.0.lock().unwrap().pretend = true;
    }

    /// What is announced now.
    pub fn services(&self) -> Vec<Service> {
        self.0.lock().unwrap().services.clone()
    }

    /// Announce these and nothing else.
    pub fn announce(&self, services: &[Service]) {
        let mut now = self.0.lock().unwrap();
        let ended = |a: &Announcement| a.thread.is_finished();
        if now.services == services && !now.running.as_ref().is_some_and(ended) {
            return;
        }
        now.running = None;
        now.services = services.to_vec();
        if services.is_empty() || now.pretend {
            return;
        }
        match Announcement::start(services.to_vec()) {
            Ok(a) => now.running = Some(a),
            Err(e) => {
                tracing::warn!(kind = "bonjour", "could not start: {e}");
                // The next look tries it again.
                now.services.clear();
            }
        }
    }

    pub fn end(&self) {
        let mut now = self.0.lock().unwrap_or_else(|e| e.into_inner());
        now.services.clear();
        now.running = None;
    }

    /// Why other devices do not see the shares.
    pub fn problem(&self) -> Option<String> {
        let now = self.0.lock().unwrap();
        match now.running.as_ref()?.problem.load(Ordering::Relaxed) {
            0 => None,
            POLICY_DENIED => Some(
                "macOS does not let LockTight announce itself. Allow it in System Settings, under \
                 Privacy & Security > Local Network."
                    .into(),
            ),
            e => Some(format!("macOS could not announce the shares (error {e}).")),
        }
    }
}

impl Announcement {
    fn start(services: Vec<Service>) -> std::io::Result<Announcement> {
        let (stop, stopped) = UnixStream::pair()?;
        let problem = Arc::new(AtomicI32::new(0));
        let said = problem.clone();
        let thread = std::thread::Builder::new()
            .name("bonjour".into())
            .spawn(move || announce(&services, &stopped, &said))?;
        Ok(Announcement {
            stop,
            thread,
            problem,
        })
    }
}

impl Drop for Announcement {
    /// It does not wait for macOS.
    fn drop(&mut self) {
        let _ = self.stop.write_all(b".");
    }
}

/// The length and the text: `path=/media/`.
fn txt_record(path: &str) -> Vec<u8> {
    let text = format!("path={path}");
    let len = text.len().min(255);
    [&[len as u8], &text.as_bytes()[..len]].concat()
}

/// The connection with macOS, and everything that was announced through it.
struct Connection(DNSServiceRef);

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: made by DNSServiceCreateConnection, used only by this thread, and not after this.
        unsafe { DNSServiceRefDeallocate(self.0) }
    }
}

/// Runs until `stopped` says something.
fn announce(services: &[Service], stopped: &UnixStream, problem: &AtomicI32) {
    let failed = |e: i32| {
        if e != 0 {
            problem.store(e, Ordering::Relaxed);
        }
        e != 0
    };
    let mut main: DNSServiceRef = std::ptr::null_mut();
    // SAFETY: fills in the connection.
    if failed(unsafe { DNSServiceCreateConnection(&mut main) }) {
        return;
    }
    let main = Connection(main);
    for s in services {
        let (Ok(name), Ok(interface)) = (
            CString::new(s.name.as_str()),
            CString::new(s.interface.as_str()),
        ) else {
            continue;
        };
        let txt = txt_record(&s.path);
        // SAFETY: all texts end with NUL and are only read during the call. `problem` outlives the
        // connection, and so every call of `answered`.
        let e = unsafe {
            let index = libc::if_nametoindex(interface.as_ptr());
            if index == 0 {
                continue;
            }
            let mut one = main.0;
            DNSServiceRegister(
                &mut one,
                SHARE_CONNECTION,
                index,
                name.as_ptr(),
                TYPE.as_ptr(),
                DOMAIN.as_ptr(),
                std::ptr::null(),
                s.port.to_be(),
                txt.len() as u16,
                txt.as_ptr().cast(),
                Some(answered),
                std::ptr::from_ref(problem).cast_mut().cast(),
            )
        };
        failed(e);
    }
    // SAFETY: the connection is there until the end.
    let fd = unsafe { DNSServiceRefSockFD(main.0) };
    loop {
        let on = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut both = [on(fd), on(stopped.as_raw_fd())];
        // SAFETY: two entries, as it says.
        let n = unsafe { libc::poll(both.as_mut_ptr(), 2, -1) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if n < 0 || both[1].revents != 0 {
            return;
        }
        // It fails if that part of macOS was started anew. Then the next look announces it again.
        // SAFETY: there is something to read, and this calls `answered` on this thread.
        if both[0].revents != 0 && failed(unsafe { DNSServiceProcessResult(main.0) }) {
            return;
        }
    }
}

extern "C" fn answered(
    _: DNSServiceRef,
    _: u32,
    error: i32,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
    problem: *mut c_void,
) {
    // SAFETY: the pointer from the registration, see there.
    let problem = unsafe { &*problem.cast::<AtomicI32>() };
    problem.store(error, Ordering::Relaxed);
}

type DNSServiceRef = *mut c_void;
type Answer = extern "C" fn(
    DNSServiceRef,
    u32,
    i32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);

/// `kDNSServiceFlagsShareConnection`
const SHARE_CONNECTION: u32 = 0x4000;
/// `kDNSServiceErr_PolicyDenied`
const POLICY_DENIED: i32 = -65570;

// In libSystem.
unsafe extern "C" {
    fn DNSServiceCreateConnection(sd: *mut DNSServiceRef) -> i32;
    fn DNSServiceRegister(
        sd: *mut DNSServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        txt_len: u16,
        txt: *const c_void,
        answer: Option<Answer>,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(sd: DNSServiceRef) -> i32;
    fn DNSServiceProcessResult(sd: DNSServiceRef) -> i32;
    fn DNSServiceRefDeallocate(sd: DNSServiceRef);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_is_told_as_apps_expect_it() {
        assert_eq!(txt_record("/media/"), b"\x0cpath=/media/");
        assert_eq!(txt_record(&"x".repeat(400)).len(), 256);
    }

    #[test]
    fn it_ends_with_sharing() {
        let a = Announcer::default();
        a.pretend();
        let one = Service {
            interface: "en0".into(),
            name: "media (LockTight)".into(),
            path: "/media/".into(),
            port: 8443,
        };
        a.announce(std::slice::from_ref(&one));
        assert_eq!(a.services(), [one]);
        assert_eq!(a.problem(), None);
        a.end();
        assert!(a.services().is_empty());
    }
}
