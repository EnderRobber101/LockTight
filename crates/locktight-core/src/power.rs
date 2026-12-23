//! Keep the Mac awake while a job runs.
//!
//! An idle Mac goes to sleep after a few minutes, which would stop an upload that takes hours.
//! While at least one job runs (and is not paused, or long offline), macOS is asked not to sleep from idleness.
//! The display may still turn off, and closing the lid or choosing Sleep still works.

use std::sync::Mutex;

#[derive(Default)]
struct State {
    jobs: usize,
    paused: bool,
    /// Waiting for the Internet, or for a Google sign-in, for so long that sleep is fine.
    waiting: bool,
    held: Option<u32>,
}

static STATE: Mutex<State> = Mutex::new(State {
    jobs: 0,
    paused: false,
    waiting: false,
    held: None,
});

impl State {
    fn apply(&mut self) {
        let want = self.jobs > 0 && !self.paused && !self.waiting;
        if want && self.held.is_none() {
            self.held = sys::hold();
        } else if !want && let Some(id) = self.held.take() {
            sys::release(id);
        }
    }
}

/// Held while a job runs.
#[derive(Debug)]
pub struct Awake(());

pub fn stay_awake() -> Awake {
    let mut s = STATE.lock().unwrap();
    s.jobs += 1;
    s.apply();
    Awake(())
}

impl Drop for Awake {
    fn drop(&mut self) {
        let mut s = STATE.lock().unwrap();
        s.jobs -= 1;
        s.apply();
    }
}

/// A paused job does not keep the Mac awake.
pub fn set_paused(paused: bool) {
    let mut s = STATE.lock().unwrap();
    s.paused = paused;
    s.apply();
}

/// A job that has been waiting for a long time does not keep the Mac awake either. It goes on
/// when the Mac is awake and what it waits for is there.
pub(crate) fn set_waiting(waiting: bool) {
    let mut s = STATE.lock().unwrap();
    s.waiting = waiting;
    s.apply();
}

/// Whether macOS is being asked to stay awake right now.
pub fn is_held() -> bool {
    STATE.lock().unwrap().held.is_some()
}

#[cfg(target_os = "macos")]
mod sys {
    use std::ffi::{CStr, c_char, c_void};

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            s: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFRelease(o: *const c_void);
    }
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPMAssertionCreateWithName(
            kind: *const c_void,
            level: u32,
            name: *const c_void,
            id: *mut u32,
        ) -> i32;
        fn IOPMAssertionRelease(id: u32) -> i32;
    }

    pub fn hold() -> Option<u32> {
        const UTF8: u32 = 0x0800_0100;
        const ON: u32 = 255;
        let kind: &CStr = c"PreventUserIdleSystemSleep";
        let name: &CStr = c"LockTight is transferring files";
        let mut id = 0u32;
        // SAFETY: NUL-terminated strings; both CFStrings are released after the call, which
        // copies what it needs.
        unsafe {
            let k = CFStringCreateWithCString(std::ptr::null(), kind.as_ptr(), UTF8);
            let n = CFStringCreateWithCString(std::ptr::null(), name.as_ptr(), UTF8);
            let mut ok = false;
            if !k.is_null() && !n.is_null() {
                ok = IOPMAssertionCreateWithName(k, ON, n, &mut id) == 0;
            }
            for s in [k, n] {
                if !s.is_null() {
                    CFRelease(s);
                }
            }
            ok.then_some(id)
        }
    }

    pub fn release(id: u32) {
        // SAFETY: an id returned by IOPMAssertionCreateWithName, released once.
        unsafe { IOPMAssertionRelease(id) };
    }
}

#[cfg(not(target_os = "macos"))]
mod sys {
    pub fn hold() -> Option<u32> {
        None
    }
    pub fn release(_id: u32) {}
}
