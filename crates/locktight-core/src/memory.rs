//! Give large blocks of memory back to macOS as soon as they are freed.
//!
//! macOS's own allocator keeps large blocks after they are freed, in case the program wants
//! them again. LockTight uses 1 GiB for about a second to check the passphrase, and hundreds of
//! MiB during an upload, and then nothing like it for hours. Kept blocks count as LockTight's
//! memory all that time (1.2 GB for an idle vault), and asking for their release
//! (`malloc_zone_pressure_relief`) does nothing on macOS 27.
//!
//! [`ReturnLarge`] takes blocks of 1 MiB and more straight from the system and unmaps them when
//! they are freed. What was in them, such as the passphrase check's working memory, is gone
//! at that moment too. Everything smaller goes to the normal allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

/// Blocks from this size on come from the system. The mount's read cache uses pages of this size.
const LARGE: usize = 1 << 20;
/// The smallest page size of any Mac. A mapping is always aligned to at least this.
const PAGE: usize = 4096;

/// The program's allocator: `#[global_allocator] static A: ReturnLarge = ReturnLarge;`
pub struct ReturnLarge;

fn is_large(size: usize, align: usize) -> bool {
    size >= LARGE && align <= PAGE
}

/// `size` bytes of zeroed memory, or null.
fn map(size: usize) -> *mut u8 {
    // SAFETY: a new anonymous mapping, at an address the system picks.
    let p = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        ptr::null_mut()
    } else {
        p.cast()
    }
}

// SAFETY: every block comes from `map` or from `System`, and its layout alone tells which one, so
// it is always freed by the one that made it. The system rounds a mapping up to whole pages, both
// when it is made and when it is removed. Nothing here panics or allocates.
unsafe impl GlobalAlloc for ReturnLarge {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if is_large(l.size(), l.align()) {
            map(l.size())
        } else {
            // SAFETY: the caller's promises are the ones `System` needs.
            unsafe { System.alloc(l) }
        }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if is_large(l.size(), l.align()) {
            map(l.size()) // new mappings are zeroed
        } else {
            // SAFETY: as in `alloc`.
            unsafe { System.alloc_zeroed(l) }
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if is_large(l.size(), l.align()) {
            // SAFETY: `p` is a whole mapping made by `map` with this size.
            unsafe { libc::munmap(p.cast(), l.size()) };
        } else {
            // SAFETY: `p` came from `System` with this layout.
            unsafe { System.dealloc(p, l) }
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        if !is_large(l.size(), l.align()) && !is_large(new_size, l.align()) {
            // SAFETY: `p` came from `System`, and stays there.
            return unsafe { System.realloc(p, l, new_size) };
        }
        // Between the two kinds, or a mapping that grows or shrinks: a new block and a copy.
        // SAFETY: the caller promises that `new_size` is valid for this alignment and not zero.
        // The two blocks are separate, and both hold at least the bytes copied.
        unsafe {
            let new = self.alloc(Layout::from_size_align_unchecked(new_size, l.align()));
            if !new.is_null() {
                ptr::copy_nonoverlapping(p, new, l.size().min(new_size));
                self.dealloc(p, l);
            }
            new
        }
    }
}

/// This program's memory as Activity Monitor counts it, in bytes. `None` if macOS does not say.
#[cfg(target_os = "macos")]
pub fn footprint() -> Option<u64> {
    // SAFETY: a plain C struct for which all zeroes is valid, and its own size in the call.
    unsafe {
        let mut i: libc::rusage_info_v2 = std::mem::zeroed();
        let r = libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            (&mut i as *mut libc::rusage_info_v2).cast(),
        );
        (r == 0).then_some(i.ri_phys_footprint)
    }
}
#[cfg(not(target_os = "macos"))]
pub fn footprint() -> Option<u64> {
    None
}
