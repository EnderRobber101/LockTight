//! What happens when macOS refuses to lock a key's memory. In a program of its own, because the
//! limit it sets is for the whole process.

use locktight_core::crypto::{SecretKey32, unlocked_secrets};

#[test]
fn a_refused_memory_lock_is_noticed_and_does_no_harm() {
    let before = SecretKey32::random();
    assert!(before.is_locked());
    assert_eq!(unlocked_secrets(), 0);

    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: a valid struct; this only lowers this process's own limit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);
    // Keys on a page that is locked already are let in, so make enough of them for a new page.
    let mut held = Vec::new();
    let refused = loop {
        let k = SecretKey32::from_bytes(&[7; 32]);
        if !k.is_locked() {
            break k;
        }
        held.push(k);
        assert!(held.len() < 10_000, "macOS never refused");
    };
    assert_eq!(unlocked_secrets(), 1);
    // It works all the same, and dropping it gives back no lock that others hold.
    assert_eq!(refused.expose(), &[7; 32]);
    drop(refused);
    assert!(before.is_locked());
}
