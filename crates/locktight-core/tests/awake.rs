//! A job keeps the Mac awake while it moves data, and lets it sleep while it is paused. Alone in
//! its process, because the request to macOS is one for the whole process.
#![cfg(target_os = "macos")]

use locktight_core::power;
use locktight_core::progress::Progress;

/// What macOS itself lists for this process.
fn listed() -> bool {
    let o = std::process::Command::new("/usr/bin/pmset")
        .args(["-g", "assertions"])
        .output()
        .unwrap();
    let me = format!("pid {}(", std::process::id());
    String::from_utf8_lossy(&o.stdout).lines().any(|l| {
        l.contains(&me) && l.contains("PreventUserIdleSystemSleep") && l.contains("LockTight")
    })
}

#[test]
fn awake_only_while_data_moves() {
    assert!(!power::is_held() && !listed());
    let a = power::stay_awake();
    assert!(power::is_held() && listed());
    let b = power::stay_awake();
    drop(a);
    assert!(power::is_held(), "another job still runs");
    let p = Progress::default();
    p.control.open();
    p.control.pause();
    assert!(!power::is_held() && !listed());
    p.control.resume();
    assert!(power::is_held() && listed());
    p.control.pause();
    p.control.end();
    assert!(power::is_held(), "a job that ended does not stay paused");
    drop(b);
    assert!(!power::is_held() && !listed());
}
