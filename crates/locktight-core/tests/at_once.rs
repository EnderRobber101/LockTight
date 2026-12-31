//! Two programs on one Mac with the same vault open: one changes it, and the other one looks at it
//! and plans. Each look must show one state of the vault, and never a mixture of two, which seems
//! damaged or makes a plan that fits neither.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::check::{CheckOptions, CheckOutcome, CheckReport};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::repair::RepairPlan;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

const FOLDERS: usize = 30;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        ..Default::default()
    }
}

fn storage(root: &Path) -> DynBackend {
    Arc::new(LocalBackend::new(&root.join("drive")))
}

/// Another program: a vault object of its own, on a thread of its own.
fn program<T: Send + 'static>(
    root: &Path,
    id: [u8; 16],
    f: impl AsyncFnOnce(Vault, PathBuf) -> T + Send + 'static,
) -> std::thread::JoinHandle<T> {
    let root = root.to_path_buf();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let home = Home::new(root.join("home")).unwrap();
            let v = Vault::unlock(&home, id, storage(&root), b"pw", settings());
            f(v.await.unwrap(), root).await
        })
    })
}

/// Moves, deletes, restores, uploads and cleans up. Says how often each worked.
async fn change(mut v: Vault, root: PathBuf, secs: u64) -> BTreeMap<&'static str, u32> {
    let mut rng = StdRng::seed_from_u64(1);
    let mut done = BTreeMap::new();
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        let f = rng.random_range(0..FOLDERS);
        let (at, to) = (["/a", "/b/c/d"][f % 2], ["/a", "/b/c/d"][(f + 1) % 2]);
        let what = rng.random_range(0..10);
        let (name, r) = match what {
            0..=3 => {
                let there = v.mv(&format!("{at}/f{f}"), &format!("{to}/f{f}")).await;
                let r = match there {
                    Err(_) => v.mv(&format!("{to}/f{f}"), &format!("{at}/f{f}")).await,
                    ok => ok,
                };
                ("move", r.map(|_| ()))
            }
            4..=6 => match v.plan_rm(&[format!("{at}/f{f}")], true) {
                Ok(p) => ("delete", v.execute_rm(p).await.map(|_| ())),
                Err(e) => ("delete", Err(e)),
            },
            7 => {
                let r = v.undelete(&format!("{at}/f{f}")).await;
                ("restore", r.map(|_| ()))
            }
            8 => {
                let new = root.join(format!("src/f{f}"));
                let p = v.plan_put(&[new], at).unwrap();
                ("upload", v.execute_put(p).await.map(|_| ()))
            }
            _ => {
                let p = v.plan_gc(Some(0)).await.unwrap();
                let moves = match rng.random() {
                    true => Some(v.plan_defrag_after(&p, 0.1, None).unwrap()),
                    false => None,
                };
                let r = v.execute_cleanup(p, moves, 0.1).await;
                ("clean up", r.map(|_| ()))
            }
        };
        match r {
            Ok(()) => *done.entry(name).or_default() += 1,
            Err(Error::NotFound(_) | Error::Exists(_)) => {}
            Err(e) => panic!("{name} {at}/f{f}: {e:?}"),
        }
    }
    done
}

/// Everything that only looks. Says what was wrong, and how often each was asked.
async fn look(mut v: Vault, root: PathBuf, who: u64, stop: Arc<AtomicBool>) -> (Vec<String>, u32) {
    let mut rng = StdRng::seed_from_u64(who);
    let (mut wrong, mut n) = (Vec::new(), 0);
    let mut note = |what: &str, r: Result<(), Error>| {
        n += 1;
        match r {
            // What was asked about may be gone or moved.
            Ok(()) | Err(Error::NotFound(_) | Error::Exists(_) | Error::Stale(_)) => {}
            Err(e) => wrong.push(format!("{what}: {e:?}")),
        }
    };
    while !stop.load(Ordering::SeqCst) {
        let f = rng.random_range(0..FOLDERS);
        let at = format!("{}/f{f}", ["/a", "/b/c/d"][rng.random_range(0..2)]);
        let gc = v.plan_gc(Some(0)).await;
        if let Ok(gc) = &gc {
            let r = v.plan_defrag_after(gc, 0.1, None);
            // It belongs to the first plan, which is refused once the vault has changed.
            if r.is_ok() || gc.version == v.version() {
                note("plan_defrag_after", r.map(|_| ()));
            }
        }
        note("plan_gc", gc.map(|_| ()));
        note("plan_defrag", v.plan_defrag(0.1, None).map(|_| ()));
        note(
            "plan_rm",
            v.plan_rm(std::slice::from_ref(&at), true).map(|_| ()),
        );
        note("plan_mv", v.plan_mv(&at, "/elsewhere").map(|_| ()));
        note("plan_undelete", v.plan_undelete(&at).map(|_| ()));
        let new = root.join(format!("src/f{f}"));
        note(
            "plan_put",
            v.plan_put(&[new], &at[..at.len() - 1]).map(|_| ()),
        );
        note("deleted_items", v.deleted_items(100).map(|_| ()));
        note("status", v.status().map(|_| ()));
        note("storage", v.storage(0).await.map(|_| ()));
        note("inspect", v.inspect_entries().await.map(|_| ()));
        note("parity", v.parity_status().map(|_| ()));
        note(
            "plan_check",
            v.plan_check(&CheckOptions::default()).map(|_| ()),
        );
        note("plan_repair", v.plan_repair().await.map(|_| ()));
        note(
            "quick check",
            v.verify(false)
                .await
                .map(|r| assert!(r.is_clean(), "{r:?}")),
        );
        let to = root.join(format!("got{who}"));
        note("get", v.get(&at, &to, true).await.map(|_| ()));
        let _ = std::fs::remove_dir_all(&to);
    }
    (wrong, n)
}

#[test]
fn looks_while_another_program_changes_the_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    for f in 0..FOLDERS {
        let d = root.join(format!("src/f{f}/x/y"));
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..30 {
            std::fs::write(d.join(format!("n{i}")), format!("{f} {i}").repeat(200)).unwrap();
        }
    }
    let id = new_vault_id();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (mut v, words) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            BackendSpec::Local {
                path: root.join("drive"),
            },
            storage(&root),
            id,
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        for (to, odd) in [("/a", 0), ("/b/c/d", 1)] {
            let l: Vec<PathBuf> = (odd..FOLDERS)
                .step_by(2)
                .map(|f| root.join(format!("src/f{f}")))
                .collect();
            let p = v.plan_put(&l, to).unwrap();
            v.execute_put(p).await.unwrap();
        }
    });
    let secs = std::env::var("AT_ONCE_SECS").map_or(8, |s| s.parse().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let lookers: Vec<_> = (0..3)
        .map(|who| {
            let stop = stop.clone();
            program(&root, id, async move |v, root| {
                look(v, root, who, stop).await
            })
        })
        .collect();
    let writer = program(&root, id, async move |v, root| change(v, root, secs).await);
    let changed = writer.join();
    stop.store(true, Ordering::SeqCst);
    let mut bad = BTreeMap::<String, u32>::new();
    for l in lookers {
        let (wrong, n) = l.join().expect("a look ended the program");
        println!("{n} looks");
        for w in wrong {
            *bad.entry(w.chars().take(200).collect()).or_default() += 1;
        }
    }
    println!("changes: {:?}", changed.unwrap());
    assert!(bad.is_empty(), "{bad:#?}");
}

/// What SQLite calls after every few steps of a look. At one of these calls the other program
/// makes its change, and is done with it before the look goes on.
struct Meanwhile {
    calls: i64,
    at: i64,
    go: Sender<()>,
    done: Receiver<Result<(), Error>>,
    changed: bool,
}

impl Meanwhile {
    const STEPS: i32 = 10;

    unsafe extern "C" fn step(this: *mut std::ffi::c_void) -> i32 {
        let this = unsafe { &mut *(this as *mut Meanwhile) };
        if this.calls == this.at {
            this.go.send(()).unwrap();
            // It cannot change the vault while the look has the vault's lock for writing.
            this.changed = match this.done.recv().unwrap() {
                Ok(()) => true,
                Err(Error::Busy(_)) => false,
                Err(e) => panic!("the other program: {e:?}"),
            };
        }
        this.calls += 1;
        0
    }
}

type Look =
    for<'a> fn(&'a mut Vault, &'a Path) -> std::pin::Pin<Box<dyn Future<Output = String> + 'a>>;

/// Everything that is shown from the file list, as text.
const LOOKS: &[(&str, Look)] = &[
    ("clean-up", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_gc(Some(0)).await) })
    }),
    ("repacking", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_defrag(0.01, None)) })
    }),
    ("delete", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_rm(&["/w".into(), "/keep".into()], true)) })
    }),
    ("move", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_mv("/w/x", "/w/y")) })
    }),
    ("new folder", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_mkdir("/w/x/n/e/w")) })
    }),
    ("restore by path", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_undelete("/w/x")) })
    }),
    ("restore", |v, _| {
        Box::pin(async {
            let _one_moment = v.catalog().one_moment().unwrap();
            let l = v.deleted_items(100).unwrap();
            let r = l.first().map(|d| {
                let (uid, deleted_at) = (d.uid, d.deleted_at);
                v.plan_restore(locktight_core::vault::DeletedId { uid, deleted_at }, false)
            });
            format!("{r:?}")
        })
    }),
    ("deleted items", |v, _| {
        Box::pin(async { format!("{:?}", v.deleted_items(100)) })
    }),
    ("status", |v, _| {
        Box::pin(async { format!("{:?}", v.status()) })
    }),
    ("storage", |v, _| {
        Box::pin(async {
            let mut r = v.storage(0).await.unwrap();
            r.space = None; // others use the disk too
            format!("{r:?}")
        })
    }),
    ("what is stored", |v, _| {
        Box::pin(async { format!("{:?}", v.inspect_entries().await) })
    }),
    ("what is stored, in short", |v, _| {
        Box::pin(async { format!("{:?}", v.inspect_remote().await) })
    }),
    ("parity", |v, _| {
        Box::pin(async { format!("{:?}", v.parity_status()) })
    }),
    ("full check", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_check(&CheckOptions::default())) })
    }),
    ("repair", |v, _| {
        Box::pin(async { format!("{:?}", v.plan_repair().await) })
    }),
    ("quick check", |v, _| {
        Box::pin(async {
            let r = v.verify(false).await;
            assert!(r.as_ref().unwrap().is_clean(), "{r:?}");
            format!("{r:?}")
        })
    }),
    ("check of all files", |v, _| {
        Box::pin(async {
            let r = v.verify(true).await;
            assert!(r.as_ref().unwrap().is_clean(), "{r:?}");
            // Files that were deleted meanwhile are still read.
            String::new()
        })
    }),
    ("download", |v, root| {
        Box::pin(async move {
            let to = tempfile::tempdir_in(root).unwrap();
            let r = v.get("/", to.path(), true).await;
            let mut got: Vec<_> = walkdir(to.path()).collect();
            got.sort();
            // The other program deletes files for good while they are downloaded.
            let r = r.unwrap();
            let gone = |(p, why): &(String, String)| {
                p.starts_with("/w/x/") && why == "it was changed or deleted in the vault meanwhile"
            };
            assert!(r.failed.iter().all(gone), "{r:?}");
            match r.failed.is_empty() {
                true => format!("{} {got:?}", r.files),
                false => {
                    let keep = |(p, _): &&(PathBuf, String)| p.starts_with("keep") || p.is_dir();
                    let whole = got.iter().filter(keep).count();
                    assert!(whole >= 7, "{got:?}");
                    String::new()
                }
            }
        })
    }),
];

/// Every file and folder below `dir`, with a sign of its contents.
/// Clean Up removes this Mac's copy of the Active Tail when nothing in it is needed any more. A
/// command that has stored the copy in the same moment goes on with what it has.
#[test]
fn a_copy_of_the_tail_that_another_program_removes_is_not_missed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let text = "in the tail ".repeat(5000);
    std::fs::write(root.join("a.txt"), &text).unwrap();
    let id = new_vault_id();
    let home = Home::new(root.join("home")).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let copy = rt.block_on(async {
        let (mut v, words) = Vault::create(
            &home,
            BackendSpec::Local {
                path: root.join("drive"),
            },
            storage(&root),
            id,
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        let p = v.plan_put(&[root.join("a.txt")], "/").unwrap();
        v.execute_put(p).await.unwrap();
        v.dir().join("tail.bin")
    });
    assert!(copy.exists());
    let stop = Arc::new(AtomicBool::new(false));
    let other = std::thread::spawn({
        let stop = stop.clone();
        move || {
            while !stop.load(Ordering::SeqCst) {
                let _ = std::fs::remove_file(&copy);
            }
        }
    });
    let mut wrong = Vec::new();
    rt.block_on(async {
        for i in 0..30 {
            let got = root.join(format!("got{i}"));
            let mut v = Vault::unlock(&home, id, storage(&root), b"pw", settings())
                .await
                .unwrap();
            match v.get("/a.txt", &got, false).await {
                Ok(_) => assert_eq!(std::fs::read_to_string(&got).unwrap(), text),
                Err(e) => wrong.push(format!("{e:?}")),
            }
        }
    });
    stop.store(true, Ordering::SeqCst);
    other.join().unwrap();
    assert!(wrong.is_empty(), "{} of 30: {wrong:?}", wrong.len());
}

fn walkdir(dir: &Path) -> impl Iterator<Item = (PathBuf, String)> + use<'_> {
    let mut open = vec![dir.to_path_buf()];
    std::iter::from_fn(move || {
        let p = open.pop()?;
        let mut what = String::new();
        if p.is_dir() {
            open.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        } else {
            what = hex::encode(&locktight_core::crypto::sha512(&std::fs::read(&p).unwrap())[..8]);
        }
        Some((p.strip_prefix(dir).unwrap().to_path_buf(), what))
    })
}

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut b = vec![0; n];
    StdRng::seed_from_u64(seed).fill(&mut b[..]);
    b
}

/// One look, with the other program's change at many places in the middle of it. The outcome is
/// that of the state before the change, or of the one after it.
fn at_every_step(name: &str, look: Look, points: i64) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    for (dir, n) in [("src/x/in", 12), ("src/keep", 6)] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
        for i in 0..n {
            let size = if i % 4 == 0 { 700_000 } else { 9_000 };
            std::fs::write(root.join(dir).join(format!("n{i}")), random(size, i + n)).unwrap();
        }
    }
    let id = new_vault_id();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    rt.block_on(async {
        let home = Home::new(root.join("home")).unwrap();
        let place = BackendSpec::Local {
            path: root.join("drive"),
        };
        let g = Geometry::new(1024 * 1024).unwrap();
        let kdf = KdfParams::INSECURE_FAST;
        let made = Vault::create(&home, place, storage(&root), id, b"pw", g, kdf, settings());
        let (mut v, words) = made.await.unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        v.set_parity(3, 1).await.unwrap();
        let p = v.plan_put(&[root.join("src/keep")], "/").unwrap();
        v.execute_put(p).await.unwrap();

        let ((go, start), (say, done)) = (channel::<()>(), channel());
        let other = program(&root, id, async move |mut v, root| {
            let mut there = false;
            while start.recv().is_ok() {
                let r = async {
                    if there {
                        let p = v.plan_rm(&["/w/x".into()], true)?;
                        v.execute_rm(p).await?;
                        if rand::rng().random_bool(0.5) {
                            let p = v.plan_gc(Some(0)).await?;
                            v.execute_gc(p).await?;
                        }
                    } else {
                        let p = v.plan_put(&[root.join("src/x")], "/w")?;
                        v.execute_put(p).await?;
                    }
                    Ok(())
                }
                .await;
                there ^= r.is_ok();
                say.send(r).unwrap();
            }
        });
        let mut m = Box::new(Meanwhile {
            calls: 0,
            at: -1,
            go,
            done,
            changed: false,
        });
        for point in 0..points {
            let mut shown = Vec::new();
            let (mut calls, mut changed_at) = (1, 0);
            for now in [false, true, false] {
                // Somewhere in each of `points` equal parts of the look.
                let part = calls * point / points..=calls * (point + 1) / points;
                m.at = if now { rand::rng().random_range(part) } else { -1 };
                changed_at = changed_at.max(m.at);
                (m.calls, m.changed) = (0, now && m.changed);
                let this: *mut Meanwhile = &mut *m;
                let db = unsafe { v.catalog().conn().handle() };
                let (n, step) = (Meanwhile::STEPS, Meanwhile::step as unsafe extern "C" fn(_) -> _);
                unsafe { rusqlite::ffi::sqlite3_progress_handler(db, n, Some(step), this.cast()) };
                shown.push(look(&mut v, &root).await);
                unsafe { rusqlite::ffi::sqlite3_progress_handler(db, 0, None, this.cast()) };
                calls = m.calls;
            }
            if !shown[1].is_empty() && shown[1] != shown[0] && shown[1] != shown[2] {
                // From where it is like neither.
                let same = |o: &String| {
                    let both = shown[1].chars().zip(o.chars());
                    both.take_while(|(a, b)| a == b).count()
                };
                let from = same(&shown[0]).max(same(&shown[2])).saturating_sub(60);
                let of = |s: &String| s.chars().skip(from).take(200).collect::<String>();
                wrong.push(format!(
                    "{name}, change at step {} of {calls}:\n  before: {}\n  shown:  {}\n  after:  {}",
                    changed_at,
                    of(&shown[0]),
                    of(&shown[1]),
                    of(&shown[2])
                ));
            }
        }
        drop(m);
        other.join().unwrap();
    });
    wrong
}

#[test]
fn a_look_shows_one_state_wherever_a_change_falls_into_it() {
    let points = std::env::var("AT_ONCE_POINTS").map_or(12, |s| s.parse().unwrap());
    let only = std::env::var("AT_ONCE_LOOK").unwrap_or_default();
    let wrong: Vec<String> = std::thread::scope(|s| {
        let all: Vec<_> = (LOOKS.iter().filter(|(n, _)| n.contains(&only)))
            .map(|&(name, look)| (name, s.spawn(move || at_every_step(name, look, points))))
            .collect();
        all.into_iter()
            .flat_map(|(name, t)| {
                let r = t.join();
                r.unwrap_or_else(|_| vec![format!("{name}: a look ended with an error")])
            })
            .collect()
    });
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

type Job = for<'a> fn(
    &'a mut Vault,
    &'a Path,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

fn right<T: std::fmt::Debug>(ok: bool, what: T) -> Result<(), String> {
    match ok {
        true => Ok(()),
        false => Err(format!("{what:?}")),
    }
}

const JOBS: &[(&str, Job)] = &[
    ("full check", |v, _| {
        Box::pin(async {
            let from_the_start = CheckOptions {
                restart: true,
                ..Default::default()
            };
            let r = v.check(&from_the_start, Arc::default()).await;
            let all = v.catalog().live_file_count().unwrap().0;
            let sound = |r: &CheckReport| {
                if r.files_unverified > 0 {
                    println!("{} of {all} files not verified", r.files_unverified);
                }
                r.is_clean() && r.files_verified + r.files_unverified == all
            };
            let ok = matches!(&r, Ok(CheckOutcome::Finished(r)) if sound(r));
            right(ok, (all, r))
        })
    }),
    ("quick check", |v, _| {
        Box::pin(async {
            let r = v.verify(false).await;
            right(r.as_ref().is_ok_and(|r| r.is_clean()), r)
        })
    }),
    ("check of all files", |v, _| {
        Box::pin(async {
            let r = v.verify(true).await;
            right(r.as_ref().is_ok_and(|r| r.is_clean()), r)
        })
    }),
    ("repair", |v, _| {
        Box::pin(async {
            let r = v.plan_repair().await;
            let sound = |p: &RepairPlan| p.is_empty() && p.unrepairable.is_empty();
            right(r.as_ref().is_ok_and(sound), r)
        })
    }),
    ("download", |v, root| {
        Box::pin(async move {
            let to = tempfile::tempdir_in(root).unwrap();
            let r = v.get("/keep", to.path(), true).await;
            let whole = r.as_ref().is_ok_and(|r| r.failed.is_empty())
                && walkdir(&to.path().join("keep")).collect::<BTreeMap<_, _>>()
                    == walkdir(&root.join("src/keep")).collect::<BTreeMap<_, _>>();
            right(whole, r)
        })
    }),
];

/// One job of a Mac that only reads, with uploads and a clean-up of the main Mac between any two
/// of its requests to storage.
fn with_another_mac(name: &str, job: Job) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::create_dir_all(root.join("src/keep")).unwrap();
    for i in 0..6 {
        let size = if i % 4 == 0 { 700_000 } else { 9_000 };
        std::fs::write(root.join(format!("src/keep/n{i}")), random(size, i)).unwrap();
    }
    let id = new_vault_id();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    rt.block_on(async {
        let place = BackendSpec::Local {
            path: root.join("drive"),
        };
        let g = Geometry::new(1024 * 1024).unwrap();
        let kdf = KdfParams::INSECURE_FAST;
        let home = Home::new(root.join("home")).unwrap();
        let made = Vault::create(
            &home,
            place.clone(),
            storage(&root),
            id,
            b"pw",
            g,
            kdf,
            settings(),
        );
        let (mut main, words) = made.await.unwrap();
        main.confirm_recovery_kit(&words.to_words()).await.unwrap();
        main.set_parity(3, 1).await.unwrap();
        let p = main.plan_put(&[root.join("src/keep")], "/").unwrap();
        main.execute_put(p).await.unwrap();
        drop(main);

        let ((go, start), (say, done)) = (channel::<()>(), channel());
        let other = program(&root, id, async move |mut v, root| {
            let mut n = 0u64;
            while start.recv().is_ok() {
                for size in [300_000, 20_000, 500_000] {
                    n += 1;
                    let f = root.join(format!("y{}", n % 7));
                    std::fs::write(&f, random(size, n)).unwrap();
                    let p = v.plan_put(&[f], "/").unwrap();
                    v.execute_put(p).await.unwrap();
                }
                let p = v.plan_gc(Some(0)).await.unwrap();
                v.execute_gc(p).await.unwrap();
                if n.is_multiple_of(2) {
                    let p = v.plan_defrag(0.1, None).unwrap();
                    v.execute_defrag(p).await.unwrap();
                }
                say.send(()).unwrap();
            }
        });
        let faulty = Arc::new(FaultyBackend::new(storage(&root), 0.0, 1));
        let home = Home::new(root.join("second")).unwrap();
        let words = words.to_words();
        let back = Vault::recover(&home, place, faulty.clone(), &words, b"pw", kdf, settings());
        let mut v = back.await.unwrap();
        let done = Arc::new(std::sync::Mutex::new(done));
        for n in 0.. {
            v.sync_down(false).await.unwrap();
            let (go, done) = (go.clone(), done.clone());
            faulty.at_call(n, move || {
                go.send(()).unwrap();
                done.lock().unwrap().recv().unwrap();
            });
            if let Err(e) = job(&mut v, &root).await {
                let e: String = e.chars().take(600).collect();
                wrong.push(format!("{name}, change before request {n}: {e}"));
            }
            if faulty.clear_call() {
                assert!(n > 0);
                break; // it has no more requests
            }
        }
        drop(go);
        other.join().unwrap();
    });
    wrong
}

#[test]
fn what_another_mac_does_meanwhile_is_not_taken_for_damage() {
    let only = std::env::var("AT_ONCE_LOOK").unwrap_or_default();
    let wrong: Vec<String> = std::thread::scope(|s| {
        let all: Vec<_> = (JOBS.iter().filter(|(n, _)| n.contains(&only)))
            .map(|&(name, job)| (name, s.spawn(move || with_another_mac(name, job))))
            .collect();
        all.into_iter()
            .flat_map(|(name, t)| {
                let r = t.join();
                r.unwrap_or_else(|_| vec![format!("{name}: ended with an error")])
            })
            .collect()
    });
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
