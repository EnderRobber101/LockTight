//! The Finder folder's part of `scripts/power-loss-test.py`: a program that saves files without a
//! pause and writes down what it was told is safe, and the check of what a power cut left of it.
//! The script keeps the vault on a disk image of its own and copies that in the middle of the work.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::{KdfParams, random_array, sha256};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview, refresh};
use locktight_mount::stage::Overlay;
use nfsserve::nfs::{filename3, sattr3, set_size3};
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FLUSH: Duration = Duration::from_millis(500);

fn var(k: &str) -> PathBuf {
    std::env::var_os(k)
        .unwrap_or_else(|| panic!("{k}: run scripts/power-loss-test.py"))
        .into()
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn storage() -> DynBackend {
    Arc::new(LocalBackend::new(&var("LT_POWER_DRIVE")))
}

async fn open(v: &mut Vault) -> Arc<MountFs> {
    let opts = MountOptions {
        mountpoint: var("LT_POWER_VOL").join("unused"),
        ssd_cap: 256 << 20,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: false,
        nobrowse: true,
    };
    let fs = build_fs(v, &opts).await.unwrap();
    fs.ask_about_writers(Arc::new(|| Ok(HashMap::new())));
    fs
}

fn sum(d: &[u8]) -> String {
    hex::encode(&sha256(d)[..8])
}

/// Empty the file or make it, write it in two goes, and wait until macOS would tell the app that
/// it is safe.
async fn save(fs: &MountFs, name: &str, data: &[u8]) {
    let empty = sattr3 {
        size: set_size3::size(0),
        ..Default::default()
    };
    let id = fs.op_create(1, &n(name), Some(empty)).await.unwrap().0;
    let half = data.len() / 2;
    fs.op_write(id, 0, &data[..half]).await.unwrap();
    fs.op_write(id, half as u64, &data[half..]).await.unwrap();
    fs.op_commit(id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the writer of scripts/power-loss-test.py"]
async fn work() {
    let vol = var("LT_POWER_VOL");
    let (mut v, seed) = Vault::create(
        &Home::new(vol.join("home")).unwrap(),
        BackendSpec::Local {
            path: var("LT_POWER_DRIVE"),
        },
        storage(),
        new_vault_id(),
        b"pass",
        Geometry::new(256 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let fs = open(&mut v).await;
    // As the mount does every two seconds.
    let flush = fs.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(FLUSH);
            let mut st = flush.st.lock().unwrap();
            st.ov.flush().and_then(|()| st.ov.make_durable()).unwrap();
        }
    });
    let mut ledger = std::fs::File::create(var("LT_POWER_LEDGER")).unwrap();
    let begun = Instant::now();
    let mut say = |what: &str, name: &str, sum: &str| {
        let line = format!("{what} {name} {sum} {}\n", begun.elapsed().as_millis());
        ledger.write_all(line.as_bytes()).unwrap();
    };
    let mut there: BTreeMap<String, bool> = BTreeMap::new();
    say("ready", "-", "-");
    // The script stops it.
    let mut round = 0u32;
    loop {
        round += 1;
        let r = random_array::<4>();
        let mut data = vec![0u8; 2000 + r[0] as usize * 400];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u32).wrapping_mul(2_654_435_761 ^ round).to_le_bytes()[3] ^ r[1];
        }
        let sum = sum(&data);
        let k = r[2] % 5;
        match r[3] % 8 {
            // Straight into the file, as many small programs do.
            0..=3 => {
                let name = format!("plain{k}");
                say("start", &name, &sum);
                save(&fs, &name, &data).await;
                say("done", &name, &sum);
                there.insert(name, true);
            }
            // Next to it and then in its place, as most Mac apps do.
            4..=6 => {
                let name = format!("swap{k}");
                say("start", &name, &sum);
                let new = format!("new{round}");
                save(&fs, &new, &data).await;
                fs.op_rename(1, &n(&new), 1, &n(&name)).await.unwrap();
                say("done", &name, &sum);
                there.insert(name, true);
            }
            _ => {
                let Some(name) = there.iter().find(|(_, t)| **t).map(|(n, _)| n.clone()) else {
                    continue;
                };
                say("start", &name, "gone");
                fs.op_remove(1, &n(&name)).await.unwrap();
                say("done", &name, "gone");
                there.insert(name, false);
            }
        }
        if round.is_multiple_of(9) {
            say("upload", "-", "-");
            let token = preview(&fs).unwrap().token;
            let work = vol.join("work");
            commit_staged(&mut v, fs.clone(), work, Some(token), None)
                .await
                .unwrap();
            say("uploaded", "-", "-");
        }
    }
}

/// What the ledger says about one file. "gone" stands for no file.
#[derive(Default)]
struct Story {
    /// What was reported as done, and when.
    done: Vec<(String, u128)>,
    started: Option<String>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the check of scripts/power-loss-test.py"]
async fn check() {
    let vol = var("LT_POWER_VOL");
    let mut want: BTreeMap<String, Story> = BTreeMap::new();
    let mut end = 0;
    let ledger = std::fs::read_to_string(var("LT_POWER_LEDGER")).unwrap();
    // The last line may have been cut off as well.
    let whole = ledger.rfind('\n').map_or("", |end| &ledger[..end]);
    for l in whole.lines() {
        let p: Vec<&str> = l.split(' ').collect();
        let [what, name, sum, at] = p[..] else {
            panic!("{l}")
        };
        end = at.parse().unwrap();
        let e = want.entry(name.to_string()).or_default();
        match what {
            "start" => e.started = Some(sum.to_string()),
            "done" => {
                e.done.push((sum.to_string(), end));
                e.started = None;
            }
            _ => {}
        }
    }
    want.remove("-");
    let vaults = vol.join("home/vaults");
    let dir = std::fs::read_dir(vaults)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    // The Mac has started again since.
    drop(Overlay::open_since(&dir.join("stage"), "after the power cut").unwrap());
    let id = hex::decode(dir.file_name().unwrap().to_str().unwrap()).unwrap();
    let home = Home::new(vol.join("home")).unwrap();
    let mut v = Vault::unlock(
        &home,
        id.try_into().unwrap(),
        storage(),
        b"pass",
        settings(),
    )
    .await
    .unwrap();
    let fs = open(&mut v).await;
    // Cut off before the new version reached storage: LockTight asks, and the person says yes.
    let resumed = !v.is_published();
    if resumed {
        let waiting = fs.st.lock().unwrap().ov.rows().count();
        v.sync_down(true).await.unwrap();
        assert!(v.is_published() && waiting > 0, "{waiting}");
        refresh(&mut v, &fs, false).await.unwrap();
    }
    let prep = preview(&fs).unwrap();
    let waits = |name: &str| {
        let at = format!("/{name}");
        prep.changes.incomplete.iter().any(|f| f.path == at)
    };
    let everything = fs.op_readdir(1, 0, 10_000).await.unwrap();
    let mut whole: BTreeMap<String, String> = BTreeMap::new();
    let mut held = 0;
    for e in everything.entries {
        let name = String::from_utf8(e.name.0.clone()).unwrap();
        let data = fs.op_read(e.fileid, 0, 1 << 20).await;
        let state = match waits(&name) {
            true => "held".to_string(),
            false => sum(&data.unwrap().0),
        };
        held += waits(&name) as usize;
        whole.insert(name, state);
    }
    let mut late = 0;
    for (name, story) in &want {
        let f = whole.get(name).map_or("gone", |s| s.as_str());
        let (last, at) = story
            .done
            .last()
            .map_or(("gone", 0), |d| (d.0.as_str(), d.1));
        let started = story.started.as_deref();
        // Held back: nobody is told that it is good. Only for a save that was cut.
        let cut = f == "held" && started.is_some_and(|s| s != "gone");
        // A new name or a deletion is safe a moment later. Until then the disk may have the
        // earlier state, and the new contents are whole under the name they were written with.
        let new = |sum: &str| {
            let mut all = whole.iter().filter(|(n, _)| n.starts_with("new"));
            sum == "gone" || all.any(|(_, s)| s == sum)
        };
        let recent = end < at + 2 * FLUSH.as_millis() + 1000;
        let before = f == "gone" || story.done.iter().any(|d| d.0 == f);
        let undone = recent && before && (last == "gone" || name.starts_with("swap") && new(last));
        assert!(
            f == last || started == Some(f) || cut || undone,
            "after the cut: {name} is {f}, reported {last} at {at} of {end}, under way {started:?}: {whole:?}"
        );
        late += (undone && f != last) as u8;
    }
    whole.retain(|_, s| s != "held");

    // Work goes on: the rest can be uploaded, and the vault is whole.
    save(&fs, "next", b"saved after the cut").await;
    let token = preview(&fs).unwrap().token;
    commit_staged(&mut v, fs.clone(), vol.join("work"), Some(token), None)
        .await
        .unwrap();
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    for (name, f) in &whole {
        let got = v.read_to_memory(&format!("/{name}")).await.unwrap();
        assert_eq!(&sum(&got), f, "{name} after the upload");
    }
    println!(
        "CUT OK held={held} resumed={} earlier={late}",
        resumed as u8
    );
}
