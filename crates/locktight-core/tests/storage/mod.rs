//! Where the random histories store: a folder, or the fake Google Drive behind the real client.
//! Both fail now and then, and for good from a random point on. Stored files can be damaged.
#![allow(dead_code)]

use crate::fake::{CALM, FOLDER, REFRESH, Rates, Shared, drive_backend, start_fake};
use crate::one_key::{Seen, Watch};
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Folder,
    Drive,
}

enum Place {
    Folder {
        dir: PathBuf,
        faulty: Arc<FaultyBackend>,
    },
    Drive {
        fake: Shared,
        base: String,
        remembers: PathBuf,
    },
}

pub struct Storage {
    place: Place,
    pub seen: Arc<Seen>,
}

/// How the storage fails for good.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    /// The connection is gone.
    Dead,
    /// Google wants a new sign-in.
    SignedOut,
    /// Another program filled the Drive.
    Full,
}

/// Every failure that Drive has, all at once.
fn trouble() -> Rates {
    Rates {
        fault: 0.03,
        lost: 0.015,
        partial: 0.15,
        ignore_range: 0.03,
        revoke: 0.01,
        cut: 0.015,
        hang_up: 0.015,
        forget: 0.01,
        garble: 0.01,
        lag: 0.15,
        limits: false,
    }
}

impl Storage {
    pub async fn new(kind: Kind, tmp: &Path, seed: u64) -> Storage {
        let seed = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let place = match kind {
            Kind::Folder => {
                let dir = tmp.join("drive");
                let local = Arc::new(LocalBackend::new(&dir));
                let faulty = Arc::new(FaultyBackend::new(local, 0.0, seed));
                Place::Folder { dir, faulty }
            }
            Kind::Drive => {
                let (fake, base) = start_fake(CALM, seed).await;
                let remembers = tmp.join("folder.json");
                Place::Drive {
                    fake,
                    base,
                    remembers,
                }
            }
        };
        Storage {
            place,
            seen: Arc::default(),
        }
    }

    pub fn spec(&self) -> BackendSpec {
        match &self.place {
            Place::Folder { dir, .. } => BackendSpec::Local { path: dir.clone() },
            Place::Drive { .. } => BackendSpec::Drive,
        }
    }

    /// The storage for a new process on this Mac.
    pub fn open(&self) -> DynBackend {
        let b: DynBackend = match &self.place {
            Place::Folder { faulty, .. } => faulty.clone(),
            Place::Drive {
                base, remembers, ..
            } => drive_backend(base, Some(remembers.clone())),
        };
        Watch::with(b, self.seen.clone())
    }

    /// The storage for a Mac that knows nothing yet.
    pub fn open_elsewhere(&self) -> DynBackend {
        match &self.place {
            Place::Folder { .. } => self.open(),
            Place::Drive { base, .. } => Watch::with(drive_backend(base, None), self.seen.clone()),
        }
    }

    pub fn fake(&self) -> Option<&Shared> {
        match &self.place {
            Place::Drive { fake, .. } => Some(fake),
            _ => None,
        }
    }

    /// Fail now and then from here on, or not any more.
    pub fn trouble(&self, on: bool) {
        match &self.place {
            Place::Folder { faulty, .. } => faulty.set_transient_rate(if on { 0.03 } else { 0.0 }),
            Place::Drive { fake, .. } => {
                fake.0.lock().unwrap().rates = if on { trouble() } else { CALM }
            }
        }
    }

    /// Fail for good after `n` calls.
    pub fn end_after(&self, n: u64, how: End) {
        match &self.place {
            Place::Folder { faulty, .. } => {
                faulty.set_crash_after(Some(n as i64));
                faulty.set_last_arrives(n % 2 == 1);
            }
            Place::Drive { fake, .. } => {
                let mut st = fake.0.lock().unwrap();
                match how {
                    End::Dead => st.dead_after = Some(n),
                    End::SignedOut => st.signed_out_after = Some(n),
                    End::Full => st.full_after = Some(n),
                }
            }
        }
    }

    /// Whether lists have every change at once. Another Mac looks some time later.
    pub fn prompt(&self, yes: bool) {
        if let Place::Drive { fake, .. } = &self.place {
            let mut st = fake.0.lock().unwrap();
            st.prompt = yes;
            st.changes.clear();
        }
    }

    /// How many lists did not have the newest changes.
    pub fn late_lists(&self) -> u64 {
        match &self.place {
            Place::Folder { .. } => 0,
            Place::Drive { fake, .. } => fake.0.lock().unwrap().stats.late_lists,
        }
    }

    /// It works again.
    pub fn back(&self) {
        match &self.place {
            Place::Folder { faulty, .. } => faulty.set_crash_after(None),
            Place::Drive { fake, .. } => {
                let mut st = fake.0.lock().unwrap();
                st.dead_after = None;
                st.signed_out_after = None;
                st.full_after = None;
                st.refresh = REFRESH.into();
                st.quota = Some(15 << 30);
            }
        }
    }

    pub fn failures(&self) -> String {
        match &self.place {
            Place::Folder { faulty, .. } => format!("{} transient faults", faulty.injected()),
            Place::Drive { fake, .. } => format!("{:?}", fake.0.lock().unwrap().stats),
        }
    }

    /// How many uploads are stored with a wrong byte.
    pub fn garbled(&self) -> u64 {
        match &self.place {
            Place::Folder { .. } => 0,
            Place::Drive { fake, .. } => fake.0.lock().unwrap().stats.garbled,
        }
    }

    // ---- what is stored

    /// Id and size of every file that is stored, in the order of the ids.
    pub fn files(&self) -> Vec<(String, u64)> {
        let mut l: Vec<(String, u64)> = match &self.place {
            Place::Folder { dir, .. } => std::fs::read_dir(dir.join("LockTight"))
                .unwrap()
                .flatten()
                .filter(|e| e.metadata().is_ok_and(|m| m.is_file()))
                .map(|e| {
                    let id = e.file_name().into_string().unwrap();
                    (id, e.metadata().unwrap().len())
                })
                .collect(),
            Place::Drive { fake, .. } => (fake.0.lock().unwrap().files.iter())
                .filter(|(_, f)| f.mime != FOLDER && !f.trashed)
                .map(|(id, f)| (id.clone(), f.data.len() as u64))
                .collect(),
        };
        l.sort();
        l
    }

    /// How many files LockTight has moved to the trash.
    pub fn trashed(&self) -> usize {
        match &self.place {
            Place::Folder { dir, .. } => {
                std::fs::read_dir(dir.join("LockTight/Trash")).map_or(0, |l| l.count())
            }
            Place::Drive { fake, .. } => (fake.0.lock().unwrap().files.values())
                .filter(|f| f.trashed && f.mime != FOLDER)
                .count(),
        }
    }

    /// The ids of the files called `name`. On a disk, `name~2` is the second one.
    pub fn named(&self, name: &str) -> Vec<String> {
        let is = |id: &String| match &self.place {
            Place::Folder { .. } => id.split('~').next() == Some(name),
            Place::Drive { fake, .. } => fake.0.lock().unwrap().files[id].name == name,
        };
        let l = self.files().into_iter().map(|(id, _)| id);
        l.filter(is).collect()
    }

    pub fn name_of(&self, id: &str) -> String {
        match &self.place {
            Place::Folder { .. } => id.split('~').next().unwrap().to_string(),
            Place::Drive { fake, .. } => fake.0.lock().unwrap().files[id].name.clone(),
        }
    }

    pub fn read(&self, id: &str) -> Vec<u8> {
        match &self.place {
            Place::Folder { dir, .. } => std::fs::read(dir.join("LockTight").join(id)).unwrap(),
            Place::Drive { fake, .. } => fake.0.lock().unwrap().files[id].data.clone(),
        }
    }

    pub fn write(&self, id: &str, data: Vec<u8>) {
        match &self.place {
            Place::Folder { dir, .. } => {
                std::fs::write(dir.join("LockTight").join(id), data).unwrap()
            }
            Place::Drive { fake, .. } => {
                (fake.0.lock().unwrap().files.get_mut(id).unwrap()).data = data
            }
        }
    }

    pub fn remove(&self, id: &str) {
        match &self.place {
            Place::Folder { dir, .. } => {
                std::fs::remove_file(dir.join("LockTight").join(id)).unwrap()
            }
            Place::Drive { fake, .. } => {
                fake.0.lock().unwrap().files.remove(id).unwrap();
            }
        }
    }

    /// The owner does something in the browser that LockTight has to live with. `which` is any
    /// number. Says what.
    pub fn owner(&self, which: u64) -> Option<String> {
        let mut st = self.fake()?.0.lock().unwrap();
        let folder = st.app_folders().first()?.clone();
        Some(match which % 4 {
            0 => {
                let name = format!("LockTight {which}");
                st.files.get_mut(&folder).unwrap().name = name.clone();
                format!("the owner calls the folder {name:?}")
            }
            1 => {
                let to = st.seed_user("Somewhere", "root", FOLDER, b"");
                st.files.get_mut(&folder).unwrap().parent = to;
                "the owner moves the folder".into()
            }
            2 => {
                st.seed_user("mine.txt", &folder, "text/plain", b"mine");
                "the owner puts a file into the folder".into()
            }
            _ => {
                st.tokens.clear();
                "Google wants new access tokens".into()
            }
        })
    }
}
