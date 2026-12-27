//! `locktight forget`, for a vault whose storage is gone for good, and what this and Delete Vault
//! say about data that is only on this Mac.

use super::*;
use locktight_core::error::Error;
use locktight_core::gone::{Found, Known};
use locktight_core::write_gate::WriteGate;
use locktight_core::writer::UnlockWith;
use locktight_mount::leave::{self, Here};
use locktight_mount::pending::{self, Pending};

/// The most paths that are listed one by one.
const LISTED: usize = 100;

/// What opens the vault: the key that Touch ID guards if the app gave it, else the passphrase.
pub(crate) enum Key {
    Quick(locktight_core::crypto::SecretKey32),
    Passphrase(Zeroizing<String>),
}

impl Key {
    pub(crate) fn get() -> Result<Key> {
        Ok(match quick_key()? {
            Some(k) => Key::Quick(k),
            None => Key::Passphrase(passphrase(&format!("{APP_NAME} passphrase: "))?),
        })
    }

    pub(crate) fn unlock(&self) -> UnlockWith<'_> {
        match self {
            Key::Quick(k) => UnlockWith::QuickKey(k),
            Key::Passphrase(p) => UnlockWith::Passphrase(p.as_bytes()),
        }
    }
}

/// The command stopped, because something is only on this Mac.
#[derive(Debug)]
pub(crate) struct OnlyHere(&'static str);

impl std::fmt::Display for OnlyHere {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}, because something is only on this Mac", self.0)
    }
}

impl std::error::Error for OnlyHere {}

/// The command cannot go on without the passphrase, and nobody can be asked for it here.
#[derive(Debug)]
pub(crate) struct NeedsPassphrase(String);

impl std::fmt::Display for NeedsPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NeedsPassphrase {}

/// Nothing was removed, because the command is signed out of Google and cannot look there.
#[derive(Debug)]
pub(crate) struct CannotLook(String);

impl std::fmt::Display for CannotLook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CannotLook {}

/// Delete Vault stopped, because storage lost the newest file list.
#[derive(Clone, Debug)]
pub(crate) struct NoList(pub String);

impl std::fmt::Display for NoList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the newest file list of this vault is not in {}. If only this Mac has it, nobody can \
             bring the vault's files back from the trash after the deletion. `locktight repair \
             --catalog-from-mac` puts the list back. If another Mac began to delete the vault and \
             was cut off, the list is in the trash, too. To delete the vault without the list, \
             use `locktight destroy --without-list`",
            self.0
        )
    }
}

impl std::error::Error for NoList {}

/// What would be gone for good with the vault.
#[derive(Default)]
pub(crate) struct Only {
    /// Changes from Finder that were never uploaded.
    pub unsent: Pending,
    /// Files that storage does not have any more.
    pub here: Here,
    /// An upload was cut off, and can still be finished.
    pub unfinished: bool,
    /// There can be more files, because this Mac's list of them is damaged.
    pub list_damaged: bool,
    /// The person has a copy of it.
    pub saved: bool,
    /// Files that could not be copied, and why.
    pub failed: Vec<(String, String)>,
}

impl Only {
    fn is_empty(&self) -> bool {
        self.unsent.is_empty() && self.here.is_empty() && !self.list_damaged
    }

    /// Whether the person has to decide before anything is removed.
    pub(crate) fn is_open(&self) -> bool {
        self.unfinished || !self.failed.is_empty() || !self.saved && !self.is_empty()
    }

    /// Copy it to a new folder.
    pub(crate) async fn save(
        &mut self,
        to: &Path,
        vault: Option<&mut Vault>,
        dir: &Path,
        json: bool,
    ) -> Result<leave::Saved> {
        let progress = vault
            .as_ref()
            .map_or_else(Default::default, |v| v.progress.clone());
        let save = leave::save(to, &self.unsent, &self.here, vault, dir);
        let done = with_progress(progress, save).await?;
        self.saved = true;
        self.failed = done.failed.clone();
        if !json {
            let to = to.display();
            if done.changes > 0 || !self.unsent.is_empty() {
                println!(
                    "Copied {} file(s) that were never uploaded to {to} and checked each copy.",
                    done.changes
                );
            }
            if done.files > 0 {
                println!(
                    "Copied {} file(s) of the vault to {to} and checked each copy.",
                    done.files
                );
            }
            print_renamed(&done.renamed);
            if done.changes > 0 || done.files > 0 {
                println!("The copies are not encrypted.");
            }
        }
        Ok(done)
    }

    /// For the app.
    fn json(&self) -> Result<serde_json::Value> {
        let items: Vec<serde_json::Value> = self
            .unsent
            .items
            .iter()
            .map(|i| {
                let mut v = serde_json::to_value(i)?;
                v["text"] = i.describe().into();
                Ok(v)
            })
            .collect::<Result<_>>()?;
        let named = |l: &[(String, String)]| -> Vec<serde_json::Value> {
            let one = |(p, why): &(String, String)| serde_json::json!({ "path": p, "why": why });
            l.iter().take(LISTED).map(one).collect()
        };
        let files: Vec<serde_json::Value> = (self.here.files.iter().take(LISTED))
            .map(|(p, n)| serde_json::json!({ "path": p, "size": n }))
            .collect();
        Ok(serde_json::json!({
            "items": items,
            "bytes": self.unsent.bytes,
            "unfinished_upload": self.unfinished,
            "saved": self.saved,
            "files": files,
            "file_count": self.here.files.len(),
            "file_bytes": self.here.bytes,
            "list_damaged": self.list_damaged,
            "failed": named(&self.failed),
            "failed_count": self.failed.len(),
        }))
    }

    /// Say what is only here.
    fn print(&self, does: &str) {
        let more = |n: usize| {
            if n > LISTED {
                println!("  and {} more", n - LISTED);
            }
        };
        if !self.failed.is_empty() {
            println!(
                "{} file(s) could not be copied, because they are damaged on this Mac:",
                self.failed.len()
            );
            for (path, why) in self.failed.iter().take(LISTED) {
                println!("  {path}: {why}");
            }
            more(self.failed.len());
        }
        if self.saved {
            return;
        }
        let unsent = &self.unsent;
        if !unsent.is_empty() {
            println!(
                "{} change(s) made in Finder were never uploaded ({}). They are only on this Mac. \
                 {does} the vault deletes them for good; they do not go to the trash:",
                unsent.items.len(),
                fmt_bytes(unsent.bytes)
            );
            for i in unsent.items.iter().take(LISTED) {
                println!("  {}", i.describe());
            }
            more(unsent.items.len());
        }
        if !self.here.is_empty() {
            println!(
                "{} file(s) of the vault ({}) are not in storage any more, and this Mac still has \
                 all of their contents. {does} the vault deletes them for good, too:",
                self.here.files.len(),
                fmt_bytes(self.here.bytes)
            );
            for (path, size) in self.here.files.iter().take(LISTED) {
                println!("  {path} ({})", fmt_bytes(*size));
            }
            more(self.here.files.len());
        }
        if self.list_damaged {
            println!(
                "This Mac's list of the vault's files is damaged, so {APP_NAME} cannot say which \
                 of them it still has. With the passphrase it can repair the list."
            );
        }
    }
}

/// Before Delete Vault: tell the person what does not go to the trash, and stop.
pub(crate) fn stop_destroy(only: &Only, json: bool) -> Result<()> {
    if json {
        println!("{}", only.json()?);
        return Err(OnlyHere(NOT_DELETED).into());
    }
    only.print("Deleting");
    if only.unfinished {
        println!(
            "An upload stopped before it was finished. `locktight resume` finishes it. Without \
             that, what it added cannot be recovered from the trash."
        );
    }
    if !only.saved && !only.unsent.is_empty() {
        println!("To upload the changes, run `locktight mount` and `locktight commit`.");
    }
    if !only.saved && !only.is_empty() {
        println!("To copy the files first, add `--save-unsent-to FOLDER`.");
    }
    println!("To delete all of this too, add `--discard-unsent`.");
    Err(OnlyHere(NOT_DELETED).into())
}

const NOT_DELETED: &str = "nothing was deleted";
const NOT_REMOVED: &str = "nothing was removed";

/// The blobs of the vault that are not among its files in storage.
pub(crate) fn lost_blobs(
    v: &Vault,
    there: &[locktight_core::backend::ObjectInfo],
) -> Result<std::collections::HashSet<[u8; 16]>> {
    use locktight_core::catalog::BlobState;
    let ids: std::collections::HashSet<&str> = there.iter().map(|o| o.id.as_str()).collect();
    let all = v.catalog().blobs()?.into_iter();
    Ok(all
        .filter(|b| b.state != BlobState::PendingGc && !ids.contains(b.drive_file_id.as_str()))
        .map(|b| b.blob_id)
        .collect())
}

/// The options of `locktight forget`.
pub(crate) struct Forget<'a> {
    pub yes: bool,
    pub save_to: Option<&'a Path>,
    pub discard: bool,
    pub no_passphrase: bool,
    pub signed_out: bool,
}

/// Where the vault's files are, as far as that can be told now.
enum Place {
    There,
    /// Storage works and has none of them.
    Nowhere,
    /// It has files, and only the vault's keys can tell whose they are.
    Unsure,
    /// Storage cannot be reached, and why. That does not end by itself.
    Away(String),
}

struct Leaving<'a> {
    cli: &'a Cli,
    home: &'a Home,
    id: [u8; 16],
    spec: BackendSpec,
    known: Known,
    /// The vault, once its keys were needed. It is opened from this Mac's files.
    vault: Option<Vault>,
}

impl Leaving<'_> {
    fn dir(&self) -> PathBuf {
        self.home.vault_dir(&self.id)
    }

    /// Unlock the vault, if that did not happen yet. `why` it is needed is said in a question.
    fn unlock(&mut self, why: &str) -> Result<()> {
        if self.vault.is_some() {
            return Ok(());
        }
        let given = quick_key()?.is_some() || secret("PASSPHRASE").is_some();
        if !given {
            let say = format!(
                "{APP_NAME} needs the passphrase {why}. If you do not have it, add `--no-passphrase`"
            );
            if !can_ask() {
                return Err(NeedsPassphrase(say).into());
            }
            eprintln!("{say}.");
        }
        let mut s = settings(&self.cli.perf);
        s.retry = s.retry.interactive();
        let nowhere = leave::Pages::none();
        let key = Key::get()?;
        // Another list may take the place of a damaged one, and then nobody may have that open.
        self.known.list = None;
        let mut v = Vault::open_here(self.home, self.id, nowhere, key.unlock(), s)?;
        print_notes(&mut v);
        self.vault = Some(v);
        self.known = Known::read(&self.dir())?;
        Ok(())
    }

    async fn look(&self) -> Result<Place> {
        let s = settings(&self.cli.perf);
        let drive = matches!(self.spec, BackendSpec::Drive);
        if drive && !self.home.drive_dir().join("oauth_client.json").exists() {
            return Ok(Place::Away("Google Drive is not set up on this Mac".into()));
        }
        let looked = async {
            let storage = make_backend(self.home, &self.spec, &s)?;
            Ok::<_, anyhow::Error>(match &self.vault {
                Some(v) if v.has_files_in(&storage).await? => Found::Files,
                Some(_) => Found::Nothing,
                None => self.known.look(&storage, &s.retry.interactive()).await?,
            })
        };
        let e = match looked.await {
            Ok(Found::Files) => return Ok(Place::There),
            Ok(Found::Nothing) => return Ok(Place::Nowhere),
            Ok(Found::Unsure) => return Ok(Place::Unsure),
            Err(e) => e,
        };
        match e.downcast_ref::<Error>() {
            Some(Error::SignedOut) => Ok(Place::Away(
                "this Mac is not signed in to Google Drive".into(),
            )),
            Some(e @ (Error::StorageGone(_) | Error::Auth(_))) => Ok(Place::Away(e.to_string())),
            _ => {
                let what = match drive {
                    true => "",
                    false => " If its disk is broken, disconnect that and try once more",
                };
                Err(e.context(format!(
                    "{APP_NAME} cannot tell at the moment whether the vault's files are still \
                     there, so nothing was removed.{what}"
                )))
            }
        }
    }
}

fn place_of(spec: &BackendSpec) -> String {
    match spec {
        BackendSpec::Local { path } => path.join(APP_NAME).display().to_string(),
        BackendSpec::Drive => "Google Drive".into(),
    }
}

/// The vault's files are there, so this is not the way.
fn still_there(place: &str, app: bool) -> anyhow::Error {
    let how = match app {
        true => {
            "To delete the vault together with them, unlock it and choose Delete Vault… in Account \
             & Security"
        }
        false => "`locktight destroy` moves them to the trash and removes the vault from this Mac",
    };
    anyhow!("the vault's files are in {place}, so nothing was removed. {how}")
}

/// Take a vault off this Mac. Storage is only looked at.
pub(crate) async fn forget(cli: &Cli, home: &Home, how: Forget<'_>) -> Result<()> {
    let (id, entry) = home.select_vault(cli.vault.as_deref())?;
    let dir = home.vault_dir(&id);
    // From here on nothing changes in Finder. Another command that is at work has to finish first.
    // Repairing the list needs the gate as well, so this lets go of it until the end. (Somebody
    // may have removed the folder by hand.)
    let gate = || match dir.is_dir() {
        true => WriteGate::try_acquire(&dir).map(Some),
        false => Ok(None),
    };
    let _held = match dir.is_dir() {
        true => Some(pending::hold(&dir)?),
        false => None,
    };
    drop(gate()?);
    let mut l = Leaving {
        cli,
        home,
        id,
        spec: entry.backend,
        known: Known::read(&dir)?,
        vault: None,
    };
    let place = place_of(&l.spec);
    let say = |text: String| {
        if !cli.json {
            println!("{text}");
        }
    };
    let short = &hex::encode(id)[..8];
    say(match locktight_core::vault_name::local(&dir) {
        Some(name) => format!("Vault {short} ({name}) was kept in {place}."),
        None => format!("Vault {short} was kept in {place}."),
    });

    // First: are its files really gone?
    let mut found = l.look().await?;
    if matches!(found, Place::Unsure) && !how.no_passphrase {
        l.unlock(&format!("to tell whose files are in {place}"))?;
        found = l.look().await?;
    }
    // Google signs a Mac out now and then, and the vault is still there. So a yes to the removal is
    // not a yes to that.
    let drive = matches!(l.spec, BackendSpec::Drive);
    let unseen = |place: &Place| match place {
        Place::Away(why) if drive && how.yes && !how.signed_out => {
            let mut text = format!(
                "{why}, so {APP_NAME} cannot look whether the vault's files are still there. \
                 Nothing was removed"
            );
            if !cli.json {
                text += ". Sign in first (`locktight drive login`). If the Google account does not \
                         exist any more, add `--signed-out`";
            }
            Err(CannotLook(text))
        }
        _ => Ok(()),
    };
    unseen(&found)?;
    say(match &found {
        Place::There => return Err(still_there(&place, cli.json)),
        Place::Nowhere => format!("{place} has no file of this vault any more."),
        Place::Unsure => {
            format!("{place} has no file that this Mac knows as this vault's.")
        }
        Place::Away(why) if drive => format!(
            "It cannot be reached: {why}. So {APP_NAME} cannot look whether the vault's files are \
             still there. If the Google account still exists, sign in first (`locktight drive \
             login`)."
        ),
        Place::Away(why) => format!("It cannot be reached: {why}."),
    });

    // Then: what would be gone for good?
    let mut only = Only::default();
    if dir.is_dir() {
        only.list_damaged = l.known.list.is_none();
        if only.list_damaged && !how.no_passphrase && (!how.discard || how.save_to.is_some()) {
            // Without the keys nothing says what is here.
            let given = quick_key()?.is_some() || secret("PASSPHRASE").is_some();
            if given || how.save_to.is_some() {
                l.unlock("to repair this Mac's list of the vault's files")?;
                only.list_damaged = l.known.list.is_none();
            }
        }
        let empty = Catalog::open_in_memory()?;
        let list = l.known.list.as_ref().unwrap_or(&empty);
        only.unsent = match pending::inventory_at_last(&dir, list) {
            Err(e) if how.discard => {
                eprintln!("note: the changes made in Finder cannot be read: {e}");
                Pending::default()
            }
            Err(e) => {
                return Err(anyhow!(e).context(
                    "the changes made in Finder cannot be read, so nothing was removed. To remove \
                     the vault without them, add `--discard`",
                ));
            }
            r => r?,
        };
        only.here = leave::find(&dir, &l.known, None)?;
        if let Some(list) = &l.known.list {
            let (files, bytes) = list.live_file_count()?;
            say(format!("It had {files} file(s) ({}).", fmt_bytes(bytes)));
        }
    }
    if how.save_to.is_none() && !how.discard && only.is_open() {
        if cli.json {
            println!("{}", only.json()?);
        } else {
            only.print("Removing");
            println!("To copy this to a folder first, add `--save-to FOLDER`.");
            println!("To remove it too, add `--discard`.");
        }
        return Err(OnlyHere(NOT_REMOVED).into());
    }
    if !how.yes {
        println!(
            "This Mac's copy of the vault's keys, its list of files and its cache are deleted. \
             Nothing is changed in {place}. If the vault's files turn up again, only its 24 \
             recovery words open them."
        );
        if !confirm("Remove this vault from this Mac?")? {
            println!("Nothing changed.");
            return Ok(());
        }
    }

    let mut done = leave::Saved::default();
    if how.save_to.is_some() && only.is_empty() {
        say("Nothing of it is only on this Mac, so nothing was copied.".into());
    }
    if let Some(to) = how.save_to.filter(|_| !only.is_empty()) {
        if how.no_passphrase {
            // The person knows that nobody can open the rest.
            only.here = Here::default();
            only.list_damaged = false;
        } else if !only.here.is_empty() {
            l.unlock("to copy the files of the vault, which are encrypted")?;
        }
        if !(only.unsent.is_empty() && only.here.is_empty()) {
            done = only.save(to, l.vault.as_mut(), &dir, cli.json).await?;
        }
        if !how.discard && only.is_open() {
            match cli.json {
                true => println!("{}", only.json()?),
                false => {
                    only.print("Removing");
                    println!("To remove the vault without them, use `--discard`.");
                }
            }
            return Err(OnlyHere(NOT_REMOVED).into());
        }
    }
    let _gate = gate()?;
    // The question and the copies take long enough for somebody to connect the disk.
    let last = l.look().await?;
    unseen(&last)?;
    match last {
        Place::There => return Err(still_there(&place, cli.json)),
        Place::Unsure if !matches!(found, Place::Unsure) => {
            bail!("there are files in {place} now, so nothing was removed. Try once more")
        }
        _ => {}
    }
    drop(l);
    home.forget_vault(&id)?;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "removed": true, "changes": done.changes, "files": done.files,
                "renamed": done.renamed.len(),
            })
        );
    }
    say("The vault is no longer on this Mac.".into());
    Ok(())
}
