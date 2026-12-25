//! SQLite files that say what nothing else can: the record of a backup, and the list of Finder
//! changes that wait for their upload.
//!
//! SQLite does not notice when bytes of its file change on the disk. So such a file has a checksum
//! of all its rows and of what its tables are, and a second copy next to it. The database drops the
//! checksum itself with the first change after that, also one by an older LockTight. A file without
//! one is from the middle of some work or from an older version, and then all of it must be readable
//! at least.
//!
//! The copies are counted, in the file and in each copy. A file that knows of fewer copies than
//! there are is an earlier state of itself: its journal went missing, or it was begun anew.
//!
//! Damage is one thing, and a full disk, too many open files or another program that has the file
//! open is another ([`is_damage`]). Only the first is a reason to put something else in its place.

use crate::error::{Error, Result};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;
use std::path::Path;

/// Every table that counts, with its key.
pub type Tables = [(&'static str, &'static str)];

/// What drops the checksum: its name, and the rest of it as SQLite writes it down.
fn triggers(tables: &Tables) -> Vec<(String, String)> {
    let of = |t: &str, op: &str| {
        let does = format!(
            "{t}_{op} AFTER {op} ON {t} BEGIN \
             UPDATE kept SET sum = NULL WHERE sum IS NOT NULL; END"
        );
        (format!("{t}_{op}"), does)
    };
    tables
        .iter()
        .flat_map(|(t, _)| ["INSERT", "UPDATE", "DELETE"].map(|op| of(t, op)))
        .collect()
}

/// Make what is missing: all of it in a new file, or what an older LockTight did not have. Each
/// statement of `schema` makes one of the `tables`, `IF NOT EXISTS`. An error that [`is_damage`]
/// may also mean that the file is damaged.
pub fn prepare(db: &Connection, schema: &str, tables: &Tables) -> Result<()> {
    let triggers = triggers(tables);
    let there = names(db)?;
    check_writable(db)?;
    let has = |n: &str| there.contains(n);
    if has("kept") && tables.iter().all(|(t, _)| has(t)) && triggers.iter().all(|(n, _)| has(n)) {
        return Ok(());
    }
    // The checksum is about what the file has now, so this is the time to look at it.
    if let Some(why) = damage(db, tables)? {
        return Err(Error::Integrity(why));
    }
    if has("kept") {
        db.execute("UPDATE kept SET sum = NULL", [])?;
    }
    db.execute_batch(schema)?;
    let mut sql = String::from(
        "CREATE TABLE IF NOT EXISTS kept (id INTEGER PRIMARY KEY CHECK (id = 1), \
         copies INTEGER NOT NULL, sum TEXT);",
    );
    for (_, does) in &triggers {
        sql += &format!("CREATE TRIGGER IF NOT EXISTS {does};");
    }
    Ok(db.execute_batch(&sql)?)
}

/// A file can say in its first bytes that nobody may write to it. LockTight never makes one like
/// that, so then it is damaged, and the error says so. Call it after something was read from it.
pub fn check_writable(db: &Connection) -> Result<()> {
    let may_write = |p: &str| std::fs::OpenOptions::new().write(true).open(p).is_ok();
    if db.is_readonly("main")? && db.path().is_some_and(may_write) {
        let e = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT);
        let why = "its first bytes changed".into();
        return Err(rusqlite::Error::SqliteFailure(e, Some(why)).into());
    }
    Ok(())
}

/// The tables, indexes and triggers in it.
fn names(db: &Connection) -> Result<BTreeSet<String>> {
    let mut st = db.prepare("SELECT name FROM sqlite_master")?;
    let l = st.query_map([], |r| r.get(0))?;
    Ok(l.collect::<rusqlite::Result<_>>()?)
}

fn kept(db: &Connection) -> Result<(u64, Option<String>)> {
    // An older LockTight had no such table.
    if !names(db)?.contains("kept") {
        return Ok((0, None));
    }
    let row = db
        .query_row("SELECT copies, sum FROM kept WHERE id = 1", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))
        })
        .optional()?;
    Ok(row.unwrap_or_default())
}

/// Has nothing changed since the last [`settle`]?
pub fn is_settled(db: &Connection) -> Result<bool> {
    Ok(kept(db)?.1.is_some())
}

/// A checksum of what the tables are, of every row, and of the number of copies. A wrong letter in
/// the name of a column or in a trigger would do its harm later. Read-only, SQLite does not even
/// look at triggers.
fn contents(db: &Connection, tables: &Tables, copies: u64) -> Result<String> {
    let there = names(db)?;
    let mut all = vec![
        "SELECT type, name, tbl_name, rootpage > 0, sql FROM sqlite_master ORDER BY 1, 2".into(),
    ];
    // The copy may be from an older LockTight that had fewer tables.
    let known = tables.iter().filter(|(t, _)| there.contains(*t));
    all.extend(known.map(|(t, key)| format!("SELECT * FROM {t} ORDER BY {key}")));
    let mut h = Sha512::new();
    h.update(copies.to_le_bytes());
    for sql in &all {
        let mut st = db.prepare(sql)?;
        let columns = st.column_count();
        let mut rows = st.query([])?;
        h.update(sql);
        while let Some(r) = rows.next()? {
            for i in 0..columns {
                let (kind, bytes): (u8, &[u8]) = match r.get_ref(i)? {
                    ValueRef::Null => (0, &[]),
                    ValueRef::Integer(n) => (1, &n.to_le_bytes()),
                    ValueRef::Real(x) => (2, &x.to_le_bytes()),
                    ValueRef::Text(t) => (3, t),
                    ValueRef::Blob(b) => (4, b),
                };
                h.update([kind]);
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(bytes);
            }
        }
    }
    Ok(hex::encode(&h.finalize()[..32]))
}

/// Is the file at fault? If not, it is something on this Mac that may pass.
pub fn is_damage(e: &Error) -> bool {
    e.is_catalog_damage() || matches!(e, Error::Json(_) | Error::Integrity(_))
}

/// What is wrong with it, if anything is.
pub fn damage(db: &Connection, tables: &Tables) -> Result<Option<String>> {
    let look = || -> Result<Option<String>> {
        let found: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        if found != "ok" {
            return Ok(Some(found));
        }
        let changed = match kept(db)? {
            (copies, Some(sum)) => sum != contents(db, tables, copies)?,
            (_, None) => !drops_checksum(db, tables)?,
        };
        Ok(changed.then(|| "its contents changed".into()))
    };
    or_damage(look())
}

/// Are the triggers as they should be, those that are there?
fn drops_checksum(db: &Connection, tables: &Tables) -> Result<bool> {
    let mut st = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger'")?;
    let found = st.query_map([], |r| r.get::<_, String>(0))?;
    let found = found.collect::<rusqlite::Result<Vec<_>>>()?;
    let known: BTreeSet<String> = triggers(tables)
        .into_iter()
        .map(|(_, does)| format!("CREATE TRIGGER {does}"))
        .collect();
    Ok(found.iter().all(|sql| known.contains(sql)))
}

/// An error that means damage says what is wrong.
pub fn or_damage(r: Result<Option<String>>) -> Result<Option<String>> {
    match r {
        Err(e) if is_damage(&e) => Ok(Some(e.to_string())),
        r => r,
    }
}

/// Is it an earlier state than the one that `copy` was made from?
pub fn is_behind(db: &Connection, copy: &Path, tables: &Tables) -> Result<bool> {
    // The rest of the copy is only looked at if it is needed.
    let later = copies_in(copy).is_some_and(|c| kept(db).is_ok_and(|k| k.0 < c));
    Ok(later && second_copy(copy, tables)?.is_some())
}

fn read_only(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// What came of opening the database at `path`. SQLite makes files next to it, and without room for
/// them it says only that it cannot open one.
pub fn opened<T>(path: &Path, r: Result<T>) -> Result<T> {
    use rusqlite::{ErrorCode::CannotOpen, ffi};
    // A disk that takes nothing more still reports some room: up to 36 MiB in our tests.
    const NO_ROOM: u64 = 128 << 20;
    r.map_err(|e| {
        let no_file = matches!(&e, Error::Sql(e) if e.sqlite_error_code() == Some(CannotOpen));
        let free = path.parent().and_then(crate::safe_write::disk_free);
        match no_file && free.is_some_and(|n| n < NO_ROOM) {
            true => rusqlite::Error::SqliteFailure(ffi::Error::new(ffi::SQLITE_FULL), None).into(),
            false => e,
        }
    })
}

fn copies_in(copy: &Path) -> Option<u64> {
    Some(kept(&read_only(copy).ok()?).ok()?.0)
}

/// Note that everything in it is as it should be, and keep a second copy in the file `copy`. What
/// is written here must be on the disk for good before the copy is: set `synchronous` and
/// `fullfsync` for that.
pub fn settle(db: &Connection, tables: &Tables, copy: &Path) -> Result<()> {
    let (copies, sum) = kept(db)?;
    if sum.is_some() && copies_in(copy) == Some(copies) {
        return Ok(());
    }
    let copies = copies + 1;
    db.execute(
        "INSERT OR REPLACE INTO kept (id, copies, sum) VALUES (1, ?1, ?2)",
        (copies as i64, contents(db, tables, copies)?),
    )?;
    let new = copy.with_extension("new-copy");
    let made = copy_to(db, &new).and_then(|()| Ok(std::fs::rename(&new, copy)?));
    if made.is_err() {
        remove(&new);
    }
    made?;
    crate::home::keep_names(copy.parent().unwrap_or(copy));
    Ok(())
}

/// The second copy at `path`, if all of it is as [`settle`] left it. An error means that it could
/// not be looked at now.
pub fn second_copy(path: &Path, tables: &Tables) -> Result<Option<Connection>> {
    if !path.exists() {
        return Ok(None);
    }
    let look = || -> Result<Option<Connection>> {
        let db = read_only(path)?;
        Ok((is_settled(&db)? && damage(&db, tables)?.is_none()).then_some(db))
    };
    match look() {
        Err(e) if is_damage(&e) => Ok(None),
        r => r,
    }
}

/// All of it in a new file.
pub fn copy_to(db: &Connection, path: &Path) -> Result<()> {
    remove(path);
    db.execute("VACUUM INTO ?1", [path.to_string_lossy().as_ref()])?;
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}

/// Delete the file and what SQLite keeps next to it.
pub fn remove(path: &Path) {
    for p in with_journal(path) {
        let _ = std::fs::remove_file(p);
    }
}

/// The file, its journal, and the index of that.
pub fn with_journal(path: &Path) -> [std::path::PathBuf; 3] {
    ["", "-wal", "-shm"].map(|end| {
        let mut p = path.as_os_str().to_owned();
        p.push(end);
        p.into()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const TABLES: &Tables = &[("t", "k")];

    const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS t (k INTEGER PRIMARY KEY, v TEXT);";

    fn try_open(p: &Path) -> Result<Connection> {
        let db = Connection::open(p)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;")?;
        prepare(&db, SCHEMA, TABLES)?;
        Ok(db)
    }

    fn open(p: &Path) -> Connection {
        try_open(p).unwrap()
    }

    /// Wrong bits to try: all of them where the file says what it is, one in each byte that is
    /// used, and some in the empty parts. `EVERY_BIT=1` tries them all.
    pub(crate) fn flips(b: &[u8]) -> Vec<(usize, u8)> {
        let all = std::env::var("EVERY_BIT").is_ok();
        let one =
            |at: usize, bit: u8| 1 << (at % 8) == bit && (b[at] != 0 || at.is_multiple_of(61));
        (0..b.len() * 8)
            .map(|i| (i / 8, 1 << (i % 8)))
            .filter(|(at, bit)| all || *at < 128 || one(*at, *bit))
            .collect()
    }

    fn rows(db: &Connection) -> Result<Vec<(i64, String)>> {
        let mut st = db.prepare("SELECT k, v FROM t ORDER BY k")?;
        let l = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(l.collect::<rusqlite::Result<_>>()?)
    }

    #[test]
    fn changes_of_any_kind_drop_the_checksum() {
        let d = tempfile::tempdir().unwrap();
        let (p, copy) = (d.path().join("a.db"), d.path().join("a.copy"));
        let db = open(&p);
        assert!(!is_settled(&db).unwrap());
        for change in [
            "INSERT INTO t VALUES (1, 'one'), (2, 'two')",
            "UPDATE t SET v = 'x' WHERE k = 1",
            "INSERT OR REPLACE INTO t VALUES (2, 'y')",
            "DELETE FROM t WHERE k = 1",
        ] {
            settle(&db, TABLES, &copy).unwrap();
            assert!(is_settled(&db).unwrap());
            db.execute_batch(change).unwrap();
            assert!(!is_settled(&db).unwrap(), "{change}");
            assert_eq!(damage(&db, TABLES).unwrap(), None);
        }
        // The copy is as of before the last change.
        let c = second_copy(&copy, TABLES).unwrap().unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn a_wrong_byte_and_an_earlier_state_are_noticed() {
        let d = tempfile::tempdir().unwrap();
        let (p, copy) = (d.path().join("a.db"), d.path().join("a.copy"));
        let db = open(&p);
        db.execute_batch("INSERT INTO t VALUES (1, 'a name that is easy to find')")
            .unwrap();
        settle(&db, TABLES, &copy).unwrap();
        drop(db);
        let early = std::fs::read(&p).unwrap();
        let db = open(&p);
        assert!(!is_behind(&db, &copy, TABLES).unwrap());
        db.execute_batch("INSERT INTO t VALUES (2, 'later')")
            .unwrap();
        assert!(!is_behind(&db, &copy, TABLES).unwrap());
        settle(&db, TABLES, &copy).unwrap();
        drop(db);

        let flip = |p: &Path| {
            let mut b = std::fs::read(p).unwrap();
            let at = b.windows(9).position(|w| w == b"easy to f").unwrap();
            b[at] ^= 1;
            std::fs::write(p, b).unwrap();
        };
        flip(&p);
        let said = damage(&open(&p), TABLES).unwrap();
        assert_eq!(said.as_deref(), Some("its contents changed"));
        assert!(second_copy(&copy, TABLES).unwrap().is_some());
        std::fs::write(&p, early).unwrap();
        let db = open(&p);
        assert_eq!(damage(&db, TABLES).unwrap(), None);
        assert!(is_behind(&db, &copy, TABLES).unwrap());
        flip(&copy);
        assert!(second_copy(&copy, TABLES).unwrap().is_none());
        assert!(!is_behind(&db, &copy, TABLES).unwrap());
    }

    /// A wrong bit anywhere in the file, also where it says which tables and triggers there are.
    /// Either it is noticed, or everything goes on as before.
    #[test]
    fn a_wrong_bit_anywhere_is_noticed_or_harmless() {
        let d = tempfile::tempdir().unwrap();
        let (p, copy) = (d.path().join("a.db"), d.path().join("a.copy"));
        let db = open(&p);
        db.execute_batch("INSERT INTO t VALUES (1, 'one'), (2, 'two')")
            .unwrap();
        settle(&db, TABLES, &copy).unwrap();
        drop(db);
        let (file, second) = (std::fs::read(&p).unwrap(), std::fs::read(&copy).unwrap());

        // Everything that is done with it later.
        let goes_on = |p: &Path| -> Result<()> {
            let db = try_open(p)?;
            if let Some(why) = damage(&db, TABLES)? {
                return Err(Error::Integrity(why));
            }
            assert_eq!(rows(&db)?, [(1, "one".into()), (2, "two".into())]);
            let sum = kept(&db)?.1;
            for change in [
                "INSERT INTO t VALUES (3, 'x')",
                "UPDATE t SET v = 'y' WHERE k = 1",
                "DELETE FROM t WHERE k = 2",
            ] {
                db.execute("UPDATE kept SET sum = ?1", [&sum])?;
                db.execute_batch(change)?;
                assert!(!is_settled(&db)?, "{change}");
            }
            drop(db);
            assert_eq!(rows(&try_open(p)?)?, [(1, "y".into()), (3, "x".into())]);
            Ok(())
        };
        let (mut bad, mut noticed, mut fine) = (Vec::new(), 0, 0);
        for (at, bit) in flips(&file) {
            let mut b = file.clone();
            b[at] ^= bit;
            remove(&p);
            std::fs::write(&p, b).unwrap();
            match try_open(&p).and_then(|db| damage(&db, TABLES)) {
                Ok(Some(_)) => noticed += 1,
                Err(e) if is_damage(&e) => noticed += 1,
                Err(e) => bad.push(format!("file, byte {at} ^ {bit}: {e}")),
                Ok(None) => match goes_on(&p) {
                    Ok(()) => fine += 1,
                    Err(e) => bad.push(format!("file, byte {at} ^ {bit}, later: {e}")),
                },
            }
        }
        for (at, bit) in flips(&second) {
            let mut b = second.clone();
            b[at] ^= bit;
            std::fs::write(&copy, b).unwrap();
            match second_copy(&copy, TABLES) {
                Ok(None) => noticed += 1,
                Err(e) => bad.push(format!("copy, byte {at} ^ {bit}: {e}")),
                Ok(Some(c)) => {
                    remove(&p);
                    c.execute("VACUUM INTO ?1", [p.to_string_lossy()]).unwrap();
                    match goes_on(&p) {
                        Ok(()) => fine += 1,
                        Err(e) => bad.push(format!("copy, byte {at} ^ {bit}, later: {e}")),
                    }
                }
            }
        }
        println!("{noticed} noticed, {fine} fine, {} bad", bad.len());
        assert!(bad.is_empty(), "{:#?}", &bad[..bad.len().min(40)]);
    }

    /// A LockTight that has more tables goes on with what an older one kept, the copy also.
    #[test]
    fn a_new_table_is_not_taken_for_damage() {
        const MORE: &Tables = &[("t", "k"), ("u", "k")];
        let more = format!("{SCHEMA} CREATE TABLE IF NOT EXISTS u (k INTEGER PRIMARY KEY);");
        let d = tempfile::tempdir().unwrap();
        let (p, copy) = (d.path().join("a.db"), d.path().join("a.copy"));
        let db = open(&p);
        db.execute_batch("INSERT INTO t VALUES (1, 'one')").unwrap();
        settle(&db, TABLES, &copy).unwrap();
        drop(db);

        assert!(second_copy(&copy, MORE).unwrap().is_some());
        let db = Connection::open(&p).unwrap();
        prepare(&db, &more, MORE).unwrap();
        assert!(!is_settled(&db).unwrap());
        assert_eq!(damage(&db, MORE).unwrap(), None);
        settle(&db, MORE, &copy).unwrap();
        db.execute_batch("INSERT INTO u VALUES (1)").unwrap();
        assert!(!is_settled(&db).unwrap());
        // The older one again. What it changes drops the checksum too.
        settle(&db, MORE, &copy).unwrap();
        let old = open(&p);
        old.execute_batch("INSERT INTO t VALUES (2, 'two')")
            .unwrap();
        assert_eq!(damage(&db, MORE).unwrap(), None);
    }

    /// A copy that could not be made is made again, although nothing changed since.
    #[test]
    fn a_copy_that_failed_is_not_taken_for_done() {
        let d = tempfile::tempdir().unwrap();
        let copy = d.path().join("a.copy");
        let db = open(&d.path().join("a.db"));
        db.execute_batch("INSERT INTO t VALUES (1, 'one')").unwrap();
        settle(&db, TABLES, &copy).unwrap();
        db.execute_batch("INSERT INTO t VALUES (2, 'two')").unwrap();
        // Something is in the way of the new copy.
        let new = copy.with_extension("new-copy");
        std::fs::create_dir_all(new.join("x")).unwrap();
        settle(&db, TABLES, &copy).unwrap_err();
        std::fs::remove_dir_all(&new).unwrap();
        settle(&db, TABLES, &copy).unwrap();
        let c = second_copy(&copy, TABLES).unwrap().unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    /// A file that is in use, and one that may not be read, are not damaged.
    #[test]
    fn what_may_pass_is_not_damage() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.db");
        let db = Connection::open(&p).unwrap();
        prepare(&db, SCHEMA, TABLES).unwrap();
        settle(&db, TABLES, &d.path().join("a.copy")).unwrap();
        let other = Connection::open(&p).unwrap();
        other.execute_batch("BEGIN EXCLUSIVE").unwrap();
        db.busy_timeout(std::time::Duration::ZERO).unwrap();
        let e = damage(&db, TABLES).unwrap_err();
        assert!(!is_damage(&e), "{e:?}");
        other.execute_batch("COMMIT").unwrap();
        assert_eq!(damage(&db, TABLES).unwrap(), None);

        use std::os::unix::fs::PermissionsExt;
        let copy = d.path().join("a.copy");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(second_copy(&copy, TABLES).is_err());
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(second_copy(&copy, TABLES).unwrap().is_some());
    }
}
