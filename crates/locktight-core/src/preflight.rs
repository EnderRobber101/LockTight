//! Pre-Flight Verification Diff: every add, overwrite, delete, GC and defrag is first described as
//! a `ChangeSet` that the user reviews and confirms before anything is written.

use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct FileChange {
    pub path: String,
    pub size: u64,
    pub sha512: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct Overwrite {
    pub path: String,
    pub old_size: u64,
    pub new_size: u64,
    pub old_sha512: Option<String>,
    pub new_sha512: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct BlobChange {
    pub blob: String,
    pub live_bytes: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct Rename {
    pub from: String,
    pub to: String,
}

/// A file on this Mac that is not uploaded, and why.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct LeftOut {
    pub path: String,
    pub reason: String,
}

/// The first `limit` of `items` as a list, with the number of the others.
pub fn some_of(items: &[String], limit: usize) -> String {
    let mut t = items[..items.len().min(limit)].join(", ");
    if items.len() > limit {
        t += &format!(" and {} more", items.len() - limit);
    }
    t
}

/// Something that an upload passes over because of its name or kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Skipped {
    pub path: String,
    /// A folder, so nothing inside it is uploaded either.
    pub folder: bool,
    pub reason: String,
}

/// An item whose contents stay as they are, while its permissions or its date change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct MetaChange {
    pub path: String,
    pub folder: bool,
    pub old_mode: u32,
    pub new_mode: u32,
    /// Unix seconds.
    pub old_mtime: i64,
    pub new_mtime: i64,
}

impl MetaChange {
    /// "permissions 644 → 755, date 2020-09-13 → 2021-01-07".
    fn detail(&self) -> String {
        let mut parts = Vec::new();
        if self.old_mode != self.new_mode {
            parts.push(format!(
                "permissions {:03o} → {:03o}",
                self.old_mode, self.new_mode
            ));
        }
        if self.old_mtime != self.new_mtime {
            let day = |t| crate::backup::key::local_date(t);
            let (old, new) = (day(self.old_mtime), day(self.new_mtime));
            parts.push(if old == new {
                "another time on the same day".into()
            } else {
                format!("date {old} → {new}")
            });
        }
        parts.join(", ")
    }
}

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct ChangeSet {
    pub operation: String,
    pub renamed: Vec<Rename>,
    pub added: Vec<FileChange>,
    pub overwritten: Vec<Overwrite>,
    pub deleted: Vec<FileChange>,
    pub purged: Vec<FileChange>,
    pub unchanged: Vec<String>,
    pub dirs_created: Vec<String>,
    /// Folders that are deleted, each one by itself.
    #[serde(default)]
    pub dirs_deleted: Vec<String>,
    /// Folders that are removed for good.
    #[serde(default)]
    pub dirs_purged: Vec<String>,
    /// Deleted files that come back, at the place that they get.
    #[serde(default)]
    pub restored: Vec<FileChange>,
    /// Deleted folders that come back.
    #[serde(default)]
    pub dirs_restored: Vec<String>,
    /// Same contents, but different Finder tags or other extended attributes.
    #[serde(default)]
    pub attrs_changed: Vec<String>,
    /// Same contents, but other permissions or another date.
    #[serde(default)]
    pub meta_changed: Vec<MetaChange>,
    /// What an upload passes over because of its name or kind.
    #[serde(default)]
    pub skipped: Vec<Skipped>,
    /// Files (and folders) that could not be read. The rest is uploaded without them.
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
    /// Files edited in Finder whose contents went missing on this Mac. They are not uploaded, and
    /// the vault keeps the version it has.
    #[serde(default)]
    pub incomplete: Vec<LeftOut>,
    pub blobs_deleted: Vec<BlobChange>,
    pub blobs_rewritten: Vec<BlobChange>,
    pub notes: Vec<String>,
}

pub fn fmt_bytes(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < U.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", U[i])
    }
}

fn short_sha(s: &Option<String>) -> String {
    s.as_ref()
        .map(|h| format!("{}…", &h[..16.min(h.len())]))
        .unwrap_or_else(|| "—".into())
}

impl ChangeSet {
    pub fn new(op: impl Into<String>) -> Self {
        ChangeSet {
            operation: op.into(),
            ..Default::default()
        }
    }

    /// True if confirming would change nothing.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.renamed.is_empty()
            && self.overwritten.is_empty()
            && self.deleted.is_empty()
            && self.purged.is_empty()
            && self.dirs_created.is_empty()
            && self.dirs_deleted.is_empty()
            && self.dirs_purged.is_empty()
            && self.restored.is_empty()
            && self.dirs_restored.is_empty()
            && self.attrs_changed.is_empty()
            && self.meta_changed.is_empty()
            && self.blobs_deleted.is_empty()
            && self.blobs_rewritten.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let sz = |v: &[FileChange]| fmt_bytes(v.iter().map(|f| f.size).sum());
        if !self.renamed.is_empty() {
            parts.push(format!("{} renamed or moved", self.renamed.len()));
        }
        if !self.restored.is_empty() {
            parts.push(format!(
                "{} restored ({})",
                self.restored.len(),
                sz(&self.restored)
            ));
        }
        if !self.dirs_restored.is_empty() {
            parts.push(format!("{} folders restored", self.dirs_restored.len()));
        }
        if !self.added.is_empty() {
            parts.push(format!("{} added ({})", self.added.len(), sz(&self.added)));
        }
        if !self.overwritten.is_empty() {
            parts.push(format!("{} overwritten", self.overwritten.len()));
        }
        if !self.deleted.is_empty() {
            parts.push(format!(
                "{} deleted ({})",
                self.deleted.len(),
                sz(&self.deleted)
            ));
        }
        if !self.dirs_deleted.is_empty() {
            parts.push(format!("{} folders deleted", self.dirs_deleted.len()));
        }
        if !self.purged.is_empty() {
            parts.push(format!(
                "{} permanently purged ({})",
                self.purged.len(),
                sz(&self.purged)
            ));
        }
        if !self.dirs_purged.is_empty() {
            parts.push(format!(
                "{} folders permanently purged",
                self.dirs_purged.len()
            ));
        }
        if !self.dirs_created.is_empty() {
            parts.push(format!("{} folders created", self.dirs_created.len()));
        }
        if !self.attrs_changed.is_empty() {
            parts.push(format!("{} with changed tags", self.attrs_changed.len()));
        }
        if !self.meta_changed.is_empty() {
            parts.push(format!(
                "{} with changed permissions or date",
                self.meta_changed.len()
            ));
        }
        if !self.left_out.is_empty() {
            parts.push(format!("{} left out", self.left_out.len()));
        }
        if !self.incomplete.is_empty() {
            parts.push(format!("{} held back", self.incomplete.len()));
        }
        if !self.blobs_rewritten.is_empty() {
            parts.push(format!("{} blobs rewritten", self.blobs_rewritten.len()));
        }
        if !self.blobs_deleted.is_empty() {
            parts.push(format!(
                "{} blobs deleted from Drive",
                self.blobs_deleted.len()
            ));
        }
        if !self.unchanged.is_empty() {
            parts.push(format!("{} unchanged (skipped)", self.unchanged.len()));
        }
        if !self.skipped.is_empty() {
            parts.push(format!("{} skipped", self.skipped.len()));
        }
        if parts.is_empty() {
            "no changes".into()
        } else {
            parts.join(", ")
        }
    }

    /// Human-readable diff, showing at most `limit` lines per section.
    pub fn render(&self, limit: usize) -> String {
        let mut out = String::new();
        out.push_str(&format!("── Pre-Flight Diff: {} ──\n", self.operation));
        out.push_str(&format!("Summary: {}\n", self.summary()));
        fn section<T>(
            out: &mut String,
            title: &str,
            items: &[T],
            limit: usize,
            f: impl Fn(&T) -> String,
        ) {
            if items.is_empty() {
                return;
            }
            out.push_str(&format!("\n{title} ({}):\n", items.len()));
            for it in items.iter().take(limit) {
                out.push_str(&format!("  {}\n", f(it)));
            }
            if items.len() > limit {
                out.push_str(&format!("  … and {} more\n", items.len() - limit));
            }
        }
        section(
            &mut out,
            "→ Renamed or moved",
            &self.renamed,
            limit,
            |r| format!("→ {}  →  {}", r.from, r.to),
        );
        section(&mut out, "+ Restored", &self.restored, limit, |f| {
            format!("+ {}  ({})", f.path, fmt_bytes(f.size))
        });
        section(
            &mut out,
            "+ Folders restored",
            &self.dirs_restored,
            limit,
            |d| format!("+ {d}/"),
        );
        section(&mut out, "+ Added", &self.added, limit, |f| {
            format!("+ {}  ({})", f.path, fmt_bytes(f.size))
        });
        section(&mut out, "~ Overwritten", &self.overwritten, limit, |o| {
            format!(
                "~ {}  {} → {}  sha512 {} → {}",
                o.path,
                fmt_bytes(o.old_size),
                fmt_bytes(o.new_size),
                short_sha(&o.old_sha512),
                short_sha(&o.new_sha512)
            )
        });
        section(
            &mut out,
            "- Deleted (soft, reversible until GC)",
            &self.deleted,
            limit,
            |f| {
                format!(
                    "- {}  ({}, sha512 {})",
                    f.path,
                    fmt_bytes(f.size),
                    short_sha(&f.sha512)
                )
            },
        );
        section(
            &mut out,
            "- Folders deleted (soft, reversible until GC)",
            &self.dirs_deleted,
            limit,
            |d| format!("- {d}/"),
        );
        section(
            &mut out,
            "✗ Permanently purged",
            &self.purged,
            limit,
            |f| {
                format!(
                    "✗ {}  ({}, sha512 {})",
                    f.path,
                    fmt_bytes(f.size),
                    short_sha(&f.sha512)
                )
            },
        );
        section(
            &mut out,
            "✗ Folders permanently purged",
            &self.dirs_purged,
            limit,
            |d| format!("✗ {d}/"),
        );
        section(
            &mut out,
            "Folders created",
            &self.dirs_created,
            limit,
            |d| format!("  {d}/"),
        );
        section(
            &mut out,
            "Tags or other Finder information changed",
            &self.attrs_changed,
            limit,
            |p| format!("  {p}"),
        );
        section(
            &mut out,
            "Permissions or date changed (the contents are the same)",
            &self.meta_changed,
            limit,
            |m| {
                let slash = if m.folder { "/" } else { "" };
                format!("  {}{slash}  ({})", m.path, m.detail())
            },
        );
        section(
            &mut out,
            "! Left out: LockTight could not read them",
            &self.left_out,
            limit,
            |l| format!("! {}  ({})", l.path, l.reason),
        );
        section(
            &mut out,
            "Held back on this Mac, not uploaded",
            &self.incomplete,
            limit,
            |l| format!("! {}  ({})", l.path, l.reason),
        );
        section(
            &mut out,
            "Not uploaded because of the name or kind",
            &self.skipped,
            limit,
            |s| {
                if s.folder {
                    format!("  {}/  (whole folder: {})", s.path, s.reason)
                } else {
                    format!("  {}  ({})", s.path, s.reason)
                }
            },
        );
        section(
            &mut out,
            "Blobs rewritten",
            &self.blobs_rewritten,
            limit,
            |b| {
                format!(
                    "↻ {}  live {}  {}",
                    b.blob,
                    fmt_bytes(b.live_bytes),
                    b.detail
                )
            },
        );
        section(
            &mut out,
            "Blobs deleted from Drive",
            &self.blobs_deleted,
            limit,
            |b| format!("✗ {}  {}", b.blob, b.detail),
        );
        if !self.unchanged.is_empty() {
            out.push_str(&format!(
                "\n= {} files identical to the vault copy (skipped)\n",
                self.unchanged.len()
            ));
        }
        for n in &self.notes {
            out.push_str(&format!("\nNote: {n}\n"));
        }
        out
    }
}
