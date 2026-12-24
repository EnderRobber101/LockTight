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
    /// Same contents, but different Finder tags or other extended attributes.
    #[serde(default)]
    pub attrs_changed: Vec<String>,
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
            && self.attrs_changed.is_empty()
            && self.blobs_deleted.is_empty()
            && self.blobs_rewritten.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let sz = |v: &[FileChange]| fmt_bytes(v.iter().map(|f| f.size).sum());
        if !self.renamed.is_empty() {
            parts.push(format!("{} renamed or moved", self.renamed.len()));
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
        if !self.purged.is_empty() {
            parts.push(format!(
                "{} permanently purged ({})",
                self.purged.len(),
                sz(&self.purged)
            ));
        }
        if !self.dirs_created.is_empty() {
            parts.push(format!("{} folders created", self.dirs_created.len()));
        }
        if !self.attrs_changed.is_empty() {
            parts.push(format!("{} with changed tags", self.attrs_changed.len()));
        }
        if !self.left_out.is_empty() {
            parts.push(format!("{} left out", self.left_out.len()));
        }
        if !self.incomplete.is_empty() {
            parts.push(format!("{} incomplete, held back", self.incomplete.len()));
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
            "! Left out: LockTight could not read them",
            &self.left_out,
            limit,
            |l| format!("! {}  ({})", l.path, l.reason),
        );
        section(
            &mut out,
            "Incomplete on this Mac, not uploaded",
            &self.incomplete,
            limit,
            |l| format!("! {}  ({})", l.path, l.reason),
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
