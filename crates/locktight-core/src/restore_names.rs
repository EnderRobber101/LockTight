//! Names for restored files on a disk that sees two of them as the same.
//!
//! The vault keeps `Report.txt` and `report.txt` apart, and also an accent stored in one
//! character or two. Most Mac disks do not: the second file would fail, or replace the first.
//! It is written as `report (2).txt` instead, and the restore reports it.

use crate::preflight::Rename;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// The longest name a Mac disk takes, in bytes.
const MAX_NAME: usize = 255;

pub struct RestoreNames {
    ignore_case: bool,
    /// Every (folder, name) being restored, folded: names a renamed file must not take.
    real: HashSet<(String, String)>,
    /// (folder, folded name) already given out.
    taken: HashSet<(String, String)>,
    placed: HashMap<String, PathBuf>,
    /// Items written under another name.
    pub renamed: Vec<Rename>,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

impl RestoreNames {
    /// `paths`: every item to restore, `/`-separated and relative to the destination.
    pub fn new<'a>(ignore_case: bool, paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut n = RestoreNames {
            ignore_case,
            real: HashSet::new(),
            taken: HashSet::new(),
            placed: HashMap::new(),
            renamed: Vec::new(),
        };
        for p in paths {
            let (dir, name) = split(p);
            let key = (dir.to_string(), n.fold(name));
            n.real.insert(key);
        }
        n
    }

    /// Two names with the same folded form are one name on the disk.
    fn fold(&self, name: &str) -> String {
        let nfd = name.nfd();
        if !self.ignore_case {
            return nfd.collect();
        }
        nfd.flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .collect::<String>()
            .nfd()
            .collect()
    }

    /// Where the item at `path` goes. Parents are placed first if they have not been yet.
    pub fn place(&mut self, path: &str) -> PathBuf {
        if path.is_empty() {
            return PathBuf::new();
        }
        if let Some(p) = self.placed.get(path) {
            return p.clone();
        }
        let (dir, name) = split(path);
        let parent = self.place(dir);
        let mut chosen = name.to_string();
        if !self.taken.insert((dir.to_string(), self.fold(name))) {
            for i in 2.. {
                chosen = numbered(name, i);
                let key = (dir.to_string(), self.fold(&chosen));
                if !self.real.contains(&key) && self.taken.insert(key) {
                    break;
                }
            }
        }
        let dest = parent.join(&chosen);
        if chosen != name {
            self.renamed.push(Rename {
                from: path.to_string(),
                to: dest.display().to_string(),
            });
        }
        self.placed.insert(path.to_string(), dest.clone());
        dest
    }
}

/// `report.txt` → `report (2).txt`, shortened if the disk would not take it.
fn numbered(name: &str, i: usize) -> String {
    let p = Path::new(name);
    let (stem, ext) = match (p.file_stem(), p.extension()) {
        (Some(s), Some(e)) => (
            s.to_string_lossy().into_owned(),
            format!(".{}", e.to_string_lossy()),
        ),
        _ => (name.to_string(), String::new()),
    };
    let tail = format!(" ({i}){ext}");
    let mut stem = stem;
    while !stem.is_empty() && stem.len() + tail.len() > MAX_NAME {
        stem.pop();
    }
    format!("{stem}{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(ignore_case: bool, paths: &[&str]) -> (Vec<String>, usize) {
        let mut n = RestoreNames::new(ignore_case, paths.iter().copied());
        let out = paths
            .iter()
            .map(|p| n.place(p).display().to_string())
            .collect();
        (out, n.renamed.len())
    }

    #[test]
    fn second_of_two_equal_names_gets_a_number() {
        let (got, n) = all(
            true,
            &[
                "d/Report.txt",
                "d/report.txt",
                "d/report (2).txt",
                "d/REPORT.TXT",
                "e/report.txt",
            ],
        );
        assert_eq!(
            got,
            [
                "d/Report.txt",
                "d/report (3).txt",
                "d/report (2).txt",
                "d/REPORT (4).TXT",
                "e/report.txt"
            ]
        );
        assert_eq!(n, 2);
        // A disk that tells capitals apart keeps every name, but not two forms of an accent.
        assert_eq!(all(false, &["A", "a"]), (vec!["A".into(), "a".into()], 0));
        assert_eq!(
            all(false, &["caf\u{e9}", "cafe\u{301}"]).0[1],
            "cafe\u{301} (2)"
        );
    }

    #[test]
    fn folders_keep_their_own_contents() {
        let (got, _) = all(true, &["Pics", "Pics/a", "pics", "pics/a", "pics/b"]);
        assert_eq!(
            got,
            ["Pics", "Pics/a", "pics (2)", "pics (2)/a", "pics (2)/b"]
        );
        let long = format!("{}.txt", "x".repeat(251));
        let up = long.to_uppercase();
        let (got, _) = all(true, &[&long, &up]);
        assert!(got[1].len() <= MAX_NAME && got[1].ends_with(" (2).TXT"));
    }
}
