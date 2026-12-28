//! What went wrong on this Mac, so that the cause can be found later: `problems.log` in LockTight's
//! folder. A line has the time, the place in the program's code and a few fixed words for the kind
//! of error. What the message said is left out, because it can have names of files in it.

use std::collections::HashMap;
use std::fmt::Debug;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// At this size the log becomes `problems.old`, and a new one starts.
const MAX: u64 = 128 * 1024;
/// The same problem is written down again after this time, with how often it came in between.
const AGAIN: Duration = Duration::from_secs(600);

/// Write down the warnings of this process in the folder `home`, if there is one, and also show
/// what `LOCKTIGHT_LOG` asks for.
pub fn watch(home: PathBuf) {
    let log = Arc::new(Log::new(home, AGAIN));
    let shown = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .log_internal_errors(false)
        .with_filter(tracing_subscriber::EnvFilter::from_env("LOCKTIGHT_LOG"));
    tracing_subscriber::registry()
        .with(shown)
        .with(Notes(log.clone()).with_filter(LevelFilter::WARN))
        .init();
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        if let Some(at) = p.location() {
            log.note("PANIC", at.file(), at.line(), None);
        }
        before(p);
    }));
}

/// Whether a command that ended with `e` had a problem, and not only something to tell or to ask.
pub fn kind(e: &anyhow::Error) -> Option<String> {
    use locktight_core::error::Error::*;
    match e.downcast_ref() {
        Some(BadPassphrase | BadRecoveryKit(_) | KeyPassphraseNeeded | KitPending) => None,
        Some(Refused(_) | Cancelled) => None,
        Some(e) => Some(e.kind()),
        None => Some("other".into()),
    }
}

struct Notes(Arc<Log>);

impl<S: tracing::Subscriber> Layer<S> for Notes {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let m = event.metadata();
        let mut kind = Kind(None);
        event.record(&mut kind);
        let (file, line) = (m.file().unwrap_or("?"), m.line().unwrap_or(0));
        self.0.note(m.level().as_str(), file, line, kind.0);
    }
}

/// The field `kind`, the only one that is written down, and only if it is a few plain words.
struct Kind(Option<String>);

impl Visit for Kind {
    fn record_str(&mut self, field: &Field, value: &str) {
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || " :-'".contains(c);
        if field.name() == "kind" && value.len() <= 80 && value.chars().all(plain) {
            self.0 = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "kind" {
            self.record_str(field, &format!("{value:?}"));
        }
    }
}

/// When a problem was last written down, and how often it came since then.
type Seen = HashMap<String, (Instant, u32)>;

struct Log {
    home: PathBuf,
    again: Duration,
    seen: Mutex<Seen>,
}

impl Log {
    fn new(home: PathBuf, again: Duration) -> Log {
        Log {
            home,
            again,
            seen: Mutex::default(),
        }
    }

    fn note(&self, level: &str, file: &str, line: u32, kind: Option<String>) {
        let mut what = format!("{level} {}:{line}", place(file));
        if let Some(k) = kind {
            what = format!("{what} {k}");
        }
        let more = {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            match seen.get_mut(&what) {
                Some((at, more)) if at.elapsed() < self.again => {
                    *more += 1;
                    return;
                }
                Some((at, more)) => {
                    *at = Instant::now();
                    std::mem::take(more)
                }
                None => {
                    seen.insert(what.clone(), (Instant::now(), 0));
                    0
                }
            }
        };
        if more > 0 {
            what = format!("{what} (and {more} more since the last line)");
        }
        // Nothing can be done if this does not work, and nothing depends on it.
        let _ = self.write(&format!("{} {what}\n", utc(unix_now())));
    }

    fn write(&self, line: &str) -> std::io::Result<()> {
        let log = self.home.join("problems.log");
        if std::fs::metadata(&log).is_ok_and(|m| m.len() >= MAX) {
            std::fs::rename(&log, self.home.join("problems.old"))?;
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&log)?;
        f.write_all(line.as_bytes())
    }
}

/// A file of the program's code without the folders on the Mac that built it.
fn place(file: &str) -> &str {
    for start in ["/registry/src/", "/rustc/"] {
        if let Some((_, rest)) = file.split_once(start) {
            return rest.split_once('/').map_or(rest, |(_, f)| f);
        }
    }
    for start in ["crates/", "vendor/"] {
        if let Some(i) = file.rfind(start) {
            return &file[i..];
        }
    }
    file.rsplit('/').next().unwrap_or(file)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `2026-12-27T01:02:03Z`
fn utc(t: u64) -> String {
    let (days, s) = ((t / 86_400) as i64, t % 86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = yoe + era * 400 + i64::from(m <= 2);
    let (h, min, s) = (s / 3600, s / 60 % 60, s % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn lines(home: &std::path::Path) -> Vec<String> {
        let text = std::fs::read_to_string(home.join("problems.log")).unwrap_or_default();
        text.lines().map(String::from).collect()
    }

    #[test]
    fn no_text_of_a_message_is_written_down() {
        let t = tempfile::tempdir().unwrap();
        let log = Arc::new(Log::new(t.path().to_path_buf(), AGAIN));
        let layer = Notes(log).with_filter(LevelFilter::WARN);
        let secret = "/Taxes/My Statement.pdf";
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
            tracing::warn!("reading {secret}");
            tracing::warn!(path = secret, kind = %"read: io 5", "reading {secret}");
            tracing::error!(kind = secret, "{secret}");
            tracing::error!(kind = ?secret, "{secret}");
            tracing::info!(kind = "network", "not a problem");
        });
        let found = lines(t.path());
        assert_eq!(found.len(), 4, "{found:?}");
        let here = " crates/locktight-cli/src/problems.rs:";
        for l in &found {
            assert!(!l.contains("Taxes") && !l.contains("Statement"), "{l}");
            assert!(l.starts_with("20") && l.contains(here), "{l}");
        }
        assert!(found[1].contains("Z WARN") && found[1].ends_with(" read: io 5"));
        assert!(found[2].contains("Z ERROR") && found[2].rsplit(':').next().unwrap().len() < 4);
        let mode = std::fs::metadata(t.path().join("problems.log")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_problem_that_goes_on_is_not_written_down_each_time() {
        let t = tempfile::tempdir().unwrap();
        let log = Log::new(t.path().to_path_buf(), Duration::from_millis(300));
        for _ in 0..5 {
            log.note("WARN", "crates/a.rs", 1, None);
        }
        log.note("WARN", "crates/a.rs", 1, Some("network".into()));
        assert_eq!(lines(t.path()).len(), 2);
        std::thread::sleep(Duration::from_millis(400));
        log.note("WARN", "crates/a.rs", 1, None);
        let found = lines(t.path());
        assert!(found[2].ends_with("crates/a.rs:1 (and 4 more since the last line)"));
    }

    #[test]
    fn the_log_stays_small_and_needs_the_folder() {
        let t = tempfile::tempdir().unwrap();
        let log = Log::new(t.path().join("not there"), AGAIN);
        log.note("WARN", "a.rs", 1, None);
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 0);

        let log = Log::new(t.path().to_path_buf(), AGAIN);
        for n in 0..12_000 {
            log.note("WARN", "crates/some/file.rs", n, None);
        }
        let size = |n: &str| std::fs::metadata(t.path().join(n)).unwrap().len();
        assert!(size("problems.log") < MAX + 200 && size("problems.old") < MAX + 200);
        assert!(lines(t.path()).last().unwrap().ends_with("file.rs:11999"));
    }

    #[test]
    fn places_and_times() {
        for (file, short) in [
            (
                "crates/locktight-mount/src/fs.rs",
                "crates/locktight-mount/src/fs.rs",
            ),
            (
                "/home/me/x/crates/locktight-core/src/a.rs",
                "crates/locktight-core/src/a.rs",
            ),
            (
                "/Users/me/.cargo/registry/src/index-1/tokio-1.2/src/x.rs",
                "tokio-1.2/src/x.rs",
            ),
            (
                "/rustc/0123abcd/library/core/src/x.rs",
                "library/core/src/x.rs",
            ),
            ("/Users/me/secret/x.rs", "x.rs"),
        ] {
            assert_eq!(place(file), short);
        }
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(utc(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(utc(1_798_329_600), "2026-12-27T00:00:00Z");
    }
}
