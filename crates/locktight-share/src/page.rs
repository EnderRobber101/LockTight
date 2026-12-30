//! A folder as a web page. The camera of a phone opens the QR code of a share in the browser, so a
//! browser gets a plain list there. It says nothing that an app for WebDAV is not told, and it has
//! no scripts.

use crate::xml::escape;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::sync::LazyLock;

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{font:17px/1.4 -apple-system,system-ui,sans-serif;max-width:44rem;margin:0 auto;padding:1rem}\
h1{font-size:1.4rem;overflow-wrap:anywhere}\
ul{list-style:none;margin:0;padding:0}\
li{border-top:1px solid #8884}\
a{color:#2f7fc7;text-decoration:none}\
li a{display:flex;justify-content:space-between;gap:1rem;padding:.7rem 0}\
bdi{overflow-wrap:anywhere}\
small{color:#888;white-space:nowrap}";

/// What the browser may do with this page: use the style above, and follow links. No scripts, no
/// forms, nothing from anywhere else, and no page of somebody else around it.
pub static POLICY: LazyLock<String> = LazyLock::new(|| {
    let hash = Sha256::digest(STYLE.as_bytes());
    let hash = base64::engine::general_purpose::STANDARD.encode(hash);
    format!(
        "default-src 'none'; style-src 'sha256-{hash}'; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'"
    )
});

pub struct Item {
    pub name: String,
    /// Percent-encoded.
    pub href: String,
    /// `None` for a folder.
    pub size: Option<u64>,
}

/// The lines of the page. `up`: the address of the folder above, if that is still in the share.
pub fn folder<I: ExactSizeIterator<Item = Item>>(
    title: &str,
    up: Option<&str>,
    items: I,
) -> impl Iterator<Item = String> + use<I> {
    let title = escape(title);
    let mut page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>{title}</h1>\n"
    );
    if let Some(up) = up {
        let _ = writeln!(page, "<p><a href=\"{up}\">Folder above</a></p>");
    }
    let end = match items.len() {
        0 => "<p>This folder is empty.</p>\n</body>\n</html>\n",
        _ => "</ul>\n</body>\n</html>\n",
    };
    if items.len() > 0 {
        page.push_str("<ul>\n");
    }
    let lines = items.map(|i| {
        let (name, href) = (escape(&i.name), i.href);
        let about = i.size.map_or("folder".into(), size_in_words);
        format!("<li><a href=\"{href}\"><bdi>{name}</bdi><small>{about}</small></a></li>\n")
    });
    std::iter::once(page).chain(lines).chain([end.to_string()])
}

/// As Finder writes it.
fn size_in_words(bytes: u64) -> String {
    let units = ["KB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} bytes");
    }
    let mut n = bytes as f64 / 1000.0;
    let mut unit = 0;
    while n >= 999.5 && unit + 1 < units.len() {
        n /= 1000.0;
        unit += 1;
    }
    match unit > 0 && n < 99.95 {
        true => format!("{n:.1} {}", units[unit]),
        false => format!("{n:.0} {}", units[unit]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_short() {
        for (bytes, words) in [
            (0, "0 bytes"),
            (999, "999 bytes"),
            (1000, "1 KB"),
            (999_499, "999 KB"),
            (999_500, "1.0 MB"),
            (4_250_000, "4.2 MB"),
            (99_940_000, "99.9 MB"),
            (250_000_000, "250 MB"),
            (23_400_000_000, "23.4 GB"),
            (5_000_000_000_000_000, "5000 TB"),
        ] {
            assert_eq!(size_in_words(bytes), words);
        }
    }
}
