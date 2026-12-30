//! Reads the few things that LockTight wants to know of an XML request: which elements it has, and
//! in which namespaces.
//!
//! There are no entities, no DTD and nothing else here that a request could make big.

use std::collections::HashMap;

pub const DAV: &str = "DAV:";
const MAX_DEPTH: usize = 16;
/// More than any client needs. What is asked for is answered for every file of a folder, so there
/// has to be an end to it.
const MAX_ELEMENTS: usize = 300;
const MAX_ATTRIBUTES: usize = 64;
const MAX_NAME: usize = 256;

/// One element. The outermost one has depth 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    pub depth: usize,
    pub ns: String,
    pub name: String,
}

impl Element {
    pub fn is(&self, depth: usize, name: &str) -> bool {
        self.depth == depth && self.ns == DAV && self.name == name
    }
}

/// The elements in the order in which they begin. `None` if this is no XML that a WebDAV client
/// would send.
pub fn elements(body: &[u8]) -> Option<Vec<Element>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out: Vec<Element> = Vec::new();
    // The names of the elements that are open, and what their prefixes mean.
    let mut open: Vec<(&str, HashMap<&str, String>)> = Vec::new();
    let mut done = false;
    loop {
        let Some(at) = rest.find('<') else {
            // Only white space is allowed around the outermost element.
            return (done && rest.trim().is_empty()).then_some(out);
        };
        if open.is_empty() && !rest[..at].trim().is_empty() {
            return None;
        }
        rest = &rest[at..];
        if let Some(r) = rest.strip_prefix("<?") {
            rest = &r[r.find("?>")? + 2..];
        } else if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            rest = &r[r.find("]]>")? + 3..];
        } else if rest.starts_with("<!") {
            // A DTD. No client needs one.
            return None;
        } else if let Some(r) = rest.strip_prefix("</") {
            let end = r.find('>')?;
            let (name, _) = open.pop()?;
            if r[..end].trim_end() != name {
                return None;
            }
            done = open.is_empty();
            rest = &r[end + 1..];
        } else {
            if done || open.len() >= MAX_DEPTH || out.len() >= MAX_ELEMENTS {
                return None;
            }
            let (tag, after) = tag(&rest[1..])?;
            let mut scope = open.last().map(|(_, s)| s.clone()).unwrap_or_default();
            for (name, value) in &tag.attributes {
                match name.split_once(':') {
                    None if *name == "xmlns" => scope.insert("", unescape(value)?),
                    Some(("xmlns", prefix)) => scope.insert(prefix, unescape(value)?),
                    _ => None,
                };
            }
            let (prefix, name) = tag.name.split_once(':').unwrap_or(("", tag.name));
            let ns = match scope.get(prefix) {
                Some(ns) => ns.clone(),
                None if prefix.is_empty() => String::new(),
                None => return None,
            };
            if name.is_empty() || name.contains(':') || name.len().max(ns.len()) > MAX_NAME {
                return None;
            }
            out.push(Element {
                depth: open.len(),
                ns,
                name: name.to_string(),
            });
            match tag.closed {
                true => done = open.is_empty(),
                false => open.push((tag.name, scope)),
            }
            rest = after;
        }
    }
}

struct Tag<'a> {
    name: &'a str,
    attributes: Vec<(&'a str, &'a str)>,
    /// `<this/>`
    closed: bool,
}

/// Reads what follows a `<`, up to its `>`.
fn tag(text: &str) -> Option<(Tag<'_>, &str)> {
    let ends = |c: char| c.is_whitespace() || matches!(c, '/' | '>' | '=');
    let name_of = |t: &str| {
        let end = t.find(ends)?;
        // Whatever is a name here is sent back to the client later.
        let bad = |c: char| c.is_control() || matches!(c, '<' | '&' | '"' | '\'');
        (end > 0 && !t[..end].contains(bad)).then_some(end)
    };
    let end = name_of(text)?;
    let (name, mut rest) = text.split_at(end);
    let mut attributes = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix("/>") {
            let closed = true;
            return Some((
                Tag {
                    name,
                    attributes,
                    closed,
                },
                r,
            ));
        }
        if let Some(r) = rest.strip_prefix('>') {
            let closed = false;
            return Some((
                Tag {
                    name,
                    attributes,
                    closed,
                },
                r,
            ));
        }
        if attributes.len() >= MAX_ATTRIBUTES {
            return None;
        }
        let end = name_of(rest)?;
        let (attribute, r) = rest.split_at(end);
        let r = r.trim_start().strip_prefix('=')?.trim_start();
        let quote = r.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, r) = r[1..].split_once(quote)?;
        attributes.push((attribute, value));
        rest = r;
    }
}

/// The five things that XML can always say in another way, and characters by their number.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let (what, r) = rest[at + 1..].split_once(';')?;
        out.push(match what {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = what.strip_prefix('#')?;
                let n = match n.strip_prefix('x') {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => n.parse().ok()?,
                };
                char::from_u32(n)?
            }
        });
        rest = r;
    }
    out.push_str(rest);
    Some(out)
}

/// Text as it has to be written into XML. Control characters cannot be in there at all.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(body: &str) -> Option<Vec<String>> {
        let all = elements(body.as_bytes())?;
        let one = |e: Element| format!("{}{{{}}}{}", "-".repeat(e.depth), e.ns, e.name);
        Some(all.into_iter().map(one).collect())
    }

    #[test]
    fn requests_of_real_clients_are_understood() {
        // Finder.
        let finder = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:">
<D:prop>
<D:getlastmodified/>
<D:getcontentlength/>
<D:resourcetype/>
</D:prop>
</D:propfind>
"#;
        assert_eq!(
            names(finder).unwrap(),
            [
                "{DAV:}propfind",
                "-{DAV:}prop",
                "--{DAV:}getlastmodified",
                "--{DAV:}getcontentlength",
                "--{DAV:}resourcetype"
            ]
        );
        // Another prefix, a default namespace, and one of its own further in.
        let other = "\u{feff}<propfind xmlns='DAV:' xmlns:oc=\"http://owncloud.org/ns\"><!-- <x> -->\
                     <prop><oc:id ></oc:id><size xmlns=\"a&amp;b\" /><getetag></getetag></prop></propfind>";
        assert_eq!(
            names(other).unwrap(),
            [
                "{DAV:}propfind",
                "-{DAV:}prop",
                "--{http://owncloud.org/ns}id",
                "--{a&b}size",
                "--{DAV:}getetag"
            ]
        );
        let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:owner>\
                    <D:href>http://example.org/a?b&amp;c</D:href> text <![CDATA[<b>]]></D:owner></D:lockinfo>";
        assert_eq!(names(lock).unwrap().len(), 5);
    }

    #[test]
    fn anything_else_is_refused() {
        let deep = "<a>".repeat(40) + &"</a>".repeat(40);
        let many = format!("<a>{}</a>", "<b/>".repeat(300));
        let long = format!("<{}/>", "a".repeat(257));
        let space = format!("<a xmlns=\"{}\"/>", "b".repeat(257));
        let attributes = format!("<a {}/>", "b=\"\" ".repeat(65));
        for bad in [
            "",
            "   ",
            "hello",
            "<",
            "<a",
            "<a>",
            "<a></b>",
            "</a>",
            "<a></a><b></b>",
            "<a/>x",
            "x<a/>",
            "<a b></a>",
            "<a b=c></a>",
            "<a b=\"c></a>",
            "<x:a/>",
            "<a:b:c xmlns:a=\"n\"/>",
            "<a xmlns=\"&bad;\"/>",
            "<!DOCTYPE a [<!ENTITY b \"bbbb\">]><a>&b;</a>",
            "<a><!-- </a>",
            "<a\0/>",
            "<a&b/>",
            deep.as_str(),
            many.as_str(),
            long.as_str(),
            space.as_str(),
            attributes.as_str(),
        ] {
            let short: String = bad.chars().take(40).collect();
            assert_eq!(names(bad), None, "{short}");
        }
        assert_eq!(elements(b"<a>\xff</a>"), None);
    }

    #[test]
    fn whatever_is_written_can_be_read_again() {
        assert_eq!(
            escape("a<b>&\"c'\u{1}\n"),
            "a&lt;b&gt;&amp;&quot;c&apos;\u{fffd}\u{fffd}"
        );
        for s in ["", "a & b", "<x y='z'>", "Müller 한국어 🎉"] {
            assert_eq!(unescape(&escape(s)).as_deref(), Some(s));
        }
        assert_eq!(unescape("&#65;&#x42;").as_deref(), Some("AB"));
    }

    /// Bytes that are cut or changed anywhere must never stop the program.
    #[test]
    fn broken_requests_do_no_harm() {
        let good =
            "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><!-- é --><D:prop><D:getetag/>\
                    <x xmlns=\"ü\">&amp;</x></D:prop></D:propfind>"
                .as_bytes();
        for at in 0..good.len() {
            elements(&good[..at]);
            for b in [0u8, b'<', b'>', b'"', b'&', b'/', b':', 0xc3, 0xff] {
                let mut bad = good.to_vec();
                bad[at] = b;
                elements(&bad);
            }
        }
    }
}
