//! The names to guess: those the site itself uses, from the project's history, then the
//! built-in word lists.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::Place;
use crate::error::Result;
use crate::store::Store;

/// Rows of the host's history read for names, newest first, and the most names taken.
const ROWS: usize = 400;
const MOST: usize = 2000;
/// The most of one body read for names.
const BODY: usize = 512 * 1024;

/// Headers that frame the message, pick the site or carry the login. A guess at one breaks the
/// request rather than telling anything about the application.
const NOT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "http2-settings",
    "expect",
    "accept-encoding",
    "authorization",
    "proxy-authorization",
    "cookie",
    "range",
    "if-range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];

static DESTRUCTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)delete|remove|destroy|erase|purge|wipe|truncate|uninstall|(^|[_\-.])(del|drop|rm|kill|exec|execute|cmd)($|[_\-.])|shutdown|reboot|restart|reset|log_?-?out|sign_?-?out|revoke|deactivate|disable|unsubscribe",
    )
    .expect("a fixed pattern")
});

/// Whether a name sounds like it does something that can't be undone.
pub(super) fn destructive(name: &str) -> bool {
    DESTRUCTIVE.is_match(name)
}

/// Whether `name` can go in a request at `place`.
pub(super) fn usable(name: &str, place: Place) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    !name.is_empty()
        && name.len() <= 80
        && match place {
            Place::Header => name.bytes().all(token) && !NOT_HEADERS.contains(&name.to_ascii_lowercase().as_str()),
            Place::Cookie => name.bytes().all(|b| b.is_ascii_graphic() && !b"=;,\"\\".contains(&b)),
            Place::Query | Place::Body => name.bytes().all(|b| b.is_ascii_graphic()),
        }
}

/// The parameter names a page or script holds: form fields, JSON keys, names in links, and
/// what scripts read off a URL's query.
pub(super) fn in_text(text: &str, add: &mut impl FnMut(&str)) {
    static FOUND: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r#"(?:\bname\s*=\s*["']?([A-Za-z_][\w.\-\[\]]{0,39}))"#,
            r#"|(?:["']([A-Za-z_][\w\-]{0,39})["']\s*:)"#,
            r#"|(?:(?:[?&]|&amp;)([A-Za-z_][\w.\-\[\]]{0,39})=)"#,
            r#"|(?:\.(?:get|has|getAll|append|set)\(\s*["']([A-Za-z_][\w.\-\[\]]{0,39})["'])"#,
        ))
        .expect("a fixed pattern")
    });
    for c in FOUND.captures_iter(text) {
        if let Some(m) = c.iter().skip(1).flatten().next() {
            add(m.as_str());
        }
    }
}

/// The names `host`'s recorded requests and responses use, the most used first.
pub(super) fn from_history(store: &Store, host: &str) -> Result<Vec<String>> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    {
        let mut add = |n: &str| {
            // A test value of ours in an earlier run's rows is not the site's name.
            if !n.to_ascii_lowercase().starts_with("bpq") {
                *count.entry(n.to_string()).or_default() += 1;
            }
        };
        store.recent_texts(host, ROWS, BODY, |query, body, answer| {
            for part in [query, body] {
                for (k, _) in url::form_urlencoded::parse(part.as_bytes()).filter(|(k, _)| k.len() <= 40) {
                    if k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                        add(&k);
                    }
                }
            }
            in_text(body, &mut add);
            in_text(answer, &mut add);
        })?;
    }
    let mut names: Vec<(String, usize)> = count.into_iter().collect();
    names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(names.into_iter().take(MOST).map(|(n, _)| n).collect())
}

impl Store {
    /// The query string, request body and response body (as text, up to `most` bytes) of the
    /// last `rows` requests to `host`, without those that guessed names.
    fn recent_texts(&self, host: &str, rows: usize, most: usize, mut each: impl FnMut(&str, &str, &str)) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT coalesce(query, ''), substr(coalesce(req_body_text, ''), 1, ?3), \
                    substr(coalesce(resp_body_text, ''), 1, ?3)
             FROM history WHERE host = ?1 AND source NOT IN ('params', 'fuzz', 'scan') ORDER BY id DESC LIMIT ?2",
        )?;
        let mut found = stmt.query(rusqlite::params![host, rows as i64, most as i64])?;
        while let Some(row) = found.next()? {
            let text = |i| row.get::<_, String>(i);
            each(&text(0)?, &text(1)?, &text(2)?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_gives_its_names() {
        let mut names = Vec::new();
        let page = r#"<input name="user[id]"><a href="/x?tab=1&amp;sortBy=2">{"isAdmin": false}
            new URLSearchParams(location.search).get('previewMode')"#;
        in_text(page, &mut |n| names.push(n.to_string()));
        assert_eq!(names, ["user[id]", "tab", "sortBy", "isAdmin", "previewMode"]);
    }

    #[test]
    fn names_that_break_the_request_or_destroy_things_are_left_out() {
        assert!(!usable("Host", Place::Header) && !usable("Content-Length", Place::Header));
        assert!(!usable("a b", Place::Header) && !usable("a:b", Place::Header));
        assert!(usable("X-Forwarded-Host", Place::Header));
        assert!(!usable("a;b", Place::Cookie) && usable("a[b]", Place::Query));
        for n in ["delete", "do_remove", "logout", "sign-out", "resetAll", "cmd", "drop"] {
            assert!(destructive(n), "{n}");
        }
        for n in ["debug", "id", "command", "dropdown", "model", "execution"] {
            assert!(!destructive(n), "{n}");
        }
    }
}
