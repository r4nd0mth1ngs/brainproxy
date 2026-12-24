//! The endpoints a site's recorded scripts and pages mention, and which of them nothing has
//! requested yet. Nothing is sent: it reads the project's history.
//!
//! Paths come from the crawler's own reading of scripts (template literals, base URLs), run on
//! script files, inline scripts and the original sources inside source maps. Beside each path is
//! what the code around it says: the method, and the names of the query and body fields it sends.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::crawl::{interpolate, is_static, script_paths, window};
use crate::error::Result;
use crate::guard::Guard;
use crate::store::Store;

/// The most places an endpoint is listed as found in.
const MOST_SOURCES: usize = 5;

/// What to list.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Only endpoints on this host.
    pub host: Option<String>,
    /// Only endpoints nothing has requested.
    pub unrequested: bool,
}

/// Where an endpoint is mentioned.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mention {
    pub history_id: i64,
    pub url: String,
    /// The original file, for one read from a source map.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub method: String,
    /// `{x}` stands for a value the script puts in.
    pub url: String,
    /// The query and body fields the script sends.
    pub params: BTreeSet<String>,
    pub requested: bool,
    /// The status of the last request to it.
    pub status: Option<u16>,
    pub found_in: Vec<Mention>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Endpoints {
    pub endpoints: Vec<Endpoint>,
    pub scripts_read: usize,
    /// Hosts the scripts call that the engagement scope doesn't list.
    pub out_of_scope_hosts: BTreeSet<String>,
}

/// One path in a script, with what the code around it says.
struct Call {
    url: Url,
    method: String,
    params: BTreeSet<String>,
}

/// Lists what the recorded scripts call: endpoints on hosts `guard` lists, and on the page's own
/// host when it may be in scope (a scope of addresses only lists no names).
pub fn list(store: &Store, options: &Options, guard: &Guard) -> Result<Endpoints> {
    let mut out = Endpoints::default();
    let mut found: BTreeMap<(String, String), Endpoint> = BTreeMap::new();
    let mut read: HashSet<u64> = HashSet::new();
    store.scripts(|row| {
        // The same bundle is often recorded many times.
        if !read.insert(crate::crawl::body_hash(row.body.as_bytes())) {
            return;
        }
        for (file, code) in sources(&row) {
            out.scripts_read += 1;
            for call in calls(&row.base, &code) {
                let (Some(host), Some(port)) = (call.url.host_str(), call.url.port_or_known_default()) else {
                    continue;
                };
                let own = row.base.host_str() == Some(host) && guard.may_allow(host, port);
                if !own && !guard.lists_name(host, Some(port)) {
                    out.out_of_scope_hosts.insert(host.to_string());
                    continue;
                }
                if options.host.as_deref().is_some_and(|h| !h.eq_ignore_ascii_case(host)) {
                    continue;
                }
                let url = template(&call.url);
                let entry = found.entry((url.clone(), call.method.clone())).or_insert_with(|| Endpoint {
                    method: call.method.clone(),
                    url,
                    params: BTreeSet::new(),
                    requested: false,
                    status: None,
                    found_in: Vec::new(),
                });
                entry.params.extend(call.params);
                let mention = Mention { history_id: row.id, url: row.url.clone(), file: file.clone() };
                if entry.found_in.len() < MOST_SOURCES && !entry.found_in.contains(&mention) {
                    entry.found_in.push(mention);
                }
            }
        }
    })?;

    let mut endpoints: Vec<Endpoint> = found.into_values().collect();
    store.requested(|method, url, status| {
        for e in endpoints.iter_mut().filter(|e| e.method.eq_ignore_ascii_case(method) && matches(&e.url, url)) {
            e.requested = true;
            e.status = status.or(e.status);
        }
    })?;
    endpoints.retain(|e| !(options.unrequested && e.requested));
    out.endpoints = endpoints;
    Ok(out)
}

/// `url` without its query, its placeholders readable.
fn template(url: &Url) -> String {
    let path = url.path().replace("%7Bx%7D", "{x}").replace("%7B", "{").replace("%7D", "}");
    format!("{}{path}", url.origin().ascii_serialization())
}

/// Whether a requested URL (without its query) is one of `template`'s, in which a segment with a
/// placeholder stands for any.
fn matches(template: &str, url: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (template.split('/').collect(), url.split('/').collect());
    a.len() == b.len()
        && a.iter().zip(&b).all(|(t, u)| match t.split_once('{') {
            Some((before, _)) => !u.is_empty() && u.starts_with(before),
            None => t == u,
        })
}

struct Script {
    id: i64,
    url: String,
    /// What its paths are relative to: the page that loaded it, as a script on a CDN calls the
    /// site it runs on.
    base: Url,
    kind: Kind,
    body: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Script,
    Page,
    SourceMap,
}

/// The code in a recorded response: the script itself, a page's inline scripts, or the original
/// files of a source map with their names.
fn sources(row: &Script) -> Vec<(Option<String>, String)> {
    static INLINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").expect("a fixed pattern"));
    match row.kind {
        Kind::Script => vec![(None, row.body.clone())],
        Kind::Page => {
            let code: Vec<&str> = INLINE
                .captures_iter(&row.body)
                .filter_map(|c| c.get(2))
                .map(|m| m.as_str().trim())
                .filter(|s| !s.is_empty())
                .collect();
            if code.is_empty() {
                Vec::new()
            } else {
                vec![(None, code.join("\n;\n"))]
            }
        }
        Kind::SourceMap => {
            let Ok(map) = serde_json::from_str::<Value>(&row.body) else { return Vec::new() };
            let names = map["sources"].as_array().cloned().unwrap_or_default();
            let code = map["sourcesContent"].as_array().cloned().unwrap_or_default();
            code.into_iter()
                .enumerate()
                .filter_map(|(i, c)| {
                    let name = names.get(i).and_then(Value::as_str).unwrap_or_default().to_string();
                    // A library's own code calls nothing of the site's.
                    if name.contains("node_modules/") || name.contains("webpack/") {
                        return None;
                    }
                    Some((Some(name), c.as_str()?.to_string()))
                })
                .collect()
        }
    }
}

/// The endpoints `code` calls.
fn calls(base: &Url, code: &str) -> Vec<Call> {
    static ABSOLUTE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"["'`](https?://[A-Za-z0-9.\-]+(?::\d{1,5})?/[A-Za-z0-9_\-./{}:~%]{1,150}(?:\?[^"'`\s]{0,200})?)["'`]"#,
        )
        .expect("a fixed pattern")
    });
    let (text, interpolated) = interpolate(code);
    let mut found: Vec<(Url, Range<usize>, Option<&'static str>)> = script_paths(base, &text, &interpolated);
    for c in ABSOLUTE.captures_iter(&text) {
        if let (Some(whole), Ok(url)) = (c.get(0), Url::parse(&c[1])) {
            found.push((url, whole.range(), crate::crawl::method_hint(&text, whole.range())));
        }
    }
    found
        .into_iter()
        .filter(|(url, _, _)| {
            !is_static(url) && ![".js", ".mjs", ".css", ".map"].iter().any(|e| url.path().ends_with(e))
        })
        .map(|(url, at, hint)| {
            let mut params: BTreeSet<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
            params.extend(fields(&text, at.end));
            params.retain(|p| !p.is_empty() && !p.contains('{'));
            Call { method: hint.unwrap_or("GET").to_string(), url, params }
        })
        .collect()
}

/// The names in the object a call sends, right after its path: `post("/x", {a: 1, b})`,
/// `fetch("/x", {body: JSON.stringify({a, b})})`, `axios({url: "/x", params: {a: 1}})`.
fn fields(text: &str, after: usize) -> BTreeSet<String> {
    static SENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^(?:\s*,\s*\{([^{}]{1,400})\}|[^;]{0,200}?(?:JSON\.stringify\(|\b(?:data|params|body)\s*:)\s*\{([^{}]{1,400})\})"#,
        )
        .expect("a fixed pattern")
    });
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:^|,)\s*["']?([A-Za-z_$][\w$\-]{0,49})["']?\s*(?::|,|$)"#).expect("a fixed pattern")
    });
    // The options of the call itself, not what it sends.
    const OPTIONS: &[&str] = &[
        "method",
        "headers",
        "body",
        "credentials",
        "mode",
        "cache",
        "signal",
        "redirect",
        "url",
        "data",
        "params",
        "type",
        "dataType",
        "contentType",
        "success",
        "error",
        "responseType",
        "withCredentials",
        "timeout",
        "observe",
        "async",
        "crossDomain",
        "beforeSend",
        "complete",
        "processData",
        "baseURL",
        "keepalive",
    ];
    let Some(c) = SENT.captures(window(text, after, after.saturating_add(700))) else { return BTreeSet::new() };
    let (object, options) = match (c.get(1), c.get(2)) {
        (Some(m), _) => (m.as_str(), true),
        (_, Some(m)) => (m.as_str(), false),
        _ => return BTreeSet::new(),
    };
    // Each name's separator is the next one's start, so step from comma to comma.
    let names = object.split(',').filter_map(|part| NAME.captures(part)).map(|c| c[1].to_string());
    names.filter(|n| !(options && OPTIONS.contains(&n.as_str()))).collect()
}

impl Store {
    /// The recorded scripts, pages and source maps, newest first.
    fn scripts(&self, mut each: impl FnMut(Script)) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT id, url, lower(coalesce(resp_content_type, '')), header(req_headers, 'referer'), resp_body_text
             FROM history
             WHERE status = 200 AND resp_body_text IS NOT NULL AND source NOT IN ('params', 'fuzz', 'scan')
               AND (resp_content_type LIKE '%javascript%' OR resp_content_type LIKE '%html%' OR path LIKE '%.js.map')
             ORDER BY id DESC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let (id, url): (i64, String) = (row.get(0)?, row.get(1)?);
            let (ct, referer): (String, Option<String>) = (row.get(2)?, row.get(3)?);
            let Ok(own) = Url::parse(&url) else { continue };
            let kind = if ct.contains("html") {
                Kind::Page
            } else if ct.contains("javascript") {
                Kind::Script
            } else {
                Kind::SourceMap
            };
            let page = referer.filter(|_| kind != Kind::Page).and_then(|r| Url::parse(&r).ok());
            each(Script { id, url, base: page.unwrap_or(own), kind, body: row.get(4)? });
        }
        Ok(())
    }

    /// Every method and URL (without its query) requested, oldest first, with its status.
    fn requested(&self, mut each: impl FnMut(&str, &str, Option<u16>)) -> Result<()> {
        let mut stmt = self.conn.prepare("SELECT method, url, status FROM history ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut seen: HashSet<(String, String, Option<u16>)> = HashSet::new();
        while let Some(row) = rows.next()? {
            let (method, url): (String, String) = (row.get(0)?, row.get(1)?);
            let Ok(parsed) = Url::parse(&url) else { continue };
            let key = (method, template(&parsed), row.get(2)?);
            if !seen.contains(&key) {
                each(&key.0, &key.1, key.2);
                seen.insert(key);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(code: &str) -> Vec<String> {
        let base = Url::parse("https://shop.test/app/").unwrap();
        calls(&base, code)
            .into_iter()
            .map(|c| {
                let params: Vec<String> = c.params.into_iter().collect();
                format!("{} {} {}", c.method, template(&c.url), params.join(",")).trim().to_string()
            })
            .collect()
    }

    #[test]
    fn calls_give_their_method_and_the_names_they_send() {
        let one = |code: &str, want: &str| assert_eq!(found(code), [want], "{code}");
        one(r#"fetch("/api/items?page=1&size=20")"#, "GET https://shop.test/api/items page,size");
        one(r#"fetch(`/api/users/${u.id}/roles`)"#, "GET https://shop.test/api/users/{x}/roles");
        one(r#"axios.post("/api/login",{email:e,password:p})"#, "POST https://shop.test/api/login email,password");
        one(
            r#"fetch("/api/user",{method:"PATCH",headers:h,body:JSON.stringify({name:n,isAdmin}),x:1})"#,
            "PATCH https://shop.test/api/user isAdmin,name",
        );
        one(r#"$.ajax({url:"/api/find",data:{q:t}})"#, "GET https://shop.test/api/find q");
        one(r#"x.open("DELETE","/api/cart/items")"#, "DELETE https://shop.test/api/cart/items");
        one(r#"get("https://api.shop.test/v2/me")"#, "GET https://api.shop.test/v2/me");
        one(r#"fetch("/api/ping",{credentials:"include",cache:"no-store"})"#, "GET https://shop.test/api/ping");
        assert!(found(r#"import("/assets/chunk.js"); a.split("/api/x")"#).is_empty());
    }

    #[test]
    fn a_template_matches_what_was_requested() {
        assert!(matches("https://a.test/u/{x}/r", "https://a.test/u/42/r"));
        assert!(matches("https://a.test/u/v{x}", "https://a.test/u/v2"));
        assert!(!matches("https://a.test/u/{x}/r", "https://a.test/u/42"));
        assert!(!matches("https://a.test/u/{x}", "https://a.test/u/"));
    }
}
