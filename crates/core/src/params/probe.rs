//! Building a request with guessed names in it, and reducing its response to what can be
//! compared: see [`build`] and [`Print`].

use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::RawRequest;
use crate::scan::active::points::form_encode;
use crate::scan::active::{rand_u64, Response};

/// Where names are guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Place {
    Query,
    /// A form body's fields, or the keys of a JSON body's top-level object.
    Body,
    Header,
    Cookie,
}

impl Place {
    pub const ALL: [Place; 4] = [Place::Query, Place::Body, Place::Header, Place::Cookie];

    pub fn as_str(self) -> &'static str {
        match self {
            Place::Query => "query",
            Place::Body => "body",
            Place::Header => "header",
            Place::Cookie => "cookie",
        }
    }

    /// Names per request to start with: what common servers take (8 KB of request line or
    /// headers, 100 headers). Calibration lowers it for a server that takes less.
    pub(super) fn batch(self) -> usize {
        match self {
            Place::Query => 200,
            Place::Body => 400,
            Place::Header => 50,
            Place::Cookie => 120,
        }
    }
}

/// How a body takes another field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyKind {
    Form,
    Json,
}

/// The body's kind, or why names can't be guessed in it.
pub(super) fn body_kind(request: &RawRequest) -> Result<BodyKind, &'static str> {
    let head = request.head().map_err(|_| "the request's head can't be read")?;
    let header = |n: &str| head.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str());
    let body = request.body();
    if body.is_empty() {
        return Err("the request has no body");
    }
    if header("transfer-encoding").is_some() || header("content-encoding").is_some() {
        return Err("the body is chunked or compressed");
    }
    let kind = header("content-type").unwrap_or("").to_ascii_lowercase();
    if kind.contains("x-www-form-urlencoded") {
        return Ok(BodyKind::Form);
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(_)) => Ok(BodyKind::Json),
        _ => Err("only form bodies and JSON objects are supported"),
    }
}

/// The names the request already has at `place`, lower case: they aren't guessed.
pub(super) fn present(request: &RawRequest, place: Place) -> BTreeSet<String> {
    let Ok(head) = request.head() else { return BTreeSet::new() };
    let form = |s: &[u8]| url::form_urlencoded::parse(s).map(|(k, _)| k.to_ascii_lowercase()).collect();
    match place {
        Place::Query => form(head.target.split_once('?').map_or("", |(_, q)| q).as_bytes()),
        Place::Header => head.headers.iter().map(|(k, _)| k.to_ascii_lowercase()).collect(),
        Place::Cookie => {
            crate::auth::request_cookies(request.as_bytes()).into_iter().map(|(k, _)| k.to_ascii_lowercase()).collect()
        }
        Place::Body => match body_kind(request) {
            Ok(BodyKind::Form) => form(request.body()),
            Ok(BodyKind::Json) => match serde_json::from_slice(request.body()) {
                Ok(Value::Object(m)) => m.keys().map(|k| k.to_ascii_lowercase()).collect(),
                _ => BTreeSet::new(),
            },
            Err(_) => BTreeSet::new(),
        },
    }
}

/// What a guessed name is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Given {
    /// A random value of its own, so one that comes back says which name it was given to.
    Canary,
    /// `1`, or `true` in JSON: what switches like `debug` and `isAdmin` look for.
    On,
}

/// A guessed name and its value.
#[derive(Debug, Clone)]
pub(super) struct Pair {
    pub name: String,
    pub value: String,
}

impl Pair {
    pub fn new(name: &str, given: Given) -> Pair {
        let value = match given {
            Given::Canary => canary(),
            Given::On => "1".into(),
        };
        Pair { name: name.into(), value }
    }
}

/// A random token no page has by itself: `bpq` and nine letters or digits.
pub(super) fn canary() -> String {
    let mut n = rand_u64();
    let tail: String = (0..9)
        .map(|_| {
            let c = char::from_digit((n % 36) as u32, 36).expect("a base-36 digit");
            n /= 36;
            c
        })
        .collect();
    format!("bpq{tail}")
}

/// `request` with `pairs` added at `place`, and `buster` (a name) added to its query.
pub(super) fn build(request: &RawRequest, place: Place, pairs: &[Pair], buster: Option<&str>) -> RawRequest {
    let mut req = request.clone();
    let form = |pairs: &[Pair]| {
        pairs.iter().map(|p| format!("{}={}", form_encode(&p.name), form_encode(&p.value))).collect::<Vec<_>>()
    };
    let mut query = buster.map(|b| vec![format!("{b}={b}")]).unwrap_or_default();
    match place {
        _ if pairs.is_empty() => {}
        Place::Query => query.extend(form(pairs)),
        Place::Header => {
            for p in pairs {
                req = req.set_header(&p.name, &p.value);
            }
        }
        Place::Cookie => {
            let given = req
                .head()
                .ok()
                .and_then(|h| h.headers.into_iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).map(|(_, v)| v));
            let mut cookies: Vec<String> = given.into_iter().filter(|v| !v.trim().is_empty()).collect();
            cookies.extend(pairs.iter().map(|p| format!("{}={}", p.name, p.value)));
            req = req.set_header("Cookie", &cookies.join("; "));
        }
        Place::Body => {
            let (head, body) = req.split();
            let mut out = head.to_vec();
            match body_kind(&req) {
                Ok(BodyKind::Json) => {
                    // Put in as text, so the rest of the body keeps its bytes.
                    let at = body.iter().position(|&b| b == b'{').map_or(0, |i| i + 1);
                    let empty = body[at..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'}');
                    let added: Vec<String> = pairs
                        .iter()
                        .map(|p| {
                            let value = if p.value == "1" { Value::Bool(true) } else { Value::from(p.value.as_str()) };
                            format!("{}:{value}", Value::from(p.name.as_str()))
                        })
                        .collect();
                    out.extend_from_slice(&body[..at]);
                    out.extend_from_slice(added.join(",").as_bytes());
                    if !empty {
                        out.push(b',');
                    }
                    out.extend_from_slice(&body[at..]);
                }
                _ => {
                    out.extend_from_slice(body);
                    if !body.is_empty() {
                        out.push(b'&');
                    }
                    out.extend_from_slice(form(pairs).join("&").as_bytes());
                }
            }
            req = RawRequest::from_bytes(out).update_content_length();
        }
    }
    if query.is_empty() {
        return req;
    }
    add_query(&req, &query.join("&"))
}

fn add_query(request: &RawRequest, more: &str) -> RawRequest {
    let bytes = request.as_bytes();
    let end = bytes.iter().position(|&b| b == b'\n').unwrap_or(bytes.len());
    let line = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return request.clone();
    };
    let target = target.split('#').next().unwrap_or(target);
    let sep = match target.split_once('?') {
        None => "?",
        Some((_, "")) => "",
        Some(_) => "&",
    };
    let mut out = format!("{method} {target}{sep}{more} {rest}").into_bytes();
    out.extend_from_slice(&bytes[end..]);
    RawRequest::from_bytes(out)
}

/// What about a response is compared. Each is a number that is the same for two responses
/// that are alike in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Feature {
    Status,
    Redirect,
    ContentType,
    HeaderNames,
    Cookies,
    /// The tags of an HTML page in order, or the key paths of a JSON body.
    Structure,
    Lines,
    Words,
    Text,
}

const FEATURES: [Feature; 9] = [
    Feature::Status,
    Feature::Redirect,
    Feature::ContentType,
    Feature::HeaderNames,
    Feature::Cookies,
    Feature::Structure,
    Feature::Lines,
    Feature::Words,
    Feature::Text,
];

/// How often one value came back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Echo {
    pub headers: usize,
    pub body: usize,
}

/// A response reduced to what tells it from another.
#[derive(Debug, Clone)]
pub(super) struct Print {
    features: [u64; FEATURES.len()],
    pub status: u16,
    pub length: usize,
    pub location: Option<String>,
    header_names: BTreeSet<String>,
    cookies: BTreeSet<String>,
    /// The values that came back.
    pub echoes: HashMap<String, Echo>,
    /// The text around the first value that came back in the body or, failing that, a header.
    pub echo_text: Option<String>,
    /// The response says it came from a cache.
    pub cache_hit: bool,
}

const MARK: &str = "\u{1}";

static CANARY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)bpq[0-9a-z]{9}").expect("a fixed pattern"));
/// A name with a value it was given, as pages that show the request back have it: in a URL, a
/// form, JSON, a header list. Taken out of what is compared, as each request has other names.
static ECHOED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"["']?[\w.\-$\[\]\x01%]{1,80}["']?(?:=|%3[dD]|\s*=>\s*|\s*:\s*)["']?(?:\x01|(?:1|true)\b)["']?(?:&amp;|&|%26|,\s?|;\s?)?"#,
    )
    .expect("a fixed pattern")
});
static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"</?([a-zA-Z][\w-]*)").expect("a fixed pattern"));

fn hash(v: impl Hash) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn neutral(text: &str) -> String {
    ECHOED.replace_all(&CANARY.replace_all(text, MARK), "").into_owned()
}

fn key_paths(v: &Value, at: &str, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                let path = format!("{at}.{k}");
                key_paths(v, &path, out);
                out.insert(path);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| key_paths(v, &format!("{at}[]"), out)),
        _ => {}
    }
}

/// Whether a response's headers say a cache answered.
fn from_cache(r: &Response) -> bool {
    r.header("age").and_then(|a| a.trim().parse::<u64>().ok()).is_some_and(|a| a > 0)
        || r.headers.iter().any(|(k, v)| {
            let k = k.to_ascii_lowercase();
            k.contains("cache") && k != "cache-control" && {
                let v = v.to_ascii_lowercase();
                v.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "hit")
            }
        })
}

impl Print {
    pub fn of(r: &Response) -> Print {
        let head = r.head_text();
        let body = r.body_str();
        let mut echoes: HashMap<String, Echo> = HashMap::new();
        for m in CANARY.find_iter(&head) {
            echoes.entry(m.as_str().to_ascii_lowercase()).or_default().headers += 1;
        }
        for m in CANARY.find_iter(body) {
            echoes.entry(m.as_str().to_ascii_lowercase()).or_default().body += 1;
        }
        let echo_text = CANARY.find(body).map(|m| around(body, m.start(), m.end())).or_else(|| {
            let m = CANARY.find(&head)?;
            head.lines().find(|l| l.contains(m.as_str())).map(str::to_string)
        });

        let text = neutral(body);
        let structure = match serde_json::from_str::<Value>(text.trim()) {
            Ok(v) if v.is_object() || v.is_array() => {
                let mut paths = BTreeSet::new();
                key_paths(&v, "", &mut paths);
                hash(paths)
            }
            _ => hash(TAG.captures_iter(&text).map(|c| c[1].to_ascii_lowercase()).collect::<Vec<_>>()),
        };
        let header_names: BTreeSet<String> = r.headers.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        let cookies: BTreeSet<String> =
            r.headers_named("set-cookie").filter_map(|v| v.split('=').next()).map(|n| neutral(n.trim())).collect();
        let location = r.header("location").map(str::to_string);
        Print {
            features: [
                r.status as u64,
                hash(location.as_deref().map(neutral)),
                hash(r.content_type()),
                hash(&header_names),
                hash(&cookies),
                structure,
                text.lines().count() as u64,
                text.split_whitespace().count() as u64,
                hash(&text),
            ],
            status: r.status,
            length: r.body.len(),
            location,
            header_names,
            cookies,
            echoes,
            echo_text,
            cache_hit: from_cache(r),
        }
    }

    pub fn echo(&self, value: &str) -> Echo {
        self.echoes.get(value).copied().unwrap_or_default()
    }
}

/// The text around `start..end`, on one line.
fn around(text: &str, start: usize, end: usize) -> String {
    let from = text[..start].char_indices().rev().nth(40).map_or(0, |(i, _)| i);
    let to = text[end..].char_indices().nth(40).map_or(text.len(), |(i, _)| end + i);
    text[from..to].split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the site does with names that mean nothing to it: the features no made-up name
/// changes, and how often it sends any value back.
#[derive(Debug, Clone)]
pub(super) struct Profile {
    stable: [Option<u64>; FEATURES.len()],
    pub echo: Echo,
}

impl Profile {
    /// Learned from responses to requests with made-up names only.
    pub fn learn(prints: &[Print]) -> Profile {
        let mut stable = [None; FEATURES.len()];
        for (i, s) in stable.iter_mut().enumerate() {
            let first = prints.first().map(|p| p.features[i]);
            *s = first.filter(|f| prints.iter().all(|p| p.features[i] == *f));
        }
        let most = |of: fn(&Echo) -> usize| prints.iter().flat_map(|p| p.echoes.values()).map(of).max().unwrap_or(0);
        Profile { stable, echo: Echo { headers: most(|e| e.headers), body: most(|e| e.body) } }
    }

    /// The features in which `p` differs from every response to made-up names.
    pub fn changes(&self, p: &Print) -> Vec<Feature> {
        (0..FEATURES.len())
            .filter(|&i| self.stable[i].is_some_and(|s| s != p.features[i]))
            .map(|i| FEATURES[i])
            .collect()
    }

    /// Whether `value` came back more often than a made-up name's does.
    pub fn echoed(&self, p: &Print, value: &str) -> bool {
        let e = p.echo(value);
        e.headers > self.echo.headers || e.body > self.echo.body
    }

    /// The status made-up names get, if it is always the same.
    pub fn status(&self) -> Option<u16> {
        self.stable[0].and_then(|s| u16::try_from(s).ok())
    }

    /// Features that say little about the page: nothing but these was the same twice.
    pub fn varies(&self) -> bool {
        self.stable[5..].iter().all(Option::is_none)
    }
}

/// `changes`, in words, from the response without the name to the one with it.
pub(super) fn describe(changes: &[Feature], without: &Print, with: &Print) -> Vec<String> {
    let mut out = Vec::new();
    let added = |a: &BTreeSet<String>, b: &BTreeSet<String>| b.difference(a).cloned().collect::<Vec<_>>().join(", ");
    for c in changes {
        match c {
            Feature::Status => out.push(format!("status {} instead of {}", with.status, without.status)),
            Feature::Redirect => out.push(match &with.location {
                Some(l) => format!("redirects to {l}"),
                None => "no redirect".into(),
            }),
            Feature::ContentType => out.push("another content type".into()),
            Feature::HeaderNames => {
                let (new, gone) = (
                    added(&without.header_names, &with.header_names),
                    added(&with.header_names, &without.header_names),
                );
                if !new.is_empty() {
                    out.push(format!("adds response headers: {new}"));
                }
                if !gone.is_empty() {
                    out.push(format!("drops response headers: {gone}"));
                }
            }
            Feature::Cookies => {
                let new = added(&without.cookies, &with.cookies);
                out.push(if new.is_empty() { "sets other cookies".into() } else { format!("sets cookies: {new}") });
            }
            _ => {}
        }
    }
    let body = |f: &Feature| matches!(f, Feature::Structure | Feature::Lines | Feature::Words | Feature::Text);
    if changes.iter().any(body) {
        out.push(format!("changes the body ({} bytes instead of {})", with.length, without.length));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn print(head: &str, body: &str) -> Print {
        let raw = format!("HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\r\n{body}", body.len());
        Print::of(&Response::parse(Vec::new(), raw.into_bytes(), std::time::Duration::ZERO).unwrap())
    }

    fn pairs(names: &[&str], given: Given) -> Vec<Pair> {
        names.iter().map(|n| Pair::new(n, given)).collect()
    }

    #[test]
    fn names_go_in_each_place() {
        let get = RawRequest::from_bytes(b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\n\r\n".to_vec());
        let on = pairs(&["a[b]", "c"], Given::On);
        let text = |r: RawRequest| String::from_utf8(r.into_bytes()).unwrap();
        assert!(text(build(&get, Place::Query, &on, None)).starts_with("GET /a?x=1&a%5Bb%5D=1&c=1 HTTP/1.1\r\n"));
        assert!(text(build(&get, Place::Cookie, &on, Some("cb"))).contains("GET /a?x=1&cb=cb HTTP"));
        assert!(text(build(&get, Place::Cookie, &on, None)).contains("Cookie: s=1; a[b]=1; c=1\r\n"));
        assert!(text(build(&get, Place::Header, &on, None)).contains("\r\nc: 1\r\n"));

        let post = |ct: &str, body: &str| {
            let head = format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: {ct}\r\nContent-Length: {}", body.len());
            RawRequest::from_bytes(format!("{head}\r\n\r\n{body}").into_bytes())
        };
        let json = text(build(&post("application/json", "{ \"n\": 1.50}"), Place::Body, &on, None));
        assert!(json.ends_with("{\"a[b]\":true,\"c\":true, \"n\": 1.50}"), "{json}");
        assert!(json.contains("Content-Length: 33\r\n"), "{json}");
        let json = text(build(&post("application/json", "{}"), Place::Body, &on, None));
        assert!(json.ends_with("{\"a[b]\":true,\"c\":true}"), "{json}");
        let form = text(build(&post("application/x-www-form-urlencoded", "q=1"), Place::Body, &on, None));
        assert!(form.ends_with("\r\n\r\nq=1&a%5Bb%5D=1&c=1"), "{form}");
        assert!(body_kind(&post("text/xml", "<a/>")).is_err());
    }

    #[test]
    fn a_page_that_shows_its_url_back_is_the_same_page() {
        let page = |names: &[&str]| {
            let q: Vec<String> =
                pairs(names, Given::Canary).iter().map(|p| format!("{}={}", p.name, p.value)).collect();
            print("", &format!("<a href=\"/s?{}\">again</a> <p>hello</p>", q.join("&amp;")))
        };
        let profile = Profile::learn(&[page(&["zq"]), page(&["kkw", "pqx"])]);
        assert_eq!(profile.changes(&page(&["debug", "id", "x-y"])), []);
        assert_eq!(profile.echo.body, 1);
    }

    #[test]
    fn a_value_sent_back_more_often_than_others_is_a_signal() {
        let profile = Profile::learn(&[print("", "a"), print("", "a")]);
        let v = canary();
        let p = print("", &format!("a <b>{}</b>", v.to_uppercase()));
        assert!(profile.echoed(&p, &v));
        assert!(!profile.echoed(&p, &canary()));
        assert!(p.echo_text.unwrap().contains("<b>"));
    }

    #[test]
    fn what_changes_by_itself_is_not_compared() {
        let profile = Profile::learn(&[print("", "<p>t 111</p>"), print("", "<p>t 222</p>")]);
        assert_eq!(profile.changes(&print("", "<p>t 333</p>")), []);
        let changed = profile.changes(&print("", "<p>t 333</p><i>debug on</i>"));
        assert!(changed.contains(&Feature::Structure) && changed.contains(&Feature::Words), "{changed:?}");
    }

    #[test]
    fn a_cache_says_so() {
        assert!(print("Age: 12\r\n", "").cache_hit);
        assert!(print("X-Cache: HIT from edge\r\n", "").cache_hit);
        assert!(print("CF-Cache-Status: HIT\r\n", "").cache_hit);
        assert!(!print("X-Cache: MISS\r\nAge: 0\r\nCache-Control: max-age=5\r\n", "").cache_hit);
    }
}
