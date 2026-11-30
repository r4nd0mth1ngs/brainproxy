//! `replay tabs`: the Replay tabs the app shows, kept in the project file so they come back
//! when it is opened again and travel with it. Only what was typed is kept (title, target,
//! request or handshake and messages, per-tab settings), never responses. Requests are
//! stored as given, auth placeholders (`«auth:...»`) included; nothing here sends anything.

use std::io::Read;
use std::path::Path;

use brainproxy_core::store::Store;
use brainproxy_core::Error;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::output::{escape_controls, Out};
use crate::ws_cmd::{OutMessage, MAX_WAIT_SECS};

/// The meta key holding the saved set (JSON): `{"v", "rev", "tabs", "active"}`.
const KEY: &str = "replay.tabs";
/// Format of the saved set. A build refuses to save over a newer one, whose fields it would drop.
/// 2 added binary WebSocket messages; a set without one is still written as 1, so 0.9.0 and
/// older keep saving it, and never drop a binary message they can't read. 3 added each tab's
/// `id`, which every save fills in: an app that merges tabs saved elsewhere by id needs them
/// kept, and an older app would save its open tabs over removals made elsewhere.
const VERSION: u64 = 3;
/// Longest tab id.
const MAX_ID: usize = 64;
/// Largest saved set, in bytes of JSON.
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_TABS: usize = 500;
const MAX_TITLE: usize = 200;
const MAX_TARGET: usize = 2048;
const MAX_UNTIL: usize = 1000;
/// Highlighted parts per tab, and the longest one: a finding's payload (the app's payloadMarks.ts).
const MAX_MARKS: usize = 20;
const MAX_MARK_TEXT: usize = 2000;
/// Longest timeout a tab keeps, in seconds (a day), as the app allows.
const MAX_TIMEOUT_SECS: f64 = 86400.0;

#[derive(Subcommand)]
pub enum ReplayCmd {
    /// Replay tabs saved in the project (the app restores them when the project opens).
    #[command(subcommand)]
    Tabs(TabsCmd),
}

#[derive(Subcommand)]
pub enum TabsCmd {
    /// List the saved Replay tabs: title, target, and the request or handshake and messages.
    #[command(after_help = "Tabs are numbered from 0 (the index in `tabs`, as `active` counts). Each tab has \
        an id that stays the same while it is kept (one saved by an older build is listed as i0, i1, ... by \
        its place). rev goes up with every save; `save --if-revision` checks it. Requests are listed as \
        stored, so a live Cookie or Authorization typed into a tab is listed in full.")]
    List {
        /// Each tab's index, kind, title, target and sizes, without its request or messages.
        #[arg(long, conflicts_with = "index")]
        summary: bool,
        /// Only the tab at this index (from 0), in full.
        #[arg(long, value_name = "N")]
        index: Option<usize>,
    },
    /// Replace the saved Replay tabs with the JSON on stdin (or add to them with --append).
    #[command(after_help = "Reads JSON from stdin: {\"tabs\": [{\"kind\": \"http\", \"title\": \"login\", \
        \"target\": \"https://app.example.com\", \"request\": \"POST /login HTTP/1.1\\nHost: ...\"}, \
        {\"kind\": \"ws\", \"title\": \"feed\", \"target\": \"wss://app.example.com\", \"request\": \"GET /ws HTTP/1.1\\n...\", \
        \"messages\": [\"{\\\"op\\\":\\\"sub\\\"}\", {\"hex\": \"00ff\"}], \"wait\": 3, \"until\": \"done\"}], \"active\": 0}. \
        id (letters, digits, - and _, at most 64) names a tab across saves, and is made when left out; ids are \
        unique in the set. kind is http (default) or ws; binary marks an http request held one character per byte; messages, \
        wait (seconds, at most 86400) and until (regex) are for ws tabs; a message is a string (text) or \
        {\"hex\": \"...\"} or {\"base64\": \"...\"} (binary, kept as typed and decoded when sent); options holds how a tab sends: \
        {\"http2\", \"http3\", \"verbatim\", \"crlfBody\" (http tabs), \"sni\", \"timeout\" (seconds, at most 86400), \
        \"verifyTls\", \"environment\" (http tabs: whose variables it uses)}, never noStore; marks (http tabs, at most 20) are parts of the request the app \
        highlights, [{\"at\": N, \"text\": \"...\"}] (at: where it started, in UTF-16 units with line breaks as \\n; the app finds the text again if it moved), and finding \
        the id of the finding the request attacks, which the app compares with its baseline; active is the index of the tab shown \
        (with --append, among the tabs given). Text is stored as given, auth placeholders included: write \
        «auth:...» placeholders rather than live cookies or tokens. Responses are never stored. At most 500 tabs \
        and 16 MB. An empty list leaves no tabs. Through MCP only --append is allowed, so an agent can't remove \
        a person's tabs, and a tab it adds can't set options.environment. Nothing is sent: Replay sends a tab when someone presses Send.")]
    Save {
        /// Add the tabs after the saved ones instead of replacing them.
        #[arg(long)]
        append: bool,
        /// Save only if the saved set is still at this revision (`rev` from list or save; 0 when none
        /// was saved); otherwise fail with a conflict and change nothing.
        #[arg(long, value_name = "REV")]
        if_revision: Option<u64>,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    #[default]
    Http,
    Ws,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tab {
    /// Stays the same while the tab is open anywhere, so the app can tell an edit from a new tab.
    /// Made when a tab is saved without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default)]
    kind: Kind,
    #[serde(default)]
    title: String,
    #[serde(default)]
    target: String,
    /// The raw request, or a WebSocket tab's handshake.
    request: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    messages: Option<Vec<OutMessage>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wait: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<String>,
    /// How the tab sends (the app's Options), as `send` / `ws send` flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    options: Option<TabOptions>,
    /// Parts of the request the app highlights (a finding's payload), by text and where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    marks: Option<Vec<Mark>>,
    /// The finding the request is the attack of, which the app compares with its baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finding: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    at: usize,
    text: String,
}

/// A tab's send options. Never Don't record (`--no-store`): a tab reopened, or prepared by an
/// agent, must not make a person's send go unrecorded, so a set holding it is refused.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TabOptions {
    /// `--http2` (HTTP tabs).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    http2: bool,
    /// `--http3` (HTTP tabs).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    http3: bool,
    /// `--verbatim` (HTTP tabs; the app sends as typed over HTTP/1 only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    verbatim: bool,
    /// The app writes a text body's line breaks as CRLF (HTTP tabs).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    crlf_body: bool,
    /// `--sni`: a TLS server name, checked as the flag is (the scope is checked when it's sent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sni: Option<String>,
    /// `--timeout`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout: Option<f64>,
    /// `--verify-tls`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    verify_tls: bool,
    /// `--environment` (HTTP tabs). Its name only: that it exists is checked when it's sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    /// Read only to refuse it (see above); never stored.
    #[serde(default, skip_serializing)]
    no_store: Option<Value>,
}

impl TabOptions {
    fn check(&self, kind: Kind) -> Result<(), String> {
        if self.no_store.as_ref().is_some_and(|v| *v != Value::Bool(false)) {
            return Err("noStore isn't kept with a tab: whether a send is recorded is chosen when it is sent".into());
        }
        if kind == Kind::Ws && (self.http2 || self.http3 || self.verbatim || self.crlf_body) {
            return Err("http2, http3, verbatim and crlfBody are for HTTP tabs".into());
        }
        if let Some(name) = &self.environment {
            if kind == Kind::Ws {
                return Err("environment is for HTTP tabs".into());
            }
            brainproxy_core::environment::check_name(name).map_err(|e| e.to_string())?;
        }
        if let Some(t) = self.timeout.filter(|t| !(*t > 0.0 && *t <= MAX_TIMEOUT_SECS)) {
            return Err(format!("timeout must be above 0 and at most {MAX_TIMEOUT_SECS} seconds, not {t}"));
        }
        if let Some(sni) = &self.sni {
            brainproxy_core::http::server_name(sni)
                .map_err(|_| format!("sni {sni:?} isn't a valid TLS server name (a DNS name or an IP address)"))?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tabs {
    tabs: Vec<Tab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active: Option<usize>,
}

pub fn replay(project: &Path, cmd: ReplayCmd, out: &Out) -> Result<(), Error> {
    let ReplayCmd::Tabs(cmd) = cmd;
    match cmd {
        TabsCmd::List { summary, index } => {
            let saved = load(&Store::open(project)?)?;
            let mut tabs = saved["tabs"].as_array().cloned().unwrap_or_default();
            // Saved before tabs had ids: named by their place, the same for every reader until
            // a save stores ids.
            for (i, t) in tabs.iter_mut().enumerate() {
                if t.is_object() && !t["id"].is_string() {
                    t["id"] = json!(format!("i{i}"));
                }
            }
            let rev = saved["rev"].as_u64().unwrap_or(0);
            // The app shows a newer format's tabs but doesn't save over them.
            // A set without one (none saved yet) is format 1, as `current` reads it.
            let v = saved["v"].as_u64().unwrap_or(1);
            // Typed or prepared by someone else: shown escaped, stored and in JSON as is.
            let line = |i: usize, t: &Value| {
                let kind = escape_controls(t["kind"].as_str().unwrap_or("http"));
                let title = escape_controls(t["title"].as_str().unwrap_or_default());
                let target = escape_controls(t["target"].as_str().unwrap_or_default());
                format!("{i:>3}  {kind:<4}  {title}  {target}")
            };
            if let Some(i) = index {
                let tab = tabs.get(i).ok_or_else(|| {
                    Error::NotFound(format!("Replay tab {i}: there are {} (numbered from 0)", tabs.len()))
                })?;
                let data = json!({"count": tabs.len(), "rev": rev, "v": v, "index": i, "tab": tab});
                out.ok(data, || {
                    let mut lines = vec![line(i, tab)];
                    let text = tab["request"].as_str().unwrap_or_default();
                    lines.extend(text.split('\n').map(|l| escape_controls(l.trim_end_matches('\r')).into_owned()));
                    for m in tab["messages"].as_array().into_iter().flatten() {
                        let (kind, text) = match m {
                            Value::String(t) => ("", t.as_str()),
                            _ if m["hex"].is_string() => ("[hex] ", m["hex"].as_str().unwrap_or_default()),
                            _ if m["base64"].is_string() => ("[base64] ", m["base64"].as_str().unwrap_or_default()),
                            // A newer format's kind of message.
                            _ => ("[unknown]", ""),
                        };
                        lines.push(format!("--- {kind}{}", escape_controls(text)));
                    }
                    lines.join("\n")
                });
                return Ok(());
            }
            let listed: Vec<Value> = if summary {
                tabs.iter()
                    .enumerate()
                    .map(|(i, t)| {
                        let mut s = json!({"index": i, "id": t["id"], "kind": t["kind"], "title": t["title"], "target": t["target"],
                            "request_bytes": t["request"].as_str().map_or(0, str::len)});
                        if let Some(m) = t["messages"].as_array() {
                            s["messages"] = json!(m.len());
                        }
                        s
                    })
                    .collect()
            } else {
                tabs.clone()
            };
            let data = json!({"count": tabs.len(), "active": saved["active"], "rev": rev, "v": v, "tabs": listed});
            out.ok(data, || {
                if tabs.is_empty() {
                    return "no saved Replay tabs".into();
                }
                tabs.iter().enumerate().map(|(i, t)| line(i, t)).collect::<Vec<_>>().join("\n")
            });
        }
        TabsCmd::Save { append, if_revision } => {
            if crate::mcp::in_tool_call() && !append {
                return Err(Error::InvalidInput(
                    "through MCP Replay tabs can only be added (append: true), so an agent can't remove the ones a \
                     person keeps; replacing them is for the app or a terminal"
                        .into(),
                ));
            }
            let mut input = Vec::new();
            std::io::stdin().take(MAX_BYTES as u64 + 1).read_to_end(&mut input)?;
            let mut set = parse(&input)?;
            // The app sends a tab with its environment when a person presses Send, in the
            // person's process: a person's stored secrets (or any variable's) would then go into
            // a request the agent wrote, where a target that echoes it shows it to the agent. Only
            // the tabs given are checked; the person's own, kept by --append, aren't the agent's.
            if crate::mcp::in_tool_call() {
                if let Some((i, t)) = set
                    .tabs
                    .iter()
                    .enumerate()
                    .find(|(_, t)| t.options.as_ref().is_some_and(|o| o.environment.is_some()))
                {
                    return Err(Error::InvalidInput(format!(
                        "Replay tab {i} ({:?}): through MCP a tab is saved without options.environment, as a \
                         person's environment may hold their secrets and the tab is sent from their app; a \
                         person picks the environment when they open it, and an agent sends with its own \
                         `send --environment`",
                        t.title
                    )));
                }
            }
            for t in &mut set.tabs {
                if t.id.is_none() {
                    t.id = Some(new_id()?);
                }
            }
            let given = set.tabs.len();
            let mut store = Store::open(project)?;
            let (count, bytes, rev) = store.meta_update(KEY, |old| {
                let (rev, before, active) = current(old.as_deref(), append || if_revision.is_some())?;
                if let Some(want) = if_revision.filter(|w| *w != rev) {
                    return Err(Error::Conflict(format!(
                        "the saved Replay tabs are at revision {rev}, not {want}: they were saved from elsewhere \
                         meanwhile; list them again"
                    )));
                }
                let (mut before, active) = if append { (before, active) } else { (Vec::new(), None) };
                for (i, b) in before.iter_mut().enumerate() {
                    if b.is_object() && !b["id"].is_string() {
                        // The id a listing showed it by, so an app that read it keeps knowing it.
                        b["id"] = json!(format!("i{i}"));
                    }
                }
                let (json, count) = build(set, before, active, rev + 1)?;
                let len = json.len();
                Ok((Some(json), (count, len, rev + 1)))
            })?;
            let mut data = json!({"count": count, "bytes": bytes, "rev": rev});
            if append {
                data["added"] = json!(given);
            }
            out.ok(data, || {
                let s = |n: usize| if n == 1 { "" } else { "s" };
                if append {
                    format!("added {given} Replay tab{} ({count} saved)", s(given))
                } else {
                    format!("saved {count} Replay tab{}", s(count))
                }
            });
        }
    }
    Ok(())
}

/// A new tab id.
fn new_id() -> Result<String, Error> {
    brainproxy_core::store::random_id("t")
}

/// The saved set as stored, or an empty one. Not re-validated, so a set saved by a newer
/// version still lists.
fn load(store: &Store) -> Result<Value, Error> {
    match store.meta_get(KEY)? {
        Some(s) => serde_json::from_str(&s)
            .map_err(|e| Error::InvalidInput(format!("the saved Replay tabs are not valid JSON ({e}); save new ones"))),
        None => Ok(json!({"tabs": []})),
    }
}

/// The stored set's revision, tabs and active tab, for a save over it. Refuses a set of a newer
/// format, and a broken one when it is to be kept (`keep`: appending or checking the revision).
fn current(stored: Option<&str>, keep: bool) -> Result<(u64, Vec<Value>, Option<usize>), Error> {
    let Some(s) = stored else { return Ok((0, Vec::new(), None)) };
    let v: Value = match serde_json::from_str(s) {
        Ok(v) => v,
        Err(_) if !keep => return Ok((0, Vec::new(), None)),
        Err(e) => {
            return Err(Error::InvalidInput(format!(
                "the saved Replay tabs are not valid JSON ({e}); save new ones without --append or --if-revision"
            )))
        }
    };
    let version = v["v"].as_u64().unwrap_or(1);
    if version > VERSION {
        return Err(Error::Conflict(format!(
            "the saved Replay tabs were saved by a newer brainproxy (format {version}, this one writes {VERSION}), \
             which keeps things this one would drop; update brainproxy to change them"
        )));
    }
    let tabs = v["tabs"].as_array().cloned().unwrap_or_default();
    let active = v["active"].as_u64().map(|a| a as usize).filter(|a| *a < tabs.len());
    Ok((v["rev"].as_u64().unwrap_or(0), tabs, active))
}

/// Checks a set to save. Returns it as given; [`build`] makes what is stored.
fn parse(input: &[u8]) -> Result<Tabs, Error> {
    if input.len() > MAX_BYTES {
        return Err(too_big());
    }
    let set: Tabs = serde_json::from_slice(input).map_err(|e| Error::InvalidInput(format!("Replay tabs: {e}")))?;
    if set.tabs.len() > MAX_TABS {
        return Err(Error::InvalidInput(format!(
            "{} Replay tabs; at most {MAX_TABS} can be saved, close some",
            set.tabs.len()
        )));
    }
    if let Some(a) = set.active.filter(|a| *a >= set.tabs.len()) {
        return Err(Error::InvalidInput(format!("active is {a}, but there are {} tabs", set.tabs.len())));
    }
    for (i, t) in set.tabs.iter().enumerate() {
        let bad = |what: String| Error::InvalidInput(format!("Replay tab {i} ({:?}): {what}", t.title));
        if let Some(id) = &t.id {
            let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            if id.is_empty() || id.len() > MAX_ID || !id.bytes().all(ok) {
                return Err(bad(format!("id must be 1 to {MAX_ID} letters, digits, - or _")));
            }
        }
        if t.title.chars().count() > MAX_TITLE {
            return Err(bad(format!("title is longer than {MAX_TITLE} characters")));
        }
        if t.target.chars().count() > MAX_TARGET {
            return Err(bad(format!("target is longer than {MAX_TARGET} characters")));
        }
        match t.kind {
            Kind::Http if t.messages.is_some() || t.wait.is_some() || t.until.is_some() => {
                return Err(bad("messages, wait and until are for WebSocket tabs (kind ws)".into()));
            }
            Kind::Ws if t.binary => {
                return Err(bad(
                    "binary is for http tabs; a WebSocket tab's binary message is {\"hex\": ...} or {\"base64\": ...}"
                        .into(),
                ))
            }
            Kind::Ws if t.marks.is_some() || t.finding.is_some() => {
                return Err(bad("marks and finding are for http tabs".into()));
            }
            _ => {}
        }
        // `ws send` holds the connection this long once someone presses Send.
        if t.wait.is_some_and(|w| !(0.0..=MAX_WAIT_SECS).contains(&w)) {
            return Err(bad(format!("wait must be from 0 to {MAX_WAIT_SECS} seconds")));
        }
        if t.until.as_ref().is_some_and(|u| u.chars().count() > MAX_UNTIL) {
            return Err(bad(format!("until is longer than {MAX_UNTIL} characters")));
        }
        if let Some(o) = &t.options {
            o.check(t.kind).map_err(bad)?;
        }
        if let Some(m) = &t.marks {
            if m.len() > MAX_MARKS {
                return Err(bad(format!("at most {MAX_MARKS} marks")));
            }
            if m.iter().any(|m| m.text.is_empty() || m.text.chars().count() > MAX_MARK_TEXT) {
                return Err(bad(format!("a mark's text must be 1 to {MAX_MARK_TEXT} characters")));
            }
        }
        if t.finding.is_some_and(|f| f < 1) {
            return Err(bad("finding must be a finding id".into()));
        }
    }
    Ok(set)
}

/// The set to store as compact JSON, with its tab count: `set` after the tabs `before` (kept
/// by an append), at revision `rev`. `set.active` counts among its own tabs; without it
/// `active` (among `before`) stays.
fn build(set: Tabs, before: Vec<Value>, active: Option<usize>, rev: u64) -> Result<(String, usize), Error> {
    let count = before.len() + set.tabs.len();
    if count > MAX_TABS {
        return Err(Error::InvalidInput(format!(
            "{count} Replay tabs with the saved ones; at most {MAX_TABS} can be saved, remove some first"
        )));
    }
    let active = set.active.map(|a| a + before.len()).or(active);
    let mut tabs = before;
    for t in set.tabs {
        tabs.push(serde_json::to_value(t).map_err(|e| Error::InvalidInput(e.to_string()))?);
    }
    let mut ids = std::collections::HashSet::new();
    if let Some(id) = tabs.iter().filter_map(|t| t["id"].as_str()).find(|id| !ids.insert(*id)) {
        return Err(Error::InvalidInput(format!("two Replay tabs have the id {id:?}; ids are unique")));
    }
    // The lowest format that holds what the tabs need: a build that can't read binary messages,
    // or doesn't keep ids, won't save over them.
    let binary = tabs.iter().any(|t| t["messages"].as_array().is_some_and(|m| m.iter().any(|m| !m.is_string())));
    let v = if tabs.iter().any(|t| t["id"].is_string()) {
        VERSION
    } else if binary {
        2
    } else {
        1
    };
    let mut stored = json!({"v": v, "rev": rev, "tabs": tabs});
    if let Some(a) = active {
        stored["active"] = json!(a);
    }
    let json = serde_json::to_string(&stored).map_err(|e| Error::InvalidInput(e.to_string()))?;
    if json.len() > MAX_BYTES {
        return Err(too_big());
    }
    Ok((json, count))
}

fn too_big() -> Error {
    Error::InvalidInput(format!(
        "Replay tabs are over {} MB, the most a project keeps; close some tabs or shorten large requests",
        MAX_BYTES / (1024 * 1024)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a first save of `input` stores.
    fn save(input: &[u8]) -> Result<(String, usize), Error> {
        build(parse(input)?, Vec::new(), None, 1)
    }

    fn err(input: &str) -> String {
        save(input.as_bytes()).unwrap_err().to_string()
    }

    #[test]
    fn tab_options_are_kept_checked_and_never_no_store() {
        let (json, _) = save(
            br#"{"tabs": [{"request": "x", "options": {"http2": true, "http3": true, "verbatim": false, "sni": "other.test", "timeout": 2.5, "verifyTls": true}},
                {"kind": "ws", "request": "", "options": {"sni": "127.0.0.1", "noStore": false}}]}"#,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["tabs"][0]["options"],
            json!({"http2": true, "http3": true, "sni": "other.test", "timeout": 2.5, "verifyTls": true})
        );
        assert_eq!(v["tabs"][1]["options"], json!({"sni": "127.0.0.1"}));
        let err = |s: &str| parse(s.as_bytes()).unwrap_err().to_string();
        // A saved tab never makes a send go unrecorded.
        assert!(err(r#"{"tabs": [{"request": "", "options": {"noStore": true}}]}"#).contains("noStore isn't kept"));
        assert!(err(r#"{"tabs": [{"request": "", "options": {"noStore": 1}}]}"#).contains("noStore isn't kept"));
        // The timeout is capped as the app caps it; the server name is checked as --sni is.
        for t in ["0", "-1", "86400.5", "1e300"] {
            let e = err(&format!(r#"{{"tabs": [{{"request": "", "options": {{"timeout": {t}}}}}]}}"#));
            assert!(e.contains("timeout must be above 0 and at most 86400"), "{t}: {e}");
        }
        assert!(parse(br#"{"tabs": [{"request": "", "options": {"timeout": 86400}}]}"#).is_ok());
        for sni in ["a b", "-x.test", "x..test", "", "1.2.3", "x.test/a"] {
            let e = err(&format!(r#"{{"tabs": [{{"request": "", "options": {{"sni": "{sni}"}}}}]}}"#));
            assert!(e.contains("isn't a valid TLS server name"), "{sni}: {e}");
        }
        assert!(
            err(r#"{"tabs": [{"kind": "ws", "request": "", "options": {"http2": true}}]}"#).contains("for HTTP tabs")
        );
        assert!(err(r#"{"tabs": [{"request": "", "options": {"proxy": "x"}}]}"#).contains("unknown field"));
    }

    #[test]
    fn keeps_text_as_typed() {
        let req = "GET /?k=«auth:app:query:k» HTTP/1.1\r\nHost: a.test\r\nX: \u{1}é\r\n\r\n";
        let input = json!({"tabs": [
            {"title": "1", "target": "https://a.test", "request": req, "binary": true},
            {"kind": "ws", "title": "WS 2", "target": "wss://a.test", "request": "GET /ws HTTP/1.1\n\n",
             "messages": ["{\"op\":\"x\"}", "«auth:app:header:X»"], "wait": 2.5, "until": "done|("},
        ], "active": 1})
        .to_string();
        let (json, count) = save(input.as_bytes()).unwrap();
        assert_eq!(count, 2);
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["tabs"][0]["request"], req);
        assert_eq!(v["tabs"][0]["kind"], "http");
        assert_eq!(v["tabs"][0]["binary"], true);
        assert!(v["tabs"][0].get("messages").is_none());
        assert_eq!(v["tabs"][1]["messages"][1], "«auth:app:header:X»");
        // A half-typed regex is kept: it is only checked when the tab is sent.
        assert_eq!(v["tabs"][1]["until"], "done|(");
        assert!(v["tabs"][1].get("binary").is_none());
        assert_eq!(v["active"], 1);
    }

    #[test]
    fn rejects_bad_sets() {
        assert!(err("not json").contains("Replay tabs"));
        assert!(err(r#"{"tabs": [{"title": "x"}]}"#).contains("request"));
        assert!(err(r#"{"tabs": [{"request": "", "response": "HTTP/1.1 200"}]}"#).contains("unknown field"));
        assert!(err(r#"{"tabs": [{"request": "", "kind": "grpc"}]}"#).contains("unknown variant"));
        assert!(err(r#"{"tabs": [{"request": "", "messages": ["a"]}]}"#).contains("WebSocket tabs"));
        assert!(err(r#"{"tabs": [{"request": "", "kind": "ws", "binary": true}]}"#).contains("binary is for http tabs"));
        // A message is a string or one hex or base64 field; nothing else passes as one.
        for m in [r#"{"hex": "00", "base64": "AA=="}"#, r#"{"utf16": "x"}"#, r#"{"hex": 1}"#, "1", "null", "[]"] {
            let e = err(&format!(r#"{{"tabs": [{{"request": "", "kind": "ws", "messages": ["a", {m}]}}]}}"#));
            assert!(e.contains("a message is a string (sent as text)"), "{m}: {e}");
        }
        assert!(err(r#"{"tabs": [{"request": "", "kind": "ws", "finding": 3}]}"#).contains("http tabs"));
        assert!(err(r#"{"tabs": [{"request": "x", "marks": [{"at": 0, "text": ""}]}]}"#).contains("mark's text"));
        assert!(err(r#"{"tabs": [{"request": "x", "marks": [{"at": 0}]}]}"#).contains("text"));
        assert!(err(r#"{"tabs": [{"request": "x", "finding": 0}]}"#).contains("finding id"));
        let (json, _) =
            save(br#"{"tabs": [{"request": "q=%27", "marks": [{"at": 2, "text": "%27"}], "finding": 7}]}"#).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            (v["tabs"][0]["marks"][0]["text"].as_str(), v["tabs"][0]["finding"].as_i64()),
            (Some("%27"), Some(7))
        );
        assert!(err(r#"{"tabs": [{"request": "", "kind": "ws", "wait": -1}]}"#).contains("wait"));
        // Send would hold the connection for ages (or panic making the duration).
        assert!(
            err(r#"{"tabs": [{"request": "", "kind": "ws", "wait": 1e300}]}"#).contains("wait must be from 0 to 86400")
        );
        assert!(err(r#"{"tabs": [{"request": "", "kind": "ws", "wait": 86400.5}]}"#).contains("wait"));
        assert!(err(r#"{"tabs": [{"request": ""}], "active": 1}"#).contains("active is 1"));
        let long = json!({"tabs": [{"request": "", "title": "t".repeat(MAX_TITLE + 1)}]}).to_string();
        assert!(err(&long).contains("title"));
        let many = json!({"tabs": (0..=MAX_TABS).map(|_| json!({"request": ""})).collect::<Vec<_>>()}).to_string();
        assert!(err(&many).contains("at most 500"));
    }

    #[test]
    fn caps_the_size() {
        let big = json!({"tabs": [{"request": "a".repeat(MAX_BYTES)}]}).to_string();
        assert!(err(&big).contains("over 16 MB"), "{}", err(&big));
        let fits = json!({"tabs": [{"request": "a".repeat(MAX_BYTES - 100)}]}).to_string();
        assert_eq!(save(fits.as_bytes()).unwrap().1, 1);
    }

    #[test]
    fn the_cap_counts_what_is_stored() {
        // Under the cap as sent, over it once the left-out kind, title and target are filled in.
        let per_tab = (MAX_BYTES - 1000) / MAX_TABS - r#"{"request":""},"#.len();
        let tab = format!(r#"{{"request":"{}"}}"#, "a".repeat(per_tab));
        let input = format!(r#"{{"tabs":[{}]}}"#, vec![tab; MAX_TABS].join(","));
        assert!(input.len() <= MAX_BYTES);
        assert!(err(&input).contains("over 16 MB"), "{}", err(&input));
    }

    #[test]
    fn limits_are_inclusive_and_count_characters() {
        let ok = |v: Value| save(v.to_string().as_bytes()).map(|(_, n)| n).map_err(|e| e.to_string());
        let all = json!({"tabs": (0..MAX_TABS).map(|_| json!({"request": ""})).collect::<Vec<_>>()});
        assert_eq!(ok(all), Ok(MAX_TABS));
        // Characters, not bytes: 200 two-byte characters are a 200-character title.
        assert_eq!(ok(json!({"tabs": [{"request": "", "title": "é".repeat(MAX_TITLE)}]})), Ok(1));
        assert_eq!(ok(json!({"tabs": [{"request": "", "target": "t".repeat(MAX_TARGET)}]})), Ok(1));
        let e = ok(json!({"tabs": [{"request": "", "target": "t".repeat(MAX_TARGET + 1)}]})).unwrap_err();
        assert!(e.contains("target is longer"), "{e}");
        assert_eq!(ok(json!({"tabs": [{"kind": "ws", "request": "", "until": "u".repeat(MAX_UNTIL)}]})), Ok(1));
        let e = ok(json!({"tabs": [{"kind": "ws", "request": "", "until": "u".repeat(MAX_UNTIL + 1)}]})).unwrap_err();
        assert!(e.contains("until is longer"), "{e}");
    }

    #[test]
    fn edge_values() {
        // JSON.stringify writes NaN and Infinity as null: no wait, which is fine.
        let (json, _) = save(br#"{"tabs": [{"kind": "ws", "request": "", "wait": null, "messages": []}]}"#).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert!(v["tabs"][0].get("wait").is_none(), "{v}");
        assert_eq!(v["tabs"][0]["messages"], json!([]));
        let (json, _) = save(br#"{"tabs": [{"kind": "ws", "request": "", "wait": 0}]}"#).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["tabs"][0]["wait"], 0.0);
        let (json, _) = save(br#"{"tabs": [{"kind": "ws", "request": "", "wait": 86400}]}"#).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["tabs"][0]["wait"], 86400.0);
        // Defaults are filled in and an unset binary is left out.
        let (json, count) = save(br#"{"tabs": [{"request": "x", "binary": false}]}"#).unwrap();
        assert_eq!(count, 1);
        assert_eq!(json, r#"{"v":1,"rev":1,"tabs":[{"kind":"http","title":"","target":"","request":"x"}]}"#);
        // Nothing open: nothing can be active.
        assert_eq!(save(br#"{"tabs": []}"#).unwrap(), (r#"{"v":1,"rev":1,"tabs":[]}"#.to_string(), 0));
        assert!(err(r#"{"tabs": [], "active": 0}"#).contains("active is 0"));
        assert!(err(r#"{"tabs": [{"request": ""}], "active": -1}"#).contains("Replay tabs"));
        assert!(err(r#"{"tabs": [], "responses": []}"#).contains("unknown field"));
        assert!(err(r#"{"active": 0}"#).contains("tabs"));
        assert!(err(r#"{"tabs": [{"request": "", "kind": "WS"}]}"#).contains("unknown variant"));
        assert!(err(r#"{"tabs": [{"request": "", "wait": 1}]}"#).contains("WebSocket tabs"));
        assert!(err(r#"{"tabs": [{"request": "", "until": "x"}]}"#).contains("WebSocket tabs"));
        assert!(err(r#"{"tabs": [{"request": 1}]}"#).contains("Replay tabs"));
    }

    #[test]
    fn an_error_shows_a_title_escaped() {
        // A title from target traffic can't write terminal escapes into the error.
        let e =
            err(&json!({"tabs": [{"request": "", "title": "\u{1b}[2Jx", "kind": "ws", "binary": true}]}).to_string());
        assert!(!e.contains('\u{1b}'), "{e:?}");
        assert!(e.contains(r"\u{1b}[2Jx"), "{e}");
    }

    #[test]
    fn load_lists_newer_sets_and_reports_broken_ones() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(load(&store).unwrap(), json!({"tabs": []}));
        // Saved by a newer version: listed as stored, not re-checked.
        let newer = json!({"tabs": [{"kind": "grpc", "request": "", "extra": 1}], "active": 0, "v": 3});
        store.meta_set(KEY, Some(&newer.to_string())).unwrap();
        assert_eq!(load(&store).unwrap(), newer);
        store.meta_set(KEY, Some("{")).unwrap();
        let e = load(&store).unwrap_err().to_string();
        assert!(e.contains("not valid JSON") && e.contains("save new ones"), "{e}");
    }

    #[test]
    fn append_keeps_the_saved_tabs_and_their_active_one() {
        let saved = json!({"v": 1, "rev": 4, "tabs": [{"kind": "http", "request": "a"}, {"request": "b", "later": 1}],
            "active": 1})
        .to_string();
        let (rev, before, active) = current(Some(&saved), true).unwrap();
        assert_eq!((rev, before.len(), active), (4, 2, Some(1)));
        // Kept as stored, a newer field included; the active tab stays unless the new set names one.
        let (json, count) =
            build(parse(br#"{"tabs": [{"request": "c"}]}"#).unwrap(), before.clone(), active, 5).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!((count, &v["rev"], &v["active"]), (3, &json!(5), &json!(1)));
        assert_eq!(v["tabs"][1]["later"], 1);
        assert_eq!(v["tabs"][2]["request"], "c");
        let (json, _) =
            build(parse(br#"{"tabs": [{"request": "c"}], "active": 0}"#).unwrap(), before, active, 5).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["active"], 2);
        // The cap counts the saved tabs too.
        let full = vec![json!({"request": ""}); MAX_TABS];
        let e = build(parse(br#"{"tabs": [{"request": ""}]}"#).unwrap(), full, None, 1).unwrap_err().to_string();
        assert!(e.contains("501 Replay tabs with the saved ones"), "{e}");
    }

    #[test]
    fn a_save_refuses_newer_and_broken_sets_it_would_lose() {
        assert_eq!(current(None, true).unwrap(), (0, Vec::new(), None));
        // Before revisions: revision 0; an active past the end is dropped.
        let (rev, tabs, active) = current(Some(r#"{"tabs": [{"request": ""}], "active": 3}"#), true).unwrap();
        assert_eq!((rev, tabs.len(), active), (0, 1, None));
        let newer = json!({"v": 4, "rev": 9, "tabs": []}).to_string();
        let e = current(Some(&newer), false).unwrap_err();
        assert_eq!(e.kind(), "conflict");
        assert!(e.to_string().contains("newer brainproxy (format 4"), "{e}");
        // Formats 2 (binary messages) and 3 (ids) are this build's own.
        assert_eq!(current(Some(r#"{"v": 2, "rev": 2, "tabs": []}"#), true).unwrap().0, 2);
        assert_eq!(current(Some(r#"{"v": 3, "rev": 3, "tabs": []}"#), true).unwrap().0, 3);
        assert_eq!(current(Some(r#"{"v": 4, "rev": 3, "tabs": []}"#), true).unwrap_err().kind(), "conflict");
        // A broken set can only be replaced outright.
        assert_eq!(current(Some("{"), false).unwrap(), (0, Vec::new(), None));
        assert!(current(Some("{"), true).unwrap_err().to_string().contains("without --append"));
    }

    #[test]
    fn ids_are_checked_unique_and_raise_the_format_to_3() {
        let (json, _) = save(br#"{"tabs": [{"id": "a-1", "request": "x"}, {"id": "b_2", "request": "y"}]}"#).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!((v["v"].as_u64(), v["tabs"][0]["id"].as_str()), (Some(3), Some("a-1")));
        assert!(err(r#"{"tabs": [{"id": "a", "request": ""}, {"id": "a", "request": ""}]}"#).contains("unique"));
        for bad in ["", "a b", "x/y", &"a".repeat(65)] {
            assert!(err(&json!({"tabs": [{"id": bad, "request": ""}]}).to_string()).contains("id must be"), "{bad:?}");
        }
        // An append can't bring an id the saved tabs have.
        let before = vec![json!({"id": "a", "request": ""})];
        let e = build(parse(br#"{"tabs": [{"id": "a", "request": ""}]}"#).unwrap(), before, None, 2).unwrap_err();
        assert!(e.to_string().contains("unique"), "{e}");
        let id = new_id().unwrap();
        assert!(id.len() == 25 && id.starts_with('t') && id != new_id().unwrap(), "{id}");
    }

    #[test]
    fn binary_messages_are_kept_as_typed_in_format_2() {
        let input =
            json!({"tabs": [{"kind": "ws", "request": "", "messages": ["text", {"hex": "0a 0"}, {"base64": "AP8="}]}]});
        let (json, _) = save(input.to_string().as_bytes()).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        // Half-typed hex is a draft, checked when the tab is sent.
        assert_eq!(v["tabs"][0]["messages"], json!(["text", {"hex": "0a 0"}, {"base64": "AP8="}]));
        assert_eq!(v["v"], 2);
        // Text alone stays format 1, which 0.9.0 still saves over.
        let (json, _) = save(br#"{"tabs": [{"kind": "ws", "request": "", "messages": ["a"]}]}"#).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["v"], 1);
        // An append of text tabs to a set holding a binary message keeps it at 2.
        let (_, before, _) = current(Some(&json!({"v": 2, "rev": 1, "tabs": v["tabs"]}).to_string()), true).unwrap();
        let (json, _) = build(parse(br#"{"tabs": [{"request": "x"}]}"#).unwrap(), before, None, 2).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["v"], 2);
    }
}
