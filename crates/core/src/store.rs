//! Capture store: one SQLite file per project. Every request brainproxy sends or
//! proxies is stored raw and pre-parsed into plain columns, so it can be searched
//! with ordinary SQL (`brainproxy query`). Opening a missing project creates it.

use std::path::Path;
use std::sync::Arc;

use regex::Regex;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};

use crate::capture::Capture;
use crate::error::{Error, Result};
use crate::http::{Exchange, Target};

/// The schema this build writes. A proxy records it when it starts, so `proxy status` can tell
/// one started by an older build.
pub const SCHEMA_VERSION: i64 = 25;

/// The most history rows [`Store::prune_unreferenced`] deletes in one transaction.
pub const PRUNE_CHUNK: usize = 500;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    source TEXT NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT,
    req_headers TEXT NOT NULL,
    req_content_type TEXT,
    req_body BLOB NOT NULL,
    req_body_text TEXT,
    status INTEGER,
    reason TEXT,
    resp_headers TEXT,
    resp_content_type TEXT,
    resp_body BLOB,
    resp_body_text TEXT,
    resp_body_length INTEGER,
    title TEXT,
    duration_ms INTEGER,
    error TEXT,
    note TEXT,
    tags TEXT NOT NULL DEFAULT '[]',
    request BLOB NOT NULL,
    response BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS history_host ON history(host);
CREATE INDEX IF NOT EXISTS history_status ON history(status);
CREATE INDEX IF NOT EXISTS history_path ON history(path);

CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(
    url, req_headers, req_body_text, resp_headers, resp_body_text,
    content='history', content_rowid='id', tokenize=\"unicode61 tokenchars '_'\"
);
CREATE TRIGGER IF NOT EXISTS history_ai AFTER INSERT ON history BEGIN
    INSERT INTO history_fts(rowid, url, req_headers, req_body_text, resp_headers, resp_body_text)
    VALUES (new.id, new.url, new.req_headers, new.req_body_text, new.resp_headers, new.resp_body_text);
END;
CREATE TRIGGER IF NOT EXISTS history_ad AFTER DELETE ON history BEGIN
    INSERT INTO history_fts(history_fts, rowid, url, req_headers, req_body_text, resp_headers, resp_body_text)
    VALUES ('delete', old.id, old.url, old.req_headers, old.req_body_text, old.resp_headers, old.resp_body_text);
END;

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
";

/// Provenance: who or what recorded a row (rows from before stay NULL, "unknown"), the proxy
/// client's address, the overridden TLS server name, who changed a proxied request before it
/// went out, who last changed a finding's state and a note or tags, and who resolved an
/// intercept.
const SCHEMA_V13: &str = "
ALTER TABLE history ADD COLUMN origin TEXT;
ALTER TABLE history ADD COLUMN client_addr TEXT;
ALTER TABLE history ADD COLUMN sni TEXT;
ALTER TABLE history ADD COLUMN edited_by TEXT;
ALTER TABLE history ADD COLUMN note_origin TEXT;
ALTER TABLE history ADD COLUMN note_changed_at TEXT;
ALTER TABLE history ADD COLUMN tags_origin TEXT;
ALTER TABLE history ADD COLUMN tags_changed_at TEXT;
CREATE INDEX IF NOT EXISTS history_origin ON history(origin);
ALTER TABLE findings ADD COLUMN origin TEXT;
ALTER TABLE findings ADD COLUMN state_origin TEXT;
ALTER TABLE findings ADD COLUMN state_changed_at TEXT;
ALTER TABLE findings ADD COLUMN note_origin TEXT;
ALTER TABLE findings ADD COLUMN note_changed_at TEXT;
ALTER TABLE intercepts ADD COLUMN resolved_by TEXT;
";

/// Provenance, the rest: who started the job, fuzz run, authz run, WebSocket recording and OOB
/// listener behind a row, who issued an OOB payload, who last stored a profile's session (a
/// login, an OAuth token), who wrote a finding type's description and solution, and a log of
/// who saved which setting.
const SCHEMA_V19: &str = "
ALTER TABLE jobs ADD COLUMN origin TEXT;
ALTER TABLE fuzz_runs ADD COLUMN origin TEXT;
ALTER TABLE authz_results ADD COLUMN origin TEXT;
ALTER TABLE ws_connections ADD COLUMN origin TEXT;
ALTER TABLE oob_payloads ADD COLUMN issued_by TEXT;
ALTER TABLE oob_interactions ADD COLUMN origin TEXT;
ALTER TABLE auth_profiles ADD COLUMN state_origin TEXT;
ALTER TABLE auth_profiles ADD COLUMN state_changed_at TEXT;
ALTER TABLE finding_types ADD COLUMN description_origin TEXT;
ALTER TABLE finding_types ADD COLUMN solution_origin TEXT;
CREATE TABLE IF NOT EXISTS setting_changes (id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), key TEXT NOT NULL, origin TEXT NOT NULL);
";

/// v21: the request an active finding's attack was built from (its baseline), so the finding
/// can be sent with and without its payload (`findings verify`). An out-of-band attack keeps
/// it until a callback raises the finding.
const SCHEMA_V21: &str = "
ALTER TABLE findings ADD COLUMN base_history_id INTEGER;
ALTER TABLE oob_payloads ADD COLUMN base_history_id INTEGER;
";

/// v22: triage that outlives the findings it was made on. An issue's decision (a whole issue
/// marked false positive or accepted risk), which its new instances inherit; suppression rules
/// (an alert on a host, maybe under a path or for a parameter) that mark what they match a
/// false positive, and on each finding the rule that did; a person's own rating of a scanner
/// finding (risk, confidence) in place of the scanner's, kept beside it, and an issue's, which
/// its new instances take.
const SCHEMA_V22: &str = "
ALTER TABLE findings ADD COLUMN scanner_risk TEXT;
ALTER TABLE findings ADD COLUMN scanner_risk_level INTEGER;
ALTER TABLE findings ADD COLUMN scanner_confidence TEXT;
ALTER TABLE findings ADD COLUMN rated_reason TEXT;
ALTER TABLE findings ADD COLUMN rated_origin TEXT;
ALTER TABLE findings ADD COLUMN rated_at TEXT;
ALTER TABLE issues ADD COLUMN rating_risk TEXT;
ALTER TABLE issues ADD COLUMN rating_confidence TEXT;
ALTER TABLE issues ADD COLUMN rating_reason TEXT;
ALTER TABLE issues ADD COLUMN rating_origin TEXT;
ALTER TABLE issues ADD COLUMN rating_at TEXT;
ALTER TABLE issues ADD COLUMN decision TEXT;
ALTER TABLE issues ADD COLUMN decision_note TEXT;
ALTER TABLE issues ADD COLUMN decision_origin TEXT;
ALTER TABLE issues ADD COLUMN decision_at TEXT;
ALTER TABLE findings ADD COLUMN suppressed_by INTEGER;
CREATE TABLE IF NOT EXISTS suppressions (id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), alert_ref TEXT NOT NULL, host TEXT NOT NULL, path_prefix TEXT NOT NULL DEFAULT '', param TEXT, reason TEXT NOT NULL, origin TEXT, port INTEGER);
ALTER TABLE suppressions ADD COLUMN port INTEGER;
";

/// v23: alert filters (`findings filter`): rules in the suppressions table that re-rate what
/// they match (a risk and/or confidence) instead of marking it a false positive, which can
/// match any host and a URL or parameter by regex; and on each finding the filter that rated it.
/// Rules from before are suppressions.
const SCHEMA_V23: &str = "
ALTER TABLE suppressions ADD COLUMN action TEXT NOT NULL DEFAULT 'suppress';
ALTER TABLE suppressions ADD COLUMN risk TEXT;
ALTER TABLE suppressions ADD COLUMN confidence TEXT;
ALTER TABLE suppressions ADD COLUMN url_regex TEXT;
ALTER TABLE suppressions ADD COLUMN param_regex TEXT;
ALTER TABLE findings ADD COLUMN rated_by INTEGER;
";

/// Tables that hold secrets, which `query` can't read.
const SECRET_TABLES: &[&str] = &["auth_profiles", "environments"];

/// Column documentation for the log of setting changes.
pub const SETTING_CHANGE_COLUMNS: &[(&str, &str, &str)] = &[
    ("id", "INTEGER", "Change id, increasing"),
    ("time", "TEXT", "UTC time the setting was saved"),
    (
        "key",
        "TEXT",
        "The setting saved: scope, rules, intercept, connection, authz, ... (not its value, which can hold \
         credentials)",
    ),
    ("origin", "TEXT", "gui, cli or mcp: who saved it"),
];

/// A saved item's name (a report profile's, a scan policy's), trimmed: 1 to 64 bytes, not
/// starting with "-" (it would be read as a flag wherever the name is passed on its own), no
/// control characters.
pub(crate) fn saved_name<'a>(what: &str, name: &'a str) -> Result<&'a str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(Error::InvalidInput(format!("a {what} name has 1 to 64 characters")));
    }
    if name.starts_with('-') || name.chars().any(char::is_control) {
        return Err(Error::InvalidInput(format!("a {what} name can't start with - or hold control characters")));
    }
    Ok(name)
}

pub(crate) const BUMP_SETTINGS_VERSION: &str = "INSERT INTO meta (key, value) VALUES ('settings_version', '1')
     ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1";

/// A record's revision for an edit's `--if-revision`: a fingerprint of it as stored (16 hex
/// digits of the SHA-256 of its JSON), which changes whenever any of it does. Unlike a counter
/// it needs nothing stored, and an older brainproxy that changes the record changes it too.
pub fn revision<T: Serialize + ?Sized>(record: &T) -> String {
    use sha2::{Digest, Sha256};
    let json = serde_json::to_vec(record).unwrap_or_default();
    hex::encode(&Sha256::digest(&json)[..8])
}

/// Logs that setting `key` was saved by this process's origin, on `conn` (inside the caller's
/// transaction when it has one).
pub(crate) fn log_setting_change(conn: &Connection, key: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO setting_changes (key, origin) VALUES (?1, ?2)",
        params![key, crate::provenance::origin()],
    )?;
    Ok(())
}

/// The highest `id` of the rules in `rules`, a JSON array of them (0 for none or bad JSON).
fn highest_id(rules: Option<&Value>) -> u32 {
    let ids = rules.and_then(Value::as_array).into_iter().flatten().filter_map(|r| r["id"].as_u64());
    ids.max().unwrap_or(0).min(u32::MAX as u64) as u32
}

/// The highest session rule id in use across every profile's handling.
fn highest_session_rule_id(conn: &Connection) -> Result<u32> {
    let mut stmt = conn.prepare("SELECT value FROM meta WHERE key LIKE 'auth.handling.%'")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut max = 0;
    for json in rows {
        let h: Value = serde_json::from_str(&json?).unwrap_or_default();
        max = max.max(highest_id(h.get("rules")));
    }
    Ok(max)
}

/// v19: starts the rule id counters at the highest ids in use (match-and-replace rules, and
/// session rules of every profile), so a rule removed after the upgrade can't lend its id to
/// the next one added. A counter already higher is kept.
fn seed_rule_ids(conn: &Connection) -> Result<()> {
    let key = format!("setting.{}", crate::proxy::config::RULES_KEY);
    let rules: Option<String> =
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?;
    let rules: Value = rules.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let seeds = [
        (crate::proxy::config::RULE_IDS, highest_id(Some(&rules))),
        (crate::session::SESSION_RULE_IDS, highest_session_rule_id(conn)?),
    ];
    for (key, max) in seeds.into_iter().filter(|(_, max)| *max > 0) {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE
             SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER))",
            params![key, max.to_string()],
        )?;
    }
    Ok(())
}

pub(crate) fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?;
    Ok(stmt.exists([column])?)
}

/// Runs each `ALTER TABLE t ADD COLUMN c ...` line of `schema` whose column `t` lacks, and
/// every other line as it is (they must be idempotent, like `CREATE INDEX IF NOT EXISTS`).
fn add_missing_columns(conn: &Connection, schema: &str) -> Result<()> {
    for line in schema.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let ["ALTER", "TABLE", table, "ADD", "COLUMN", column, ..] = words[..] {
            let mut stmt = conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?;
            if stmt.exists([column])? {
                continue;
            }
        }
        conn.execute_batch(line)?;
    }
    Ok(())
}

const SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS intercepts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    direction TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status INTEGER,
    original BLOB NOT NULL,
    edited BLOB,
    resolved_time TEXT
);
CREATE INDEX IF NOT EXISTS intercepts_state ON intercepts(state);
";

const SCHEMA_V3: &str = "
CREATE TABLE IF NOT EXISTS fuzz_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    state TEXT NOT NULL,
    mode TEXT NOT NULL,
    target TEXT NOT NULL,
    positions INTEGER NOT NULL,
    total INTEGER NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    matched INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    config TEXT NOT NULL,
    template BLOB NOT NULL,
    pid INTEGER,
    finished_time TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS fuzz_results (
    run_id INTEGER NOT NULL,
    idx INTEGER NOT NULL,
    position INTEGER,
    payloads TEXT NOT NULL,
    history_id INTEGER,
    status INTEGER,
    length INTEGER,
    words INTEGER,
    lines INTEGER,
    duration_ms INTEGER,
    matched INTEGER NOT NULL DEFAULT 0,
    grep TEXT,
    extract TEXT,
    error TEXT,
    PRIMARY KEY (run_id, idx)
) WITHOUT ROWID;
";

pub const FUZZ_RUN_COLUMNS: &[(&str, &str, &str)] = &[
    ("id", "INTEGER", "Run id"),
    ("time", "TEXT", "UTC start time"),
    ("state", "TEXT", "queued, running, paused, stopping, completed, stopped, failed"),
    ("mode", "TEXT", "sniper, battering-ram, pitchfork, cluster-bomb"),
    ("target", "TEXT", "Origin requests were sent to"),
    ("positions", "INTEGER", "Number of payload positions in the template"),
    ("total", "INTEGER", "Requests planned"),
    ("done", "INTEGER", "Requests finished so far"),
    ("matched", "INTEGER", "Results that matched --grep or --match-status"),
    ("errors", "INTEGER", "Requests that got no response"),
    ("config", "TEXT", "Run settings as JSON"),
    ("template", "BLOB", "Request template with payload markers"),
    ("origin", "TEXT", "gui, cli or mcp: who started the run; NULL for runs from before brainproxy kept it"),
];

pub const FUZZ_RESULT_COLUMNS: &[(&str, &str, &str)] = &[
    ("run_id", "INTEGER", "fuzz_runs.id"),
    ("idx", "INTEGER", "Request number within the run, from 0"),
    ("position", "INTEGER", "Attacked position (sniper only), from 0"),
    ("payloads", "TEXT", "JSON array of the payloads used; json_extract(payloads, '$[0]')"),
    ("history_id", "INTEGER", "history.id of the stored exchange (NULL if not stored)"),
    ("status", "INTEGER", "Response status"),
    ("length", "INTEGER", "Decoded response body length"),
    ("words", "INTEGER", "Words in the response body"),
    ("lines", "INTEGER", "Lines in the response body"),
    ("duration_ms", "INTEGER", "Response time"),
    ("matched", "INTEGER", "1 if a --grep pattern or --match-status matched"),
    ("grep", "TEXT", "JSON array of grep patterns that matched"),
    ("extract", "TEXT", "Value captured by --extract"),
    ("error", "TEXT", "Error if no response was received"),
];

/// Column documentation for the intercept queue.
pub const INTERCEPT_COLUMNS: &[(&str, &str, &str)] = &[
    ("id", "INTEGER", "Intercept id"),
    ("time", "TEXT", "UTC time the message was held"),
    ("direction", "TEXT", "request, response, ws-to-server, or ws-to-client (WebSocket messages)"),
    (
        "state",
        "TEXT",
        "pending, forwarded, dropped (also when its WebSocket connection ended while held), or expired (timed out)",
    ),
    ("method", "TEXT", "Request method (WS for WebSocket messages)"),
    ("url", "TEXT", "Request URL (ws:// or wss:// for WebSocket messages)"),
    ("status", "INTEGER", "Response status (response direction only)"),
    ("original", "BLOB", "The message as held (a WebSocket message's payload)"),
    ("edited", "BLOB", "Replacement message, if one was forwarded"),
    ("resolved_time", "TEXT", "When it was forwarded, dropped, or expired"),
    (
        "resolved_by",
        "TEXT",
        "gui, cli or mcp: who forwarded or dropped it; NULL while pending, when it expired, or when the proxy \
         dropped it itself (its connection closed)",
    ),
];

/// Column documentation, served by `brainproxy schema` so an agent can write SQL
/// without guessing.
pub const HISTORY_COLUMNS: &[(&str, &str, &str)] = &[
    ("id", "INTEGER", "Capture id, increasing"),
    ("time", "TEXT", "UTC ISO-8601 time the capture was recorded"),
    (
        "source",
        "TEXT",
        "Tool that produced it: send, race, proxy, fuzz, params, scan, crawl, crawl-browser, import, ws",
    ),
    ("scheme", "TEXT", "http or https"),
    ("host", "TEXT", "Target host name or IP"),
    ("port", "INTEGER", "Target port"),
    ("method", "TEXT", "HTTP method"),
    ("url", "TEXT", "Full URL including query string"),
    ("path", "TEXT", "URL path without query string"),
    ("query", "TEXT", "Raw query string without '?', or NULL"),
    ("req_headers", "TEXT", "Request headers as JSON [[name, value], ...]; use header(req_headers, 'name')"),
    ("req_content_type", "TEXT", "Request Content-Type, or NULL"),
    ("req_body", "BLOB", "Request body (chunking and compression removed)"),
    ("req_body_text", "TEXT", "Request body as text if valid UTF-8, else NULL"),
    ("status", "INTEGER", "Response status code; NULL if the request failed"),
    ("reason", "TEXT", "Response reason phrase"),
    ("resp_headers", "TEXT", "Response headers as JSON [[name, value], ...]; use header(resp_headers, 'name')"),
    ("resp_content_type", "TEXT", "Response Content-Type, or NULL"),
    ("resp_body", "BLOB", "Response body (chunking and gzip/deflate/br removed)"),
    ("resp_body_text", "TEXT", "Response body as text if valid UTF-8, else NULL"),
    ("resp_body_length", "INTEGER", "Length of the decoded response body"),
    ("title", "TEXT", "HTML <title>, if any"),
    ("duration_ms", "INTEGER", "Round-trip time (race rows: from the release of the final bytes)"),
    ("error", "TEXT", "Error message when no response was received"),
    ("note", "TEXT", "Free-text note (set with `history note`)"),
    (
        "tags",
        "TEXT",
        "JSON array of tags (set with `history tag`; send --race adds race:ID, race-sync:..., race-pos:I/N)",
    ),
    ("request", "BLOB", "Raw request bytes exactly as sent"),
    ("response", "BLOB", "Raw response bytes exactly as received"),
    (
        "origin",
        "TEXT",
        "Who or what started the process that recorded it: gui (the desktop app), cli (a terminal or script), \
         mcp (an agent through MCP); NULL for entries recorded before brainproxy kept it. For source proxy this is \
         who started the proxy, not who sent the request: see client_addr and edited_by",
    ),
    ("client_addr", "TEXT", "Proxy client address (ip:port) for source proxy; NULL otherwise"),
    ("sni", "TEXT", "TLS server name sent when overridden with --sni; NULL when it was the target host"),
    (
        "edited_by",
        "TEXT",
        "Proxy only: JSON array of the changes made to the request before it went out, e.g. \
         [{\"by\":\"mcp\",\"intercept\":4}] (an intercept edit) or [{\"by\":\"gui\",\"rule\":2}] (a match-and-replace \
         rule and who added it); NULL when nothing changed it",
    ),
    ("note_origin", "TEXT", "gui, cli or mcp: who last set the note; NULL if never set"),
    ("note_changed_at", "TEXT", "UTC time the note was last set"),
    ("tags_origin", "TEXT", "gui, cli or mcp: who last changed the tags; NULL if never changed"),
    ("tags_changed_at", "TEXT", "UTC time the tags were last changed"),
];

pub const FUNCTIONS: &[(&str, &str)] = &[
    ("header(headers_json, name)", "First value of a header, case-insensitive. NULL if absent."),
    ("regexp(pattern, text) / text REGEXP pattern", "Rust regex match. Prefix pattern with (?i) for case-insensitive."),
    ("regexp_extract(text, pattern[, group])", "First match (or capture group) of a regex, else NULL."),
    ("regexp_bytes(pattern, blob)", "Rust regex match over raw bytes, so a body that isn't UTF-8 is searched too."),
    ("json_extract / json_each", "SQLite JSON functions; work on *_headers and JSON bodies."),
];

pub const EXAMPLES: &[(&str, &str)] = &[
    ("Server errors", "SELECT id, method, url, status FROM history WHERE status >= 500"),
    ("Endpoints seen", "SELECT DISTINCT method, host, path FROM history ORDER BY host, path"),
    ("Full-text search", "SELECT id, url FROM history WHERE id IN (SELECT rowid FROM history_fts WHERE history_fts MATCH 'password OR secret')"),
    ("Regex over bodies", "SELECT id, url FROM history WHERE resp_body_text REGEXP '(?i)sql syntax|ORA-[0-9]{5}'"),
    ("Header lookup", "SELECT id, url, header(resp_headers, 'server') AS server FROM history WHERE server IS NOT NULL"),
    ("Missing security header", "SELECT id, url FROM history WHERE resp_content_type LIKE 'text/html%' AND header(resp_headers, 'content-security-policy') IS NULL"),
    ("JSON body field", "SELECT id, json_extract(resp_body_text, '$.token') FROM history WHERE resp_content_type LIKE '%json%'"),
    ("Extract values", "SELECT id, regexp_extract(resp_body_text, 'csrf[^\"]*\"([^\"]+)', 1) AS csrf FROM history WHERE csrf IS NOT NULL"),
    ("Parameters seen", "SELECT DISTINCT path, query FROM history WHERE query IS NOT NULL"),
    ("WebSocket messages", "SELECT m.id, c.url, m.direction, m.payload_text FROM ws_messages m JOIN ws_connections c ON c.id = m.connection_id WHERE m.opcode = 'text' ORDER BY m.id DESC LIMIT 50"),
    ("WebSocket search", "SELECT id, connection_id, payload_text FROM ws_messages WHERE id IN (SELECT rowid FROM ws_messages_fts WHERE ws_messages_fts MATCH 'token')"),
    ("Server-sent events", "SELECT e.id, s.url, e.event, e.data FROM sse_events e JOIN sse_streams s ON s.id = e.stream_id ORDER BY e.id DESC LIMIT 50"),
    ("Server-sent event search", "SELECT id, stream_id, event, data FROM sse_events WHERE id IN (SELECT rowid FROM sse_events_fts WHERE sse_events_fts MATCH 'token')"),
];

pub struct Store {
    pub(crate) conn: Connection,
}

/// One history row without bodies.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub time: String,
    pub source: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub resp_content_type: Option<String>,
    pub resp_body_length: Option<i64>,
    pub title: Option<String>,
    pub duration_ms: Option<i64>,
    pub error: Option<String>,
    pub note: Option<String>,
    pub tags: Vec<String>,
    /// gui, cli or mcp; None for entries recorded before it was kept.
    pub origin: Option<String>,
    /// The proxy client's address, for proxy entries.
    pub client_addr: Option<String>,
    /// The TLS server name sent, when overridden.
    pub sni: Option<String>,
    /// Who changed a proxied request before it went out; empty when nobody did.
    pub edited_by: Vec<crate::provenance::Edit>,
    /// Who last set the note, and when.
    pub note_origin: Option<String>,
    pub note_changed_at: Option<String>,
    /// Who last changed the tags, and when.
    pub tags_origin: Option<String>,
    pub tags_changed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HistoryItem {
    pub entry: HistoryEntry,
    pub target: Target,
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    pub resp_body: Option<Vec<u8>>,
    /// What match-and-replace rules changed in the exchange, if they changed it.
    pub rule_edit: Option<RuleEdit>,
}

/// The other side of an exchange a match-and-replace rule changed: a history row keeps the
/// request that went out and the response that came back, and this keeps the request before the
/// rules and the response after them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleEdit {
    /// The request before the rules, when one changed it.
    pub original_request: Option<Vec<u8>>,
    /// The response after the rules, when one changed it.
    pub modified_response: Option<Vec<u8>>,
    /// The rules that changed the response (the row's `edited_by` has the request's).
    pub response_edits: Vec<crate::provenance::Edit>,
}

/// What a match-and-replace rule changed in a history row's exchange. Not part of a schema
/// version: [`Store::ensure_extras`] adds it to a project that lacks it, so an older build of
/// the same schema still opens the project (and leaves the table alone). The trigger takes a
/// row's entry with it whichever build deletes the row.
const RULE_EDITS: &str = "
CREATE TABLE IF NOT EXISTS rule_edits (
    history_id INTEGER PRIMARY KEY,
    original_request BLOB,
    modified_response BLOB,
    response_edits TEXT
);
CREATE TRIGGER IF NOT EXISTS rule_edits_history_ad AFTER DELETE ON history BEGIN
    DELETE FROM rule_edits WHERE history_id = old.id;
END;
";

/// Column documentation for `rule_edits`.
pub const RULE_EDIT_COLUMNS: &[(&str, &str, &str)] = &[
    ("history_id", "INTEGER", "The history row of the exchange a match-and-replace rule changed"),
    (
        "original_request",
        "BLOB",
        "The request before the rules (history.request is the one sent); NULL when no rule changed the request",
    ),
    (
        "modified_response",
        "BLOB",
        "The response after the rules, as the proxy's client or the sending tool was given it (history.response \
         is the one received); NULL when no rule changed the response",
    ),
    ("response_edits", "TEXT", "JSON list of the rules that changed the response: {by, rule}"),
];

#[derive(Debug, Default, Clone)]
pub struct HistoryFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub source: Option<String>,
    pub tag: Option<String>,
    /// gui, cli, mcp, or unknown (entries from before origins were kept).
    pub origin: Option<String>,
    /// Substring searched in the raw request and response, and in their decoded bodies
    /// (so a gzip or chunked body matches too). Case-sensitive unless `ignore_case`.
    pub contains: Option<String>,
    /// `contains` matches in any case, as the filter language's `:` does: UTF-8 text is
    /// compared under Unicode full case folding (`ß` matches `SS`); bytes that aren't UTF-8
    /// must match as stored. With `regex`, the regex's own `(?i)`, which folds simply.
    pub ignore_case: bool,
    /// `contains` is a regex (the regex crate's syntax), matched against the bytes.
    pub regex: bool,
    /// A query in the history filter language ([`crate::filter`]).
    pub filter: Option<String>,
    pub after_id: Option<i64>,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterceptEntry {
    pub id: i64,
    pub time: String,
    pub direction: String,
    pub state: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub length: i64,
    pub resolved_time: Option<String>,
    /// gui, cli or mcp: who forwarded or dropped it; None while pending or when the proxy
    /// resolved it itself (expired, connection closed).
    pub resolved_by: Option<String>,
    /// It was forwarded with a replacement that differs from the message as held.
    pub edited: bool,
}

/// An intercept's state as the proxy polls it.
#[derive(Debug, Clone)]
pub struct InterceptState {
    pub state: String,
    pub edited: Option<Vec<u8>>,
    pub resolved_by: Option<String>,
}

/// Result of a read-only SQL query, in a compact column/row shape.
#[derive(Debug, Clone, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    /// More rows existed than `limit` allowed.
    pub truncated: bool,
}

impl Store {
    /// Opens the project, first creating its folder (owner-only) if it is missing. For commands
    /// that create a project; `open` refuses a missing folder so a mistyped path fails instead.
    pub fn create(path: &Path) -> Result<Self> {
        make_project_dir(path)?;
        Self::open(path)
    }

    /// Writes a consistent copy of the project to `path` (a new file; missing folders are
    /// created owner-only). Safe while other processes are using the project.
    pub fn save_as(&self, path: &Path) -> Result<()> {
        if path.exists() {
            return Err(Error::Conflict(format!("{} already exists; choose a new file", path.display())));
        }
        make_project_dir(path)?;
        let target =
            path.to_str().ok_or_else(|| Error::InvalidInput(format!("{} isn't valid UTF-8", path.display())))?;
        self.conn.execute("VACUUM INTO ?1", [target])?;
        // The proxy, listener and unfinished work recorded in the copy belong to this project:
        // without this, the copy would report them as its own (and `proxy stop` would stop them).
        // Stale stop requests are harmless: a process clears them when it starts.
        let copy = Connection::open(path)?;
        copy.execute("DELETE FROM meta WHERE key IN (?1, ?2)", [crate::proxy::STATE_KEY, crate::oob::STATE_KEY])?;
        copy.execute_batch(
            "UPDATE jobs SET state = 'failed', error = 'still running when the project was saved',
                 finished_time = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE state IN ('queued', 'running', 'stopping');
             UPDATE fuzz_runs SET state = 'failed', error = 'still running when the project was saved',
                 finished_time = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE state IN ('queued', 'running', 'stopping');
             UPDATE ws_connections SET state = 'closed', error = COALESCE(error, 'still open when the project was saved'),
                 closed_time = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE state = 'open';
             UPDATE sse_streams SET state = 'closed', ended = 'stopped',
                 error = COALESCE(error, 'still open when the project was saved'),
                 closed_time = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE state = 'open';",
        )?;
        owner_only(path);
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        // SQLite only says "unable to open database file" here; name the folder instead, resolved,
        // since a relative path depends on the directory the CLI was started from.
        let dir = project_dir(path);
        if !dir.is_dir() {
            let shown = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
            return Err(Error::NotFound(format!(
                "folder {} for project {} {}; create it or choose another location",
                shown.display(),
                path.display(),
                if dir.exists() { "isn't a folder" } else { "doesn't exist" }
            )));
        }
        owner_only(path);
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Switching a new file to WAL needs the other connections out of the way, and
        // SQLite says "locked" at once there (no busy wait, which could deadlock): retry.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match conn.pragma_update(None, "journal_mode", "WAL") {
                Ok(()) => break,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(e.into()),
            }
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let store = Self::init(conn)?;
        store.migrate()?;
        owner_only(path);
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let store = Self::init(Connection::open_in_memory()?)?;
        store.migrate()?;
        Ok(store)
    }

    /// Opens an existing project read-only, for `query`. Writes are impossible on
    /// this connection, so arbitrary SQL from an agent is safe to run.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(Error::NotFound(format!("project {}", path.display())));
        }
        let mut conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        conn.pragma_update(None, "query_only", true)?;
        // Agent-written SQL must not read stored passwords, API-key headers or session tokens.
        conn.authorizer(Some(|ctx: rusqlite::hooks::AuthContext<'_>| match ctx.action {
            rusqlite::hooks::AuthAction::Read { table_name, .. }
                if SECRET_TABLES.iter().any(|t| table_name.eq_ignore_ascii_case(t)) =>
            {
                rusqlite::hooks::Authorization::Deny
            }
            _ => rusqlite::hooks::Authorization::Allow,
        }))?;
        Self::init(conn)
    }

    /// The project file; `None` for an in-memory project.
    pub fn path(&self) -> Option<&Path> {
        self.conn.path().filter(|p| !p.is_empty()).map(Path::new)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        register_functions(&conn)?;
        Ok(Self { conn })
    }

    fn migrate(&self) -> Result<()> {
        let schema_version = || -> Result<i64> {
            let version: i64 = self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
            if version > SCHEMA_VERSION {
                return Err(Error::InvalidInput(format!(
                    "project schema v{version} is newer than this build supports (v{SCHEMA_VERSION})"
                )));
            }
            Ok(version)
        };
        if schema_version()? == SCHEMA_VERSION {
            return self.ensure_extras();
        }
        // One process migrates. Another opening the project at the same time waits for the
        // write lock (IMMEDIATE takes it under the busy timeout), then finds it done: some
        // steps (ALTER TABLE) can't run twice.
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, rusqlite::TransactionBehavior::Immediate)?;
        let version = schema_version()?;
        if version < 1 {
            self.conn.execute_batch(SCHEMA)?;
        }
        if version < 2 {
            self.conn.execute_batch(SCHEMA_V2)?;
        }
        if version < 3 {
            self.conn.execute_batch(SCHEMA_V3)?;
        }
        if version < 4 {
            self.conn.execute_batch(crate::scan::findings_db::SCHEMA)?;
        }
        if version < 5 {
            self.conn.execute_batch(crate::jobs::SCHEMA)?;
        }
        if version < 6 {
            self.conn.execute_batch("ALTER TABLE findings ADD COLUMN attack TEXT NOT NULL DEFAULT '';")?;
        }
        if version < 7 {
            self.conn.execute_batch(crate::auth::SCHEMA)?;
        }
        if version < 8 {
            self.conn.execute_batch(crate::oob::SCHEMA)?;
        }
        if version < 9 {
            self.conn.execute_batch(crate::oob::SCHEMA_V9)?;
        }
        if version < 10 {
            crate::scan::findings_db::rekey_findings(&self.conn)?;
        }
        if version < 11 {
            self.conn.execute_batch(crate::authz::SCHEMA)?;
        }
        if version < 12 {
            self.conn.execute_batch(crate::ws::db::SCHEMA)?;
        }
        if version < 13 {
            self.conn.execute_batch(SCHEMA_V13)?;
        }
        if version < 14 {
            // Builds before the release recorded v13 with fewer of its columns: add any missing.
            add_missing_columns(&self.conn, SCHEMA_V13)?;
        }
        if version < 15 {
            crate::scan::issues::migrate_v15(&self.conn)?;
        }
        if version < 16 {
            crate::scan::layout::migrate_v16(&self.conn)?;
        }
        if version < 17 {
            crate::scan::proof::migrate_v17(&self.conn)?;
        }
        if version < 18 {
            crate::scan::findings_db::rekey_v18(&self.conn)?;
        }
        if version < 19 {
            add_missing_columns(&self.conn, SCHEMA_V19)?;
            seed_rule_ids(&self.conn)?;
        }
        if version < 20 {
            self.conn.execute_batch(crate::sse::db::SCHEMA)?;
        }
        if version < 21 {
            add_missing_columns(&self.conn, SCHEMA_V21)?;
        }
        if version < 22 {
            add_missing_columns(&self.conn, SCHEMA_V22)?;
        }
        if version < 23 {
            add_missing_columns(&self.conn, SCHEMA_V23)?;
        }
        if version < 24 {
            // Active script checks change no table: the version alone keeps older builds out.
            // They take a script's finding (rule id 0, no `check:` ref) for a ported rule's, so
            // after any full scan theirs would say it is fixed, and record it as gone. Another
            // change to the schema needs a version and a step of its own: a project this build
            // made 24 wouldn't get one added here.
        }
        // A version of its own, rather than one of the extras below: an older build's `query`
        // doesn't know to keep the environments' secrets from an agent, so it must refuse.
        if version < 25 {
            self.conn.execute_batch(crate::environment::SCHEMA)?;
        }
        if version < SCHEMA_VERSION {
            self.conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        self.ensure_extras()
    }

    /// Indexes and tables added after the schema version that needs them, so a project of that
    /// version gets them without a new version an older build would refuse. Checked first, so
    /// an open that has them writes nothing.
    fn ensure_extras(&self) -> Result<()> {
        let has_rule_edits: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'rule_edits_history_ad')",
            [],
            |r| r.get(0),
        )?;
        if !has_rule_edits {
            self.conn.execute_batch(RULE_EDITS)?;
        }
        // A new finding looks up the issue holding its alert on its host.
        const INDEXES: &[(&str, &str)] = &[("findings_alert_host_issue", "findings(alert_ref, host, issue_id)")];
        for (name, on) in INDEXES {
            let there: bool = self.conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                [name],
                |r| r.get(0),
            )?;
            if !there {
                self.conn.execute_batch(&format!("CREATE INDEX IF NOT EXISTS {name} ON {on};"))?;
            }
        }
        crate::authz::fix_bypass_ref(&self.conn)
    }

    /// Starts a write transaction. IMMEDIATE takes the write lock at BEGIN, where the busy
    /// timeout applies. A deferred transaction that reads first (even just to reload the
    /// schema) must upgrade to write later, and SQLite skips the busy handler for that
    /// upgrade, so it fails at once with "database is locked" if another process is writing.
    pub(crate) fn write_tx(&mut self) -> Result<rusqlite::Transaction<'_>> {
        Ok(self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?)
    }

    /// Records many captures in one transaction.
    /// Records captures in one transaction; returns their history ids.
    pub fn record_batch(&mut self, captures: &[Capture]) -> Result<Vec<i64>> {
        let tx = self.write_tx()?;
        let mut ids = Vec::with_capacity(captures.len());
        for c in captures {
            ids.push(insert_capture(&tx, c)?);
        }
        tx.commit()?;
        Ok(ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fuzz_create(
        &self,
        state: &str,
        mode: &str,
        target: &str,
        positions: usize,
        total: u64,
        config: &Value,
        template: &[u8],
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO fuzz_runs (state, mode, target, positions, total, config, template, origin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                state,
                mode,
                target,
                positions as i64,
                total as i64,
                config.to_string(),
                template,
                crate::provenance::origin()
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Sets a run's state; `finished` also stamps the finish time.
    pub fn fuzz_set_state(
        &self,
        id: i64,
        state: &str,
        pid: Option<u32>,
        error: Option<&str>,
        finished: bool,
    ) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE fuzz_runs SET state = ?1, pid = COALESCE(?2, pid), error = COALESCE(?3, error),
                finished_time = CASE WHEN ?4 THEN strftime('%Y-%m-%dT%H:%M:%fZ','now') ELSE finished_time END
             WHERE id = ?5",
            params![state, pid, error, finished, id],
        )?;
        if n == 0 {
            return Err(Error::NotFound(format!("fuzz run {id}")));
        }
        Ok(())
    }

    /// Moves a run to `to` if it is in one of `from` (read and written in one statement, so a
    /// run that ended meanwhile isn't marked paused or running again). Whether it moved.
    pub fn fuzz_transition(&self, id: i64, from: &[&str], to: &str) -> Result<bool> {
        let from = serde_json::to_string(from).unwrap_or_default();
        let n = self.conn.execute(
            "UPDATE fuzz_runs SET state = ?1 WHERE id = ?2 AND state IN (SELECT value FROM json_each(?3))",
            params![to, id, from],
        )?;
        Ok(n == 1)
    }

    /// Queues a stopped or failed run to be resumed: its error, pid and finish time cleared.
    /// Whether it was stopped or failed.
    pub fn fuzz_requeue(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE fuzz_runs SET state = 'queued', pid = NULL, error = NULL, finished_time = NULL
             WHERE id = ?1 AND state IN ('stopped', 'failed')",
            [id],
        )?;
        Ok(n == 1)
    }

    /// A run's request template, with its payload markers.
    pub fn fuzz_template(&self, id: i64) -> Result<Vec<u8>> {
        self.conn
            .query_row("SELECT template FROM fuzz_runs WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("fuzz run {id}")))
    }

    /// The indexes a run has results for: what a resumed run doesn't send again.
    pub fn fuzz_done_indexes(&self, id: i64) -> Result<std::collections::HashSet<u64>> {
        let mut stmt = self.conn.prepare("SELECT idx FROM fuzz_results WHERE run_id = ?1")?;
        let rows = stmt.query_map([id], |r| r.get::<_, i64>(0))?;
        let mut out = std::collections::HashSet::new();
        for idx in rows {
            out.insert(u64::try_from(idx?).unwrap_or(0));
        }
        Ok(out)
    }

    /// What `--extract` captured from a run's last recorded response (`Some(None)` for
    /// nothing); None when it has no results.
    pub fn fuzz_last_extract(&self, id: i64) -> Result<Option<Option<String>>> {
        Ok(self
            .conn
            .query_row("SELECT extract FROM fuzz_results WHERE run_id = ?1 ORDER BY idx DESC LIMIT 1", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn fuzz_state(&self, id: i64) -> Result<String> {
        self.conn
            .query_row("SELECT state FROM fuzz_runs WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("fuzz run {id}")))
    }

    /// Records a batch of results (and their exchanges) in one transaction.
    pub fn fuzz_record(&mut self, run_id: i64, rows: &[crate::fuzz::engine::Row]) -> Result<()> {
        let tx = self.write_tx()?;
        let (mut matched, mut errors) = (0i64, 0i64);
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO fuzz_results (run_id, idx, position, payloads, history_id, status, length,
                    words, lines, duration_ms, matched, grep, extract, error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for (history, r) in rows {
                use crate::fuzz::engine::History;
                let history_id = match history {
                    History::None => None,
                    History::Written(id) => Some(*id),
                    History::Capture(c) => Some(insert_capture(&tx, c)?),
                };
                matched += r.matched as i64;
                errors += r.error.is_some() as i64;
                stmt.execute(params![
                    run_id,
                    r.idx as i64,
                    r.position.map(|p| p as i64),
                    serde_json::to_string(&r.payloads).unwrap_or_default(),
                    history_id,
                    r.status,
                    r.length,
                    r.words,
                    r.lines,
                    r.duration_ms,
                    r.matched,
                    (!r.grep.is_empty()).then(|| serde_json::to_string(&r.grep).unwrap_or_default()),
                    r.extract,
                    r.error,
                ])?;
            }
        }
        tx.execute(
            "UPDATE fuzz_runs SET done = done + ?1, matched = matched + ?2, errors = errors + ?3 WHERE id = ?4",
            params![rows.len() as i64, matched, errors, run_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// One run's metadata (without the template).
    pub fn fuzz_run(&self, id: i64) -> Result<Value> {
        let r = self.query(
            "SELECT id, time, state, mode, target, positions, total, done, matched, errors, pid, finished_time, error,
                json(config) AS config
             FROM fuzz_runs WHERE id = ?1",
            &[id.to_string()],
            1,
            100_000,
        )?;
        let row = r.rows.into_iter().next().ok_or_else(|| Error::NotFound(format!("fuzz run {id}")))?;
        let mut obj: serde_json::Map<String, Value> = r.columns.into_iter().zip(row).collect();
        if let Some(Value::String(c)) = obj.get("config") {
            obj.insert("config".into(), serde_json::from_str(c).unwrap_or(Value::Null));
        }
        Ok(Value::Object(obj))
    }

    /// What an agent needs to triage a run without reading every row: status
    /// counts, the most common (baseline) response shape, outliers whose
    /// (status, words) shape is rare, matches, and errors.
    pub fn fuzz_summary(&self, id: i64, top: usize) -> Result<Value> {
        let run = self.fuzz_run(id)?;
        let done = run["done"].as_i64().unwrap_or(0);
        let p = [id.to_string()];
        let rows = |sql: &str, params: &[String]| -> Result<Vec<Value>> {
            let r = self.query(sql, params, top, 500)?;
            Ok(r.rows
                .into_iter()
                .map(|row| {
                    let mut obj: serde_json::Map<String, Value> = r.columns.iter().cloned().zip(row).collect();
                    for key in ["payloads", "grep"] {
                        if let Some(Value::String(s)) = obj.get(key) {
                            let parsed = serde_json::from_str(s).unwrap_or(Value::Null);
                            obj.insert(key.into(), parsed);
                        }
                    }
                    Value::Object(obj)
                })
                .collect())
        };
        let by_status = rows(
            "SELECT status, count(*) AS count FROM fuzz_results WHERE run_id = ?1 GROUP BY status ORDER BY count DESC",
            &p,
        )?;
        let baseline = rows(
            "SELECT status, words, count(*) AS count, min(length) AS min_length, max(length) AS max_length
             FROM fuzz_results WHERE run_id = ?1 AND error IS NULL GROUP BY status, words ORDER BY count DESC LIMIT 1",
            &p,
        )?;
        let threshold = (done / 100).max(1);
        let outliers = rows(
            "WITH g AS (SELECT status, words, count(*) AS c FROM fuzz_results
                        WHERE run_id = ?1 AND error IS NULL GROUP BY status, words)
             SELECT r.idx, r.payloads, r.status, r.length, r.words, r.duration_ms, r.history_id, g.c AS shape_count
             FROM fuzz_results r JOIN g ON g.status IS r.status AND g.words IS r.words
             WHERE r.run_id = ?1 AND g.c <= CAST(?2 AS INTEGER) ORDER BY g.c, r.idx",
            &[id.to_string(), threshold.to_string()],
        )?;
        let shapes: i64 = self.conn.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM fuzz_results WHERE run_id = ?1 AND error IS NULL GROUP BY status, words)",
            [id],
            |r| r.get(0),
        )?;
        let matches = rows(
            "SELECT idx, payloads, status, length, words, grep, extract, history_id
             FROM fuzz_results WHERE run_id = ?1 AND matched = 1 ORDER BY idx",
            &p,
        )?;
        let slowest = rows(
            "SELECT idx, payloads, status, duration_ms, history_id FROM fuzz_results
             WHERE run_id = ?1 AND error IS NULL ORDER BY duration_ms DESC LIMIT 3",
            &p,
        )?;
        let errors = rows(
            "SELECT error, count(*) AS count, min(idx) AS first_idx FROM fuzz_results
             WHERE run_id = ?1 AND error IS NOT NULL GROUP BY error ORDER BY count DESC",
            &p,
        )?;
        Ok(serde_json::json!({
            "run": run,
            "by_status": by_status,
            "baseline": baseline.into_iter().next(),
            "distinct_shapes": shapes,
            "outliers": {
                "rule": format!("(status, words) shape seen <= {threshold} time(s)"),
                "items": outliers,
            },
            "matches": matches,
            "slowest": slowest,
            "errors": errors,
            "hint": "More: brainproxy query \"SELECT * FROM fuzz_results WHERE run_id = N ...\"; join history ON history.id = history_id for bodies.",
        }))
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn meta_set(&self, key: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => self.conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, v],
            )?,
            None => self.conn.execute("DELETE FROM meta WHERE key = ?1", [key])?,
        };
        Ok(())
    }

    /// Sets `key` to `value` (`None` removes it) only if it still holds `expected` (`None`:
    /// unset), in one statement, so that two processes can't both act on what they read.
    /// Returns whether it was changed.
    pub fn meta_swap(&self, key: &str, expected: Option<&str>, value: Option<&str>) -> Result<bool> {
        let changed = match (expected, value) {
            (None, Some(v)) => self.conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO NOTHING",
                params![key, v],
            )?,
            (Some(e), Some(v)) => {
                self.conn.execute("UPDATE meta SET value = ?3 WHERE key = ?1 AND value = ?2", params![key, e, v])?
            }
            (Some(e), None) => self.conn.execute("DELETE FROM meta WHERE key = ?1 AND value = ?2", params![key, e])?,
            (None, None) => return Ok(self.meta_get(key)?.is_none()),
        };
        Ok(changed == 1)
    }

    /// Reads a meta value and writes what `f` makes of it (`None` deletes it) in one write
    /// transaction, so no other process changes it in between. An error from `f` leaves it as it was.
    pub fn meta_update<T>(
        &mut self,
        key: &str,
        f: impl FnOnce(Option<String>) -> Result<(Option<String>, T)>,
    ) -> Result<T> {
        let tx = self.write_tx()?;
        let old = tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?;
        let (new, out) = f(old)?;
        match new {
            Some(v) => tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, v],
            )?,
            None => tx.execute("DELETE FROM meta WHERE key = ?1", [key])?,
        };
        tx.commit()?;
        Ok(out)
    }

    /// Reads a JSON setting, or its default when unset.
    pub fn setting<T: serde::de::DeserializeOwned + Default>(&self, key: &str) -> Result<T> {
        match self.meta_get(&format!("setting.{key}"))? {
            Some(v) => serde_json::from_str(&v).map_err(|e| Error::InvalidInput(format!("setting {key}: {e}"))),
            None => Ok(T::default()),
        }
    }

    /// Writes a JSON setting, logs who saved it, and bumps the settings version so running
    /// proxies reload.
    pub fn set_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let json = serde_json::to_string(value).map_err(|e| Error::InvalidInput(e.to_string()))?;
        self.meta_set(&format!("setting.{key}"), Some(&json))?;
        log_setting_change(&self.conn, key)?;
        self.bump_settings_version()
    }

    /// A JSON setting (its default when unset) with its text as stored, for [`Store::swap_setting`].
    pub fn setting_as_stored<T: serde::de::DeserializeOwned + Default>(
        &self,
        key: &str,
    ) -> Result<(Option<String>, T)> {
        let stored = self.meta_get(&format!("setting.{key}"))?;
        let value = match &stored {
            Some(v) => serde_json::from_str(v).map_err(|e| Error::InvalidInput(format!("setting {key}: {e}")))?,
            None => T::default(),
        };
        Ok((stored, value))
    }

    /// [`Store::set_setting`], only if the setting still holds `expected` (its text as
    /// [`Store::setting_as_stored`] read it; `None`: unset), in one write transaction. Returns
    /// whether it was written: false when another process saved the setting in between, whose
    /// change a write over it would lose.
    pub fn swap_setting<T: Serialize>(&mut self, key: &str, expected: Option<&str>, value: &T) -> Result<bool> {
        let json = serde_json::to_string(value).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let meta_key = format!("setting.{key}");
        let tx = self.write_tx()?;
        let now: Option<String> =
            tx.query_row("SELECT value FROM meta WHERE key = ?1", [&meta_key], |r| r.get(0)).optional()?;
        if now.as_deref() != expected {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![meta_key, json],
        )?;
        log_setting_change(&tx, key)?;
        tx.execute(BUMP_SETTINGS_VERSION, [])?;
        tx.commit()?;
        Ok(true)
    }

    /// The project's schema version: the one the newest build to open it migrated it to.
    pub fn schema_version(&self) -> Result<i64> {
        Ok(self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// The next id from the counter in meta `key`, above `floor` (the highest id in use), so an
    /// id is never handed out twice, even once what held it has been removed.
    pub fn next_id(&mut self, key: &str, floor: u32) -> Result<u32> {
        self.meta_update(key, |old| {
            let last = old.and_then(|v| v.parse::<u32>().ok()).unwrap_or(0).max(floor);
            let next = last.checked_add(1).ok_or_else(|| Error::InvalidInput(format!("{key}: out of ids")))?;
            Ok((Some(next.to_string()), next))
        })
    }

    /// The highest session rule id in use, of any profile: the floor for
    /// [`crate::session::SESSION_RULE_IDS`], which all profiles share.
    pub fn session_rule_ids_in_use(&self) -> Result<u32> {
        highest_session_rule_id(&self.conn)
    }

    /// Makes running proxies reload their settings.
    pub fn bump_settings_version(&self) -> Result<()> {
        self.conn.execute(BUMP_SETTINGS_VERSION, [])?;
        Ok(())
    }

    pub fn settings_version(&self) -> Result<i64> {
        Ok(self.meta_get("settings_version")?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    pub fn intercept_create(
        &self,
        direction: &str,
        method: &str,
        url: &str,
        status: Option<u16>,
        original: &[u8],
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO intercepts (direction, method, url, status, original) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![direction, method, url, status, original],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Current state, edited message (if any) and resolver of an intercept.
    pub fn intercept_state(&self, id: i64) -> Result<InterceptState> {
        self.conn
            .query_row("SELECT state, edited, resolved_by FROM intercepts WHERE id = ?1", [id], |r| {
                Ok(InterceptState { state: r.get(0)?, edited: r.get(1)?, resolved_by: r.get(2)? })
            })
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("intercept {id}")))
    }

    /// Moves a pending intercept to `state`. Fails if it isn't pending any more. `by` is who
    /// decided (this process's origin, for `intercept forward` and `drop`); None when the
    /// proxy resolves it itself.
    pub fn intercept_resolve(&self, id: i64, state: &str, edited: Option<&[u8]>, by: Option<&str>) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE intercepts SET state = ?1, edited = ?2, resolved_by = ?4,
                resolved_time = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?3 AND state = 'pending'",
            params![state, edited, id, by],
        )?;
        if n == 0 {
            let current = self.intercept_state(id)?.state;
            return Err(Error::Conflict(format!("intercept {id} is {current}, not pending")));
        }
        Ok(())
    }

    pub fn intercept_list(&self, state: Option<&str>, limit: u32) -> Result<Vec<InterceptEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, time, direction, state, method, url, status, length(original), resolved_time, resolved_by,
                coalesce(edited != original, 0)
             FROM intercepts WHERE (?1 IS NULL OR state = ?1) ORDER BY id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![state, limit], |r| {
            Ok(InterceptEntry {
                id: r.get(0)?,
                time: r.get(1)?,
                direction: r.get(2)?,
                state: r.get(3)?,
                method: r.get(4)?,
                url: r.get(5)?,
                status: r.get(6)?,
                length: r.get(7)?,
                resolved_time: r.get(8)?,
                resolved_by: r.get(9)?,
                edited: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn intercept_get(&self, id: i64) -> Result<(InterceptEntry, Vec<u8>, Option<Vec<u8>>)> {
        self.conn
            .query_row(
                "SELECT id, time, direction, state, method, url, status, length(original), resolved_time, original, edited,
                    resolved_by, coalesce(edited != original, 0)
                 FROM intercepts WHERE id = ?1",
                [id],
                |r| {
                    let entry = InterceptEntry {
                        id: r.get(0)?,
                        time: r.get(1)?,
                        direction: r.get(2)?,
                        state: r.get(3)?,
                        method: r.get(4)?,
                        url: r.get(5)?,
                        status: r.get(6)?,
                        length: r.get(7)?,
                        resolved_time: r.get(8)?,
                        resolved_by: r.get(11)?,
                        edited: r.get(12)?,
                    };
                    Ok((entry, r.get(9)?, r.get(10)?))
                },
            )
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("intercept {id}")))
    }

    pub fn record_exchange(&self, source: &str, ex: &Exchange) -> Result<i64> {
        let c = Capture::new(source, &ex.target, &ex.request, Some(&ex.response), Some(ex.duration_ms as i64), None);
        self.record(&Capture { sni: ex.sni.clone(), ..c })
    }

    pub fn record_failure(&self, source: &str, target: &Target, request: &[u8], error: &str) -> Result<i64> {
        self.record(&Capture::new(source, target, request, None, None, Some(error)))
    }

    pub fn record(&self, c: &Capture) -> Result<i64> {
        insert_capture(&self.conn, c)
    }

    /// Rewrites history row `id` from `c`: a request recorded before it went out, now
    /// answered or failed. Its time, note, and tags stay; the full-text index follows.
    pub fn update_capture(&mut self, id: i64, c: &Capture) -> Result<()> {
        let tx = self.write_tx()?;
        update_capture(&tx, id, c)?;
        tx.commit()?;
        Ok(())
    }

    /// Keeps the response a match-and-replace rule made of row `id`'s (see [`RuleEdit`]), for a
    /// sender that applies its response rules once the row is complete.
    pub fn set_modified_response(&self, id: i64, response: &[u8], edits: &[crate::provenance::Edit]) -> Result<()> {
        let c = Capture {
            modified_response: Some(response.to_vec()),
            response_edits: edits.to_vec(),
            ..Default::default()
        };
        write_rule_edit(&self.conn, id, &c)
    }

    /// Writes rows `new` and completes rows `done` (as [`Store::update_capture`]) in one
    /// transaction; returns the new rows' ids. Senders with many requests out at once write
    /// their rows this way, one commit for many rows (see [`crate::sent::RowBatch`]).
    pub fn write_rows(&mut self, new: &[Capture], done: &[(i64, Capture)]) -> Result<Vec<i64>> {
        let tx = self.write_tx()?;
        let ids = new.iter().map(|c| insert_capture(&tx, c)).collect::<Result<Vec<_>>>()?;
        for (id, c) in done {
            update_capture(&tx, *id, c)?;
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Deletes those of history rows `ids` that nothing refers to: no finding (first or last
    /// sighting, or a hand-added finding's list in meta), finding event, fuzz or authz result
    /// (the request tested, its response or the baseline), WebSocket connection, event stream, out-of-band
    /// payload or auth macro step, and no note or tags. An active scan with pruning on calls
    /// this with the rows it wrote itself.
    ///
    /// The ids go [`PRUNE_CHUNK`] at a time, each chunk checked and deleted in a transaction of
    /// its own: the full-text index's delete trigger makes a large delete slow, and one long
    /// write transaction would make a running proxy, or another sender's row writer, wait past
    /// the busy timeout and fail. A reference added between chunks keeps its row if its chunk
    /// comes later. Returns how many were deleted, and the error that stopped it, if any (the
    /// rows of that chunk and after are left in place).
    pub fn prune_unreferenced(&mut self, ids: &[i64]) -> (usize, Option<Error>) {
        let mut deleted = 0;
        for chunk in ids.chunks(PRUNE_CHUNK) {
            match self.prune_chunk(chunk) {
                Ok(n) => deleted += n,
                Err(e) => return (deleted, Some(e)),
            }
        }
        (deleted, None)
    }

    fn prune_chunk(&mut self, ids: &[i64]) -> Result<usize> {
        let list = serde_json::to_string(ids).unwrap_or_default();
        let tx = self.write_tx()?;
        let n = tx.execute(
            "DELETE FROM history WHERE id IN (SELECT value FROM json_each(?1))
                AND COALESCE(note, '') = '' AND tags = '[]'
                AND id NOT IN (SELECT history_id FROM findings WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT last_history_id FROM findings WHERE last_history_id IS NOT NULL)
                AND id NOT IN (SELECT base_history_id FROM findings WHERE base_history_id IS NOT NULL)
                AND id NOT IN (SELECT base_history_id FROM oob_payloads WHERE base_history_id IS NOT NULL)
                AND id NOT IN (SELECT j.value FROM meta, json_each(meta.value) j
                               WHERE meta.key LIKE 'finding.%.history' AND json_valid(meta.value))
                AND id NOT IN (SELECT history_id FROM finding_events WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT history_id FROM fuzz_results WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT source_id FROM authz_results WHERE source_id IS NOT NULL)
                AND id NOT IN (SELECT history_id FROM authz_results WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT baseline_history_id FROM authz_results WHERE baseline_history_id IS NOT NULL)
                AND id NOT IN (SELECT history_id FROM ws_connections WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT history_id FROM sse_streams WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT history_id FROM oob_payloads WHERE history_id IS NOT NULL)
                AND id NOT IN (SELECT json_extract(step.value, '$.history_id')
                               FROM meta, json_each(meta.value, '$.macros') m, json_each(m.value, '$.steps') step
                               WHERE meta.key LIKE 'auth.handling.%' AND json_valid(meta.value)
                                 AND json_extract(step.value, '$.history_id') IS NOT NULL)",
            [list],
        )?;
        tx.commit()?;
        Ok(n)
    }

    pub fn list(&self, f: &HistoryFilter) -> Result<Vec<HistoryEntry>> {
        let mut sql = format!("SELECT {ENTRY_COLS} FROM history WHERE 1=1");
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        let mut push = |clause: &str, v: Box<dyn rusqlite::ToSql>| {
            args.push(v);
            sql.push_str(&format!(" AND {}", clause.replace('?', &format!("?{}", args.len()))));
        };
        if let Some(h) = &f.host {
            push("host = ?", Box::new(h.clone()));
        }
        if let Some(m) = &f.method {
            push("method = ?", Box::new(m.to_ascii_uppercase()));
        }
        if let Some(s) = f.status {
            push("status = ?", Box::new(s));
        }
        if let Some(s) = &f.source {
            push("source = ?", Box::new(s.clone()));
        }
        if let Some(t) = &f.tag {
            push("EXISTS (SELECT 1 FROM json_each(tags) WHERE value = ?)", Box::new(t.clone()));
        }
        if let Some(o) = &f.origin {
            // Entries from before origins were kept have none: "unknown".
            push("coalesce(origin, 'unknown') = ?", Box::new(o.clone()));
        }
        if let Some(id) = f.after_id {
            push("id > ?", Box::new(id));
        }
        if let Some(c) = &f.contains {
            let cols = ["request", "response", "req_body", "resp_body"];
            let cond: Vec<String> = if f.regex {
                let pattern = if f.ignore_case { format!("(?i){c}") } else { c.clone() };
                // Checked here, so a bad pattern is the caller's error and not a failing row.
                regex::bytes::Regex::new(&pattern)
                    .map_err(|e| Error::InvalidInput(format!("the contents search isn't a valid regex: {e}")))?;
                args.push(Box::new(pattern));
                let n = args.len();
                cols.iter().map(|col| format!("regexp_bytes(?{n}, {col})")).collect()
            } else if f.ignore_case {
                // The filter language's SQL, so `--contains X --ignore-case` and `req:X OR resp:X`
                // agree. SQLite folds each row's value on its own, never every body at once.
                args.push(Box::new(c.clone()));
                let p = format!("?{}", args.len());
                cols.iter().map(|col| crate::filter::contains(col, &p)).collect()
            } else {
                // Bound as a blob, so instr compares bytes.
                args.push(Box::new(c.clone().into_bytes()));
                let n = args.len();
                cols.iter().map(|col| format!("instr({col}, ?{n}) > 0")).collect()
            };
            sql.push_str(&format!(" AND ({})", cond.join(" OR ")));
        }
        // An empty query filters nothing, as the app leaves it out.
        if let Some(q) = f.filter.as_deref().filter(|q| !q.trim().is_empty()) {
            let mut values = Vec::new();
            let cond = crate::filter::Query::parse(q)?.to_sql(&mut values, args.len());
            args.extend(values.into_iter().map(|v| Box::new(v) as Box<dyn rusqlite::ToSql>));
            sql.push_str(&format!(" AND {cond}"));
        }
        sql.push_str(" ORDER BY id");
        if let Some(l) = f.limit {
            sql.push_str(&format!(" LIMIT {l}"));
        }
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter().map(|b| b.as_ref())), row_to_entry)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The newest history id (0 when empty).
    pub fn last_history_id(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT coalesce(max(id), 0) FROM history", [], |r| r.get(0))?)
    }

    pub fn get(&self, id: i64) -> Result<HistoryItem> {
        self.conn
            .query_row(
                &format!(
                    "SELECT {ENTRY_COLS}, scheme, host, port, request, response, resp_body,
                        e.history_id AS ruled, e.original_request, e.modified_response, e.response_edits
                     FROM history LEFT JOIN rule_edits e ON e.history_id = history.id WHERE id = ?1"
                ),
                [id],
                |r| {
                    let rule_edit = match r.get::<_, Option<i64>>("ruled")? {
                        Some(_) => Some(RuleEdit {
                            original_request: r.get("original_request")?,
                            modified_response: r.get("modified_response")?,
                            response_edits: r
                                .get::<_, Option<String>>("response_edits")?
                                .and_then(|s| serde_json::from_str(&s).ok())
                                .unwrap_or_default(),
                        }),
                        None => None,
                    };
                    Ok(HistoryItem {
                        entry: row_to_entry(r)?,
                        target: Target { scheme: r.get("scheme")?, host: r.get("host")?, port: r.get("port")? },
                        request: r.get("request")?,
                        response: r.get("response")?,
                        resp_body: r.get("resp_body")?,
                        rule_edit,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("history item {id}")))
    }

    /// Sets or clears an entry's note, recording who did it and when.
    pub fn set_note(&self, id: i64, note: Option<&str>) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE history SET note = ?1, note_origin = ?3, note_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?2",
            params![note, id, crate::provenance::origin()],
        )?;
        if n == 0 {
            return Err(Error::NotFound(format!("history item {id}")));
        }
        Ok(())
    }

    /// Adds `add` to the tags of rows `ids`, in one transaction, as the tags they were recorded
    /// with (a race marking its rows partial once it knows): who last changed the tags stays
    /// as it was, unlike [`Store::update_tags`].
    pub fn add_recorded_tags(&mut self, ids: &[i64], add: &[String]) -> Result<()> {
        let tx = self.write_tx()?;
        for id in ids {
            let current: String = tx
                .query_row("SELECT tags FROM history WHERE id = ?1", [id], |r| r.get(0))
                .optional()?
                .ok_or_else(|| Error::NotFound(format!("history item {id}")))?;
            let mut tags: Vec<String> = serde_json::from_str(&current).unwrap_or_default();
            for t in add {
                if !tags.contains(t) {
                    tags.push(t.clone());
                }
            }
            let json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
            tx.execute("UPDATE history SET tags = ?1 WHERE id = ?2", params![json, id])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds and removes tags; returns the resulting tag list.
    pub fn update_tags(&self, id: i64, add: &[String], remove: &[String]) -> Result<Vec<String>> {
        let current: String = self
            .conn
            .query_row("SELECT tags FROM history WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("history item {id}")))?;
        let mut tags: Vec<String> = serde_json::from_str(&current).unwrap_or_default();
        tags.retain(|t| !remove.contains(t));
        for t in add {
            if !tags.contains(t) {
                tags.push(t.clone());
            }
        }
        let json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
        // Who changed them is kept only when something changed.
        self.conn.execute(
            "UPDATE history SET tags = ?1, tags_origin = ?3, tags_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?2 AND tags != ?1",
            params![json, id, crate::provenance::origin()],
        )?;
        Ok(tags)
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT count(*) FROM history", [], |r| r.get(0))?)
    }

    /// Runs one SQL statement and returns up to `limit` rows. Text and blob cells
    /// longer than `max_cell` bytes are cut and marked. Blobs that aren't UTF-8
    /// come back as `{"base64": ...}`.
    pub fn query(&self, sql: &str, params: &[String], limit: usize, max_cell: usize) -> Result<QueryResult> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| {
            if e.to_string().contains("access to environments.") {
                return Error::InvalidInput(
                    "SQL: environments can't be read with query because it holds secrets; use `environment list` or \
                     `environment show NAME` (without their values)"
                        .into(),
                );
            }
            if e.to_string().contains("access to auth_profiles.") {
                return Error::InvalidInput(
                    "SQL: auth_profiles can't be read with query because it holds passwords, headers and session \
                     tokens; use `auth list` or `auth show NAME` (redacted)"
                        .into(),
                );
            }
            Error::InvalidInput(format!("SQL: {e}"))
        })?;
        // The read-only connection refuses a write when it runs, but `VACUUM INTO 'path'` has
        // already created the file by then, anywhere the process may write.
        if !stmt.readonly() {
            return Err(Error::InvalidInput(
                "SQL: query runs only statements that read (SELECT, WITH, EXPLAIN, PRAGMA table_info, ...)".into(),
            ));
        }
        let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
        let mut rows_iter = stmt
            .query(rusqlite::params_from_iter(params.iter().map(|p| bind_value(p))))
            .map_err(|e| Error::InvalidInput(format!("SQL: {e}")))?;
        let mut rows = Vec::new();
        let mut truncated = false;
        while let Some(row) = rows_iter.next().map_err(|e| Error::InvalidInput(format!("SQL: {e}")))? {
            if rows.len() == limit {
                truncated = true;
                break;
            }
            let mut out = Vec::with_capacity(columns.len());
            for i in 0..columns.len() {
                out.push(cell(row.get_ref(i)?, max_cell));
            }
            rows.push(out);
        }
        Ok(QueryResult { row_count: rows.len(), columns, rows, truncated })
    }
}

/// Creates the folder for the project file (owner-only) if it is missing.
fn make_project_dir(path: &Path) -> Result<()> {
    let dir = project_dir(path);
    if !dir.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|e| {
            Error::Io(std::io::Error::new(e.kind(), format!("cannot create folder {}: {e}", dir.display())))
        })?;
    }
    Ok(())
}

/// The folder holding the project file; "." for a bare file name.
fn project_dir(path: &Path) -> &Path {
    path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Makes the project file, its -wal/-shm sidecars and `<project>.browsers/` (browser
/// profiles with cookies) owner-only, and sets the process umask to 077 so whatever is
/// created next (the database, sidecars, browser profiles, output files) starts that way.
/// A sidecar that is a link is left alone: chmod follows links, and what one points to may be
/// shared and isn't the project's to lock down.
#[cfg(unix)]
fn owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    // ponytail: process-wide umask; it is a single-user CLI, nothing it writes needs to be shared.
    // SAFETY: umask only sets the process's file mode mask; it can't fail or touch memory.
    unsafe { libc::umask(0o077) };
    let with = |suffix: &str| {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        std::path::PathBuf::from(s)
    };
    if path.exists() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    for (p, mode) in [(with("-wal"), 0o600), (with("-shm"), 0o600), (with(".browsers"), 0o700)] {
        if std::fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink()) {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
        }
    }
}

#[cfg(not(unix))]
fn owner_only(_: &Path) {}

/// [`Store::update_capture`] within the caller's transaction.
pub(crate) fn update_capture(tx: &Connection, id: i64, c: &Capture) -> Result<()> {
    const FTS: &str = "url, req_headers, req_body_text, resp_headers, resp_body_text";
    tx.execute(
        &format!(
            "INSERT INTO history_fts(history_fts, rowid, {FTS}) SELECT 'delete', id, {FTS} FROM history WHERE id = ?1"
        ),
        [id],
    )?;
    let n = tx.execute(
        "UPDATE history SET source = ?2, scheme = ?3, host = ?4, port = ?5, method = ?6, url = ?7, path = ?8,
            query = ?9, req_headers = ?10, req_content_type = ?11, req_body = ?12, req_body_text = ?13,
            status = ?14, reason = ?15, resp_headers = ?16, resp_content_type = ?17, resp_body = ?18,
            resp_body_text = ?19, resp_body_length = ?20, title = ?21, duration_ms = ?22, error = ?23,
            request = ?24, response = ?25
         WHERE id = ?1",
        params![
            id,
            c.source,
            c.scheme,
            c.host,
            c.port,
            c.method,
            c.url,
            c.path,
            c.query,
            c.req_headers,
            c.req_content_type,
            c.req_body,
            c.req_body_text,
            c.status,
            c.reason,
            c.resp_headers,
            c.resp_content_type,
            c.resp_body,
            c.resp_body_text,
            c.resp_body.as_ref().map(|b| b.len() as i64),
            c.title,
            c.duration_ms,
            c.error,
            c.request,
            c.response,
        ],
    )?;
    if n == 0 {
        return Err(Error::NotFound(format!("history item {id}")));
    }
    tx.execute(&format!("INSERT INTO history_fts(rowid, {FTS}) SELECT id, {FTS} FROM history WHERE id = ?1"), [id])?;
    write_rule_edit(tx, id, c)
}

/// Keeps what match-and-replace rules changed in row `id`'s exchange, if `c` says they changed
/// it. A row completed later (its request recorded before it went out) adds to what is there.
fn write_rule_edit(conn: &Connection, id: i64, c: &Capture) -> Result<()> {
    if c.original_request.is_none() && c.modified_response.is_none() {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO rule_edits (history_id, original_request, modified_response, response_edits)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(history_id) DO UPDATE SET
            original_request = COALESCE(excluded.original_request, original_request),
            modified_response = COALESCE(excluded.modified_response, modified_response),
            response_edits = COALESCE(excluded.response_edits, response_edits)",
        params![
            id,
            c.original_request,
            c.modified_response,
            (!c.response_edits.is_empty()).then(|| serde_json::to_string(&c.response_edits).unwrap_or_default()),
        ],
    )?;
    Ok(())
}

pub(crate) fn insert_capture(conn: &Connection, c: &Capture) -> Result<i64> {
    conn.execute(
        "INSERT INTO history (source, scheme, host, port, method, url, path, query,
            req_headers, req_content_type, req_body, req_body_text,
            status, reason, resp_headers, resp_content_type, resp_body, resp_body_text, resp_body_length,
            title, duration_ms, error, request, response, origin, client_addr, sni, edited_by, tags)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)",
        params![
            c.source,
            c.scheme,
            c.host,
            c.port,
            c.method,
            c.url,
            c.path,
            c.query,
            c.req_headers,
            c.req_content_type,
            c.req_body,
            c.req_body_text,
            c.status,
            c.reason,
            c.resp_headers,
            c.resp_content_type,
            c.resp_body,
            c.resp_body_text,
            c.resp_body.as_ref().map(|b| b.len() as i64),
            c.title,
            c.duration_ms,
            c.error,
            c.request,
            c.response,
            c.origin.as_deref().unwrap_or(crate::provenance::origin()),
            c.client_addr,
            c.sni,
            (!c.edited_by.is_empty()).then(|| serde_json::to_string(&c.edited_by).unwrap_or_default()),
            serde_json::to_string(&c.tags).unwrap_or_else(|_| "[]".into()),
        ],
    )?;
    let id = conn.last_insert_rowid();
    write_rule_edit(conn, id, c)?;
    Ok(id)
}

/// Binds parameters that are canonical integers ("42", "-7"; not "007" or "+5")
/// as integers, everything else as text. Comparisons against columns work
/// either way thanks to column affinity; this also makes expressions like
/// `?1 = 0` or `idx > ?1` behave as expected.
fn bind_value(p: &str) -> rusqlite::types::Value {
    match p.parse::<i64>() {
        Ok(i) if i.to_string() == p => rusqlite::types::Value::Integer(i),
        _ => rusqlite::types::Value::Text(p.to_string()),
    }
}

fn cell(v: ValueRef, max: usize) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => json!(clip_text(&String::from_utf8_lossy(t), max)),
        ValueRef::Blob(b) => match std::str::from_utf8(b) {
            Ok(s) => json!(clip_text(s, max)),
            Err(_) => {
                use base64::Engine;
                let n = b.len().min(max);
                let mut v = json!({"base64": base64::engine::general_purpose::STANDARD.encode(&b[..n])});
                if n < b.len() {
                    v["truncated_from"] = json!(b.len());
                }
                v
            }
        },
    }
}

fn clip_text(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated, {} bytes total]", &s[..end], s.len())
}

/// A new random id: `prefix` and 96 random bits as hex, for records kept inside a meta value
/// (a Replay tab), which have no row id of their own.
pub fn random_id(prefix: &str) -> Result<String> {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).map_err(|e| Error::Io(std::io::Error::other(format!("random id: {e}"))))?;
    Ok(format!("{prefix}{}", hex::encode(b)))
}

pub(crate) fn register_functions(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("header", 2, flags, |ctx| {
        let Some(json) = ctx.get::<Option<String>>(0)? else { return Ok(None) };
        let name: String = ctx.get(1)?;
        let pairs: Vec<(String, String)> = serde_json::from_str(&json).unwrap_or_default();
        Ok(pairs.into_iter().find(|(k, _)| k.eq_ignore_ascii_case(&name)).map(|(_, v)| v))
    })?;
    conn.create_scalar_function("regexp", 2, flags, |ctx| {
        let re = cached_regex(ctx, 0)?;
        Ok(text_arg(ctx, 1)?.map(|t| re.is_match(&t)).unwrap_or(false))
    })?;
    // A regex over raw bytes: a body that isn't UTF-8 is searched too (the filter language's
    // req, resp and body fields).
    conn.create_scalar_function("regexp_bytes", 2, flags, |ctx| {
        let re = ctx.get_or_create_aux(
            0,
            |v| -> std::result::Result<regex::bytes::Regex, Box<dyn std::error::Error + Send + Sync>> {
                Ok(regex::bytes::Regex::new(v.as_str()?)?)
            },
        )?;
        Ok(match ctx.get_raw(1) {
            ValueRef::Text(t) | ValueRef::Blob(t) => re.is_match(t),
            ValueRef::Integer(i) => re.is_match(i.to_string().as_bytes()),
            ValueRef::Real(f) => re.is_match(f.to_string().as_bytes()),
            ValueRef::Null => false,
        })
    })?;
    // `fold_contains(haystack, needle)`: whether the needle is in the haystack under Unicode full
    // case folding. NULL for a NULL haystack, as `instr` gives.
    conn.create_scalar_function("fold_contains", 2, flags, |ctx| {
        let needle =
            ctx.get_or_create_aux(1, |v| -> std::result::Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
                Ok(case_fold(v.as_bytes()?))
            })?;
        let found = |hay: &[u8]| memchr::memmem::find(&case_fold(hay), &needle).is_some();
        Ok(match ctx.get_raw(0) {
            ValueRef::Text(t) | ValueRef::Blob(t) => Some(found(t)),
            ValueRef::Integer(i) => Some(found(i.to_string().as_bytes())),
            ValueRef::Real(f) => Some(found(f.to_string().as_bytes())),
            ValueRef::Null => None,
        })
    })?;
    for n_args in [2, 3] {
        conn.create_scalar_function("regexp_extract", n_args, flags, move |ctx| {
            let re = cached_regex(ctx, 1)?;
            let group: usize = if n_args == 3 { ctx.get::<i64>(2)? as usize } else { 0 };
            Ok(text_arg(ctx, 0)?
                .and_then(|t| re.captures(&t).and_then(|c| c.get(group)).map(|m| m.as_str().to_string())))
        })?;
    }
    Ok(())
}

/// `bytes` with every valid UTF-8 run case-folded (Unicode CaseFolding.txt, C and F: `ß`
/// becomes `ss`, the Kelvin sign `k`). Bytes that aren't UTF-8 are kept as they are, so a binary
/// body is still searched in full. A folded needle (valid UTF-8) can't match across a kept byte:
/// an invalid sequence never continues a valid character, nor starts one.
pub(crate) fn case_fold(bytes: &[u8]) -> Vec<u8> {
    use caseless::Caseless;
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase() as u8);
            } else {
                let mut buf = [0u8; 4];
                for f in std::iter::once(c).default_case_fold() {
                    out.extend_from_slice(f.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

fn cached_regex(ctx: &rusqlite::functions::Context, idx: i32) -> rusqlite::Result<Arc<Regex>> {
    ctx.get_or_create_aux(idx, |v| -> std::result::Result<Regex, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Regex::new(v.as_str()?)?)
    })
}

/// Text or UTF-8 blob argument as a string; NULL and non-UTF-8 blobs are None.
fn text_arg(ctx: &rusqlite::functions::Context, idx: usize) -> rusqlite::Result<Option<String>> {
    Ok(match ctx.get_raw(idx) {
        ValueRef::Text(t) | ValueRef::Blob(t) => std::str::from_utf8(t).ok().map(str::to_string),
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        ValueRef::Null => None,
    })
}

const ENTRY_COLS: &str = "id, time, source, method, url, status, resp_content_type, resp_body_length, \
    title, duration_ms, error, note, tags, origin, client_addr, sni, edited_by, note_origin, note_changed_at, \
    tags_origin, tags_changed_at";

fn row_to_entry(r: &rusqlite::Row) -> rusqlite::Result<HistoryEntry> {
    let tags: String = r.get(12)?;
    Ok(HistoryEntry {
        id: r.get(0)?,
        time: r.get(1)?,
        source: r.get(2)?,
        method: r.get(3)?,
        url: r.get(4)?,
        status: r.get(5)?,
        resp_content_type: r.get(6)?,
        resp_body_length: r.get(7)?,
        title: r.get(8)?,
        duration_ms: r.get(9)?,
        error: r.get(10)?,
        note: r.get(11)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        origin: r.get(13)?,
        client_addr: r.get(14)?,
        sni: r.get(15)?,
        edited_by: r.get::<_, Option<String>>(16)?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
        note_origin: r.get(17)?,
        note_changed_at: r.get(18)?,
        tags_origin: r.get(19)?,
        tags_changed_at: r.get(20)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(store: &Store) -> i64 {
        let ex = Exchange {
            target: Target::from_url("http://a.test").unwrap(),
            request: b"GET /x?id=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            response: b"HTTP/1.1 500 Oops\r\nServer: nginx\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"token\":\"abc\",\"msg\":\"You have SQL syntax\"}".to_vec(),
            duration_ms: 7,
            sni: None,
            stream: None,
        };
        store.record_exchange("send", &ex).unwrap()
    }

    #[test]
    fn a_rule_changed_exchange_keeps_both_versions_beside_its_row() {
        use crate::provenance::Edit;
        let dir = std::env::temp_dir().join(format!("bp-store-rule-edits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let mut store = Store::open(&path).unwrap();
        let target = Target::from_url("http://a.test").unwrap();
        let sent = b"GET /b HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let original = b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
        // Written before the request goes out, with the request as it was before the rules.
        let pending = Capture {
            original_request: Some(original.clone()),
            ..Capture::new("send", &target, sent, None, None, Some("pending"))
        };
        let id = store.record(&pending).unwrap();
        assert_eq!(
            store.get(id).unwrap().rule_edit,
            Some(RuleEdit { original_request: Some(original.clone()), ..Default::default() })
        );
        // Completed with the answer: what the rules made of it is added, and the original stays.
        let received = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        let modified = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
        let edits = vec![Edit { by: Some("cli".into()), rule: Some(4), ..Default::default() }];
        let done = Capture {
            modified_response: Some(modified.clone()),
            response_edits: edits.clone(),
            ..Capture::new("send", &target, sent, Some(received), Some(3), None)
        };
        store.update_capture(id, &done).unwrap();
        let item = store.get(id).unwrap();
        assert_eq!((item.request.as_slice(), item.response.as_slice()), (&sent[..], &received[..]));
        let both = RuleEdit {
            original_request: Some(original),
            modified_response: Some(modified.clone()),
            response_edits: edits.clone(),
        };
        assert_eq!(item.rule_edit, Some(both));
        // A sender that applies its response rules once the row is complete adds it then.
        let plain = sample(&store);
        assert_eq!(store.get(plain).unwrap().rule_edit, None);
        store.set_modified_response(plain, &modified, &edits).unwrap();
        let later = RuleEdit { modified_response: Some(modified), response_edits: edits, ..Default::default() };
        assert_eq!(store.get(plain).unwrap().rule_edit, Some(later));
        // A row that is deleted takes its entry with it, whichever build deletes it.
        store.conn.execute("DELETE FROM history WHERE id = ?1", [id]).unwrap();
        let left: i64 = store.conn.query_row("SELECT count(*) FROM rule_edits", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 1);
        // A project of this schema version from before the table gets it when it is opened, and
        // is still the same version: an older build opens it as before.
        store.conn.execute_batch("DROP TRIGGER rule_edits_history_ad; DROP TABLE rule_edits;").unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(store.get(plain).unwrap().rule_edit, None);
        store.set_modified_response(plain, b"x", &[]).unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Takes a project back to before schema v13.
    const UNDO_V13: &str = "DROP INDEX history_origin; DROP INDEX IF EXISTS history_origin_host_time;
        ALTER TABLE history DROP COLUMN origin; ALTER TABLE history DROP COLUMN client_addr;
        ALTER TABLE history DROP COLUMN sni; ALTER TABLE history DROP COLUMN edited_by;
        ALTER TABLE history DROP COLUMN note_origin; ALTER TABLE history DROP COLUMN note_changed_at;
        ALTER TABLE history DROP COLUMN tags_origin; ALTER TABLE history DROP COLUMN tags_changed_at;
        ALTER TABLE findings DROP COLUMN origin; ALTER TABLE findings DROP COLUMN state_origin;
        ALTER TABLE findings DROP COLUMN state_changed_at; ALTER TABLE findings DROP COLUMN note_origin;
        ALTER TABLE findings DROP COLUMN note_changed_at; ALTER TABLE intercepts DROP COLUMN resolved_by;";

    #[test]
    fn a_project_on_v11_gets_the_websocket_tables() {
        let dir = std::env::temp_dir().join(format!("bp-store-v11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        {
            let store = Store::open(&path).unwrap();
            store.conn.execute_batch(UNDO_V13).unwrap();
            store.conn.execute_batch("DROP TABLE ws_messages; DROP TABLE ws_connections;").unwrap();
            store.conn.pragma_update(None, "user_version", 11).unwrap();
        }
        let store = Store::open(&path).unwrap();
        let tables: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('ws_connections', 'ws_messages')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 2);
        let version: i64 = store.conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_on_v19_gets_the_event_stream_tables() {
        let dir = std::env::temp_dir().join(format!("bp-store-v19-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        {
            let store = Store::open(&path).unwrap();
            sample(&store);
            store
                .conn
                .execute_batch(
                    "DROP TABLE sse_events_fts; DROP TABLE sse_events; DROP TABLE sse_streams;
                     PRAGMA user_version = 19;",
                )
                .unwrap();
        }
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(store.count().unwrap(), 1, "what was recorded stays");
        // The tables are there and take a stream: its row is then kept from pruning.
        let read = crate::sse::StreamRead {
            opened: crate::ws::now_iso(),
            events: Vec::new(),
            stopped: crate::sse::Stopped::Closed,
            truncated: false,
            note: None,
        };
        let stream = store.sse_record_read(1, "send", "http://a.test/events", "a.test", &read).unwrap();
        assert_eq!(store.sse_stream(stream).unwrap().history_id, Some(1));
        assert_eq!(store.prune_unreferenced(&[1]).0, 0);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Nothing of a project changes but its version, which builds without active script checks
    /// refuse: they would take a script's finding for a ported rule's, and say it is fixed.
    #[test]
    fn a_project_on_v23_keeps_everything_and_an_older_build_refuses_it() {
        use crate::scan::active::script::{ScriptSettings, SETTINGS_KEY};
        use crate::scan::passive::PassiveSettings;
        let dir = std::env::temp_dir().join(format!("bp-store-v23-scripts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let check = crate::scan::passive::ScriptCheck {
            name: "mine".into(),
            file: "/a.js".into(),
            sha256: "00".into(),
            origin: Some("cli".into()),
        };
        let passive = PassiveSettings { scripts: vec![check], ..Default::default() };
        let tables = |store: &Store| -> Vec<String> {
            let mut stmt =
                store.conn.prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name").unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(|sql| sql.unwrap()).collect()
        };
        let before = {
            let store = Store::open(&path).unwrap();
            sample(&store);
            store.set_setting(crate::scan::passive::SETTINGS_KEY, &passive).unwrap();
            store.conn.pragma_update(None, "user_version", 23).unwrap();
            tables(&store)
        };
        for _ in 0..2 {
            let store = Store::open(&path).unwrap();
            // Higher than the version of every build that doesn't know these findings.
            assert!(store.schema_version().unwrap() >= 24);
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            assert_eq!(tables(&store), before);
            assert_eq!(store.count().unwrap(), 1, "what was recorded stays");
            let kept: PassiveSettings = store.setting(crate::scan::passive::SETTINGS_KEY).unwrap();
            assert_eq!(kept, passive, "and so do the passive script checks");
            assert_eq!(store.setting::<ScriptSettings>(SETTINGS_KEY).unwrap(), ScriptSettings::default());
        }
        // As an older build sees this one's project: from a newer schema, so not opened.
        Connection::open(&path).unwrap().pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        let Err(e) = Store::open(&path) else { panic!("a newer project was opened") };
        assert!(e.to_string().contains("is newer than this build supports"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 24 is the active script checks' version, which adds no table, so a project a build with
    /// them made 24 gets the environments table as one on 23 does.
    #[test]
    fn a_project_on_v23_or_v24_gets_environments_and_an_older_build_refuses_one_with_them() {
        for from in [23, 24] {
            let dir = std::env::temp_dir().join(format!("bp-store-v{from}-env-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("p.bpdb");
            {
                let store = Store::open(&path).unwrap();
                sample(&store);
                store.conn.execute_batch(&format!("DROP TABLE environments; PRAGMA user_version = {from};")).unwrap();
            }
            let mut store = Store::open(&path).unwrap();
            // Higher than the version of every build whose `query` would show the table.
            assert!(store.schema_version().unwrap() >= 25);
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            assert_eq!(store.count().unwrap(), 1, "what was recorded stays");
            assert!(store.environments().unwrap().is_empty());
            store.environment_create("staging").unwrap();
            // Opened again, with nothing left to migrate, it is still there; and `query` can't read it.
            drop(store);
            let store = Store::open(&path).unwrap();
            assert_eq!(store.environment("staging").unwrap().origin.as_deref(), Some("cli"));
            drop(store);
            let read_only = Store::open_read_only(&path).unwrap();
            for sql in ["SELECT name FROM environments", "SELECT (SELECT variables FROM Environments)"] {
                let e = read_only.query(sql, &[], 1, 10).unwrap_err().to_string();
                assert!(e.contains("environments can't be read with query"), "{e}");
            }
            drop(read_only);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_project_on_v12_gets_provenance_columns() {
        let dir = std::env::temp_dir().join(format!("bp-store-v12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        {
            // A v12 project: no provenance columns, one entry and one finding.
            let store = Store::open(&path).unwrap();
            store
                .conn
                .execute_batch(&format!(
                    "{UNDO_V13}
                     INSERT INTO history (source, scheme, host, port, method, url, path, req_headers, req_body,
                         request, response) VALUES ('send', 'http', 'a.test', 80, 'GET', 'http://a.test/', '/', '[]',
                         x'', x'', x'');
                     INSERT INTO findings (source, rule_id, alert_ref, name, risk, risk_level, confidence, host,
                         method, url, dedupe) VALUES ('passive', 1, '1', 'n', 'low', 1, 'low', 'a.test', 'GET',
                         'http://a.test/', 'k');"
                ))
                .unwrap();
            store.conn.pragma_update(None, "user_version", 12).unwrap();
        }
        let store = Store::open(&path).unwrap();
        let version: i64 = store.conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        // Old rows don't guess: their origin is unknown.
        let old = store.get(1).unwrap().entry;
        assert_eq!((old.origin, old.client_addr, old.sni), (None, None, None));
        let unknown = HistoryFilter { origin: Some("unknown".into()), ..Default::default() };
        assert_eq!(store.list(&unknown).unwrap().len(), 1);
        let f = store.finding_get(1).unwrap();
        assert!(f["origin"].is_null() && f["state_origin"].is_null(), "{f}");
        assert_eq!(f["origin_text"], "added from an unknown origin (recorded before brainproxy kept it)");

        // New rows carry this process's origin, and what a capture says about the wire.
        let id = sample(&store);
        assert_eq!(store.get(id).unwrap().entry.origin.as_deref(), Some(crate::provenance::origin()));
        let c = Capture {
            source: "proxy".into(),
            scheme: "https".into(),
            method: "GET".into(),
            url: "https://a.test/".into(),
            origin: Some("gui".into()),
            client_addr: Some("127.0.0.1:5000".into()),
            sni: Some("b.test".into()),
            ..Default::default()
        };
        let e = store.get(store.record(&c).unwrap()).unwrap().entry;
        assert_eq!(
            (e.origin.as_deref(), e.client_addr.as_deref(), e.sni.as_deref()),
            (Some("gui"), Some("127.0.0.1:5000"), Some("b.test"))
        );
        let gui = HistoryFilter { origin: Some("gui".into()), ..Default::default() };
        assert_eq!(store.list(&gui).unwrap().len(), 1);

        store.finding_mark(1, Some("false_positive"), None).unwrap();
        let f = store.finding_get(1).unwrap();
        assert_eq!(f["state_origin"], crate::provenance::origin());
        assert!(f["state_changed_at"].is_string(), "{f}");
        assert!(f["note_origin"].is_null(), "{f}");
        store.finding_mark(1, None, Some("seen")).unwrap();
        let f = store.finding_get(1).unwrap();
        assert_eq!(f["note_origin"], crate::provenance::origin());
        assert!(f["note_changed_at"].is_string(), "{f}");

        // Notes, tags and intercept decisions say who made them.
        store.set_note(1, Some("n")).unwrap();
        store.update_tags(1, &["t".into()], &[]).unwrap();
        let e = store.get(1).unwrap().entry;
        assert_eq!(
            (e.note_origin.as_deref(), e.tags_origin.as_deref()),
            (Some(crate::provenance::origin()), Some(crate::provenance::origin()))
        );
        assert!(e.note_changed_at.is_some() && e.tags_changed_at.is_some() && e.edited_by.is_empty());
        let held = store.intercept_create("request", "GET", "http://a.test/", None, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        store.intercept_resolve(held, "forwarded", Some(b"GET /x HTTP/1.1\r\n\r\n"), Some("mcp")).unwrap();
        let (entry, _, _) = store.intercept_get(held).unwrap();
        assert_eq!((entry.resolved_by.as_deref(), entry.edited), (Some("mcp"), true));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_from_an_early_v13_build_gets_the_columns_it_lacks() {
        let dir = std::env::temp_dir().join(format!("bp-store-v13-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        drop(Store::open(&path).unwrap());
        // v13 as the first provenance builds wrote it: origin, client_addr and sni only.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "ALTER TABLE history DROP COLUMN edited_by; ALTER TABLE history DROP COLUMN note_origin;
             ALTER TABLE findings DROP COLUMN note_origin; ALTER TABLE intercepts DROP COLUMN resolved_by;
             PRAGMA user_version = 13;",
        )
        .unwrap();
        drop(conn);
        let store = Store::open(&path).unwrap();
        for (table, column) in [
            ("history", "edited_by"),
            ("history", "note_origin"),
            ("findings", "note_origin"),
            ("intercepts", "resolved_by"),
        ] {
            let has: bool = store
                .conn
                .query_row(
                    &format!("SELECT count(*) FROM pragma_table_info('{table}') WHERE name = ?1"),
                    [column],
                    |r| r.get::<_, i64>(0),
                )
                .map(|n| n == 1)
                .unwrap();
            assert!(has, "{table}.{column}");
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_on_v20_gets_the_finding_baseline_columns() {
        let dir = std::env::temp_dir().join(format!("bp-store-v20-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        drop(Store::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "ALTER TABLE findings DROP COLUMN base_history_id; ALTER TABLE oob_payloads DROP COLUMN base_history_id;
             PRAGMA user_version = 20;",
        )
        .unwrap();
        drop(conn);
        // Twice: the second open finds it done.
        for _ in 0..2 {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            assert!(has_column(&store.conn, "findings", "base_history_id").unwrap());
            assert!(has_column(&store.conn, "oob_payloads", "base_history_id").unwrap());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_on_v22_keeps_its_suppression_rules_and_gets_alert_filters() {
        let dir = std::env::temp_dir().join(format!("bp-store-v22-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        drop(Store::open(&path).unwrap());
        let undo: String = SCHEMA_V23
            .lines()
            .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
                ["ALTER", "TABLE", t, "ADD", "COLUMN", c, ..] => Some(format!("ALTER TABLE {t} DROP COLUMN {c};")),
                _ => None,
            })
            .collect();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "{undo} INSERT INTO suppressions (alert_ref, host, path_prefix, reason, origin)
                VALUES ('10037', 'app.test', '/static/', 'CDN', 'gui');
             PRAGMA user_version = 22;"
        ))
        .unwrap();
        drop(conn);
        for _ in 0..2 {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            assert!(has_column(&store.conn, "findings", "rated_by").unwrap());
            let action: String = store.conn.query_row("SELECT action FROM suppressions", [], |r| r.get(0)).unwrap();
            assert_eq!(action, "suppress");
            let list = store.suppressions_list().unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(
                list[0].as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(),
                [
                    "id",
                    "time",
                    "alert_ref",
                    "host",
                    "path_prefix",
                    "param",
                    "reason",
                    "by",
                    "origin",
                    "findings",
                    "port"
                ]
            );
            assert_eq!((list[0]["path_prefix"].as_str(), list[0]["origin"].as_str()), (Some("/static/"), Some("gui")));
            assert!(store.filters_list().unwrap().is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project in `dir` taken back to v18, with `before` run on it first.
    fn v18_project(dir: &Path, before: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        drop(Store::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(before).unwrap();
        let undo: String = SCHEMA_V19
            .lines()
            .filter_map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                match w[..] {
                    ["ALTER", "TABLE", t, "ADD", "COLUMN", c, ..] => Some(format!("ALTER TABLE {t} DROP COLUMN {c};")),
                    _ => None,
                }
            })
            .collect();
        // Nothing had a rule id counter before v19.
        conn.execute_batch(&format!(
            "{undo} DROP TABLE setting_changes; DELETE FROM meta WHERE key LIKE '%rule_ids';
             PRAGMA user_version = 18;"
        ))
        .unwrap();
        path
    }

    #[test]
    fn a_project_on_v18_gets_the_rest_of_the_provenance_columns() {
        let dir = std::env::temp_dir().join(format!("bp-store-v18-{}", std::process::id()));
        // A v18 project, with a job from before.
        let path = v18_project(&dir, "INSERT INTO jobs (kind, state) VALUES ('crawl', 'completed');");

        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        for line in SCHEMA_V19.lines() {
            if let ["ALTER", "TABLE", table, "ADD", "COLUMN", column, ..] =
                line.split_whitespace().collect::<Vec<_>>()[..]
            {
                assert!(has_column(&store.conn, table, column).unwrap(), "{table}.{column}");
            }
        }
        // The old job's origin is unknown; a new one's is this process's.
        let new = store.job_create("crawl", "queued", &[]).unwrap();
        let origins: Vec<Option<String>> = store
            .conn
            .prepare("SELECT origin FROM jobs ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(origins, [None, Some(crate::provenance::origin().to_string())]);
        assert_eq!(new, 2);

        // Saving a setting logs who did, not what it holds.
        store.set_setting("rules", &json!([])).unwrap();
        let logged: (String, String) = store
            .conn
            .query_row("SELECT key, origin FROM setting_changes", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(logged, ("rules".to_string(), crate::provenance::origin().to_string()));

        // Ids from a counter are never handed out twice, even when the highest is gone.
        assert_eq!(store.next_id("test_ids", 3).unwrap(), 4);
        assert_eq!(store.next_id("test_ids", 0).unwrap(), 5);
        assert_eq!(store.next_id("test_ids", 9).unwrap(), 10);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_ids_from_before_v19_are_not_handed_out_again() {
        use crate::proxy::config::{RULES_KEY, RULE_IDS};
        use crate::session::SESSION_RULE_IDS;
        let dir = std::env::temp_dir().join(format!("bp-store-v18-ids-{}", std::process::id()));
        // Match-and-replace rules 1 to 3; session rules 1 and 2 of profile a, 7 of profile b.
        let path = v18_project(
            &dir,
            r#"INSERT INTO meta (key, value) VALUES ('setting.rules', '[{"id":1},{"id":2},{"id":3}]'),
                 ('auth.handling.a', '{"rules":[{"id":1},{"id":2}]}'), ('auth.handling.b', '{"rules":[{"id":7}]}');"#,
        );
        let mut store = Store::open(&path).unwrap();
        // What `rules add` takes as its floor: the highest id left.
        let floor = |s: &Store| {
            let rules: Vec<Value> = s.setting(RULES_KEY).unwrap();
            highest_id(Some(&Value::Array(rules)))
        };
        // `rules remove 3`, then add: not 3 again.
        store.set_setting(RULES_KEY, &json!([{"id": 1}, {"id": 2}])).unwrap();
        assert_eq!(store.next_id(RULE_IDS, floor(&store)).unwrap(), 4);
        // `rules clear`, then add: not 1.
        store.set_setting(RULES_KEY, &json!([])).unwrap();
        assert_eq!(store.next_id(RULE_IDS, floor(&store)).unwrap(), 5);

        // A rule added to profile a comes after b's 7, and after it once b's is removed too.
        assert_eq!(store.session_rule_ids_in_use().unwrap(), 7);
        assert_eq!(store.next_id(SESSION_RULE_IDS, store.session_rule_ids_in_use().unwrap()).unwrap(), 8);
        store.meta_set("auth.handling.b", None).unwrap();
        store.meta_set("auth.handling.a", Some(r#"{"rules":[{"id":1}]}"#)).unwrap();
        assert_eq!(store.next_id(SESSION_RULE_IDS, store.session_rule_ids_in_use().unwrap()).unwrap(), 9);
        drop(store);

        // Seeding again keeps a counter that is already higher.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA user_version = 18;").unwrap();
        drop(conn);
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.next_id(SESSION_RULE_IDS, 0).unwrap(), 10);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_on_v17_merges_findings_stored_once_per_session_id() {
        let dir = std::env::temp_dir().join(format!("bp-store-v17-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        drop(Store::open(&path).unwrap());
        // Two sightings v17 kept apart, each keyed with its session id.
        let conn = Connection::open(&path).unwrap();
        for sid in ["A", "B"] {
            let url = format!("http://a.test/login;jsessionid={sid}");
            conn.execute(
                "INSERT INTO findings (source, rule_id, alert_ref, name, risk, risk_level, confidence, host, method,
                    url, dedupe) VALUES ('passive', 1, '1', 'n', 'low', 1, 'low', 'a.test', 'GET', ?1, '1|GET|' || ?1 || '|')",
                [&url],
            )
            .unwrap();
        }
        conn.pragma_update(None, "user_version", 17).unwrap();
        drop(conn);
        let store = Store::open(&path).unwrap();
        let version: i64 = store.conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let (n, hits, key): (i64, i64, String) = store
            .conn
            .query_row("SELECT count(*), sum(hits), min(dedupe) FROM findings", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((n, hits, key.as_str()), (1, 2, "1|GET|http://a.test/login|"));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_project_opened_by_many_at_once_is_migrated_once() {
        // Each step ran unlocked: two openers both ran `ALTER TABLE ... ADD COLUMN`
        // ("duplicate column name"), or the WAL switch failed at once ("database is locked").
        let dir = std::env::temp_dir().join(format!("bp-store-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let opens: Vec<_> = (0..8)
            .map(|_| {
                let (path, barrier) = (path.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    Store::open(&path).map(|_| ()).map_err(|e| e.to_string())
                })
            })
            .collect();
        for o in opens {
            o.join().unwrap().unwrap();
        }
        let version: i64 =
            Connection::open(&path).unwrap().pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn meta_swap_changes_only_what_was_read() {
        let dir = std::env::temp_dir().join(format!("bp-store-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).unwrap();
        assert!(store.meta_swap("k", None, None).unwrap());
        assert!(store.meta_swap("k", None, Some("a")).unwrap());
        assert!(!store.meta_swap("k", None, Some("b")).unwrap(), "set meanwhile");
        assert!(!store.meta_swap("k", Some("b"), Some("c")).unwrap(), "not what was read");
        assert!(!store.meta_swap("k", None, None).unwrap());
        assert_eq!(store.meta_get("k").unwrap().as_deref(), Some("a"));
        assert!(store.meta_swap("k", Some("a"), Some("b")).unwrap());
        assert!(!store.meta_swap("k", Some("a"), None).unwrap());
        assert!(store.meta_swap("k", Some("b"), None).unwrap());
        assert_eq!(store.meta_get("k").unwrap(), None);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_transactions_wait_for_other_writers() {
        // A deferred BEGIN whose first statement reads (here: reloading a schema another
        // connection changed) can't use the busy handler when it upgrades to a write, so it
        // failed at once with "database is locked" while another writer held the lock.
        let dir = std::env::temp_dir().join(format!("bp-store-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        let mut a = Store::open(&path).unwrap();
        let b = Connection::open(&path).unwrap();
        b.execute_batch("CREATE TABLE other (x); BEGIN IMMEDIATE; INSERT INTO other VALUES (1);").unwrap();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            b.execute_batch("COMMIT").unwrap();
        });
        let capture = Capture {
            source: "proxy".into(),
            method: "GET".into(),
            url: "http://a.test/".into(),
            ..Default::default()
        };
        a.record_batch(&[capture]).unwrap();
        holder.join().unwrap();
        assert_eq!(a.list(&HistoryFilter::default()).unwrap().len(), 1);
    }

    #[test]
    fn records_a_capture_with_its_tags() {
        let mut s = Store::open_in_memory().unwrap();
        let target = Target::from_url("http://a.test").unwrap();
        let mut c = Capture::new("race", &target, b"GET / HTTP/1.1\r\n\r\n", None, None, Some("boom"));
        c.tags = vec!["race:x".into(), "race-pos:1/2".into()];
        let ids = s.record_batch(&[c.clone(), Capture { title: Some("#1".into()), ..c }]).unwrap();
        let untagged = s.record_failure("send", &target, b"GET / HTTP/1.1\r\n\r\n", "boom").unwrap();
        let f = HistoryFilter { tag: Some("race:x".into()), ..Default::default() };
        let mut found: Vec<(i64, Vec<String>)> = s.list(&f).unwrap().into_iter().map(|e| (e.id, e.tags)).collect();
        found.sort();
        let tags = vec!["race:x".to_string(), "race-pos:1/2".into()];
        assert_eq!(found, [(ids[0], tags.clone()), (ids[1], tags)]);
        assert_eq!(s.update_tags(untagged, &[], &[]).unwrap(), Vec::<String>::new());
        // Tags added later as recorded ones (a partial race) aren't a change anyone made.
        s.add_recorded_tags(&ids, &["race-partial".into()]).unwrap();
        let e = s.get(ids[1]).unwrap().entry;
        assert_eq!(e.tags, ["race:x", "race-pos:1/2", "race-partial"]);
        assert_eq!(e.tags_origin, None);
    }

    #[test]
    fn meta_update_writes_what_it_read_or_nothing() {
        let mut s = Store::open_in_memory().unwrap();
        let n = s.meta_update("k", |old| Ok((Some(format!("{}1", old.unwrap_or_default())), 7))).unwrap();
        assert_eq!((n, s.meta_get("k").unwrap().as_deref()), (7, Some("1")));
        s.meta_update("k", |old| Ok((old.map(|v| v + "2"), ()))).unwrap();
        assert_eq!(s.meta_get("k").unwrap().as_deref(), Some("12"));
        let e = s.meta_update::<()>("k", |_| Err(Error::Conflict("no".into()))).unwrap_err();
        assert_eq!(e.kind(), "conflict");
        assert_eq!(s.meta_get("k").unwrap().as_deref(), Some("12"));
        s.meta_update("k", |_| Ok((None, ()))).unwrap();
        assert_eq!(s.meta_get("k").unwrap(), None);
    }

    /// Random queries from the language's own pieces and odd input: parsing never panics,
    /// and every query that parses runs as SQL.
    #[test]
    fn filter_fuzz_parses_or_refuses_and_runs() {
        let s = Store::open_in_memory().unwrap();
        let ex = Exchange {
            target: Target::from_url("http://a.test").unwrap(),
            request: b"POST /a?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
            response: b"HTTP/1.1 500 Oops\r\nServer: nginx\r\nContent-Length: 4\r\n\r\n\xff\x00ok".to_vec(),
            duration_ms: 5,
            sni: None,
            stream: None,
        };
        s.record_exchange("send", &ex).unwrap();
        let pieces: Vec<&str> = [
            "(",
            ")",
            "\"",
            "\\",
            " ",
            "AND",
            "or",
            "NOT",
            "not",
            ":",
            "=",
            "!=",
            "~",
            "!~",
            "<",
            ">=",
            "*",
            "5xx",
            "12",
            "-3",
            "99999999999999999999",
            "2026-11-08",
            "2026-11-08T12:00:00Z",
            "(?i)a",
            "[",
            "a{1000}",
            "x",
            "é",
            "\u{0}",
            "https://a.test",
            "req.header.",
            "resp.header.server",
            "req.header.x-y",
        ]
        .into_iter()
        .chain(crate::filter::FIELDS.iter().map(|(f, _)| *f))
        .collect();
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (mut ok, mut refused) = (0, 0);
        for _ in 0..20_000 {
            let n = (next() % 12) as usize + 1;
            let q: String = (0..n)
                .map(|_| {
                    let p = pieces[(next() % pieces.len() as u64) as usize];
                    if next() % 3 == 0 {
                        format!("{p} ")
                    } else {
                        p.to_string()
                    }
                })
                .collect();
            match s.list(&HistoryFilter { filter: Some(q.clone()), ..Default::default() }) {
                Ok(_) => ok += 1,
                Err(e) => {
                    assert_eq!(e.kind(), "invalid_input", "{q:?}: {e}");
                    refused += 1;
                }
            }
        }
        assert!(ok > 1000 && refused > 1000, "{ok} ran, {refused} refused");
        // Nesting and length at and past the limits: refused, never a stack overflow.
        for q in ["(".repeat(5000), "NOT ".repeat(1000) + "a", "\"".repeat(4096), "a:".repeat(2048)] {
            let _ = crate::filter::Query::parse(&q);
        }
    }

    #[test]
    fn filter_reads_binary_bodies_past_a_nul() {
        let s = Store::open_in_memory().unwrap();
        let ex = Exchange {
            target: Target::from_url("http://a.test").unwrap(),
            request: b"GET /bin HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            response: b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n\x00\x01Token-AFTER".to_vec(),
            duration_ms: 1,
            sni: None,
            stream: None,
        };
        let id = s.record_exchange("send", &ex).unwrap();
        for q in ["resp.body:token-after", "resp:TOKEN-after", "body:after"] {
            let hits = s.list(&HistoryFilter { filter: Some(q.into()), ..Default::default() }).unwrap();
            assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), [id], "{q}");
        }
    }

    #[test]
    fn filter_headers_times_and_raw_bytes() {
        let s = Store::open_in_memory().unwrap();
        let ex = Exchange {
            target: Target::from_url("http://a.test").unwrap(),
            request: b"GET /h HTTP/1.1\r\nHost: a.test\r\nX-Empty:\r\n\r\n".to_vec(),
            response: b"HTTP/1.1 200 OK\r\nSet-Cookie: tracking=1\r\nSet-Cookie: session=abc\r\nContent-Length: 14\r\n\r\n\xffstack trace\x00!".to_vec(),
            duration_ms: 1,
            sni: None,
            stream: None,
        };
        let id = s.record_exchange("send", &ex).unwrap();
        let ids = |q: &str| -> Vec<i64> {
            s.list(&HistoryFilter { filter: Some(q.into()), ..Default::default() })
                .unwrap_or_else(|e| panic!("{q}: {e}"))
                .iter()
                .map(|h| h.id)
                .collect()
        };
        // Every value of a repeated header counts; a negation means none matches.
        assert_eq!(ids("resp.header.set-cookie:session"), [id]);
        assert_eq!(ids("resp.header.set-cookie=\"tracking=1\""), [id]);
        assert!(ids("resp.header.set-cookie!=\"tracking=1\"").is_empty());
        assert_eq!(ids("resp.header.set-cookie!~nothing"), [id]);
        // An empty header is there.
        assert_eq!(ids("req.header.x-empty:*"), [id]);
        assert!(ids("NOT req.header.x-empty:*").is_empty());
        assert!(ids("req.header.x-missing:*").is_empty());
        // A regex reads bytes that aren't UTF-8.
        assert_eq!(ids("resp.body~\"stack trace\""), [id]);
        assert_eq!(ids("resp~\"^HTTP/1.1 200\""), [id]);
        assert!(ids("resp.body!~\"stack\"").is_empty());
        // Times compare as instants: the stored fraction of a second doesn't break the order.
        let time = s.get(id).unwrap().entry.time;
        let second = format!("{}Z", &time[..19]);
        assert_eq!(ids(&format!("time>={second}")), [id], "{time}");
        assert!(ids(&format!("time<{second}")).is_empty(), "{time}");
        assert_eq!(ids("time>2000-01-01 time<2999-01-01T00:00:00+01:00"), [id]);
    }

    #[test]
    fn records_and_filters() {
        let s = Store::open_in_memory().unwrap();
        let id = sample(&s);
        s.record_failure("send", &Target::from_url("http://a.test").unwrap(), b"POST /y HTTP/1.1\r\n\r\n", "boom")
            .unwrap();

        let all = s.list(&HistoryFilter::default()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].status, Some(500));
        assert_eq!(all[0].url, "http://a.test/x?id=1");

        let hits = s.list(&HistoryFilter { contains: Some("token".into()), ..Default::default() }).unwrap();
        assert_eq!(hits.len(), 1);
        let hits = s.list(&HistoryFilter { method: Some("post".into()), ..Default::default() }).unwrap();
        assert_eq!(hits[0].error.as_deref(), Some("boom"));

        // Compressed and chunked bodies are searched decoded.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"{\"session\":\"hidden-in-gzip\"}").unwrap();
        let gz = gz.finish().unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            gz.len()
        )
        .into_bytes();
        response.extend_from_slice(&gz);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        let target = Target::from_url("http://a.test").unwrap();
        let request =
            b"POST /z HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nuser\r\n4\r\n=bob\r\n0\r\n\r\n".to_vec();
        let gz_id = s
            .record_exchange("proxy", &Exchange { target, request, response, duration_ms: 1, sni: None, stream: None })
            .unwrap();
        for needle in ["hidden-in-gzip", "user=bob", "Content-Encoding: gzip"] {
            let hits = s.list(&HistoryFilter { contains: Some(needle.into()), ..Default::default() }).unwrap();
            assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), [gz_id], "{needle}");
        }
        let hits = s.list(&HistoryFilter { contains: Some("HIDDEN-IN-GZIP".into()), ..Default::default() }).unwrap();
        assert!(hits.is_empty(), "case-sensitive");

        s.set_note(id, Some("interesting")).unwrap();
        assert_eq!(s.get(id).unwrap().entry.note.as_deref(), Some("interesting"));
        assert_eq!(s.update_tags(id, &["sqli".into(), "todo".into()], &[]).unwrap(), ["sqli", "todo"]);
        assert_eq!(s.update_tags(id, &[], &["todo".into()]).unwrap(), ["sqli"]);
        let hits = s.list(&HistoryFilter { tag: Some("sqli".into()), ..Default::default() }).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(matches!(s.get(99), Err(Error::NotFound(_))));

        // The filter language, run against the same rows: the sample (500 from nginx), the
        // failed POST (no response) and the gzip one (proxy, 200).
        let fail_id = all[1].id;
        let ids = |q: &str| -> Vec<i64> {
            s.list(&HistoryFilter { filter: Some(q.into()), ..Default::default() })
                .unwrap_or_else(|e| panic!("{q}: {e}"))
                .iter()
                .map(|h| h.id)
                .collect()
        };
        assert_eq!(ids("status:5xx"), [id]);
        assert_eq!(ids("NOT status:5xx"), [fail_id, gz_id], "a request with no response isn't a 5xx");
        assert_eq!(ids("status!=500"), [fail_id, gz_id]);
        assert_eq!(ids("resp.header.server=NGINX"), [id]);
        assert_eq!(ids("resp.header.server~\"^ngi\""), [id]);
        assert_eq!(ids("resp.body:\"sql SYNTAX\""), [id], "case-insensitive");
        assert_eq!(ids("resp.body:HIDDEN-IN-GZIP"), [gz_id], "decoded bodies");
        assert_eq!(ids("body:user=bob"), [gz_id]);
        assert_eq!(ids("method=post error:boom"), [fail_id]);
        assert_eq!(ids("source=proxy OR source=send"), [id, fail_id, gz_id]);
        assert_eq!(ids("source=proxy OR status=500"), [id, gz_id]);
        assert_eq!(ids("tag=sqli"), [id]);
        assert_eq!(ids("NOT tag:sql"), [fail_id, gz_id]);
        assert_eq!(ids("req.header.host:*"), [id]);
        assert_eq!(ids("(status:5xx OR error:*) length>10"), [id]);
        assert_eq!(ids("time:20"), [id, fail_id, gz_id]);
        assert_eq!(ids("x?id"), [id], "a bare word searches the URL");
        assert_eq!(ids("  "), [id, fail_id, gz_id], "an empty query filters nothing");
        // Combined with the other filters, whose placeholders come first.
        let f = HistoryFilter {
            host: Some("a.test".into()),
            source: Some("send".into()),
            filter: Some("status:5xx resp.header.server:nginx".into()),
            ..Default::default()
        };
        assert_eq!(s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>(), [id]);
        let bad = s.list(&HistoryFilter { filter: Some("stauts:500".into()), ..Default::default() }).unwrap_err();
        assert_eq!(bad.kind(), "invalid_input");
    }

    #[test]
    fn contains_is_literal_and_pages_with_the_other_filters() {
        let s = Store::open_in_memory().unwrap();
        let target = Target::from_url("http://a.test").unwrap();
        let ok = |s: &Store, source: &str, body: &str| {
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
            let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
            s.record_exchange(
                source,
                &Exchange { target: target.clone(), request, response, duration_ms: 1, sni: None, stream: None },
            )
            .unwrap()
        };
        let a = ok(&s, "proxy", "needle one, 50% off");
        let b = ok(&s, "send", "needle two");
        let c = ok(&s, "proxy", "needle three, it's café");
        ok(&s, "proxy", "no match here");
        // A refused request has no response: its request is still searched.
        let refused =
            s.record_failure("proxy", &target, b"POST /only-in-request HTTP/1.1\r\n\r\n", "out of scope").unwrap();
        let ids = |f: HistoryFilter| s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>();
        let has = |c: &str| HistoryFilter { contains: Some(c.into()), ..Default::default() };
        assert_eq!(ids(has("needle")), [a, b, c]);
        assert_eq!(ids(has("only-in-request")), [refused]);
        assert_eq!(ids(has("café")), [c]);
        // LIKE wildcards and quotes are plain text.
        assert_eq!(ids(has("%")), [a]);
        assert!(ids(has("_")).is_empty());
        assert_eq!(ids(has("it's")), [c]);
        assert!(ids(has("') OR 1=1 --")).is_empty());

        // The way the GUI pages a search: --contains with --source, --after and --limit, oldest first.
        let page = |after: i64, limit: u32| HistoryFilter {
            contains: Some("needle".into()),
            source: Some("proxy".into()),
            after_id: Some(after),
            limit: Some(limit),
            ..Default::default()
        };
        assert_eq!(ids(page(0, 1)), [a]);
        assert_eq!(ids(page(a, 1)), [c]);
        assert!(ids(page(c, 1)).is_empty());
        assert_eq!(ids(page(0, 2000)), [a, c]);
        let narrowed = HistoryFilter {
            status: Some(200),
            host: Some("a.test".into()),
            method: Some("get".into()),
            ..has("needle")
        };
        assert_eq!(ids(narrowed), [a, b, c]);
        s.update_tags(b, &["keep".into()], &[]).unwrap();
        assert_eq!(ids(HistoryFilter { tag: Some("keep".into()), ..has("needle") }), [b]);
        assert!(ids(HistoryFilter { status: Some(404), ..has("needle") }).is_empty());

        // A deflate body is searched decoded; one that can't be decoded is searched as stored.
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut z, b"deflated-word").unwrap();
        let z = z.finish().unwrap();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n", z.len()).into_bytes();
        response.extend_from_slice(&z);
        let request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let deflated = s
            .record_exchange(
                "proxy",
                &Exchange { target: target.clone(), request, response, duration_ms: 1, sni: None, stream: None },
            )
            .unwrap();
        let response = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 13\r\n\r\nnot-gzip-text".to_vec();
        let request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let corrupt = s
            .record_exchange(
                "proxy",
                &Exchange { target: target.clone(), request, response, duration_ms: 1, sni: None, stream: None },
            )
            .unwrap();
        assert_eq!(ids(has("deflated-word")), [deflated]);
        assert_eq!(ids(has("not-gzip-text")), [corrupt]);
    }

    #[test]
    fn contains_can_ignore_case() {
        let s = Store::open_in_memory().unwrap();
        let target = Target::from_url("http://a.test").unwrap();
        let rec = |headers: &str, body: &[u8], gzip: bool| {
            let body = if gzip {
                let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                std::io::Write::write_all(&mut z, body).unwrap();
                z.finish().unwrap()
            } else {
                body.to_vec()
            };
            let enc = if gzip { "Content-Encoding: gzip\r\n" } else { "" };
            let mut response =
                format!("HTTP/1.1 200 OK\r\n{headers}{enc}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
            response.extend_from_slice(&body);
            let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
            s.record_exchange(
                "proxy",
                &Exchange { target: target.clone(), request, response, duration_ms: 1, sni: None, stream: None },
            )
            .unwrap()
        };
        let header = rec("X-Api-Token: abc\r\n", b"-", false);
        let body = rec("", b"{\"Error\":\"Stack TRACE\"}", false);
        // NUL and bytes that aren't UTF-8 around the word, which must be searched past.
        let binary = rec("", b"\x00\xff\xfe\x80STACK\x00trace\x00\xc3StAcK TrAcE\xff", false);
        let gz = rec("", b"compressed STACK trace", true);
        let cafe = rec("", "CAF\u{c9}".as_bytes(), false);
        let strasse = rec("", "Gro\u{df}e STRASSE".as_bytes(), false);
        // The Kelvin sign, then the same word with a byte that isn't UTF-8 in it.
        let kelvin = rec("", &[b"300".as_slice(), "\u{212a}".as_bytes(), b" \xff"].concat(), false);
        let broken = rec("", b"CA\xffF\xc3\xa9 300k", false);
        let ids = |c: &str, ignore_case: bool| {
            let f = HistoryFilter { contains: Some(c.into()), ignore_case, ..Default::default() };
            s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>()
        };
        assert!(ids("stack trace", false).is_empty());
        assert_eq!(ids("stack trace", true), [body, binary, gz]);
        assert_eq!(ids("x-api-token: ABC", true), [header]);
        // Letters outside ASCII fold too.
        assert_eq!(ids("caf\u{c9}", true), [cafe]);
        assert_eq!(ids("caf\u{e9}", true), [cafe]);
        assert!(ids("caf\u{e9}", false).is_empty());
        // Full folding: one letter can fold to two.
        assert_eq!(ids("strasse", true), [strasse]);
        assert_eq!(ids("GROSSE", true), [strasse]);
        assert_eq!(ids("300k", true), [kelvin, broken]);
        assert_eq!(ids("300\u{212a}", true), [kelvin, broken]);
        // Bytes that aren't UTF-8 are kept as they are: no match across them, and around them folding still works.
        assert!(ids("caf", true).iter().all(|&i| i != broken));
        assert_eq!(ids("f\u{c9} 300K", true), [broken]);
        // A regex, matched against the same bytes; (?i) is the regex crate's simple folding.
        let re = |c: &str, ignore_case: bool| {
            let f = HistoryFilter { contains: Some(c.into()), ignore_case, regex: true, ..Default::default() };
            s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>()
        };
        assert_eq!(re(r"Stack\s+TRACE", false), [body]);
        assert_eq!(re(r"stack\s+trace", true), [body, binary, gz]);
        assert_eq!(re("caf\u{e9}", true), [cafe]);
        assert!(re("grosse", true).is_empty(), "simple folding: ß is not ss");
        assert_eq!(re("^X-Api-Token: abc", false), Vec::<i64>::new(), "^ is the start of the whole message");
        assert_eq!(re("(?m)^X-Api-Token: abc", false), [header]);
        let f = HistoryFilter { contains: Some("(".into()), regex: true, ..Default::default() };
        assert_eq!(s.list(&f).unwrap_err().kind(), "invalid_input");
        // The same rows as the filter language's req and resp fields, which fold the same way.
        let q = |q: &str| {
            let f = HistoryFilter { filter: Some(q.into()), ..Default::default() };
            s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>()
        };
        let fields = r#"req:"stack trace" OR resp:"stack trace" OR req.body:"stack trace" OR resp.body:"stack trace""#;
        assert_eq!(q(fields), ids("stack trace", true));
        // Wildcards stay plain text, and the other filters still apply.
        assert!(ids("st_ck", true).is_empty());
        let f = HistoryFilter {
            contains: Some("STACK".into()),
            ignore_case: true,
            after_id: Some(binary),
            ..Default::default()
        };
        assert_eq!(s.list(&f).unwrap().iter().map(|h| h.id).collect::<Vec<_>>(), [gz]);
    }

    #[test]
    fn sql_functions_and_fts() {
        let s = Store::open_in_memory().unwrap();
        sample(&s);
        let q = |sql: &str| s.query(sql, &[], 100, 1000).unwrap().rows;
        assert_eq!(q("SELECT header(resp_headers, 'SERVER') FROM history")[0][0], "nginx");
        assert_eq!(q("SELECT count(*) FROM history WHERE resp_body_text REGEXP '(?i)sql syntax'")[0][0], 1);
        assert_eq!(q("SELECT regexp_extract(resp_body_text, '\"token\":\"(\\w+)\"', 1) FROM history")[0][0], "abc");
        assert_eq!(q("SELECT json_extract(resp_body_text, '$.token') FROM history")[0][0], "abc");
        assert_eq!(q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'syntax'").len(), 1);
    }

    /// Pruning deletes only the given rows nothing refers to.
    #[test]
    fn pruning_keeps_every_row_something_refers_to() {
        let mut s = Store::open_in_memory().unwrap();
        let ids: Vec<i64> = (0..13).map(|_| sample(&s)).collect();
        let other = sample(&s);
        s.set_note(ids[1], Some("look")).unwrap();
        let exec = |sql: &str, id: i64| s.conn.execute(sql, [id]).unwrap();
        exec("UPDATE history SET tags = '[\"x\"]' WHERE id = ?1", ids[2]);
        exec(
            "INSERT INTO findings (source, rule_id, alert_ref, name, risk, risk_level, confidence, host, method, url,
                history_id, last_history_id, dedupe)
             VALUES ('active', 1, '1', 'n', 'low', 1, 'low', 'a.test', 'GET', 'http://a.test/x', ?1, NULL, 'd1')",
            ids[3],
        );
        exec(
            "INSERT INTO findings (source, rule_id, alert_ref, name, risk, risk_level, confidence, host, method, url,
                history_id, last_history_id, dedupe)
             VALUES ('active', 1, '1', 'n', 'low', 1, 'low', 'a.test', 'GET', 'http://a.test/x', NULL, ?1, 'd2')",
            ids[4],
        );
        exec("INSERT INTO meta (key, value) VALUES ('finding.9.history', json_array(?1, ?1 + 1000))", ids[5]);
        exec("INSERT INTO finding_events (kind, history_id) VALUES ('retested', ?1)", ids[6]);
        exec("INSERT INTO fuzz_results (run_id, idx, payloads, history_id) VALUES (1, 0, '[]', ?1)", ids[7]);
        exec(
            "INSERT INTO authz_results (run_id, idx, method, url, owner, identity, verdict, baseline_history_id)
             VALUES (1, 0, 'GET', 'u', 'a', 'b', 'same', ?1)",
            ids[8],
        );
        exec("INSERT INTO oob_payloads (token, source, history_id) VALUES ('t', 'scan', ?1)", ids[9]);
        exec(
            "INSERT INTO authz_results (run_id, idx, source_id, method, url, owner, identity, verdict)
             VALUES (2, 0, ?1, 'GET', 'u', 'a', 'b', 'same')",
            ids[10],
        );
        let macros = serde_json::json!({"macros": [{"name": "m", "steps": [
            {"target": "http://a.test", "request": "GET / HTTP/1.1\r\n\r\n"},
            {"target": "http://a.test", "request": "GET / HTTP/1.1\r\n\r\n", "history_id": ids[11]},
        ]}]});
        s.meta_set("auth.handling.app", Some(&macros.to_string())).unwrap();
        // A meta value that isn't JSON doesn't stop the rest.
        s.meta_set("finding.8.history", Some("{")).unwrap();
        let (n, e) = s.prune_unreferenced(&ids);
        assert_eq!((n, e.map(|e| e.to_string())), (2, None));
        let mut left: Vec<i64> = s.list(&Default::default()).unwrap().into_iter().map(|e| e.id).collect();
        left.sort_unstable();
        let kept = [&ids[1..12], &[other]].concat();
        assert_eq!(left, kept, "rows 0 and 12 go; the one not given stays");
        assert_eq!(s.prune_unreferenced(&[]).0, 0);
    }

    /// Many rows are pruned a chunk per transaction; an error stops it with the count so far,
    /// leaving the rest.
    #[test]
    fn pruning_goes_a_chunk_at_a_time_and_an_error_keeps_the_rest() {
        let mut s = Store::open_in_memory().unwrap();
        let ids: Vec<i64> = (0..PRUNE_CHUNK * 2 + 3).map(|_| sample(&s)).collect();
        let (first, rest) = ids.split_at(PRUNE_CHUNK + 1);
        assert_eq!(s.prune_unreferenced(first).0, PRUNE_CHUNK + 1);
        s.conn.execute_batch("DROP TABLE ws_connections").unwrap();
        let (n, e) = s.prune_unreferenced(rest);
        assert_eq!(n, 0);
        assert!(e.is_some());
        assert_eq!(s.count().unwrap(), rest.len() as i64);
    }

    #[test]
    fn a_pending_row_is_completed_in_place() {
        let mut s = Store::open_in_memory().unwrap();
        let t = Target::from_url("http://a.test").unwrap();
        let req = b"GET /pending HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let id = s.record_failure("send", &t, req, "sent; no response yet").unwrap();
        s.set_note(id, Some("kept")).unwrap();
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nzebrafish";
        s.update_capture(id, &Capture::new("send", &t, req, Some(resp), Some(5), None)).unwrap();
        let item = s.get(id).unwrap();
        assert_eq!((item.entry.status, item.entry.error, item.entry.note.as_deref()), (Some(200), None, Some("kept")));
        let q = |sql: &str| s.query(sql, &[], 10, 100).unwrap().rows;
        assert_eq!(q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'zebrafish'").len(), 1);
        assert_eq!(s.count().unwrap(), 1);
        assert!(matches!(s.update_capture(99, &Capture::default()), Err(Error::NotFound(_))));
    }

    #[test]
    fn query_limits_and_clips() {
        let s = Store::open_in_memory().unwrap();
        sample(&s);
        sample(&s);
        let r = s.query("SELECT resp_body_text FROM history", &[], 1, 5).unwrap();
        assert!(r.truncated);
        assert_eq!(r.rows.len(), 1);
        assert!(r.rows[0][0].as_str().unwrap().starts_with("{\"tok…[truncated"));
        let r = s.query("SELECT id FROM history WHERE id = ?1", &["2".into()], 10, 100).unwrap();
        assert_eq!(r.rows, vec![vec![json!(2)]]);
        let r = s.query("SELECT ?1 = 0, ?2 > 1, typeof(?3)", &["0".into(), "5".into(), "007".into()], 1, 100).unwrap();
        assert_eq!(r.rows, vec![vec![json!(1), json!(1), json!("text")]]);
        assert!(s.query("SELEC nope", &[], 1, 1).is_err());
    }

    #[test]
    fn open_in_missing_folder_names_the_folder() {
        let dir = std::env::temp_dir().join(format!("bp-store-nodir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("a/p.bpdb");
        let e = Store::open(&path).err().unwrap();
        assert_eq!(e.kind(), "not_found");
        assert!(e.to_string().contains(&format!("folder {} for", dir.join("a").display())), "{e}");
        assert!(e.to_string().contains("doesn't exist"), "{e}");
        assert!(!dir.exists(), "open must not create folders");

        Store::create(&path).unwrap();
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [&dir, &dir.join("a")] {
                assert_eq!(std::fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700, "{}", d.display());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_only_connection_rejects_writes() {
        let dir = std::env::temp_dir().join(format!("bp-store-ro-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let _ = std::fs::remove_file(&path);
        sample(&Store::open(&path).unwrap());
        let ro = Store::open_read_only(&path).unwrap();
        assert!(ro.query("DELETE FROM history", &[], 10, 10).is_err());
        assert_eq!(ro.count().unwrap(), 1);
        // A statement that writes is refused before it runs: VACUUM INTO would create its file.
        let copy = dir.join("copy.db");
        let _ = std::fs::remove_file(&copy);
        let e = ro.query(&format!("VACUUM INTO '{}'", copy.display()), &[], 10, 10).unwrap_err().to_string();
        assert!(e.contains("only statements that read"), "{e}");
        assert!(!copy.exists());
        // Secrets stay out of reach, directly or through a subquery.
        for sql in ["SELECT state FROM AUTH_PROFILES", "SELECT (SELECT profile FROM auth_profiles)"] {
            let e = ro.query(sql, &[], 10, 10).unwrap_err().to_string();
            assert!(e.contains("auth show"), "{e}");
        }
        assert!(ro.query("SELECT name FROM sqlite_master", &[], 10, 10).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn project_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bp-store-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bpdb");
        let browsers = dir.join("p.bpdb.browsers");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::create_dir_all(&browsers).unwrap();
        std::fs::set_permissions(&browsers, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = Store::open(&path).unwrap();
        sample(&s);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.join("p.bpdb-wal")), 0o600);
        assert_eq!(mode(&browsers), 0o700);
    }

    /// A linked sidecar's target, which may be shared, keeps its mode.
    #[cfg(unix)]
    #[test]
    fn linked_sidecars_are_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bp-store-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let shared = dir.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&shared, dir.join("p.bpdb.browsers")).unwrap();
        let s = Store::open(&dir.join("p.bpdb")).unwrap();
        sample(&s);
        assert_eq!(std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777, 0o755);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_setting_saved_meanwhile_is_not_written_over() {
        let mut s = Store::open_in_memory().unwrap();
        let (none, empty): (Option<String>, Vec<u32>) = s.setting_as_stored("x").unwrap();
        assert!(none.is_none() && empty.is_empty());
        assert!(s.swap_setting("x", None, &[1]).unwrap());
        let (read, _): (Option<String>, Vec<u32>) = s.setting_as_stored("x").unwrap();
        // Another process saves it after it was read: a write from what was read is refused,
        // and running proxies have nothing new to reload.
        s.set_setting("x", &[2]).unwrap();
        let version = s.settings_version().unwrap();
        assert!(!s.swap_setting("x", read.as_deref(), &[3]).unwrap());
        assert!(!s.swap_setting("x", None, &[3]).unwrap());
        assert_eq!(s.setting::<Vec<u32>>("x").unwrap(), [2]);
        assert_eq!(s.settings_version().unwrap(), version);
        let (read, _): (Option<String>, Vec<u32>) = s.setting_as_stored("x").unwrap();
        assert!(s.swap_setting("x", read.as_deref(), &[3]).unwrap());
        assert_eq!(s.settings_version().unwrap(), version + 1);
        assert_eq!(s.setting::<Vec<u32>>("x").unwrap(), [3]);
        // A revision is short, and tells records apart.
        assert_eq!(revision(&[1]).len(), 16);
        assert_ne!(revision(&[1]), revision(&[2]));
    }
}
