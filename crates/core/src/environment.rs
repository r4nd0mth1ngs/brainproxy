//! Environments: named sets of variables for the requests brainproxy sends. With one chosen,
//! `{{name}}` in a request (`send`, `fuzz run`) or in a match-and-replace rule's replacement is
//! replaced by the variable's value. With none chosen nothing here runs, so every byte goes
//! out as given: `{{7*7}}` and `{{name}}` are template injection payloads.
//!
//! The rules, the same wherever it is used:
//!
//! - `{{NAME}}` (no spaces) is replaced when the environment has a variable NAME. Anything
//!   else in braces, a name it doesn't have included, is left exactly as it is.
//! - `{{{{NAME}}}}` is `{{NAME}}` itself, for a NAME it has.
//! - It happens once: what a value holds is never looked at again.
//!
//! An ordinary variable's value goes in as text before anything checks the request, so the
//! scope and every other check judge what will be sent. A secret's never does: the request
//! gets a placeholder (`«auth::env:ENVIRONMENT:NAME»`), which history and every other record
//! keep, and the [`Vault`] puts the value in as the bytes go out, only in a request to one of
//! the secret's origins (and only in its header, when it has one).

use std::collections::BTreeSet;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::{Secret, Vault};
use crate::error::{Error, Result};
use crate::http::request::find;
use crate::http::Target;
use crate::store::Store;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS environments (
    name TEXT PRIMARY KEY,
    variables TEXT NOT NULL DEFAULT '[]',
    origin TEXT,
    updated TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
";

/// The setting that holds the name of the environment match-and-replace rules use.
pub const IN_USE_KEY: &str = "environment";
/// What a change to an environment or its variables is logged as in `setting_changes`.
const CHANGED_KEY: &str = "environments";

/// Environment variables (the process's) a command run by an agent may read secrets from: a
/// person decides what the server's environment offers under these names.
pub const SECRET_ENV_PREFIX: &str = "BRAINPROXY_SECRET_";

/// How a secret variable's placeholder starts. It is an auth placeholder of no profile (a
/// profile has a name), so everything that looks for those finds it too: an import that
/// refuses them, an access-control test that takes credentials off.
pub(crate) const MARK: &str = "«auth::env:";

const MAX_NAME: usize = 64;
const MAX_ENVIRONMENTS: i64 = 100;
const MAX_VARIABLES: usize = 500;
const MAX_VALUE: usize = 64 * 1024;
/// A small request can name a large value many times over.
const MAX_EXPANDED: usize = 64 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    #[serde(flatten)]
    pub value: Source,
}

/// Where a variable's value comes from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Ordinary text.
    Value(String),
    Secret(SecretSource),
}

/// A secret variable's value (named by a variable of the process's environment, or stored in
/// the project) and where it may go.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretSource {
    pub from: Secret,
    /// The only origins it is sent to.
    pub origins: Vec<String>,
    /// The only header it is put in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Environment {
    pub name: String,
    pub variables: Vec<Variable>,
    /// Who changed it last (gui, cli or mcp).
    pub origin: Option<String>,
    pub updated: String,
}

/// Whether `text` holds a secret variable's placeholder.
pub fn holds_secret(text: &[u8]) -> bool {
    find(text, MARK.as_bytes()).is_some()
}

/// The text that stands in for a secret variable's value.
pub fn placeholder(environment: &str, variable: &str) -> String {
    format!("{MARK}{environment}:{variable}»")
}

fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn name_byte(b: u8) -> bool {
    name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// A variable's name: what `{{NAME}}` can hold.
fn check_variable_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.len() <= MAX_NAME && bytes.first().is_some_and(|&b| name_start(b)) && bytes.iter().all(|&b| name_byte(b)) {
        return Ok(());
    }
    Err(Error::InvalidInput(format!(
        "{name:?} can't be a variable's name: use up to {MAX_NAME} letters, digits, '_', '-' and '.', starting with a \
         letter or '_'"
    )))
}

/// An environment's name.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(name_byte);
    if ok {
        return Ok(());
    }
    Err(Error::InvalidInput(format!(
        "{name:?} can't be an environment's name: use up to {MAX_NAME} letters, digits, '_', '-' and '.', starting \
         with a letter or a digit"
    )))
}

impl SecretSource {
    /// Checks where it may go, and writes it the one way it is compared: origins as
    /// `scheme://host[:port]`.
    fn checked(mut self, name: &str) -> Result<Self> {
        if self.origins.is_empty() {
            return Err(Error::InvalidInput(format!(
                "secret variable {name}: give the origins it may be sent to (--origin https://app.example.com)"
            )));
        }
        let mut origins: Vec<String> = Vec::new();
        for origin in &self.origins {
            let origin = Target::from_url(origin)?.origin();
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
        self.origins = origins;
        if let Some(header) = &self.header {
            crate::http::request::check_header(header, "")?;
            if framing_header(&header.trim().to_ascii_lowercase()) {
                return Err(Error::InvalidInput(format!(
                    "secret variable {name}: a secret is never put in the {header} header"
                )));
            }
        }
        match &self.from {
            Secret::Literal(v) if v.is_empty() => {
                return Err(Error::InvalidInput(format!("secret variable {name}: its value is empty")))
            }
            Secret::Literal(v) if v.len() > MAX_VALUE => return Err(too_long(name)),
            Secret::Env(var) if var.trim().is_empty() || var.contains(['=', '\0']) => {
                return Err(Error::InvalidInput(format!("{var:?} can't be an environment variable's name")))
            }
            _ => {}
        }
        Ok(self)
    }

    /// Whether a command an agent runs may use it (see [`SECRET_ENV_PREFIX`]).
    fn for_agents(&self) -> bool {
        matches!(&self.from, Secret::Env(var) if var.starts_with(SECRET_ENV_PREFIX))
    }

    /// Its value for this process, or why it has none. `agent`: for something an agent made,
    /// in whoever's process it runs.
    fn read(&self, agent: bool) -> std::result::Result<String, String> {
        if (agent || crate::provenance::origin() == "mcp") && !self.for_agents() {
            return Err(format!("an agent can use only secrets read from {SECRET_ENV_PREFIX}* environment variables"));
        }
        match self.from.resolve() {
            Ok(v) if v.is_empty() => Err("its environment variable is empty".into()),
            Ok(v) => Ok(v),
            Err(Error::InvalidInput(why)) => Err(why),
            Err(e) => Err(e.to_string()),
        }
    }
}

fn too_long(name: &str) -> Error {
    Error::InvalidInput(format!("variable {name}: its value is longer than {} KiB", MAX_VALUE >> 10))
}

/// Headers that say where a request goes or how it is framed: what is in them is checked and
/// recorded as it is, so a secret never goes there.
fn framing_header(name: &str) -> bool {
    matches!(name, "host" | "content-length" | "transfer-encoding")
}

impl Variable {
    /// What `environment list` and `show` say of it: never a secret's value.
    fn shown(&self) -> Value {
        match &self.value {
            Source::Value(v) => json!({"name": self.name, "secret": false, "value": v}),
            Source::Secret(s) => {
                let mut out = json!({"name": self.name, "secret": true, "origins": s.origins, "header": s.header});
                match &s.from {
                    Secret::Literal(_) => out["stored"] = json!(true),
                    Secret::Env(var) => {
                        out["stored"] = json!(false);
                        out["env"] = json!(var);
                    }
                }
                if let Err(why) = s.read(false) {
                    out["problem"] = json!(why);
                }
                out
            }
        }
    }
}

impl Environment {
    fn get(&self, name: &[u8]) -> Option<&Variable> {
        self.variables.iter().find(|v| v.name.as_bytes() == name)
    }

    pub fn shown(&self, in_use: bool) -> Value {
        json!({
            "name": self.name,
            "in_use": in_use,
            "origin": self.origin,
            "updated": self.updated,
            "variables": self.variables.iter().map(Variable::shown).collect::<Vec<_>>(),
        })
    }

    /// `name`'s value as it is written into a request: its text, or a secret's placeholder.
    /// The error says why a secret can't be used. `agent`: for something an agent made.
    fn written(&self, v: &Variable, agent: bool) -> std::result::Result<String, String> {
        match &v.value {
            Source::Value(text) => Ok(text.clone()),
            Source::Secret(s) => match s.read(agent) {
                Ok(_) => Ok(placeholder(&self.name, &v.name)),
                Err(why) => Err(format!("variable {} of environment {}: {why}", v.name, self.name)),
            },
        }
    }
}

/// A piece of a text as [`pieces`] splits it.
#[derive(Debug, PartialEq)]
enum Token<'a> {
    Text(&'a [u8]),
    /// `{{NAME}}`, and the whole of it as written.
    Name(&'a [u8], &'a [u8]),
    /// `{{{{NAME}}}}`, likewise.
    Escaped(&'a [u8], &'a [u8]),
}

/// The name and the length of `open` NAME `close` at the start of `text`.
fn braced<'a>(text: &'a [u8], open: &[u8], close: &[u8]) -> Option<(&'a [u8], usize)> {
    let rest = text.strip_prefix(open)?;
    let len = rest.iter().take(MAX_NAME + 1).take_while(|&&b| name_byte(b)).count();
    let name = &rest[..len];
    (len <= MAX_NAME && name.first().is_some_and(|&b| name_start(b)) && rest[len..].starts_with(close))
        .then_some((name, open.len() + len + close.len()))
}

/// `text` split at the names in braces it holds.
fn pieces(text: &[u8]) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let (mut start, mut at) = (0, 0);
    while let Some(i) = find(&text[at..], b"{{") {
        at += i;
        let rest = &text[at..];
        let (token, len) = if let Some((name, len)) = braced(rest, b"{{{{", b"}}}}") {
            (Token::Escaped(name, &rest[..len]), len)
        } else if let Some((name, len)) = braced(rest, b"{{", b"}}") {
            (Token::Name(name, &rest[..len]), len)
        } else {
            at += 1;
            continue;
        };
        out.push(Token::Text(&text[start..at]));
        out.push(token);
        at += len;
        start = at;
    }
    out.push(Token::Text(&text[start..]));
    out.retain(|t| !matches!(t, Token::Text(b"")));
    out
}

/// The names in double braces in `text`.
pub fn names(text: &str) -> BTreeSet<String> {
    pieces(text.as_bytes())
        .into_iter()
        .filter_map(|t| match t {
            Token::Name(n, _) => Some(String::from_utf8_lossy(n).into_owned()),
            _ => None,
        })
        .collect()
}

/// A request's variables replaced by an environment's values, and what there is to say of it.
/// One is made for each command, for everything the command is given.
#[derive(Debug, Clone)]
pub struct Expander {
    environment: Environment,
    /// The marker around payload positions, when this is for a fuzz template.
    marker: Option<String>,
    used: BTreeSet<String>,
    undefined: BTreeSet<String>,
    body_skipped: bool,
}

impl Expander {
    pub fn new(environment: Environment, marker: Option<&str>) -> Result<Self> {
        if marker == Some("") {
            return Err(Error::InvalidInput("marker must not be empty".into()));
        }
        Ok(Expander {
            environment,
            marker: marker.map(str::to_string),
            used: Default::default(),
            undefined: Default::default(),
            body_skipped: false,
        })
    }

    pub fn text(&mut self, text: &str) -> Result<String> {
        // The pieces cut out are whole ASCII names, and a value is text.
        String::from_utf8(self.bytes(text.as_bytes())?)
            .map_err(|_| Error::InvalidInput("a variable's value isn't text".into()))
    }

    /// `text` with its variables replaced. In a fuzz template each payload position is on its
    /// own, so a name is never made of text inside one and text outside it, and a position's
    /// value can't hold a secret: payloads would be made of its placeholder.
    pub fn bytes(&mut self, text: &[u8]) -> Result<Vec<u8>> {
        let Some(marker) = self.marker.clone() else {
            let mut out = Vec::with_capacity(text.len());
            self.part(text, false, &mut out)?;
            return Ok(out);
        };
        let (mut out, mut rest, mut inside) = (Vec::with_capacity(text.len()), text, false);
        while let Some(i) = find(rest, marker.as_bytes()) {
            self.part(&rest[..i], inside, &mut out)?;
            out.extend_from_slice(marker.as_bytes());
            rest = &rest[i + marker.len()..];
            inside = !inside;
        }
        self.part(rest, inside, &mut out)?;
        Ok(out)
    }

    fn part(&mut self, text: &[u8], position: bool, out: &mut Vec<u8>) -> Result<()> {
        for token in pieces(text) {
            let (name, whole, escaped) = match token {
                Token::Text(t) => {
                    out.extend_from_slice(t);
                    continue;
                }
                Token::Name(name, whole) => (name, whole, false),
                Token::Escaped(name, whole) => (name, whole, true),
            };
            let shown = String::from_utf8_lossy(name).into_owned();
            let Some(variable) = self.environment.get(name) else {
                // As written, whichever way: no payload changes unless it names a variable.
                out.extend_from_slice(whole);
                if !escaped {
                    self.undefined.insert(shown);
                }
                continue;
            };
            if escaped {
                out.extend_from_slice(&whole[2..whole.len() - 2]);
                continue;
            }
            if position && matches!(variable.value, Source::Secret(_)) {
                return Err(Error::InvalidInput(format!(
                    "secret variable {shown} is inside a payload position: put it outside the markers"
                )));
            }
            let value = self.environment.written(variable, false).map_err(Error::InvalidInput)?;
            if self.marker.as_ref().is_some_and(|m| value.contains(m.as_str())) {
                return Err(Error::InvalidInput(format!(
                    "what replaces variable {shown} holds the payload marker, so it would start a position: give \
                     another --marker"
                )));
            }
            if out.len() + value.len() > MAX_EXPANDED {
                return Err(Error::InvalidInput(format!(
                    "with its variables replaced, the request is over {} MiB",
                    MAX_EXPANDED >> 20
                )));
            }
            out.extend_from_slice(value.as_bytes());
            self.used.insert(shown);
        }
        Ok(())
    }

    /// A raw request with its variables replaced. A body that isn't UTF-8 text is left as it
    /// is: bytes that happen to read `{{id}}` in a file or a compressed body are data.
    pub fn request(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        // Read as `send` reads one, whose head may have bare line feeds.
        let (head, body) = crate::http::request::split_head_body_lenient(raw);
        let mut out = self.bytes(head)?;
        if std::str::from_utf8(body).is_ok() {
            out.extend(self.bytes(body)?);
        } else {
            self.body_skipped |= pieces(body).iter().any(|t| matches!(t, Token::Name(..)));
            out.extend_from_slice(body);
        }
        Ok(out)
    }

    /// What was done, for a command's output: names only.
    pub fn report(&self) -> Value {
        let mut out = json!({"name": self.environment.name, "variables": self.used, "undefined": self.undefined});
        if self.body_skipped {
            out["note"] = json!("the body isn't UTF-8 text, so variables in it were left as they are");
        }
        out
    }

    /// The names the environment doesn't have, which were left as they are.
    pub fn undefined(&self) -> &BTreeSet<String> {
        &self.undefined
    }
}

/// Text stand-ins for the placeholders in a URL, which parsing would percent-encode. They are
/// ASCII and lower case, as parsing makes a host.
#[derive(Default)]
pub struct Hidden(Vec<(String, String)>);

impl Hidden {
    /// `url` with each secret variable's placeholder hidden, and what hid them.
    pub fn new(url: &str) -> (String, Hidden) {
        let (mut out, mut hidden) = (url.to_string(), Vec::new());
        while let Some(i) = out.find(MARK) {
            let Some(len) = out[i..].find('»').map(|j| j + '»'.len_utf8()) else { break };
            let ph = out[i..i + len].to_string();
            // Nothing the URL already holds.
            let stand_in = (0..)
                .map(|n: u32| format!("bpsecret{}x{n}q", hidden.len()))
                .find(|s| !out.contains(s.as_str()))
                .expect("the URL doesn't hold every number");
            out = out.replace(&ph, &stand_in);
            hidden.push((stand_in, ph));
        }
        (out, Hidden(hidden))
    }

    /// Whether `text` holds one of the stand-ins: a secret where none can go.
    pub fn is_in(&self, text: &str) -> bool {
        self.0.iter().any(|(stand_in, _)| text.contains(stand_in.as_str()))
    }

    /// `request` with the placeholders back.
    pub fn show(&self, request: Vec<u8>) -> Vec<u8> {
        let mut out = request;
        for (stand_in, ph) in &self.0 {
            let mut next = Vec::with_capacity(out.len() + ph.len());
            let mut rest = &out[..];
            while let Some(i) = find(rest, stand_in.as_bytes()) {
                next.extend_from_slice(&rest[..i]);
                next.extend_from_slice(ph.as_bytes());
                rest = &rest[i + stand_in.len()..];
            }
            next.extend_from_slice(rest);
            out = next;
        }
        out
    }
}

/// A part of a rule's replacement text.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Part {
    /// As the rule has it: a regex rule's `$1` is a group.
    Text(String),
    /// A variable's value (or a secret's placeholder), which is written as it is.
    Value(String),
}

/// A rule's replacement with its variables replaced.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Replacement {
    pub parts: Vec<Part>,
    /// Some of the text is an agent's: a variable's, of an environment an agent changed last.
    pub by_agent: bool,
    /// Where each secret in it may go: the rule applies only to requests that all of them can.
    pub secrets: Vec<SecretSource>,
}

impl Replacement {
    pub(crate) fn plain(text: &str) -> Self {
        Replacement { parts: vec![Part::Text(text.to_string())], ..Default::default() }
    }

    /// `text`, a rule's replacement, with `environment`'s values in it. `agent`: the rule is an
    /// agent's, so its secrets are the ones an agent may use, whoever's process applies it. The
    /// error says why the rule can't be applied.
    pub(crate) fn of(text: &str, environment: &Environment, agent: bool) -> std::result::Result<Self, String> {
        let mut out = Replacement::default();
        let mut plain = Vec::new();
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let mut size = text.len();
        for token in pieces(text.as_bytes()) {
            let (name, whole) = match token {
                Token::Text(t) => {
                    plain.extend_from_slice(t);
                    continue;
                }
                Token::Escaped(name, whole) => {
                    let known = environment.get(name).is_some();
                    plain.extend_from_slice(if known { &whole[2..whole.len() - 2] } else { whole });
                    continue;
                }
                Token::Name(name, whole) => (name, whole),
            };
            let Some(variable) = environment.get(name) else {
                plain.extend_from_slice(whole);
                continue;
            };
            let value = environment.written(variable, agent)?;
            size += value.len();
            if size > MAX_VALUE {
                return Err(format!("with its variables replaced, its replacement is over {} KiB", MAX_VALUE >> 10));
            }
            match &variable.value {
                Source::Secret(s) => out.secrets.push(s.clone()),
                Source::Value(_) => out.by_agent |= environment.origin.as_deref() == Some("mcp"),
            }
            if !plain.is_empty() {
                out.parts.push(Part::Text(lossy(&std::mem::take(&mut plain))));
            }
            out.parts.push(Part::Value(value));
        }
        if !plain.is_empty() || out.parts.is_empty() {
            out.parts.push(Part::Text(lossy(&plain)));
        }
        Ok(out)
    }

    /// Whether every secret in it may go in a request to `host`, or to `origin` when it's known.
    pub(crate) fn goes_to(&self, host: &str, origin: Option<&str>) -> bool {
        let allows = |allowed: &String| match origin {
            Some(origin) => allowed == origin,
            None => Target::from_url(allowed).is_ok_and(|t| t.host.eq_ignore_ascii_case(host)),
        };
        self.secrets.iter().all(|s| s.origins.iter().any(allows))
    }
}

/// The values of secret variables this process may use, as the vault keeps them.
#[derive(Clone)]
pub(crate) struct VaultSecret {
    pub placeholder: String,
    pub value: String,
    pub origins: Vec<String>,
    pub header: Option<String>,
}

/// The placeholders of secret variables in `text`, with where each starts. One that isn't
/// closed is given as it is, and matches no variable.
pub(crate) fn placeholders(text: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = find(&text[at..], MARK.as_bytes()) {
        let start = at + i;
        let rest = &text[start..text.len().min(start + 400)];
        let len = find(rest, "»".as_bytes()).map_or(rest.len().min(120), |j| j + "»".len());
        out.push((start, String::from_utf8_lossy(&rest[..len]).into_owned()));
        at = start + MARK.len();
    }
    out
}

/// Why nothing in a request's `line` (the request line when `first`) can hold a secret where
/// `at` is: what a check or a record goes by has to be what is sent.
pub(crate) fn no_place(line: &[u8], first: bool, at: usize) -> Option<&'static str> {
    if first {
        let start = line.iter().position(|&b| b == b' ');
        let end = line.iter().rposition(|&b| b == b' ');
        if !(start.is_some_and(|s| s < at) && end.is_some_and(|e| at < e)) {
            return Some("a secret can't be in a request's method or version");
        }
        // A target that is a URL names a host.
        let path = start.is_some_and(|s| line.get(s + 1) == Some(&b'/') && s + 1 < at);
        return (!path).then_some("in the request line a secret goes only after a target's leading /");
    }
    let Some(colon) = line.iter().position(|&b| b == b':').filter(|&c| c < at) else {
        return Some("a secret can't be in a header's name");
    };
    let name = String::from_utf8_lossy(&line[..colon]).trim().to_ascii_lowercase();
    framing_header(&name).then_some("a secret can't be in a Host, Content-Length or Transfer-Encoding header")
}

impl Store {
    pub fn environments(&self) -> Result<Vec<Environment>> {
        let mut stmt = self.conn.prepare("SELECT name, variables, origin, updated FROM environments ORDER BY name")?;
        let rows = stmt.query_map([], read_row)?;
        rows.map(|row| from_row(row?)).collect()
    }

    pub fn environment(&self, name: &str) -> Result<Environment> {
        let sql = "SELECT name, variables, origin, updated FROM environments WHERE name = ?1";
        let row = self.conn.query_row(sql, [name], read_row).optional()?;
        from_row(row.ok_or_else(|| Error::NotFound(format!("environment {name:?}; see `environment list`")))?)
    }

    /// The name of the environment match-and-replace rules use, if one is in use.
    pub fn environment_in_use(&self) -> Result<Option<String>> {
        self.setting(IN_USE_KEY)
    }

    /// The environment rules use: `chosen` when a command was given one, else the one in use.
    pub fn rules_environment(&self, chosen: Option<&str>) -> Result<Option<Environment>> {
        match chosen {
            Some(name) => self.environment(name).map(Some),
            None => self.environment_in_use()?.map(|name| self.environment(&name)).transpose(),
        }
    }

    /// Chooses the environment match-and-replace rules use; running proxies reload.
    pub fn environment_use(&mut self, name: Option<&str>) -> Result<()> {
        let tx = self.write_tx()?;
        if let Some(name) = name {
            let there: bool =
                tx.query_row("SELECT EXISTS (SELECT 1 FROM environments WHERE name = ?1)", [name], |r| r.get(0))?;
            if !there {
                return Err(Error::NotFound(format!("environment {name:?}; see `environment list`")));
            }
        }
        set_in_use(&tx, name)?;
        tx.execute(crate::store::BUMP_SETTINGS_VERSION, [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn environment_create(&mut self, name: &str) -> Result<()> {
        check_name(name)?;
        let tx = self.write_tx()?;
        let count: i64 = tx.query_row("SELECT count(*) FROM environments", [], |r| r.get(0))?;
        if count >= MAX_ENVIRONMENTS {
            return Err(Error::InvalidInput(format!("a project holds at most {MAX_ENVIRONMENTS} environments")));
        }
        let added = tx.execute(
            "INSERT INTO environments (name, origin) VALUES (?1, ?2) ON CONFLICT(name) DO NOTHING",
            params![name, crate::provenance::origin()],
        )?;
        if added == 0 {
            return Err(Error::Conflict(format!("there is an environment {name:?} already")));
        }
        changed(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Renames an environment. Placeholders of its secrets in requests recorded before then
    /// name one that is gone, so those requests can't be sent again as they are.
    pub fn environment_rename(&mut self, name: &str, new: &str) -> Result<()> {
        check_name(new)?;
        self.environment_edit(name, |tx, _| {
            if name == new {
                return Ok(());
            }
            let taken: bool =
                tx.query_row("SELECT EXISTS (SELECT 1 FROM environments WHERE name = ?1)", [new], |r| r.get(0))?;
            if taken {
                return Err(Error::Conflict(format!("there is an environment {new:?} already")));
            }
            tx.execute(
                "UPDATE environments SET name = ?1, origin = ?2, updated = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE name = ?3",
                params![new, crate::provenance::origin(), name],
            )?;
            if in_use(tx)?.as_deref() == Some(name) {
                set_in_use(tx, Some(new))?;
            }
            Ok(())
        })
    }

    /// Removes an environment; one in use is no longer.
    pub fn environment_remove(&mut self, name: &str) -> Result<()> {
        self.environment_edit(name, |tx, _| {
            tx.execute("DELETE FROM environments WHERE name = ?1", [name])?;
            if in_use(tx)?.as_deref() == Some(name) {
                set_in_use(tx, None)?;
            }
            Ok(())
        })
    }

    /// Adds variable `name`, or gives it what `make` makes of the one there is.
    pub fn environment_set(
        &mut self,
        environment: &str,
        name: &str,
        make: impl FnOnce(Option<&Source>) -> Result<Source>,
    ) -> Result<()> {
        check_variable_name(name)?;
        self.environment_edit(environment, |_, variables| {
            let at = variables.iter().position(|v| v.name == name);
            let value = match make(at.map(|i| &variables[i].value))? {
                Source::Value(v) if v.len() > MAX_VALUE => return Err(too_long(name)),
                Source::Value(v) => Source::Value(v),
                Source::Secret(s) => Source::Secret(s.checked(name)?),
            };
            match at {
                Some(i) => variables[i].value = value,
                None if variables.len() >= MAX_VARIABLES => {
                    return Err(Error::InvalidInput(format!("an environment holds at most {MAX_VARIABLES} variables")))
                }
                None => variables.push(Variable { name: name.to_string(), value }),
            }
            variables.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(())
        })
    }

    pub fn environment_unset(&mut self, environment: &str, name: &str) -> Result<()> {
        self.environment_edit(environment, |_, variables| {
            let before = variables.len();
            variables.retain(|v| v.name != name);
            if variables.len() == before {
                return Err(Error::NotFound(format!("variable {name:?} in environment {environment:?}")));
            }
            Ok(())
        })
    }

    /// Changes an environment in one write transaction, so a change made meanwhile isn't lost.
    /// An agent changes only an environment no person has changed: a variable in one a person
    /// keeps is part of what their rules and requests send.
    fn environment_edit(
        &mut self,
        name: &str,
        edit: impl FnOnce(&rusqlite::Transaction<'_>, &mut Vec<Variable>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.write_tx()?;
        let row = tx
            .query_row("SELECT name, variables, origin, updated FROM environments WHERE name = ?1", [name], read_row)
            .optional()?;
        let was =
            from_row(row.ok_or_else(|| Error::NotFound(format!("environment {name:?}; see `environment list`")))?)?;
        crate::provenance::agent_may_change(
            &format!("environment {name}"),
            was.origin.as_deref(),
            "make one of your own (environment create), or ask them",
        )?;
        let mut variables = was.variables.clone();
        edit(&tx, &mut variables)?;
        if variables != was.variables {
            let json = serde_json::to_string(&variables).map_err(|e| Error::InvalidInput(e.to_string()))?;
            tx.execute(
                "UPDATE environments SET variables = ?1, origin = ?2, updated = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE name = ?3",
                params![json, crate::provenance::origin(), name],
            )?;
        }
        changed(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Every secret value the environments hold or name, for a report to mask wherever it
    /// quotes them (nothing here is sent or shown, so an agent's report masks them all too).
    pub fn environment_secret_values(&self) -> Result<Vec<String>> {
        let secrets = self.environments()?.into_iter().flat_map(|e| e.variables).filter_map(|v| match v.value {
            Source::Secret(s) => s.from.resolve().ok(),
            Source::Value(_) => None,
        });
        Ok(secrets.filter(|v| !v.is_empty()).collect())
    }

    /// Puts the secrets of every environment this process may use in `vault`, in place of the
    /// ones it had: so a request sent again from history has its placeholders filled.
    pub(crate) fn environments_fill_vault(&self, vault: &Vault) -> Result<()> {
        let mut secrets = Vec::new();
        for e in self.environments()? {
            for v in &e.variables {
                let Source::Secret(s) = &v.value else { continue };
                if let Ok(value) = s.read(false) {
                    secrets.push(VaultSecret {
                        placeholder: placeholder(&e.name, &v.name),
                        value,
                        origins: s.origins.clone(),
                        header: s.header.as_ref().map(|h| h.trim().to_ascii_lowercase()),
                    });
                }
            }
        }
        vault.put_environments(secrets);
        Ok(())
    }
}

type Row = (String, String, Option<String>, String);

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn from_row((name, variables, origin, updated): Row) -> Result<Environment> {
    // Never the JSON error itself: it can quote a value.
    let variables = serde_json::from_str(&variables)
        .map_err(|_| Error::InvalidInput(format!("environment {name:?}: its stored variables can't be read")))?;
    Ok(Environment { name, variables, origin, updated })
}

fn in_use(conn: &rusqlite::Connection) -> Result<Option<String>> {
    let json: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [format!("setting.{IN_USE_KEY}")], |r| r.get(0))
        .optional()?;
    Ok(json.and_then(|j| serde_json::from_str(&j).unwrap_or_default()))
}

fn set_in_use(conn: &rusqlite::Connection, name: Option<&str>) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![format!("setting.{IN_USE_KEY}"), json!(name).to_string()],
    )?;
    crate::store::log_setting_change(conn, IN_USE_KEY)
}

/// Logs a change to the environments, and has running proxies reload.
fn changed(conn: &rusqlite::Connection) -> Result<()> {
    crate::store::log_setting_change(conn, CHANGED_KEY)?;
    conn.execute(crate::store::BUMP_SETTINGS_VERSION, [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment(variables: &[(&str, &str)]) -> Environment {
        let variable =
            |(name, value): &(&str, &str)| Variable { name: name.to_string(), value: Source::Value(value.to_string()) };
        Environment {
            name: "e".into(),
            variables: variables.iter().map(variable).collect(),
            origin: Some("cli".into()),
            updated: String::new(),
        }
    }

    fn expand(variables: &[(&str, &str)], marker: Option<&str>, text: &str) -> Result<String> {
        Expander::new(environment(variables), marker)?.text(text)
    }

    #[test]
    fn only_a_defined_name_in_double_braces_is_replaced() {
        let vars = [("a", "1"), ("b.c-d_2", "2"), ("nested", "{{a}}"), ("open", "{{"), ("empty", "")];
        for (text, want) in [
            ("{{a}}{{b.c-d_2}}{{empty}}", "12"),
            ("{{nested}} {{{{nested}}}}", "{{a}} {{nested}}"),
            // What a value holds and what follows it never make a name together.
            ("{{open}}a}}", "{{a}}"),
            ("{{{a}}}", "{1}"),
            ("{{{{{a}}}}}", "{{{a}}}"),
            ("{\"x\":{\"y\":{{a}}}}", "{\"x\":{\"y\":1}}"),
            ("{{{{a}}", "{{1"),
            ("{{a}}}}", "1}}"),
            ("é{{a}}«", "é1«"),
        ] {
            assert_eq!(expand(&vars, None, text).unwrap(), want, "{text}");
        }
        let long = format!("{{{{{}}}}}", "a".repeat(MAX_NAME + 1));
        for same in [
            "",
            "{{",
            "}}",
            "{{}}",
            "{{7*7}}",
            "{{ a }}",
            "{{a",
            "{a}",
            "{{1a}}",
            "{{a b}}",
            "{{é}}",
            "{{missing}}",
            "{{{{missing}}}}",
            "{{{{ a }}}}",
            "${a}",
            "%7B%7Ba%7D%7D",
            &long,
        ] {
            assert_eq!(expand(&vars, None, same).unwrap(), same);
        }
    }

    #[test]
    fn a_report_says_what_was_replaced_and_what_was_not() {
        let mut x = Expander::new(environment(&[("a", "1"), ("b", "2")]), None).unwrap();
        x.text("{{a}}{{a}}{{x}}{{{{b}}}}{{{{y}}}}").unwrap();
        assert_eq!(x.report(), json!({"name": "e", "variables": ["a"], "undefined": ["x"]}));
        // A body that isn't text is left alone, and said only when that mattered.
        assert_eq!(x.request(b"GET /{{a}} HTTP/1.1\n\n\xff").unwrap(), b"GET /1 HTTP/1.1\n\n\xff");
        assert!(x.report().get("note").is_none());
        let out = x.request(b"X: \xff{{a}}\r\n\r\n\xff{{a}}").unwrap();
        assert_eq!(out, b"X: \xff1\r\n\r\n\xff{{a}}");
        assert!(x.report()["note"].as_str().unwrap().contains("isn't UTF-8"));
    }

    #[test]
    fn a_template_is_replaced_position_by_position() {
        let vars = [("a", "1"), ("mark", "x§y")];
        let text = |t: &str| expand(&vars, Some("§"), t);
        assert_eq!(text("{{a}}§{{a}}§{{a}}").unwrap(), "1§1§1");
        for same in ["{{§a§}}", "{{a§}}§", "§{{§a}}", "{§{a}}§"] {
            assert_eq!(text(same).unwrap(), same);
        }
        assert!(text("{{mark}}").unwrap_err().to_string().contains("holds the payload marker"));
        assert!(Expander::new(environment(&[]), Some("")).is_err());
    }

    #[test]
    fn a_few_names_cant_make_a_request_of_gigabytes() {
        let value = "x".repeat(MAX_VALUE);
        let text = "{{a}}".repeat(MAX_EXPANDED / MAX_VALUE + 1);
        assert!(expand(&[("a", &value)], None, &text).unwrap_err().to_string().contains("over 64 MiB"));
        let many = Replacement::of("{{a}}{{a}}", &environment(&[("a", &value)]), false);
        assert!(many.unwrap_err().contains("over 64 KiB"));
    }

    #[test]
    fn placeholders_are_hidden_from_the_url_parser_and_put_back() {
        let (a, b) = (placeholder("e", "a"), placeholder("e", "b"));
        // Stand-ins that are in the URL already aren't used.
        let url = format!("http://h.test/bpsecret0x0q/{a}?x={b}&y={a}&z=«auth::env:e:c");
        let (out, hidden) = Hidden::new(&url);
        assert!(!out.contains(&a) && !out.contains(&b) && hidden.is_in(&out) && !hidden.is_in("bpsecret0x0q"), "{out}");
        assert_eq!(String::from_utf8(hidden.show(out.into_bytes())).unwrap(), url);
        assert!(!Hidden::new("http://h.test/").1.is_in("h.test"));
    }

    #[test]
    fn what_looks_for_auth_placeholders_finds_a_secret_variables_too() {
        assert!(MARK.starts_with(crate::auth::MARK));
        // No profile's placeholder is one: a profile has a name.
        assert!(!crate::auth::placeholder("env", "token").starts_with(MARK));
        assert!(holds_secret(format!("X: {}", placeholder("e", "t")).as_bytes()));
    }

    #[test]
    fn a_secret_has_a_place_only_where_nothing_else_reads_it() {
        let at = |line: &str| line.find('S').unwrap();
        for (line, first) in [
            ("GET /S HTTP/1.1\r\n", true),
            ("GET /a?k=S&b=c HTTP/1.1\r\n", true),
            ("X-Key: S\r\n", false),
            ("Authorization: Bearer S\r\n", false),
        ] {
            assert_eq!(no_place(line.as_bytes(), first, at(line)), None, "{line}");
        }
        for (line, first) in [
            ("S / HTTP/1.1\r\n", true),
            ("GET / S\r\n", true),
            ("GET S HTTP/1.1\r\n", true),
            ("GET http://S/ HTTP/1.1\r\n", true),
            ("S\r\n", true),
            ("XS: 1\r\n", false),
            (" S\r\n", false),
            ("host : S\r\n", false),
            ("Content-Length: S\r\n", false),
            ("Transfer-Encoding: S\r\n", false),
        ] {
            assert!(no_place(line.as_bytes(), first, at(line)).is_some(), "{line}");
        }
    }

    #[test]
    fn a_stored_environment_that_cant_be_read_isnt_quoted() {
        let store = Store::open_in_memory().unwrap();
        let sql = "INSERT INTO environments (name, variables) VALUES ('e', '[{\"name\": \"t\", \"HUNTER2\": 1}]')";
        store.conn.execute(sql, []).unwrap();
        for e in [store.environment("e").unwrap_err(), store.environments().unwrap_err()] {
            assert!(e.to_string().contains("can't be read") && !e.to_string().contains("HUNTER2"), "{e}");
        }
    }
}
