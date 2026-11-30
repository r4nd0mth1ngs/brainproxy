//! Environments: named sets of variables for the requests brainproxy sends. With one chosen,
//! `{{name}}` in a request (`send`, `fuzz run`) or in a match-and-replace rule's replacement is
//! replaced by the variable's value. With none chosen nothing here runs, so every byte goes
//! out as given: `{{7*7}}` and `{{name}}` are template injection payloads.
//!
//! The rules, the same wherever it is used:
//!
//! - `{{NAME}}` (no spaces) is replaced by the environment's variable NAME. When it has none,
//!   the request isn't sent (a rule isn't applied): a misspelt name would go out as it is, in
//!   place of a credential, say.
//! - `{{{{NAME}}}}` is `{{NAME}}` itself, whether or not the environment has a NAME.
//! - Anything else in braces (`{{7*7}}`, `{{ NAME }}`) is no name, and is left exactly as it is.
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

/// How a placeholder that is never filled in starts (see [`broken`]).
pub(crate) const NOT_FILLED: &str = "«auth::not-filled:";

const MAX_NAME: usize = 64;
const MAX_ENVIRONMENTS: i64 = 100;
/// How many of them, and how much of what they hold, an agent can make, so a person always
/// has room.
const MAX_BY_AGENTS: i64 = 20;
const MAX_VARIABLES: usize = 500;
const MAX_VALUE: usize = 64 * 1024;
/// All the environments' variables as stored: every command that sends reads them all.
const MAX_STORED: usize = 4 << 20;
/// A small request can name a large value many times over.
const MAX_EXPANDED: usize = 64 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    #[serde(flatten)]
    pub value: Source,
    /// Who set it last (gui, cli or mcp): a person's change to another variable of its
    /// environment doesn't make an agent's value theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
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
    /// An agent set it outside the limits a person set on what it reads (see [`Limits`]), so
    /// nobody's process uses it. Worked out when it is loaded, never stored.
    #[serde(skip)]
    pub outside: bool,
}

/// What people's variables say of where the environment variables they read may go. An agent's
/// own variable that reads one of those keeps within it: it could otherwise send the value
/// where the person's doesn't go.
#[derive(Debug, Default)]
struct Limits {
    people: Vec<SecretSource>,
    /// An environment couldn't be read, so what it says isn't known: no agent's secret is used.
    unknown: bool,
}

impl Limits {
    fn add(&mut self, variables: &[Variable]) {
        for v in variables.iter().filter(|v| crate::provenance::by_a_person(v.origin.as_deref())) {
            if let Source::Secret(s) = &v.value {
                self.people.push(s.clone());
            }
        }
    }

    /// Whether `s`, an agent's, stays within them: each of its origins is one a person gave
    /// the same environment variable, with that person's header if they gave one.
    fn allow(&self, s: &SecretSource) -> bool {
        // Names are the same in any case on Windows.
        let same = |p: &&SecretSource| match (&p.from, &s.from) {
            (Secret::Env(a), Secret::Env(b)) => a.trim().eq_ignore_ascii_case(b.trim()),
            _ => false,
        };
        let header = |h: &Option<String>| h.as_ref().map(|h| h.trim().to_ascii_lowercase());
        let people: Vec<&SecretSource> = self.people.iter().filter(same).collect();
        let allowed = |origin: &String| {
            people
                .iter()
                .any(|p| p.origins.contains(origin) && (p.header.is_none() || header(&p.header) == header(&s.header)))
        };
        !self.unknown && (people.is_empty() || s.origins.iter().all(allowed))
    }

    /// Marks the agents' secrets in `variables` that don't keep within them.
    fn mark(&self, variables: &mut [Variable]) {
        for v in variables.iter_mut().filter(|v| !crate::provenance::by_a_person(v.origin.as_deref())) {
            if let Source::Secret(s) = &mut v.value {
                s.outside = !self.allow(s);
            }
        }
    }
}

/// Why an agent's secret that isn't within a person's limits isn't used or saved.
const OUTSIDE: &str = "a person limited the environment variable it reads to other origins or another header \
                       (or an environment can't be read): keep within the limits of their variable, or use it";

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

/// `request`, which wasn't sent, as it is recorded: with nothing in place of any secret
/// variable's placeholder it holds that would be filled in if the row were sent again. It is
/// there because of whoever made the request (a page, an agent), not whoever sends it next.
pub fn broken(request: &[u8]) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::with_capacity(request.len()), request);
    while let Some(i) = find(rest, MARK.as_bytes()) {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(NOT_FILLED.as_bytes());
        rest = &rest[i + MARK.len()..];
    }
    out.extend_from_slice(rest);
    out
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
        !self.outside && matches!(&self.from, Secret::Env(var) if var.starts_with(SECRET_ENV_PREFIX))
    }

    /// Its value for this process, or why it has none. `agent`: for something an agent made,
    /// in whoever's process it runs.
    fn read(&self, agent: bool) -> std::result::Result<String, String> {
        if self.outside {
            return Err(OUTSIDE.into());
        }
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
pub(crate) fn framing_header(name: &str) -> bool {
    matches!(name, "host" | "content-length" | "transfer-encoding")
}

impl Variable {
    /// What `environment list` and `show` say of it: never a secret's value.
    fn shown(&self) -> Value {
        let mut out = self.shown_value();
        out["origin"] = json!(self.origin);
        out
    }

    fn shown_value(&self) -> Value {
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
    /// The NAME of a `{{NAME}}`.
    Name(&'a [u8]),
    /// A `{{{{NAME}}}}`, the whole of it as written.
    Escaped(&'a [u8]),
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
        let (token, len) = if let Some((_, len)) = braced(rest, b"{{{{", b"}}}}") {
            (Token::Escaped(&rest[..len]), len)
        } else if let Some((name, len)) = braced(rest, b"{{", b"}}") {
            (Token::Name(name), len)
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

/// Whether an environment would change `text`, or refuse it.
pub fn has_names(text: &str) -> bool {
    pieces(text.as_bytes()).iter().any(|t| !matches!(t, Token::Text(_)))
}

/// The names in double braces in `text`.
pub fn names(text: &str) -> BTreeSet<String> {
    pieces(text.as_bytes())
        .into_iter()
        .filter_map(|t| match t {
            Token::Name(n) => Some(String::from_utf8_lossy(n).into_owned()),
            _ => None,
        })
        .collect()
}

/// Says that `environment` doesn't have `names`, and what to do about it; None when there are none.
fn undefined_text(environment: &str, names: &BTreeSet<String>) -> Option<String> {
    let first = names.first()?;
    let all: Vec<&str> = names.iter().map(String::as_str).collect();
    Some(format!(
        "environment {environment} has no variable {}: set it, or to write {{{{{first}}}}} itself, write \
         {{{{{{{{{first}}}}}}}}}",
        all.join(", ")
    ))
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

    /// `text` with its variables replaced, refused when it names one there isn't.
    pub fn text(&mut self, text: &str) -> Result<String> {
        let out = self.bytes(text.as_bytes())?;
        self.check_defined()?;
        // The pieces cut out are whole ASCII names, and a value is text.
        String::from_utf8(out).map_err(|_| Error::InvalidInput("a variable's value isn't text".into()))
    }

    fn check_defined(&self) -> Result<()> {
        match undefined_text(&self.environment.name, &self.undefined) {
            Some(why) => Err(Error::InvalidInput(format!("{why}; nothing was sent"))),
            None => Ok(()),
        }
    }

    /// `text` with its variables replaced. In a fuzz template each payload position is on its
    /// own, so a name is never made of text inside one and text outside it, and a position's
    /// value can't hold a secret: payloads would be made of its placeholder.
    fn bytes(&mut self, text: &[u8]) -> Result<Vec<u8>> {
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
            let name = match token {
                Token::Text(t) => {
                    out.extend_from_slice(t);
                    continue;
                }
                Token::Name(name) => name,
                Token::Escaped(whole) => {
                    out.extend_from_slice(&whole[2..whole.len() - 2]);
                    continue;
                }
            };
            let shown = String::from_utf8_lossy(name).into_owned();
            let Some(variable) = self.environment.get(name) else {
                // Every one in the text is found before it is refused.
                self.undefined.insert(shown);
                continue;
            };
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

    /// A raw request with its variables replaced, refused when it names one there isn't. A body
    /// that isn't UTF-8 text is left as it is, whatever it names: bytes that happen to read
    /// `{{id}}` in a file or a compressed body are data.
    pub fn request(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        // Read as `send` reads one, whose head may have bare line feeds.
        let (head, body) = crate::http::request::split_head_body_lenient(raw);
        let mut out = self.bytes(head)?;
        if std::str::from_utf8(body).is_ok() {
            out.extend(self.bytes(body)?);
        } else {
            self.body_skipped |= pieces(body).iter().any(|t| !matches!(t, Token::Text(_)));
            out.extend_from_slice(body);
        }
        self.check_defined()?;
        Ok(out)
    }

    /// What was done, for a command's output: names only.
    pub fn report(&self) -> Value {
        let mut out = json!({"name": self.environment.name, "variables": self.used});
        if self.body_skipped {
            out["note"] = json!("the body isn't UTF-8 text, so variables in it were left as they are");
        }
        out
    }
}

/// A raw request's body, read as [`Expander::request`] reads it.
pub fn body(raw: &[u8]) -> &[u8] {
    crate::http::request::split_head_body_lenient(raw).1
}

/// Refuses a request whose body changes when its head has a Transfer-Encoding: a chunk would no
/// longer be as long as its size line says, so what follows could be read as another request.
pub fn check_not_chunked(head: &[u8]) -> Result<()> {
    let head = String::from_utf8_lossy(head);
    let chunked = head.lines().skip(1).filter_map(|l| l.split_once(':'));
    if chunked.into_iter().any(|(k, _)| k.trim().eq_ignore_ascii_case("transfer-encoding")) {
        return Err(Error::InvalidInput(
            "a variable can't be in the body of a request with Transfer-Encoding: its chunks' sizes would be wrong \
             (send it with Content-Length)"
                .into(),
        ));
    }
    Ok(())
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
    /// A variable's value, which is written as it is.
    Value(String),
    /// A secret's placeholder, likewise.
    Secret(String),
}

impl Part {
    pub(crate) fn text(&self) -> &str {
        let (Part::Text(text) | Part::Value(text) | Part::Secret(text)) = self;
        text
    }
}

/// A rule's replacement with its variables replaced.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Replacement {
    pub parts: Vec<Part>,
    /// Some of the text is an agent's: the value of a variable an agent set.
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
        let mut undefined = BTreeSet::new();
        for token in pieces(text.as_bytes()) {
            let name = match token {
                Token::Text(t) => {
                    plain.extend_from_slice(t);
                    continue;
                }
                Token::Escaped(whole) => {
                    plain.extend_from_slice(&whole[2..whole.len() - 2]);
                    continue;
                }
                Token::Name(name) => name,
            };
            let Some(variable) = environment.get(name) else {
                undefined.insert(lossy(name));
                continue;
            };
            let value = environment.written(variable, agent)?;
            size += value.len();
            if size > MAX_VALUE {
                return Err(format!("with its variables replaced, its replacement is over {} KiB", MAX_VALUE >> 10));
            }
            let part = match &variable.value {
                Source::Secret(s) => {
                    out.secrets.push(s.clone());
                    Part::Secret(value)
                }
                Source::Value(_) => {
                    out.by_agent |= variable.origin.as_deref() == Some("mcp");
                    Part::Value(value)
                }
            };
            if !plain.is_empty() {
                out.parts.push(Part::Text(lossy(&std::mem::take(&mut plain))));
            }
            out.parts.push(part);
        }
        if let Some(why) = undefined_text(&environment.name, &undefined) {
            return Err(why);
        }
        if !plain.is_empty() || out.parts.is_empty() {
            out.parts.push(Part::Text(lossy(&plain)));
        }
        Ok(out)
    }

    /// Whether it wrote every placeholder in `part` itself.
    pub(crate) fn wrote(&self, part: &[u8]) -> bool {
        placeholders(part).iter().all(|(_, ph)| self.parts.iter().any(|p| matches!(p, Part::Secret(v) if v == ph)))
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

/// The secret variables' placeholders in `text`, something given to a command. Text that is
/// JSON is read as that too, as it can write any character as an escape.
pub fn given_placeholders(text: &[u8]) -> Vec<String> {
    fn strings(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::String(s) => out.extend_from_slice(s.as_bytes()),
            Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
            Value::Object(o) => o.iter().for_each(|(k, v)| {
                out.extend_from_slice(k.as_bytes());
                out.push(b'\n');
                strings(v, out);
            }),
            _ => {}
        }
        out.push(b'\n');
    }
    let mut found = placeholders(text);
    // Only an escape can hide one from the search above.
    if text.contains(&b'\\') {
        if let Ok(json) = serde_json::from_slice::<Value>(text) {
            let mut decoded = Vec::new();
            strings(&json, &mut decoded);
            found.extend(placeholders(&decoded));
        }
    }
    found.into_iter().map(|(_, ph)| ph).collect()
}

/// A site a request names for itself, as far as it says: a Host header may give no port, and
/// gives no scheme.
pub(crate) struct NamedSite {
    /// As the request has it.
    pub shown: String,
    site: Target,
    port: bool,
    scheme: bool,
}

impl NamedSite {
    pub(crate) fn has_host(&self, host: &str) -> bool {
        self.site.host.eq_ignore_ascii_case(host)
    }

    /// Whether it is `origin`. What it doesn't say is as it is for `sent_to`, the target the
    /// request goes to (but a Host without a port says nothing of the port: it is often left out).
    pub(crate) fn is(&self, origin: &Target, sent_to: &Target) -> bool {
        let scheme = if self.scheme { &self.site.scheme } else { &sent_to.scheme };
        origin.host.eq_ignore_ascii_case(&self.site.host)
            && origin.scheme == *scheme
            && (!self.port || origin.port == self.site.port)
    }
}

/// The sites `raw` names in its Host headers and, when it is a URL, its request target, and
/// whether those are all it names: one that can't be read is left to the check on where the
/// request may be routed.
pub(crate) fn named_sites(raw: &[u8]) -> (Vec<NamedSite>, bool) {
    let head = String::from_utf8_lossy(crate::http::request::split_head_body_lenient(raw).0).into_owned();
    let mut lines = head.lines();
    let mut out = Vec::new();
    let mut all = true;
    let target = lines.next().unwrap_or_default().split(' ').nth(1).unwrap_or_default();
    if !(target.is_empty() || target == "*" || target.starts_with('/')) {
        // A server may read a `\` as the URL parser does (as `/`), or not.
        match Target::from_url(target).ok().filter(|_| target.contains("://")) {
            Some(site) => {
                all &= !target.contains('\\');
                out.push(NamedSite { shown: site.origin(), site, port: true, scheme: true });
            }
            None => all = false,
        }
    }
    for (name, value) in lines.filter_map(|l| l.split_once(':')) {
        let value = value.trim();
        if !name.trim().eq_ignore_ascii_case("host") || value.is_empty() {
            continue;
        }
        // Read under two schemes, a port that was left out is each one's own.
        let (Ok(site), Ok(other)) =
            (Target::from_url(&format!("http://{value}")), Target::from_url(&format!("https://{value}")))
        else {
            all = false;
            continue;
        };
        let port = site.port == other.port;
        out.push(NamedSite { shown: value.to_string(), site, port, scheme: false });
    }
    (out, all)
}

/// The parts of a request (its line, headers and body) that hold a secret's placeholder.
pub(crate) fn secret_parts(first: &str, headers: &[String], body: &[u8]) -> Vec<Vec<u8>> {
    let head = std::iter::once(first).chain(headers.iter().map(String::as_str)).map(str::as_bytes);
    head.chain([body]).filter(|part| holds_secret(part)).map(<[u8]>::to_vec).collect()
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
    // A folded line is more of the header above it, a Host perhaps.
    if line.first().is_some_and(|b| matches!(b, b' ' | b'\t')) {
        return Some("a secret can't be in a folded header line");
    }
    let Some(colon) = line.iter().position(|&b| b == b':').filter(|&c| c < at) else {
        return Some("a secret can't be in a header's name");
    };
    let name = String::from_utf8_lossy(&line[..colon]).trim().to_ascii_lowercase();
    framing_header(&name).then_some("a secret can't be in a Host, Content-Length or Transfer-Encoding header")
}

impl Store {
    pub fn environments(&self) -> Result<Vec<Environment>> {
        load(&self.conn)?.into_iter().map(|(_, e)| e).collect()
    }

    /// Every environment as `environment list` shows it. One that can't be read is there with
    /// why (its `problem`) and no variables, so it can be seen and removed.
    pub fn environments_shown(&self) -> Result<Vec<Value>> {
        let in_use = self.environment_in_use()?;
        let shown = |((name, origin, updated), e): (Meta, Result<Environment>)| {
            let in_use = in_use.as_ref() == Some(&name);
            match e {
                Ok(e) => e.shown(in_use),
                Err(e) => json!({
                    "name": name,
                    "in_use": in_use,
                    "origin": origin,
                    "updated": updated,
                    "variables": [],
                    "problem": unreadable(&e),
                }),
            }
        };
        Ok(load(&self.conn)?.into_iter().map(shown).collect())
    }

    pub fn environment(&self, name: &str) -> Result<Environment> {
        let mut e = from_row(find_row(&self.conn, name)?)?;
        limits(&self.conn)?.mark(&mut e.variables);
        Ok(e)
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
        let by_agents: i64 =
            tx.query_row("SELECT count(*) FROM environments WHERE origin = 'mcp'", [], |r| r.get(0))?;
        if crate::provenance::origin() == "mcp" && by_agents >= MAX_BY_AGENTS {
            return Err(Error::InvalidInput(format!(
                "agents can make at most {MAX_BY_AGENTS} environments in a project; change one of those"
            )));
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

    /// Removes an environment, even one that can't be read; one in use is no longer.
    pub fn environment_remove(&mut self, name: &str) -> Result<()> {
        let tx = self.write_tx()?;
        let (_, _, origin, _) = find_row(&tx, name)?;
        may_change(name, origin.as_deref())?;
        tx.execute("DELETE FROM environments WHERE name = ?1", [name])?;
        if in_use(&tx)?.as_deref() == Some(name) {
            set_in_use(&tx, None)?;
        }
        changed(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Adds variable `name`, or gives it what `make` makes of the one there is.
    pub fn environment_set(
        &mut self,
        environment: &str,
        name: &str,
        make: impl FnOnce(Option<&Source>) -> Result<Source>,
    ) -> Result<()> {
        check_variable_name(name)?;
        self.environment_edit(environment, |tx, variables| {
            let origin = Some(crate::provenance::origin().to_string());
            let at = variables.iter().position(|v| v.name == name);
            let value = match make(at.map(|i| &variables[i].value))? {
                Source::Value(v) if v.len() > MAX_VALUE => return Err(too_long(name)),
                // What is put in a request is never looked at again, but its placeholders are
                // filled in. An agent's value can't hold so much as the start of one, which what
                // is beside it could make whole.
                Source::Value(v)
                    if v.contains(crate::auth::MARK) || (crate::provenance::origin() == "mcp" && v.contains('«')) =>
                {
                    return Err(Error::InvalidInput(format!(
                        "variable {name}: an ordinary value can't hold a placeholder («auth:...»), nor an agent's «"
                    )))
                }
                Source::Value(v) => Source::Value(v),
                Source::Secret(s) => {
                    let s = s.checked(name)?;
                    if crate::provenance::origin() == "mcp" && !limits(tx)?.allow(&s) {
                        return Err(Error::InvalidInput(format!("secret variable {name}: {OUTSIDE}")));
                    }
                    Source::Secret(s)
                }
            };
            match at {
                Some(i) => (variables[i].value, variables[i].origin) = (value, origin),
                None if variables.len() >= MAX_VARIABLES => {
                    return Err(Error::InvalidInput(format!("an environment holds at most {MAX_VARIABLES} variables")))
                }
                None => variables.push(Variable { name: name.to_string(), value, origin }),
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
        let was = from_row(find_row(&tx, name)?)?;
        may_change(name, was.origin.as_deref())?;
        let mut variables = was.variables.clone();
        edit(&tx, &mut variables)?;
        if variables != was.variables {
            let json = serde_json::to_string(&variables).map_err(|e| Error::InvalidInput(e.to_string()))?;
            let others: i64 = tx.query_row(
                "SELECT COALESCE(sum(length(CAST(variables AS BLOB))), 0) FROM environments WHERE name != ?1",
                [name],
                |r| r.get(0),
            )?;
            let limit = if crate::provenance::origin() == "mcp" { MAX_STORED / 2 } else { MAX_STORED };
            let was = serde_json::to_string(&was.variables).map_or(0, |was| was.len());
            // What makes room is always allowed.
            if json.len() > was && json.len() + usize::try_from(others).unwrap_or(usize::MAX) > limit {
                return Err(Error::InvalidInput(format!(
                    "a project's environments hold at most {} MiB in all (half of it when an agent adds to them)",
                    MAX_STORED >> 20
                )));
            }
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

    /// Refuses `text`, something an agent gives a command, when it holds the placeholder of a
    /// secret variable an agent can't use. Its own process would never fill it in, but what it
    /// saves (a macro, a Replay tab, an edit to a held request) a person's may send.
    pub fn check_agent_placeholders(&self, text: &[u8]) -> Result<()> {
        let found = given_placeholders(text);
        if found.is_empty() {
            return Ok(());
        }
        let mut usable = BTreeSet::new();
        for e in self.environments()? {
            for v in &e.variables {
                if matches!(&v.value, Source::Secret(s) if s.for_agents()) {
                    usable.insert(placeholder(&e.name, &v.name));
                }
            }
        }
        match found.into_iter().find(|ph| !usable.contains(ph)) {
            Some(ph) => Err(Error::InvalidInput(format!(
                "{ph}: an agent can use only secret variables read from {SECRET_ENV_PREFIX}* environment variables, \
                 so it can't give this one to a command either"
            ))),
            None => Ok(()),
        }
    }

    /// Every secret value the environments hold or name, for a report to mask wherever it
    /// quotes them (nothing here is sent or shown, so an agent's report masks them all too).
    pub fn environment_secret_values(&self) -> Result<Vec<String>> {
        let all = self.environments().map_err(|e| {
            Error::InvalidInput(format!(
                "{}: what to mask isn't known; remove it (environment remove), or make this without redaction",
                unreadable(&e)
            ))
        })?;
        let secrets = all.into_iter().flat_map(|e| e.variables).filter_map(|v| match v.value {
            Source::Secret(s) => s.from.resolve().ok(),
            Source::Value(_) => None,
        });
        Ok(secrets.filter(|v| !v.is_empty()).collect())
    }

    /// Puts the secrets of every environment this process may use in `vault`, in place of the
    /// ones it had: so a request sent again from history has its placeholders filled.
    pub(crate) fn environments_fill_vault(&self, vault: &Vault) -> Result<()> {
        let mut secrets = Vec::new();
        for (_, e) in load(&self.conn)? {
            // One that can't be read has no secrets to fill in: it mustn't stop every command
            // that sends, whether or not it uses an environment. (Agents' secrets aren't used
            // meanwhile: see [`Limits`].)
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("brainproxy: {e}; its secrets aren't used");
                    continue;
                }
            };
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

/// An environment's name, variables, origin and when it changed. The variables are bytes: what is
/// stored may not be text, and only reading them can say so.
type Row = (String, Vec<u8>, Option<String>, String);

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    use rusqlite::types::ValueRef;
    // A number or NULL holds no variables either: read as none, it can't be read as JSON.
    let variables = match r.get_ref(1)? {
        ValueRef::Text(b) | ValueRef::Blob(b) => b.to_vec(),
        _ => Vec::new(),
    };
    Ok((r.get(0)?, variables, r.get(2)?, r.get(3)?))
}

/// Why an environment can't be read, as a `problem` says it: without the error's kind.
pub fn unreadable(e: &Error) -> String {
    match e {
        Error::InvalidInput(why) => why.clone(),
        e => e.to_string(),
    }
}

fn find_row(conn: &rusqlite::Connection, name: &str) -> Result<Row> {
    let sql = "SELECT name, variables, origin, updated FROM environments WHERE name = ?1";
    let row = conn.query_row(sql, [name], read_row).optional()?;
    row.ok_or_else(|| Error::NotFound(format!("environment {name:?}; see `environment list`")))
}

/// Refuses an agent a change to an environment a person made or changed (its `origin`).
fn may_change(name: &str, origin: Option<&str>) -> Result<()> {
    crate::provenance::agent_may_change(
        &format!("environment {name}"),
        origin,
        "make one of your own (environment create), or ask them",
    )
}

fn from_row((name, variables, origin, updated): Row) -> Result<Environment> {
    // Never the JSON error itself: it can quote a value.
    let variables = serde_json::from_slice(&variables).map_err(|_| {
        Error::InvalidInput(format!(
            "environment {name:?}: its stored variables can't be read (a newer build may be able to)"
        ))
    })?;
    Ok(Environment { name, variables, origin, updated })
}

/// An environment's name, origin and when it changed: what is listed of one that can't be read.
type Meta = (String, Option<String>, String);

/// Every environment's row, and the environment or why it can't be read, with the agents'
/// secrets that aren't within a person's limits marked.
fn load(conn: &rusqlite::Connection) -> Result<Vec<(Meta, Result<Environment>)>> {
    let mut stmt = conn.prepare("SELECT name, variables, origin, updated FROM environments ORDER BY name")?;
    let rows = stmt.query_map([], read_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    let meta = |(name, _, origin, updated): &Row| (name.clone(), origin.clone(), updated.clone());
    let mut all: Vec<_> = rows.into_iter().map(|row| (meta(&row), from_row(row))).collect();
    let limits = limits_of(&all);
    all.iter_mut().flat_map(|(_, e)| e).for_each(|e| limits.mark(&mut e.variables));
    Ok(all)
}

fn limits_of(all: &[(Meta, Result<Environment>)]) -> Limits {
    let mut limits = Limits { unknown: all.iter().any(|(_, e)| e.is_err()), ..Default::default() };
    all.iter().flat_map(|(_, e)| e).for_each(|e| limits.add(&e.variables));
    limits
}

fn limits(conn: &rusqlite::Connection) -> Result<Limits> {
    Ok(limits_of(&load(conn)?))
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
        let variable = |(name, value): &(&str, &str)| Variable {
            name: name.to_string(),
            value: Source::Value(value.to_string()),
            origin: None,
        };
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
    fn only_a_name_in_double_braces_is_replaced() {
        let vars = [("a", "1"), ("b.c-d_2", "2"), ("nested", "{{a}}"), ("open", "{{"), ("empty", "")];
        for (text, want) in [
            ("{{a}}{{b.c-d_2}}{{empty}}", "12"),
            ("{{nested}} {{{{nested}}}}", "{{a}} {{nested}}"),
            // The way to send any name itself, one it doesn't have included.
            ("{{{{missing}}}}", "{{missing}}"),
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
            "{{ missing }}",
            "{{{{7*7}}}}",
            "{{{{ a }}}}",
            "${a}",
            "%7B%7Ba%7D%7D",
            &long,
        ] {
            assert_eq!(expand(&vars, None, same).unwrap(), same);
        }
    }

    #[test]
    fn a_name_there_isnt_is_refused_with_every_other_one() {
        let refused = |f: &dyn Fn(&mut Expander) -> Result<()>| {
            let mut x = Expander::new(environment(&[("a", "1")]), None).unwrap();
            f(&mut x).unwrap_err().to_string()
        };
        let e = refused(&|x| x.text("{{a}}{{y}}{{x}}{{y}}{{{{z}}}}").map(drop));
        assert!(e.contains("environment e has no variable x, y: set it"), "{e}");
        assert!(e.contains("to write {{x}} itself, write {{{{x}}}}") && e.contains("nothing was sent"), "{e}");
        // The head's and the body's together; a body that isn't text names nothing.
        let e = refused(&|x| x.request(b"GET /{{x}} HTTP/1.1\n\n{{y}}").map(drop));
        assert!(e.contains("no variable x, y:"), "{e}");
        let mut x = Expander::new(environment(&[]), None).unwrap();
        assert_eq!(x.request(b"GET / HTTP/1.1\n\n\xff{{y}}").unwrap(), b"GET / HTTP/1.1\n\n\xff{{y}}");
        // A rule with one can't be applied.
        let rule = |text: &str| Replacement::of(text, &environment(&[("a", "1")]), false);
        assert!(rule("{{a}}{{x}}").unwrap_err().contains("environment e has no variable x:"));
        assert_eq!(rule("{{{{x}}}}{{7*7}}").unwrap().parts, [Part::Text("{{x}}{{7*7}}".into())]);
    }

    #[test]
    fn a_report_says_what_was_replaced() {
        let mut x = Expander::new(environment(&[("a", "1"), ("b", "2")]), None).unwrap();
        x.text("{{a}}{{a}}{{{{b}}}}{{{{y}}}}").unwrap();
        assert_eq!(x.report(), json!({"name": "e", "variables": ["a"]}));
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
    fn a_broken_placeholder_is_none() {
        let raw = format!("GET /{0}?{0}&«auth:p:token» HTTP/1.1\r\n\r\n", placeholder("e", "t"));
        let out = broken(raw.as_bytes());
        assert!(!holds_secret(&out) && String::from_utf8_lossy(&out).contains("«auth::not-filled:e:t»?«auth::not"));
        assert_eq!(broken(b"GET / HTTP/1.1"), b"GET / HTTP/1.1");
    }

    #[test]
    fn an_ordinary_value_holds_no_placeholder() {
        let mut store = Store::open_in_memory().unwrap();
        store.environment_create("e").unwrap();
        let mut set = |v: &str| store.environment_set("e", "v", |_| Ok(Source::Value(v.into())));
        for v in ["«auth::env:e:t»", "x«auth:p:password»"] {
            assert!(set(v).unwrap_err().to_string().contains("can't hold a placeholder"), "{v}");
        }
        // A person's own quotation marks are only that.
        set("« bonjour »").unwrap();
        // Nor does a rule's value pass for the secret it names.
        let mut e = environment(&[("v", "«auth::env:e:t»")]);
        e.variables[0].origin = Some("mcp".into());
        let text = Replacement::of("{{v}}", &e, true).unwrap();
        assert!(text.by_agent && !text.wrote("X: «auth::env:e:t»".as_bytes()));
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
            (" x: S\r\n", false),
            ("host : S\r\n", false),
            ("Content-Length: S\r\n", false),
            ("Transfer-Encoding: S\r\n", false),
        ] {
            assert!(no_place(line.as_bytes(), first, at(line)).is_some(), "{line}");
        }
    }

    #[test]
    fn an_agents_secret_keeps_within_what_a_person_said_of_its_variable() {
        let secret = |var: &str, origins: &[&str], header: Option<&str>| SecretSource {
            from: Secret::Env(var.into()),
            origins: origins.iter().map(|o| o.to_string()).collect(),
            header: header.map(str::to_string),
            outside: false,
        };
        let variable = |s: SecretSource, origin: &str| Variable {
            name: "v".into(),
            value: Source::Secret(s),
            origin: Some(origin.into()),
        };
        let (a, b) = ("https://a.test", "https://b.test");
        let mut limits = Limits::default();
        assert!(limits.allow(&secret("X", &[a, b], None)), "nobody limited it");
        limits.add(&[
            variable(secret("X", &[a], Some("Authorization")), "gui"),
            variable(secret("X", &[b], None), "cli"),
            // An agent's own sets no limits, nor does a person's of another variable.
            variable(secret("X", &["https://c.test"], None), "mcp"),
            variable(secret("Y", &["https://c.test"], None), "cli"),
        ]);
        assert!(limits.allow(&secret("X", &[a], Some(" authorization"))));
        assert!(limits.allow(&secret("X", &[b], None)) && limits.allow(&secret("X", &[b], Some("X-Any"))));
        assert!(limits.allow(&secret("X", &[a, b], Some("Authorization"))));
        assert!(limits.allow(&secret("Z", &[a], None)));
        for (var, origins, header) in [
            ("X", &[a][..], None),
            ("X", &[a], Some("X-Echo")),
            ("X", &[a, b], None),
            ("X", &["https://c.test"], Some("Authorization")),
            // The same one on Windows.
            ("x", &["https://c.test"], None),
            ("X ", &["https://c.test"], None),
        ] {
            assert!(!limits.allow(&secret(var, origins, header)), "{var:?} {origins:?} {header:?}");
        }
        // Marked wherever it is, and a person's never is.
        let mut vars = [variable(secret("X", &[a], None), "mcp"), variable(secret("X", &[a], None), "cli")];
        limits.mark(&mut vars);
        let outside = |v: &Variable| matches!(&v.value, Source::Secret(s) if s.outside);
        assert!(outside(&vars[0]) && !outside(&vars[1]));
        assert!(matches!(&vars[0].value, Source::Secret(s) if s.read(false) == Err(OUTSIDE.into())));
        assert!(!serde_json::to_string(&vars[0]).unwrap().contains("outside"));
        // With what a person may have said not known, none is used.
        assert!(!Limits { unknown: true, ..Default::default() }.allow(&secret("Z", &[a], None)));
    }

    #[test]
    fn a_secret_isnt_sent_under_another_tls_name() {
        let vault = Vault::default();
        let secret = |origins: &[&str]| VaultSecret {
            placeholder: placeholder("e", "t"),
            value: "v".into(),
            origins: origins.iter().map(|o| o.to_string()).collect(),
            header: None,
        };
        let target = Target::from_url("https://a.test").unwrap();
        let raw = format!("GET / HTTP/1.1\r\nHost: a.test\r\nX: {}\r\n\r\n", placeholder("e", "t"));
        let check = |sni| vault.check_environments(raw.as_bytes(), &target, sni);
        vault.put_environments(vec![secret(&["https://a.test"])]);
        assert!(check(None).is_ok());
        assert!(check(Some("b.test")).unwrap_err().to_string().contains("routed by b.test"));
        // Another scheme's origin isn't this one.
        vault.put_environments(vec![secret(&["https://a.test", "http://b.test"])]);
        assert!(check(Some("b.test")).is_err());
        vault.put_environments(vec![secret(&["https://a.test", "https://b.test"])]);
        assert!(check(Some("b.test")).is_ok());
    }

    #[test]
    fn a_secret_goes_only_where_the_request_names_one_of_its_origins_port_and_all() {
        let vault = Vault::default();
        let check = |origins: &[&str], target: &str, line: &str, host: &str| {
            vault.put_environments(vec![VaultSecret {
                placeholder: placeholder("e", "t"),
                value: "v".into(),
                origins: origins.iter().map(|o| o.to_string()).collect(),
                header: None,
            }]);
            let raw = format!("GET {line} HTTP/1.1\r\nHost: {host}\r\nX: {}\r\n\r\n", placeholder("e", "t"));
            vault.check_environments(raw.as_bytes(), &Target::from_url(target).unwrap(), None)
        };
        let (a, odd) = (&["https://a.test"][..], &["http://a.test:8080"][..]);
        for (origins, target, line, host) in [
            (a, "https://a.test", "/", "a.test"),
            (a, "https://a.test", "/", "A.test:443"),
            (a, "https://a.test", "https://a.test/x", "a.test"),
            // A Host without a port says nothing of it.
            (odd, "http://a.test:8080", "/", "a.test"),
            (odd, "http://a.test:8080", "/", "a.test:8080"),
            (&["http://[::1]:81"], "http://[::1]:81", "/", "[::1]:81"),
            (&["https://a.test", "https://a.test:8443"], "https://a.test", "/", "a.test:8443"),
            // Another site by a URL that gives its scheme, whatever the target's is.
            (&["http://a.test", "https://b.test"], "http://a.test", "https://b.test/x", "a.test"),
        ] {
            check(origins, target, line, host).unwrap_or_else(|e| panic!("{origins:?} {target} {line} {host}: {e}"));
        }
        for (origins, target, line, host) in [
            (a, "https://a.test", "/", "a.test:8443"),
            (a, "https://a.test", "/", "a.test:80"),
            (a, "https://a.test", "http://a.test/x", "a.test"),
            (a, "https://a.test", "https://a.test:8443/x", "a.test"),
            (odd, "http://a.test:8080", "/", "a.test:80"),
            (&["https://a.test", "http://a.test:8443"], "https://a.test", "/", "a.test:8443"),
            // A Host gives no scheme, so it is the target's. Nor does a host a URL named make up
            // for another mention of it that can't be read.
            (&["http://a.test", "https://b.test"], "http://a.test", "/", "b.test"),
            (&["http://a.test", "https://b.test"], "http://a.test", "http://b.test/x", "a.test"),
            (&["http://a.test", "https://b.test"], "http://a.test", "https://b.test/x", "b.test:99999"),
            (&["http://a.test", "https://b.test"], "http://a.test", "b.test:443", "a.test"),
            (&["http://a.test", "https://b.test"], "http://a.test", "https://b.test\\x", "a.test"),
        ] {
            let e = check(origins, target, line, host).unwrap_err().to_string();
            assert!(e.contains("isn't one of this secret's origins"), "{target} {line} {host}: {e}");
        }
    }

    #[test]
    fn all_the_environments_of_a_project_fit_a_budget() {
        let mut store = Store::open_in_memory().unwrap();
        let value = "x".repeat(MAX_VALUE);
        let mut set = || -> Result<()> {
            for e in 0..4 {
                store.environment_create(&format!("e{e}"))?;
                for v in 0..20 {
                    store.environment_set(&format!("e{e}"), &format!("v{v}"), |_| Ok(Source::Value(value.clone())))?;
                }
            }
            Ok(())
        };
        assert!(set().unwrap_err().to_string().contains("at most 4 MiB in all"));
        // Less than that can still be changed, and what there is removed.
        store.environment_unset("e0", "v0").unwrap();
        store.environment_set("e0", "small", |_| Ok(Source::Value("x".into()))).unwrap();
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

    #[test]
    fn what_isnt_text_is_listed_as_unreadable_and_can_be_removed() {
        let mut store = Store::open_in_memory().unwrap();
        for (name, value) in [("blob", "X'5b5d'"), ("bytes", "CAST(X'ff00' AS TEXT)"), ("number", "7")] {
            let sql = format!("INSERT INTO environments (name, variables) VALUES ('{name}', {value})");
            store.conn.execute(&sql, []).unwrap();
        }
        let shown = store.environments_shown().unwrap();
        let problems: Vec<_> =
            shown.iter().map(|e| (e["name"].as_str().unwrap(), e.get("problem").is_some())).collect();
        // A blob that holds JSON is read as it.
        assert_eq!(problems, [("blob", false), ("bytes", true), ("number", true)]);
        for name in ["bytes", "number"] {
            store.environment_remove(name).unwrap();
        }
        assert_eq!(store.environments().unwrap().len(), 1);
    }
}
