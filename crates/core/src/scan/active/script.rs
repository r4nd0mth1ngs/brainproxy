//! Active checks a person wrote as scripts (`scan script add --active`): a hook script
//! ([`crate::hooks`]) whose `scan(unit)` is given a base request and its response, says what
//! to send, and is called again with the answers until it wants nothing more.
//!
//! A script never sends. What it returns is data: a payload for the insertion point, or
//! changes to the base request. The request is built here from the base request and checked
//! as built ([`read_request`], [`check_built`]), all of a round's requests before any of them
//! goes out, and then sent with [`Cx::send`] like any rule's: the base request's target, the
//! scope guard, the rate, the session, the match-and-replace rules, the history row. So a
//! script chooses neither where a request goes (the target, the Host, the framing) nor how it
//! is sent, and it moves no session placeholder. A method it isn't opted in to isn't sent
//! (`--include-methods`, checked on the bytes about to go out), also when a method-override
//! header or parameter names it. Redirects aren't followed.
//!
//! A script runs only in a scan that names it (`--scripts`, or a policy a person saved) and
//! only while it is switched on and its file is the one that was added. An agent's scan runs
//! one a person added as a person's scan does (switching it on is the consent); adding,
//! changing, testing and switching one on are a person's. In an agent's scan a forwarding header names no host the
//! scope doesn't list without `--host-header-test`, as rule 100010 doesn't run ([`forwards_to`]).
//!
//! What a scan covered is kept for each script: only one that finished every unit with nothing
//! failed, refused or unanswered ([`ScriptRun::covered`]), and then only where it got an answer
//! ([`ScriptRun::tested`]). So neither a script that failed nor one that looked elsewhere makes
//! an earlier finding look fixed.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{points, ActiveRule, BoxFuture, Cx, InsertionPoint, PointKind, PointOptions, Response, RuleScope};
use crate::apiimport::api::{missing_opt_in, DEFAULT_METHODS, MUTATION};
use crate::apiimport::graphql;
use crate::auth::MARK;
use crate::error::Error;
use crate::hooks::{Hook, HookKind, ScriptFinding, ScriptRef};
use crate::http::request::find;
use crate::http::{RawRequest, RequestHead, SendOptions, Target};
use crate::rules::{is_token, only_keys, script_body, script_headers};
use crate::sandbox::{shown, shown_cut};
use crate::scan::message::url_decode;
use crate::scan::passive::{body_view, script_alert, ScriptCheck};
use crate::scan::redact::Redactor;
use crate::scan::{AlertDef, Message};

/// The project setting that keeps the active script checks. Not the passive ones' setting: a
/// build from before active scripts would take one for a passive check.
pub const SETTINGS_KEY: &str = "active_scripts";
/// What an active script check's id and its findings' alert refs start with.
pub const PREFIX: &str = "active-script:";

/// Rounds of requests one unit may take.
pub const MAX_ROUNDS: usize = 5;
/// Requests in one round, and in all of a unit's rounds.
pub const MAX_ROUND_REQUESTS: usize = 8;
pub const MAX_UNIT_REQUESTS: usize = 20;
/// Requests, findings and time (of its calls, together) one script may take in a scan, and
/// the requests a trial (`scan script test --send`) may send.
pub const MAX_SCAN_REQUESTS: u64 = 5000;
pub const MAX_TRIAL_REQUESTS: u64 = 100;
const MAX_SCAN_FINDINGS: usize = 1000;
const MAX_SCAN_TIME: Duration = Duration::from_secs(600);
/// Findings one call may give.
const MAX_FINDINGS: usize = 10;
/// The most of a body a script is handed, so that a full round's answers, however they are
/// escaped as JSON, stay within what one call may be handed.
const MAX_BODY: usize = 192 << 10;
/// The most of an answer's headers it is handed.
const MAX_HEADERS_VIEW: usize = 32 << 10;
/// The bytes of other info a stored finding keeps.
const MAX_STORED_INFO: usize = 4000;
/// The most of an insertion point's label a finding keeps as its param, as of any param.
const MAX_PARAM: usize = 200;
/// The body and request target a script may give, the headers it may set, and its `state`.
const MAX_GIVEN_BODY: usize = 1 << 20;
const MAX_TARGET: usize = 16 << 10;
const MAX_HEADERS: usize = 50;
const MAX_STATE: usize = 64 << 10;
/// Calls of one script at once: as many as it has processes, so a call that waits its turn
/// notices that the scan stopped.
const MAX_CALLS: usize = 4;
/// Different problems kept for a scan's result.
const MAX_PROBLEMS: usize = 20;

/// The project's active script checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScriptSettings {
    pub scripts: Vec<ActiveScript>,
}

/// An active check written as a script: a file defining `scan(unit)`, pinned by the hash of
/// its text when it was added.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveScript {
    #[serde(flatten)]
    pub check: ScriptCheck,
    /// What one unit of it covers.
    pub scope: RuleScope,
    /// Whether a scan that names it may run it.
    #[serde(default)]
    pub enabled: bool,
}

impl ActiveScript {
    /// Its id, for `scan enable` and `scan disable`: `active-script:NAME`.
    pub fn id(&self) -> String {
        format!("{PREFIX}{}", self.check.name)
    }

    /// Whether `name` can name an active script check: `all` and `none` mean something to
    /// `--scripts`.
    pub fn valid_name(name: &str) -> bool {
        ScriptCheck::valid_name(name) && !["all", "none"].iter().any(|n| name.eq_ignore_ascii_case(n))
    }
}

/// What a covered script is said to have tested: the method and URL (without its query) of a
/// request it had sent, and the insertion point it was sent for. A finding of its that is gone
/// was filed with these same ones. A hash, as there may be thousands.
///
/// Not a finding's own identity, which leaves out path parameters too: `/a;tenant=1` is tested
/// apart from `/a;tenant=2`.
pub fn tested_key(name: &str, method: &str, url: &str, param: &str) -> String {
    // The fragment stays, as it does in a finding's own identity.
    let (path, fragment) = url.find('#').map_or((url, ""), |at| url.split_at(at));
    let url = format!("{}{fragment}", path.split('?').next().unwrap_or_default());
    let key = json!([name, method, url, param]).to_string();
    crate::fetch::sha256_hex(key.as_bytes()).chars().take(16).collect()
}

/// The active script check that raised a finding with this alert ref
/// (`active-script:NAME:KIND`), by name.
pub fn name_in(alert_ref: &str) -> Option<&str> {
    alert_ref.strip_prefix(PREFIX).map(|rest| rest.split(':').next().unwrap_or(rest))
}

/// How a script's run in a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Every unit finished, and nothing failed.
    Completed,
    /// A unit failed or didn't finish, or a request was refused or got no answer.
    Incomplete,
    /// It didn't run; `reason` says why.
    Skipped,
}

/// Something that kept a script from finishing part of its work.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Problem {
    pub error: String,
    /// The history row of the base request it first happened on (0: it has none).
    pub history_id: i64,
    /// How many times it happened.
    pub count: usize,
}

/// What one script did in a scan that named it.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptRun {
    pub name: String,
    /// The sha256 the script was added with: the text that ran, if it ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub status: Status,
    /// Why it was skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub units: usize,
    /// Units whose script finished.
    pub units_done: usize,
    /// Requests it had sent (each once, whatever the session or a 429 had sent again).
    pub requests: u64,
    /// Requests of its that weren't sent (a method not opted in, out of scope, blocked).
    pub refused: u64,
    /// Requests that went out and got no response.
    pub unanswered: u64,
    /// Findings it gave (those below the scan's threshold aren't raised).
    pub findings: usize,
    /// The first few different problems.
    pub problems: Vec<Problem>,
    /// Whether it had something to run on, and finished all of it with no problem. Only then
    /// can a finding of its be gone, and only where it was tested again.
    pub covered: bool,
    /// Where, as [`tested_key`]s; empty unless `covered`. Not part of the output: there may be
    /// thousands, and only a background scan's result keeps them.
    #[serde(skip)]
    pub tested: BTreeSet<String>,
    /// What a trial did; None in a scan.
    #[serde(skip)]
    pub trial: Option<TrialLog>,
}

/// What `scan script test` shows: nothing of it is filed as a finding.
#[derive(Debug, Clone, Default)]
pub struct TrialLog {
    /// Each request: the one to be sent (a preview), or one that was sent and how it ended.
    pub requests: Vec<Value>,
    pub findings: Vec<Value>,
}

/// A person tries a script on one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trial {
    /// Nothing is sent: the first round's requests are built, checked and shown.
    Preview,
    /// The requests are sent, as a scan sends them.
    Send,
}

/// The active script checks a scan was asked for: those that run, and why the others don't.
#[derive(Debug, Clone, Default)]
pub struct Scripts {
    rules: Vec<&'static ScriptRule>,
    skipped: Vec<ScriptRun>,
}

const NOT_A_PERSONS: &str = "it isn't on record that a person added it, so an agent's scan doesn't run it; a person \
                             adds it again in the app or a terminal";

impl Scripts {
    /// The scripts called `names`. One that is switched off, gone, changed since it was added
    /// or that doesn't load as an active check is skipped, with why, and the scan goes on.
    /// This starts each script, to say now what its first call would.
    pub fn load(settings: &ScriptSettings, names: &[String]) -> Scripts {
        Self::load_for(settings, names, crate::provenance::origin() == "mcp")
    }

    fn load_for(settings: &ScriptSettings, names: &[String], by_agent: bool) -> Scripts {
        let mut out = Scripts::default();
        let mut seen = Vec::new();
        for name in names {
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            let known = settings.scripts.iter().find(|s| &s.check.name == name);
            let sha256 = known.map(|s| s.check.sha256.clone());
            let loaded = match known {
                None => Err("there is no active script check of that name".to_string()),
                Some(s) if !s.enabled => Err(format!("it is switched off (`scan enable {}`)", s.id())),
                // Only a person adds one; an agent's scan takes no entry's word for it.
                Some(s) if by_agent && !crate::provenance::by_a_person(s.check.origin.as_deref()) => {
                    Err(NOT_A_PERSONS.to_string())
                }
                Some(s) => ScriptRule::load(name, &s.check.script(), s.scope, None),
            };
            match loaded {
                Ok(rule) => out.rules.push(rule),
                Err(reason) => out.skipped.push(ScriptRun::skipped(name, sha256, reason)),
            }
        }
        out
    }

    /// A trial of `script`, saved or not, which only a person runs.
    pub fn trial(name: &str, script: &ScriptRef, scope: RuleScope, trial: Trial) -> Result<Scripts, String> {
        if crate::provenance::origin() == "mcp" {
            return Err("only a person tests a script, in the app or a terminal".to_string());
        }
        Ok(Scripts { rules: vec![ScriptRule::load(name, script, scope, Some(trial))?], skipped: Vec::new() })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.skipped.is_empty()
    }

    pub(super) fn rules(&self) -> &[&'static ScriptRule] {
        &self.rules
    }

    /// What each script did, once the scan is over.
    pub(super) fn results(&self) -> Vec<ScriptRun> {
        let mut out: Vec<ScriptRun> = self.rules.iter().map(|r| r.result()).collect();
        out.extend(self.skipped.iter().cloned());
        out
    }
}

/// Ends the scripts' processes when a scan is over, however it ends: the rules themselves
/// last as long as this process.
pub(super) struct Release(pub(super) Vec<&'static ScriptRule>);

impl Drop for Release {
    fn drop(&mut self) {
        for rule in &self.0 {
            rule.hook().take();
        }
    }
}

impl ScriptRun {
    fn skipped(name: &str, sha256: Option<String>, reason: String) -> ScriptRun {
        ScriptRun {
            name: name.to_string(),
            sha256,
            status: Status::Skipped,
            reason: Some(reason),
            units: 0,
            units_done: 0,
            requests: 0,
            refused: 0,
            unanswered: 0,
            findings: 0,
            problems: Vec::new(),
            covered: false,
            tested: BTreeSet::new(),
            trial: None,
        }
    }
}

/// What a script did so far.
#[derive(Default)]
struct Tally {
    units: usize,
    done: usize,
    /// Requests taken up for sending, refused ones too: what the limit on them counts.
    tried: u64,
    refused: u64,
    unanswered: u64,
    findings: usize,
    time: Duration,
    /// Whether anything went wrong, however many problems are listed.
    troubled: bool,
    problems: Vec<Problem>,
    tested: BTreeSet<String>,
    log: TrialLog,
}

/// One active script check in one scan.
pub struct ScriptRule {
    name: &'static str,
    sha256: String,
    scope: RuleScope,
    trial: Option<Trial>,
    /// Let go when the scan ends ([`Release`]).
    hook: Mutex<Option<Hook>>,
    calls: tokio::sync::Semaphore,
    tally: Mutex<Tally>,
}

impl std::fmt::Debug for ScriptRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ScriptRule({})", self.name)
    }
}

/// Why a unit ended before its script was done.
enum Ended {
    /// The scan stopped or ran out of time.
    Stopped,
    Failed(String),
}

/// A request a script asked for, built and checked.
#[derive(Debug, PartialEq)]
struct Built {
    request: Vec<u8>,
    /// Its payload, when it gave one.
    attack: String,
}

impl ScriptRule {
    /// Leaked, as every rule of a scan lives as long as the process (see
    /// [`crate::checks::into_rules`]): load once per scan.
    fn load(name: &str, script: &ScriptRef, scope: RuleScope, trial: Option<Trial>) -> Result<&'static Self, String> {
        let hook = Hook::load(HookKind::Scan, script)?;
        hook.verify()?;
        Ok(Box::leak(Box::new(ScriptRule {
            name: Box::leak(name.to_string().into_boxed_str()),
            sha256: script.sha256.clone(),
            scope,
            trial,
            hook: Mutex::new(Some(hook)),
            calls: tokio::sync::Semaphore::new(MAX_CALLS),
            tally: Mutex::default(),
        })))
    }

    fn tally(&self) -> MutexGuard<'_, Tally> {
        self.tally.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn hook(&self) -> MutexGuard<'_, Option<Hook>> {
        self.hook.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Counts a unit the scan is to run.
    pub(super) fn add_unit(&self) {
        self.tally().units += 1;
    }

    fn result(&self) -> ScriptRun {
        let t = self.tally();
        let clean = !t.troubled && t.done == t.units;
        let covered = clean && t.units > 0 && self.trial.is_none();
        ScriptRun {
            name: self.name.to_string(),
            sha256: Some(self.sha256.clone()),
            status: if clean { Status::Completed } else { Status::Incomplete },
            reason: None,
            units: t.units,
            units_done: t.done,
            requests: t.tried - t.refused,
            refused: t.refused,
            unanswered: t.unanswered,
            findings: t.findings,
            problems: t.problems.clone(),
            covered,
            tested: if covered { t.tested.clone() } else { BTreeSet::new() },
            trial: self.trial.map(|_| t.log.clone()),
        }
    }

    /// Keeps a problem for the scan's result, and says it on stderr the first time. `error`
    /// may hold anything a target sent: what the project knows as secret is masked, and it is
    /// cut and its control characters written out.
    fn note(&self, cx: &Cx, error: &str) {
        let mut error = error.to_string();
        masks(cx).scrub(&mut error);
        let error = shown(&error);
        let mut t = self.tally();
        t.troubled = true;
        if let Some(known) = t.problems.iter_mut().find(|p| p.error == error) {
            known.count += 1;
        } else if t.problems.len() < MAX_PROBLEMS {
            eprintln!("brainproxy: active script check {}: {error}", self.name);
            t.problems.push(Problem { error, history_id: cx.base().history_id, count: 1 });
        }
    }

    async fn unit(&self, cx: &Cx) {
        match Box::pin(self.rounds(cx)).await {
            Ok(()) => self.tally().done += 1,
            // Not done, so not covered; the scan's own result says it stopped.
            Err(Ended::Stopped) => {}
            Err(Ended::Failed(error)) => self.note(cx, &error),
        }
    }

    /// Calls the script, off the async threads, when it is this unit's turn.
    async fn call(&self, cx: &Cx, unit: Value) -> Result<Value, Ended> {
        let Ok(_turn) = self.calls.acquire().await else { return Err(Ended::Stopped) };
        if cx.stopped() {
            return Err(Ended::Stopped);
        }
        if self.tally().time >= MAX_SCAN_TIME {
            return Err(Ended::Failed(format!(
                "its calls took the {} minutes one script has in a scan",
                MAX_SCAN_TIME.as_secs() / 60
            )));
        }
        let Some(hook) = self.hook().clone() else { return Err(Ended::Stopped) };
        let started = Instant::now();
        let result = tokio::task::spawn_blocking(move || hook.scan(&unit)).await;
        self.tally().time += started.elapsed();
        match result {
            Ok(step) => step.map_err(|e| Ended::Failed(e.text().to_string())),
            Err(_) => Err(Ended::Failed("the interpreter failed".into())),
        }
    }

    /// One unit: the script's calls, and between them the requests it asks for. Everything a
    /// call returned is read and checked before any of it is used.
    async fn rounds(&self, cx: &Cx) -> Result<(), Ended> {
        let base = base_view(cx);
        let point = cx.point.as_ref().map(|p| json!({ "kind": p.kind, "name": p.name, "value": p.value }));
        let mut state = Value::Null;
        // The last round's answers: as the script reads them, and what a finding is filed with.
        let mut views: Vec<Value> = Vec::new();
        let mut answers: Vec<(Option<Response>, String)> = Vec::new();
        let mut sent = 0;
        for round in 0..=MAX_ROUNDS {
            let unit = json!({
                "round": round,
                "scope": self.scope,
                "strength": cx.strength(),
                "base": base,
                "point": point,
                "exchanges": std::mem::take(&mut views),
                "state": std::mem::take(&mut state),
                "left": {
                    "rounds": MAX_ROUNDS - round,
                    "requests": if round == MAX_ROUNDS { 0 } else { MAX_UNIT_REQUESTS - sent },
                },
            });
            let step = self.call(cx, unit).await?;
            let step = read_step(&step).map_err(Ended::Failed)?;
            if !step.requests.is_empty() && round == MAX_ROUNDS {
                return Err(Ended::Failed(format!("it asked for more than {MAX_ROUNDS} rounds of requests")));
            }
            if step.requests.len() > MAX_ROUND_REQUESTS || sent + step.requests.len() > MAX_UNIT_REQUESTS {
                return Err(Ended::Failed(format!(
                    "it asked for {} requests, after {sent}; at most {MAX_ROUND_REQUESTS} in a round and \
                     {MAX_UNIT_REQUESTS} in all for one unit",
                    step.requests.len()
                )));
            }
            // Off the async threads too: a base request can be large.
            let (base_request, point, shared) = (cx.base.clone(), cx.point.clone(), cx.shared.clone());
            let wanted = step.requests;
            let built = tokio::task::spawn_blocking(move || {
                let site = Site {
                    target: &base_request.target,
                    opts: shared.client.options(),
                    strict_hosts: shared.strict_hosts,
                };
                wanted.iter().map(|r| read_request(r, &base_request.request, point.as_ref(), &site)).collect()
            });
            let built: Result<Vec<Built>, String> =
                built.await.map_err(|_| Ended::Failed("its requests couldn't be checked".into()))?;
            let requests = built.map_err(Ended::Failed)?;
            self.findings(cx, &step.findings, &answers).map_err(Ended::Failed)?;
            if self.trial == Some(Trial::Preview) {
                self.tally().log.requests.extend(requests.iter().map(|r| preview(&r.request)));
                return Ok(());
            }
            if requests.is_empty() {
                return Ok(());
            }
            state = step.state;
            sent += requests.len();
            answers.clear();
            for (index, built) in requests.into_iter().enumerate() {
                let (view, answer) = self.send(cx, round, index, &built).await?;
                views.push(view);
                answers.push((answer, built.attack));
            }
        }
        Ok(())
    }

    /// Sends one request, as any rule's. One that isn't sent, or gets no answer, is a problem
    /// (what it would have shown isn't known), and the script is told its kind of error.
    async fn send(
        &self,
        cx: &Cx,
        round: usize,
        index: usize,
        built: &Built,
    ) -> Result<(Value, Option<Response>), Ended> {
        if cx.stopped() {
            return Err(Ended::Stopped);
        }
        let most = if self.trial.is_some() { MAX_TRIAL_REQUESTS } else { MAX_SCAN_REQUESTS };
        {
            let mut t = self.tally();
            if t.tried >= most {
                let what = if self.trial.is_some() { "a test" } else { "a scan" };
                return Err(Ended::Failed(format!("it reached the limit of {most} requests in {what}")));
            }
            t.tried += 1;
        }
        let mut view = request_line(&built.request);
        view["index"] = json!(index);
        let result = Box::pin(cx.send(built.request.clone())).await;
        let answer = match result {
            Ok(resp) => {
                self.tested(cx, &resp);
                view["status"] = json!(resp.status);
                view["ms"] = json!(u64::try_from(resp.duration.as_millis()).unwrap_or(u64::MAX));
                headers_view(&mut view, &resp.headers);
                Some(resp)
            }
            Err(_) if cx.stopped() => return Err(Ended::Stopped),
            Err(e) => {
                // Refused before it went out, or sent and not answered. The kind is all the
                // script is told: the message is ours, for the person.
                view["error"] = json!(e.kind());
                match e {
                    Error::InvalidInput(_) | Error::OutOfScope(_) | Error::Blocked(_) => {
                        self.tally().refused += 1;
                        self.note(cx, &format!("a request wasn't sent: {e}"));
                    }
                    _ => {
                        self.tally().unanswered += 1;
                        self.note(cx, &format!("a request got no response ({})", e.kind()));
                    }
                }
                None
            }
        };
        if self.trial.is_some() {
            let mut logged = view.clone();
            logged["round"] = json!(round);
            logged["history_id"] = json!(answer.as_ref().and_then(|r| r.history_id));
            if let Some(o) = logged.as_object_mut() {
                o.remove("headers");
            }
            self.tally().log.requests.push(logged);
        }
        let view = match &answer {
            Some(resp) => body_view(view, &resp.body, MAX_BODY),
            None => view,
        };
        Ok((view, answer))
    }

    /// Keeps that a request of its was answered, as a finding in that answer would be filed.
    fn tested(&self, cx: &Cx, resp: &Response) {
        let raw = RawRequest::from_bytes(resp.request.clone());
        let msg = Message::from_exchange(0, cx.target(), raw.split().0, b"HTTP/1.1 200 OK\r\n\r\n");
        let key = tested_key(self.name, &msg.method, &msg.url, &point_param(cx));
        self.tally().tested.insert(key);
    }

    /// Raises what a call found in the answers it was given (or, in a trial, shows it). All of
    /// them are read before any is raised.
    fn findings(&self, cx: &Cx, found: &[Value], answers: &[(Option<Response>, String)]) -> Result<(), String> {
        if found.is_empty() {
            return Ok(());
        }
        if found.len() > MAX_FINDINGS {
            return Err(format!("it gave {} findings in one call; at most {MAX_FINDINGS}", found.len()));
        }
        // A finding's text may quote a response: what the project knows as secret is masked
        // before it becomes a finding, or the name of one.
        let mut masks = masks(cx);
        let mut read: Vec<(&Response, &'static AlertDef, ScriptFinding, String)> = Vec::with_capacity(found.len());
        for f in found {
            let mut f = f.clone();
            scrub(&mut masks, &mut f);
            let Some(o) = f.as_object_mut() else { return Err("a finding is an object with a name".into()) };
            let index = match (o.remove("exchange").unwrap_or_default(), answers) {
                (Value::Null, [_]) => 0,
                (Value::Null, _) => {
                    return Err("a finding needs the exchange it is in: the index of one of unit.exchanges".into())
                }
                (n, _) => n
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or("a finding's exchange is the index of one of unit.exchanges")?,
            };
            let attack = match o.remove("attack").unwrap_or_default() {
                Value::Null => None,
                Value::String(s) => Some(shown_cut(&s, 4000)),
                _ => return Err("a finding's attack must be a string".into()),
            };
            let (Some(resp), payload) = answers
                .get(index)
                .ok_or_else(|| format!("a finding is in exchange {index}, which isn't one of unit.exchanges"))?
            else {
                return Err(format!("a finding is in exchange {index}, which got no response"));
            };
            let mut finding = ScriptFinding::read(&f)?;
            // The point's own name says no more than its label, which also says its kind.
            if finding.param.is_empty() || cx.point.as_ref().is_some_and(|p| p.name == finding.param) {
                finding.param = point_param(cx);
            }
            let def = script_alert(PREFIX, "active", self.name, &finding)?;
            let attack = attack.unwrap_or_else(|| {
                let mut payload = payload.clone();
                masks.scrub(&mut payload);
                shown_cut(&payload, 4000)
            });
            read.push((resp, def, finding, attack));
        }
        {
            let mut t = self.tally();
            if t.findings + read.len() > MAX_SCAN_FINDINGS {
                return Err(format!("it reached the limit of {MAX_SCAN_FINDINGS} findings in a scan"));
            }
            t.findings += read.len();
        }
        for (resp, def, f, attack) in read {
            let by = format!("Active script check {} (sha256 {})", self.name, self.sha256);
            // Cut so that a finding, whose other info is cut when it is stored, keeps the last line.
            let mut said = f.info.clone();
            while said.len() + by.len() + 2 > MAX_STORED_INFO {
                said.pop();
            }
            let info = if said.trim().is_empty() { by } else { format!("{said}\n\n{by}") };
            if self.trial.is_some() {
                self.tally().log.findings.push(json!({
                    "alert_ref": def.alert_ref, "name": f.name, "risk": f.risk.as_str(),
                    "confidence": f.confidence.as_str(), "param": f.param, "evidence": f.evidence,
                    "attack": attack, "info": f.info, "description": def.description,
                    "solution": def.solution, "cwe": def.cwe, "history_id": resp.history_id,
                }));
                continue;
            }
            let finding =
                def.raise(f.param, f.evidence).risk(f.risk).confidence(f.confidence).attack(attack).other_info(info);
            cx.report(finding, resp);
        }
        Ok(())
    }
}

impl ActiveRule for ScriptRule {
    fn id(&self) -> u32 {
        0
    }

    fn name(&self) -> &'static str {
        self.name
    }

    /// Whatever it returns: none can be listed before it runs.
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &[]
    }

    fn scope(&self) -> RuleScope {
        self.scope
    }

    fn scan<'a>(&'a self, cx: &'a Cx) -> BoxFuture<'a> {
        Box::pin(self.unit(cx))
    }

    /// With the declarative checks, after the ported rules.
    fn order(&self) -> u8 {
        3
    }
}

/// What a finding at the unit's insertion point has as its param unless the script gives one.
fn point_param(cx: &Cx) -> String {
    cx.point.as_ref().map(|p| p.label().chars().take(MAX_PARAM).collect()).unwrap_or_default()
}

/// Puts headers in a view as a script reads them, as many as it is handed.
fn headers_view(view: &mut Value, headers: &[(String, String)]) {
    let mut size = 0;
    let kept: Vec<&(String, String)> = headers
        .iter()
        .take_while(|(name, value)| {
            size += name.len() + value.len();
            size <= MAX_HEADERS_VIEW
        })
        .collect();
    view["headers"] = json!(kept);
    view["headersTruncated"] = json!(kept.len() < headers.len());
}

/// What the project knows as secret, for masking it in what a script says: its auth profiles'
/// stored values as the scan started, and the scan's own session as it is now.
fn masks(cx: &Cx) -> Redactor {
    let mut masks = Redactor::default();
    masks.know(cx.shared.secrets.iter().cloned());
    if let Some(auth) = &cx.shared.auth {
        let state = auth.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        masks.know(auth.profile.secret_values(&state));
    }
    masks
}

/// [`Redactor::scrub`], for every string in `v`.
fn scrub(masks: &mut Redactor, v: &mut Value) {
    match v {
        Value::String(s) => masks.scrub(s),
        Value::Array(list) => list.iter_mut().for_each(|v| scrub(masks, v)),
        Value::Object(o) => o.values_mut().for_each(|v| scrub(masks, v)),
        _ => {}
    }
}

/// The base request and its response as a script reads them: the exchange a passive check is
/// given, as recorded (what an auth profile puts on is a placeholder, never its value), with
/// the response as the other rules of the scan read it.
fn base_view(cx: &Cx) -> Value {
    let (msg, resp) = (cx.base(), cx.base_response());
    let part = |headers: &[(String, String)]| {
        let mut part = json!({});
        headers_view(&mut part, headers);
        part
    };
    json!({
        "id": msg.history_id,
        "method": msg.method,
        "url": msg.url,
        "scheme": msg.scheme,
        "host": msg.host,
        "port": msg.port,
        "path": msg.path,
        "query": msg.query,
        "status": resp.status,
        "request": body_view(part(&msg.req_headers), &msg.req_body, MAX_BODY),
        "response": body_view(part(&resp.headers), &resp.body, MAX_BODY),
    })
}

/// A built request's method and target.
fn request_line(request: &[u8]) -> Value {
    let head = RawRequest::from_bytes(request.to_vec()).head();
    let (method, target) = head.map(|h| (h.method, h.target)).unwrap_or_default();
    json!({ "method": method, "target": target })
}

/// A built request as a preview shows it: cut, for a large body.
fn preview(request: &[u8]) -> Value {
    let mut out = request_line(request);
    out["request"] = json!(String::from_utf8_lossy(request).chars().take(8192).collect::<String>());
    out
}

/// What one call returned.
#[derive(Debug, PartialEq)]
struct Step {
    requests: Vec<Value>,
    findings: Vec<Value>,
    state: Value,
}

fn read_step(v: &Value) -> Result<Step, String> {
    let o = v.as_object().ok_or("its result couldn't be read")?;
    only_keys(o, "result", &["requests", "findings", "state"])?;
    // One may come without its list, as a passive check's finding may.
    let list = |key: &str| -> Result<Vec<Value>, String> {
        match o.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(list)) => Ok(list.clone()),
            Some(one @ Value::Object(_)) => Ok(vec![one.clone()]),
            Some(_) => Err(format!("its {key} is a list of objects")),
        }
    };
    let state = o.get("state").cloned().unwrap_or_default();
    if state.to_string().len() > MAX_STATE {
        return Err(format!("its state is over {} KiB", MAX_STATE >> 10));
    }
    Ok(Step { requests: list("requests")?, findings: list("findings")?, state })
}

/// A header's name as applications read it: in any case, and with `_` for `-`, which CGI and
/// what grew out of it take for one another.
fn read_as(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

/// The headers that say where a request goes, how it is framed, or what becomes of the
/// connection. They stay as the base request has them.
fn is_fixed(name: &str) -> bool {
    let name = read_as(name);
    let fixed = [
        "host",
        "content-length",
        "transfer-encoding",
        // With a body of the script's, what is checked would not be what the server reads.
        "content-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "expect",
        "http2-settings",
    ];
    fixed.contains(&name.as_str()) || name.starts_with("proxy-")
}

/// Where a script's requests go, for checking them.
struct Site<'a> {
    target: &'a Target,
    opts: &'a SendOptions,
    /// An agent's scan without `--host-header-test`.
    strict_hosts: bool,
}

/// The request `v` describes: the base request with a payload at the insertion point, or with
/// another method, target, headers or body. Built here, and checked as built.
fn read_request(v: &Value, base: &[u8], point: Option<&InsertionPoint>, site: &Site) -> Result<Built, String> {
    let o = v.as_object().ok_or("a request is an object: { payload }, or changes to the base request")?;
    only_keys(o, "request", &["payload", "method", "target", "headers", "body", "bodyBase64"])?;
    let text = |key: &str| -> Result<Option<&str>, String> {
        match o.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(format!("its request's {key} is a string")),
        }
    };
    let body = script_body(o, "request")?;
    let given = text("payload")?;
    let (mut request, payload) = match (given, point) {
        (Some(_), None) => {
            return Err("its request has a payload, and there is no insertion point: that needs --active param".into())
        }
        (Some(payload), Some(point)) => {
            if text("method")?.is_some() || text("target")?.is_some() || body.is_some() {
                return Err("its request has a payload and a method, target or body: give one or the other".into());
            }
            if payload.len() > MAX_GIVEN_BODY {
                return Err(format!("its request's payload is over {} KiB", MAX_GIVEN_BODY >> 10));
            }
            // A header's value goes in as it is (the other points are escaped).
            if point.kind == PointKind::Header && payload.contains(['\r', '\n', '\0']) {
                return Err("its payload for a header holds a line break or NUL".into());
            }
            (points::inject(base, point, payload, true), payload)
        }
        (None, _) => (changed(base, text("method")?, text("target")?, body.as_deref())?, ""),
    };
    let (set, remove) = header_changes(o)?;
    for name in &remove {
        request = RawRequest::from_bytes(request).remove_header(name).into_bytes();
    }
    for (name, value) in &set {
        request = RawRequest::from_bytes(request).set_header(name, value).into_bytes();
    }
    check_built(&request, base, given.is_none(), site)?;
    let head = RawRequest::from_bytes(request.clone()).head().map_err(|_| "its request can't be read")?;
    if unreadable(&request, &head) {
        return Err(
            "its request's body is compressed or in an encoding that can't be checked: give one of its own, as \
                    UTF-8 text"
                .into(),
        );
    }
    Ok(Built { request, attack: payload.to_string() })
}

type HeaderChanges = (Vec<(String, String)>, Vec<String>);

/// The headers to set, and those to take out (given as null).
fn header_changes(o: &Map<String, Value>) -> Result<HeaderChanges, String> {
    let pairs: Vec<Value> = match o.get("headers") {
        None | Some(Value::Null) => return Ok(Default::default()),
        Some(Value::Array(list)) => list.clone(),
        Some(Value::Object(map)) => map.iter().map(|(k, v)| json!([k, v])).collect(),
        Some(_) => return Err("its request headers are [name, value] pairs, or an object of them".into()),
    };
    if pairs.len() > MAX_HEADERS {
        return Err(format!("it changes {} headers; at most {MAX_HEADERS}", pairs.len()));
    }
    let (gone, given): (Vec<Value>, Vec<Value>) =
        pairs.into_iter().partition(|p| p.as_array().is_some_and(|p| p.len() == 2 && p[1].is_null()));
    let set = script_headers(&Value::Array(given), "request")?;
    let remove: Vec<String> = gone.iter().filter_map(|p| Some(p[0].as_str()?.to_string())).collect();
    if remove.len() != gone.len() {
        return Err("its request headers are [name, value] pairs, or an object of them".into());
    }
    let mut seen: Vec<String> = Vec::new();
    for name in set.iter().map(|(name, _)| name).chain(&remove) {
        if is_fixed(name) {
            return Err(format!("its request changes {}, which brainproxy sets", shown_cut(name, 40)));
        }
        if seen.contains(&name.to_ascii_lowercase()) {
            return Err(format!("its request changes {} twice", shown_cut(name, 40)));
        }
        seen.push(name.to_ascii_lowercase());
    }
    Ok((set, remove))
}

/// The base request with another method, target or body; what isn't given stays. A GET or
/// HEAD made of a request with a body leaves the body out.
fn changed(base: &[u8], method: Option<&str>, target: Option<&str>, body: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let head = RawRequest::from_bytes(base.to_vec()).head().map_err(|_| "the base request can't be read")?;
    let method = match method {
        Some(m) if is_token(m) && !m.eq_ignore_ascii_case("CONNECT") => Some(m.to_ascii_uppercase()),
        Some(m) => return Err(format!("{:?} can't be a request's method", shown_cut(m, 40))),
        None => None,
    };
    if let Some(t) = target {
        // A path on the base request's site and nothing else: `//host/` and `/\host/` name a
        // host to some servers.
        let path = t.starts_with('/') && !t.starts_with("//") && !t.starts_with("/\\");
        if !path || t.len() > MAX_TARGET || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "{:?} can't be a request's target: a path and query on the base request's site, starting with one \
                 /, anything but printable ASCII percent-encoded",
                shown_cut(t, 80)
            ));
        }
    }
    if body.is_some_and(|b| b.len() > MAX_GIVEN_BODY) {
        return Err(format!("its request's body is over {} KiB", MAX_GIVEN_BODY >> 10));
    }
    let bodiless = matches!(method.as_deref(), Some("GET" | "HEAD")) && body.is_none();
    let mut request = base.to_vec();
    if method.is_some() || target.is_some() {
        let end = find(base, b"\r\n").ok_or("the base request can't be read")?;
        let line = format!(
            "{} {} {}",
            method.as_deref().unwrap_or(&head.method),
            target.unwrap_or(&head.target),
            head.version
        );
        request = [line.as_bytes(), &base[end..]].concat();
    }
    if body.is_none() && !bodiless {
        return Ok(request);
    }
    // A body of the script's (or none) is framed afresh, and is never encoded.
    let mut req = RawRequest::from_bytes(request);
    for name in ["Transfer-Encoding", "Content-Encoding", "Content-Length"] {
        req = req.remove_header(name);
    }
    if bodiless {
        req = req.remove_header("Content-Type");
    }
    let body = body.unwrap_or_default();
    let bytes = [req.split().0, body].concat();
    let req = RawRequest::from_bytes(bytes);
    Ok(if bodiless { req } else { req.set_header("Content-Length", &body.len().to_string()) }.into_bytes())
}

/// Checks a request as it was built, whatever it was built from (a payload can name a header,
/// at an insertion point that is a header's name). `reframed`: the framing may differ from
/// the base request's, having been written afresh.
fn check_built(request: &[u8], base: &[u8], reframed: bool, site: &Site) -> Result<(), String> {
    let unreadable = |_| "its request can't be read".to_string();
    let now = RawRequest::from_bytes(request.to_vec()).head().map_err(unreadable)?;
    let was = RawRequest::from_bytes(base.to_vec()).head().map_err(unreadable)?;
    // Some servers take such a line for more of the header before it, and some refuse it or
    // take it for one of its own: what is checked below would not be what they read.
    let raw = RawRequest::from_bytes(request.to_vec());
    if raw.split().0.windows(2).any(|w| w == b"\n " || w == b"\n\t") {
        return Err("its request has a header that goes on in another line, which can be misread".into());
    }
    // Where it goes, what becomes of the connection, and how the body is read stay as they
    // were. The length is written to fit the body, and is checked below.
    let fixed = |headers: &[(String, String)]| -> Vec<(String, String)> {
        let framing = |name: &str| ["content-length", "transfer-encoding", "content-encoding"].contains(&name);
        let mut kept: Vec<(String, String)> = headers
            .iter()
            .filter(|(name, _)| is_fixed(name))
            .map(|(name, value)| (read_as(name), value.trim().to_string()))
            .filter(|(name, _)| name != "content-length" && !(reframed && framing(name)))
            .collect();
        kept.sort();
        kept
    };
    if fixed(&now.headers) != fixed(&was.headers) {
        return Err("its request changes the Host, the framing or a connection header, which brainproxy sets".into());
    }
    let named = |headers: &[(String, String)], name: &str| headers.iter().filter(|(n, _)| read_as(n) == name).count();
    let lengths = named(&now.headers, "content-length");
    if lengths > 1 || (lengths == 1 && named(&now.headers, "transfer-encoding") > 0) {
        return Err("its request would have its body framed in two ways".into());
    }
    if lengths == 1 {
        let body = RawRequest::from_bytes(request.to_vec()).body().len().to_string();
        if !now.headers.iter().any(|(n, v)| read_as(n) == "content-length" && v.trim() == body) {
            return Err("its request's Content-Length isn't its body's length".into());
        }
    }
    // A head servers may read in different ways is refused even when the base request has one;
    // a Host the scope doesn't list, only when it isn't the base request's own.
    let allowed = site.opts.foreign_hosts(base, site.target);
    if let Some(host) =
        site.opts.foreign_hosts(request, site.target).iter().find(|h| h.starts_with('(') || !allowed.contains(h))
    {
        return Err(format!("its request names a host other than the target's, or can be misread: {}", shown(host)));
    }
    // What a session or a profile puts on stays where it was recorded: a script moves no
    // credential, and names none of another profile's.
    if moves_placeholder(request, &now, base, &was) {
        return Err(
            "its request moves or adds an auth placeholder (\u{ab}auth:...\u{bb}), which only the session does".into(),
        );
    }
    if let Some(host) = site.strict_hosts.then(|| forwards_to(&now, &was, site.target, site.opts)).flatten() {
        return Err(format!(
            "its request names a host the scope doesn't list in a forwarding header ({}); through MCP that needs \
             --host-header-test",
            shown_cut(&host, 80)
        ));
    }
    Ok(())
}

/// Keeps in `out` each of `parts` (a name and its whole text) that holds an auth placeholder,
/// with which of the parts of its name it is and how many there are: one application takes the
/// first of them and another the last, so neither may change.
fn hold(out: &mut Vec<(String, String)>, kind: &str, parts: &[(String, String)]) {
    // Counted once: there may be thousands of one name.
    let mut total: HashMap<&str, usize> = HashMap::new();
    for (name, _) in parts {
        *total.entry(name).or_default() += 1;
    }
    let mut before: HashMap<&str, usize> = HashMap::new();
    for (name, text) in parts {
        let seen = before.entry(name).or_default();
        if text.contains(MARK) || name.contains(MARK) {
            let of = total.get(name.as_str()).copied().unwrap_or_default();
            out.push((format!("{kind} {name} {seen}/{of}"), text.clone()));
        }
        *seen += 1;
    }
}

/// `text` as `name=value` parts, each with its name as a server reads it and its whole text.
fn pairs(text: &str, separator: char) -> Vec<(String, String)> {
    text.split(separator)
        .map(|pair| {
            let pair = pair.trim();
            (url_decode(pair.split('=').next().unwrap_or_default()), pair.to_string())
        })
        .collect()
}

/// What holds the auth placeholders in a request, each with the whole of what it is in: a
/// query parameter, a cookie, a header or a field of the body (the path, or the body itself,
/// where it isn't in one). A placeholder is filled in wherever it stands, so a password
/// recorded in one field mustn't turn up in another, which the page may show.
fn held(request: &[u8], head: &RequestHead) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let (path, query) = head.target.split_once('?').unwrap_or((&head.target, ""));
    let line = [("method", head.method.as_str()), ("version", &head.version), ("path", path)];
    hold(&mut out, "line", &line.map(|(name, text)| (name.to_string(), text.to_string())));
    hold(&mut out, "query", &pairs(query, '&'));
    let is_cookie = |name: &str| name.trim().eq_ignore_ascii_case("cookie");
    let (cookies, headers): (Vec<_>, Vec<_>) = head.headers.iter().partition(|(name, _)| is_cookie(name));
    let cookies: Vec<(String, String)> = cookies.iter().flat_map(|(_, value)| pairs(value, ';')).collect();
    hold(&mut out, "cookie", &cookies);
    let headers: Vec<(String, String)> =
        headers.iter().map(|(name, value)| (name.trim().to_ascii_lowercase(), value.clone())).collect();
    hold(&mut out, "header", &headers);
    let raw = RawRequest::from_bytes(request.to_vec());
    let body = String::from_utf8_lossy(raw.body()).into_owned();
    let count = body.matches(MARK).count();
    if count == 0 {
        return out;
    }
    let form = head.headers.iter().any(|(n, v)| {
        n.trim().eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("x-www-form-urlencoded")
    });
    if form {
        // As written: a percent-encoded one isn't filled in.
        hold(&mut out, "body", &pairs(&body, '&'));
        return out;
    }
    let opts = PointOptions { query: false, ..Default::default() };
    let fields: Vec<(String, String)> =
        points::points(request, &opts).into_iter().map(|f| (f.label(), f.value)).collect();
    if fields.iter().map(|(_, value)| value.matches(MARK).count()).sum::<usize>() == count {
        hold(&mut out, "body", &fields);
    } else {
        hold(&mut out, "body", &[(String::new(), body)]);
    }
    out
}

/// Whether a request moves or adds an auth placeholder: each has to be where the base request
/// has it, no more often, and one in the body goes to no other path.
fn moves_placeholder(request: &[u8], now: &RequestHead, base: &[u8], was: &RequestHead) -> bool {
    let has = held(request, now);
    let path = |head: &RequestHead| head.target.split('?').next().unwrap_or_default().to_string();
    if path(now) != path(was) && has.iter().any(|(place, _)| place.starts_with("body ")) {
        return true;
    }
    let mut had: HashMap<(String, String), usize> = HashMap::new();
    for one in held(base, was) {
        *had.entry(one).or_default() += 1;
    }
    has.iter().any(|one| match had.get_mut(one) {
        Some(left) if *left > 0 => {
            *left -= 1;
            false
        }
        _ => true,
    })
}

/// The headers rule 100010 (Host header injection) names a made-up host in: an application may
/// read its own host from them.
const FORWARDED: &[&str] =
    &["x-forwarded-host", "x-host", "x-forwarded-server", "x-original-host", "x-http-host-override", "forwarded"];

/// A host that isn't the target's and isn't in the scope, named in one of those headers of a
/// request that has any of them other than as the base request does. Through MCP, without
/// `--host-header-test`, such a request isn't sent, as rule 100010 isn't run.
fn forwards_to(now: &RequestHead, was: &RequestHead, target: &Target, opts: &SendOptions) -> Option<String> {
    // As a whole, whatever their names: an application goes by one of them, so changing or
    // taking out any can leave a foreign host in another as the one it reads.
    let all = |head: &RequestHead| -> Vec<(String, String)> {
        let read = head.headers.iter().map(|(name, value)| (read_as(name), value.clone()));
        read.filter(|(name, _)| FORWARDED.contains(&name.as_str())).collect()
    };
    let now = all(now);
    if now == all(was) {
        return None;
    }
    let mut named: Vec<String> = Vec::new();
    for (read, value) in &now {
        for part in value.split([',', ';']) {
            let part = part.trim();
            let host = match (read == "forwarded", part.split_once('=')) {
                (true, Some((key, host))) if key.trim().eq_ignore_ascii_case("host") => host,
                (true, _) => continue,
                (false, _) => part,
            };
            named.push(host.trim().trim_matches('"').to_string());
        }
    }
    let own = |host: &str| host.eq_ignore_ascii_case(&target.host) || host.eq_ignore_ascii_case(&target.host_header());
    named
        .into_iter()
        .filter(|host| !host.is_empty() && !own(host))
        .find(|host| crate::http::client::unlisted_host(opts.guard.as_deref(), host).is_some())
}

/// The request with its body as the server reads it, unchunked. None when it is compressed, or
/// framed in a way that servers may read differently. It isn't decompressed here: how often
/// depends on who reads the headers, and a small body can grow to a huge one.
fn decoded(request: &[u8]) -> Option<Vec<u8>> {
    let raw = RawRequest::from_bytes(request.to_vec());
    if raw.body().is_empty() {
        return Some(request.to_vec());
    }
    let head = raw.head().ok()?;
    let values = |name: &str| -> Vec<String> {
        let of_name = head.headers.iter().filter(|(n, _)| read_as(n) == name);
        of_name.map(|(_, v)| v.trim().to_ascii_lowercase()).collect()
    };
    if values("content-encoding").iter().any(|coding| !matches!(coding.as_str(), "" | "identity")) {
        return None;
    }
    match values("transfer-encoding").as_slice() {
        [] => Some(request.to_vec()),
        [one] if one == "chunked" => {
            let body = crate::http::dechunk(raw.body());
            Some([raw.remove_header("Transfer-Encoding").split().0, &body].concat())
        }
        _ => None,
    }
}

/// Whether a request's body, the script's or the base request's own, might be read by the
/// server as something other than the ASCII-based text the checks here read: in another
/// encoding, a method or a mutation in it would pass unseen.
fn unreadable(request: &[u8], head: &RequestHead) -> bool {
    let Some(request) = decoded(request) else { return true };
    let raw = RawRequest::from_bytes(request);
    let body = raw.body();
    if body.is_empty() {
        return false;
    }
    let given: Vec<&String> =
        head.headers.iter().filter(|(n, _)| read_as(n) == "content-type").map(|(_, v)| v).collect();
    let types: Vec<String> = given.iter().map(|v| v.to_ascii_lowercase()).collect();
    // The parameter, not any text that has the word in it. Its value as given: a boundary's
    // case counts.
    let parameter = |value: &str, wanted: &str| -> Option<String> {
        value.split(';').skip(1).filter_map(|p| p.split_once('=')).find_map(|(name, value)| {
            let name = name.trim().trim_end_matches('*');
            name.eq_ignore_ascii_case(wanted).then(|| value.trim().trim_matches(['"', '\'']).to_string())
        })
    };
    let mut charsets: Vec<String> = given.iter().filter_map(|t| parameter(t, "charset")).collect();
    if types.iter().any(|t| t.contains("multipart")) {
        // The parts' own headers, not what is in an uploaded file: a part starts where a line
        // does, with the boundary as it is given. Without one to tell them by, every line that
        // could be a header.
        let body = format!("\n{}", String::from_utf8_lossy(body).replace("\r\n", "\n"));
        let boundary = given.iter().find_map(|t| parameter(t, "boundary")).filter(|b| !b.is_empty());
        let heads: Vec<&str> = match &boundary {
            Some(b) => body.split(&format!("\n--{b}")).filter_map(|part| part.split("\n\n").next()).collect(),
            None => vec![&body],
        };
        for head in heads {
            // A header's value may go on in the next line, which then starts with a space.
            let head = head.replace("\n ", " ").replace("\n\t", " ");
            let typed = head.lines().filter(|line| line.to_ascii_lowercase().starts_with("content-type"));
            charsets.extend(typed.filter_map(|line| parameter(line, "charset")));
        }
    }
    // Those that keep ASCII as it is, so a name or a word written in it reads the same.
    let known = [
        "utf-8",
        "utf8",
        "us-ascii",
        "ascii",
        "iso-8859-",
        "windows-125",
        "windows-874",
        "latin1",
        "shift_jis",
        "shift-jis",
        "gbk",
        "gb2312",
        "gb18030",
        "big5",
        "euc-jp",
        "euc-kr",
        "koi8-",
    ];
    let charset = charsets.iter().any(|name| !known.iter().any(|k| name.to_ascii_lowercase().starts_with(k)));
    let bom =
        body.starts_with(&[0xff, 0xfe]) || body.starts_with(&[0xfe, 0xff]) || body.starts_with(&[0, 0, 0xfe, 0xff]);
    // UTF-16 and UTF-32 need no BOM for a JSON parser to find them.
    let texts = ["json", "graphql", "x-www-form-urlencoded", "xml", "text/"];
    let wide = body.contains(&0) && (types.is_empty() || types.iter().any(|t| texts.iter().any(|k| t.contains(k))));
    charset || bom || wide
}

/// The headers and parameters that name the method an application is to act on.
const OVERRIDES: &[&str] =
    &["x-http-method-override", "x-http-method", "x-method-override", "-method", "-httpmethod", "$httpmethod"];
/// Methods such a parameter in a multipart body, whose value isn't read, may name.
const VERBS: &[&str] =
    &["PUT", "DELETE", "PATCH", "PURGE", "MERGE", "MKCOL", "MOVE", "COPY", "LINK", "UNLINK", "LOCK", "UNLOCK"];

/// Whether a parameter names the method to act on, as frameworks read its name: PHP takes
/// `.`, a space and `[` for `_`, drops leading spaces and stops at a NUL.
fn names_method(name: &str) -> bool {
    let name = name.trim_start().split('\0').next().unwrap_or_default();
    let name = read_as(name).replace(['.', ' ', '['], "-");
    OVERRIDES.contains(&name.trim_end_matches(']').trim_end_matches('-'))
}

/// The same request with another Content-Type, to read its body as a server that goes by
/// something else would.
fn retyped(request: &[u8], content_type: &str) -> Vec<u8> {
    RawRequest::from_bytes(request.to_vec()).set_header("Content-Type", content_type).into_bytes()
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

/// Everything a script's request needs opting in to with `--include-methods`: its method, one it
/// asks the application to act on, and MUTATION. To say how to send it again.
pub fn opt_ins(request: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(one) = missing_opt_in(request, DEFAULT_METHODS, &out)
        .or_else(|| needs_opt_in(request, &out))
        .filter(|m| !out.contains(m))
    {
        out.push(one);
    }
    out
}

/// What a script's request needs opting in to with `--include-methods` besides its own method:
/// one it asks the application to act on in its place (a method-override header, or a
/// `_method` parameter in its query or body), or MUTATION, for a GraphQL mutation. The body
/// is read in every way a server might read it, whatever its Content-Type says: a script
/// chooses that too.
pub(super) fn needs_opt_in(request: &[u8], included: &[String]) -> Option<String> {
    let given = |m: &str| included.iter().any(|i| i.eq_ignore_ascii_case(m) || i.eq_ignore_ascii_case("ALL"));
    let free = |m: &str| given(m) || DEFAULT_METHODS.iter().any(|d| d.eq_ignore_ascii_case(m));
    // Read as the server does. What can't be is refused as it is built ([`unreadable`]); a rule
    // that made it so since needs everything opted in to.
    let Some(plain) = decoded(request) else { return (!given("ALL")).then(|| "ALL".to_string()) };
    let request = plain.as_slice();
    let raw = RawRequest::from_bytes(request.to_vec());
    let head = raw.head().ok()?;
    let body = String::from_utf8_lossy(raw.body()).into_owned();
    let mut named: Vec<(String, String)> = head.headers.clone();
    for form in [head.target.split_once('?').map_or("", |(_, q)| q), &body] {
        named.extend(form.split(['&', ';', '\n']).map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(name), url_decode(value))
        }));
    }
    let opts = PointOptions::default();
    for typed in [request.to_vec(), retyped(request, JSON)] {
        // A JSON value goes by its last key.
        named.extend(points::points(&typed, &opts).into_iter().map(|p| (p.session_name().to_string(), p.value)));
    }
    let clean = |m: &str| {
        m.trim_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '\0').to_ascii_uppercase()
    };
    let method = named
        .iter()
        .filter(|(name, _)| names_method(name))
        .flat_map(|(_, value)| value.split(',').map(clean))
        .find(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()) && !free(m));
    if method.is_some() {
        return method;
    }
    // A multipart field's name can be written in more ways than are read above; its value is
    // any method the body names.
    static NAME: OnceLock<regex::Regex> = OnceLock::new();
    let name = NAME.get_or_init(|| {
        regex::Regex::new(r#"(?i)name\*?\s*=\s*(?:[\w-]+''|"|')?([^";\r\n]+)"#).expect("a static pattern")
    });
    if body.to_ascii_lowercase().contains("content-disposition")
        && name.captures_iter(&body).any(|c| names_method(&url_decode(c[1].trim_matches('\''))))
    {
        // Without its NULs, as a field in UTF-16 or UTF-32 may be read by its part's own charset.
        let verb = body
            .replace('\0', "")
            .split(|c: char| !c.is_ascii_alphabetic())
            .map(str::to_ascii_uppercase)
            .find(|word| VERBS.contains(&word.as_str()) && !free(word));
        if verb.is_some() {
            return verb;
        }
    }
    let mutation = graphql::defines_mutation(&body)
        || [retyped(request, FORM), retyped(request, JSON)].iter().any(|r| graphql::is_mutation_request(r));
    (mutation && !given(MUTATION)).then(|| MUTATION.to_string())
}

#[cfg(test)]
#[path = "script_tests.rs"]
mod tests;
