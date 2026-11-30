//! `findings retest`: sends a finding's request again and records whether the finding is
//! still there.
//!
//! A passive finding's latest request is sent again (with an auth profile, when one is given)
//! and recorded with source `retest`, which the background passive scan leaves alone. The
//! finding's own rule (or passive check) then reads that one response: the finding is still
//! present when the rule raises it there again. Nothing else moves the finding's state, so
//! `--no-mark` records the outcome only. A rule that is switched off can't tell, and neither
//! can a reply of another status class than the original (a login redirect, an error page):
//! both are refused rather than taken as "fixed".
//!
//! An active finding's evidence is the attack exchange, not the request the scan started
//! from, and its rule may send other methods; it is retested by running the scan again, as
//! the error says. Findings added by hand are retested by hand, access-control findings with
//! `authz run`.

use std::path::Path;

use brainproxy_core::auth::{Attempt, Keep};
use brainproxy_core::http::{Client, RawRequest, SendOptions};
use brainproxy_core::scan::active::script;
use brainproxy_core::scan::findings_db::fingerprint;
use brainproxy_core::scan::issues::Retest;
// A retest's request is recorded with source RETEST_SOURCE, which the background passive scan
// never reads, so only the retest judges it.
use brainproxy_core::scan::passive::{self, PassiveSettings, RETEST_SOURCE};

use brainproxy_core::store::Store;
use serde_json::{json, Value};

use brainproxy_core::Error;

use crate::output::Out;
use crate::{auth_cmd, process, sent};

/// Methods a retest sends without being told it may: they shouldn't change anything.
pub(crate) const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];

#[derive(clap::Args)]
pub struct RetestArgs {
    /// The finding to retest.
    id: i64,
    /// Auth profile to send as (its session is applied, logging in if it needs to).
    #[arg(long)]
    auth: Option<String>,
    /// Send a request that may change data (POST, PUT, DELETE, ...). Without it only GET,
    /// HEAD and OPTIONS are sent again.
    #[arg(long)]
    allow_unsafe: bool,
    /// Record the outcome only; leave the finding's state as it is.
    #[arg(long)]
    no_mark: bool,
    /// Timeout in seconds.
    #[arg(long, default_value_t = 30.0)]
    timeout: f64,
}

pub fn retest(project: &Path, a: RetestArgs, out: &Out) -> Result<(), Error> {
    let mut store = Store::open(project)?;
    // Traffic recorded but not scanned yet may hold a newer sighting of the finding.
    passive::scan_pending(&mut store)?;
    let f = store.finding_get(a.id)?;
    let source = f["source"].as_str().unwrap_or_default().to_string();
    let history_id = f["last_history_id"].as_i64().or(f["history_id"].as_i64());
    match source.as_str() {
        "passive" => {}
        "active" => {
            // The scan starts from the base request, whose method may not be the finding's.
            let row = |id: Option<i64>| store.get(id?).ok();
            let mut also: Vec<String> = Vec::new();
            if let Some(base) = row(f["base_history_id"].as_i64()) {
                also.push(base.entry.method);
            }
            // A script's attack may name another method for the application to act on, or be a
            // GraphQL mutation.
            if script::name_in(f["alert_ref"].as_str().unwrap_or_default()).is_some() {
                let rows = [row(f["base_history_id"].as_i64()), row(history_id)];
                also.extend(rows.iter().flatten().flat_map(|r| script::opt_ins(&r.request)));
            }
            return Err(Error::InvalidInput(rescan_hint(a.id, &f, &also)));
        }
        "manual" => {
            return Err(Error::InvalidInput(format!(
                "finding {} was added by hand: test it again by hand, then `findings mark {} --state fixed` \
                 (or open) with a note",
                a.id, a.id
            )))
        }
        "authz" => {
            return Err(Error::InvalidInput(format!(
                "finding {} is an access-control finding: retest it with `authz run`",
                a.id
            )))
        }
        s => return Err(Error::InvalidInput(format!("finding {} from {s:?} can't be retested", a.id))),
    }
    if f["state"] == "removed" {
        return Err(Error::Conflict(format!("finding {} was removed", a.id)));
    }
    let history_id = history_id
        .ok_or_else(|| Error::InvalidInput(format!("finding {} has no recorded request to send again", a.id)))?;
    // The rule must be able to look: one switched off would call every finding fixed.
    let settings: PassiveSettings = store.setting(passive::SETTINGS_KEY)?;
    let alert_ref = f["alert_ref"].as_str().unwrap_or_default().to_string();
    // Raised from a response a request rule's script made up: what the target answers says nothing
    // of it either way (a target's finding is another alert type), so "fixed" would mislead.
    if alert_ref.starts_with(passive::SCRIPT_ANSWER_PREFIX) {
        return Err(Error::InvalidInput(format!(
            "finding {} was raised from a request rule's script's answer, not a response of the target's: switch \
             the rule off and send the request to the target to see whether the finding is there",
            a.id
        )));
    }
    let rule = f["rule_id"].as_i64().unwrap_or(0);
    // A script check's finding names the script that raised it.
    let script = passive::ScriptCheck::name_in(&alert_ref).map(|name| format!("{}{name}", passive::SCRIPT_PREFIX));
    let off = match (alert_ref.strip_prefix("check:"), &script) {
        (Some(check), _) => settings.disabled_checks.iter().any(|c| c == check),
        (None, Some(script)) => settings.disabled_checks.contains(script),
        (None, None) => settings.disabled.iter().any(|&r| i64::from(r) == rule),
    };
    if off {
        return Err(Error::Conflict(format!(
            "finding {}'s rule ({alert_ref}) is switched off, so a retest can't tell whether it is still there; \
             switch it on (scan enable) first",
            a.id
        )));
    }
    // Nor can one that isn't there any more (a local check removed, a rule this build lacks).
    let loaded = match (alert_ref.strip_prefix("check:"), &script) {
        (Some(check), _) => passive::checks().iter().any(|c| c.id() == check),
        // There, and its file still the one that was added: a script that can't run finds nothing.
        (None, Some(script)) => settings.scripts.iter().any(|c| &c.id() == script && c.script().read().is_ok()),
        (None, None) => passive::all_rules().iter().any(|r| i64::from(r.id()) == rule),
    };
    if !loaded {
        return Err(Error::Conflict(format!(
            "finding {}'s rule ({alert_ref}) isn't loaded (a check removed, or from another build), so a retest \
             can't tell whether it is still there",
            a.id
        )));
    }
    let item = store.get(history_id)?;
    // A request refused for its scope (its Host, say) is never sent again: as `scan active
    // --history-id` refuses it.
    if item.entry.error.as_deref().is_some_and(|e| e.starts_with("out of scope")) {
        return Err(Error::OutOfScope(format!(
            "finding {}'s request (history {history_id}) was refused for the scope when it was sent, so it isn't \
             sent again",
            a.id
        )));
    }
    // A method-override header names the method the application acts on.
    let overridden = request_headers(&item.request).into_iter().find_map(|(k, v)| {
        METHOD_OVERRIDES.iter().any(|h| k.eq_ignore_ascii_case(h)).then(|| v.trim().to_ascii_uppercase())
    });
    let method = overridden.unwrap_or_else(|| item.entry.method.to_ascii_uppercase());
    if !a.allow_unsafe && !SAFE_METHODS.contains(&method.as_str()) {
        return Err(Error::InvalidInput(format!(
            "finding {}'s request is a {method}, which may change data when sent again; \
             pass --allow-unsafe to send it",
            a.id
        )));
    }
    let detail = format!("{method} {}", item.entry.url);
    let identity = |alert: &str, method: &str, url: &str, param: &str| fingerprint(alert, method, url, param);
    let want = identity(
        &alert_ref,
        f["method"].as_str().unwrap_or_default(),
        f["url"].as_str().unwrap_or_default(),
        f["param"].as_str().unwrap_or_default(),
    );
    let row = send_again(project, &store, &a, &item.target, &item.request)?;
    drop(store);
    let mut store = Store::open(project)?;
    let msg = store
        .scan_messages_after(row - 1, &[RETEST_SOURCE.to_string()], 1)?
        .into_iter()
        .find(|m| m.history_id == row)
        .ok_or_else(|| Error::Protocol(format!("the retest's response (history {row}) can't be read back")))?;
    let scripts = passive::ScriptChecks::load(&settings);
    let found = passive::scan_message_with(&msg, &settings, &scripts)
        .iter()
        .any(|x| identity(x.def.alert_ref, &msg.method, &msg.url, &x.param) == want);
    // A script that failed on the reply found nothing there, which isn't "fixed" either.
    // Every failure counts, listed or not: the list holds only the first few different ones.
    let name = passive::ScriptCheck::name_in(&alert_ref);
    let failed = scripts.failed().into_iter().find(|script| Some(script.as_str()) == name).map(|script| {
        let listed = scripts.errors().into_iter().find(|e| e.script == script);
        listed.map_or_else(|| "it failed".to_string(), |e| e.error)
    });
    if let Some(e) = failed.filter(|_| !found) {
        return Err(Error::Conflict(format!(
            "finding {}: its script check failed on the retest's reply (history {row}), so it can't tell whether \
             the finding is still there; nothing was marked ({})",
            a.id, e
        )));
    }
    // A reply of another kind (a redirect to a login page, an error, a 304 or a 206) can't show
    // the finding: that isn't "fixed".
    if !found && item.entry.status.is_some_and(|w| w != msg.status) {
        return Err(Error::Conflict(format!(
            "finding {}: the retest got status {} where its request had {} (history {row}), so it can't tell \
             whether the finding is still there; nothing was marked (an expired session? try --auth PROFILE)",
            a.id,
            msg.status,
            item.entry.status.unwrap_or(0)
        )));
    }
    // Nor can a reply that sets no cookie, for a finding about one: a server that sets a cookie
    // only for a request without one sends no Set-Cookie to a retest that carries one.
    if !found {
        let evidence = f["evidence"].as_str().unwrap_or_default();
        if let Some(name) = evidence_header(&item.response, evidence)
            .filter(|n| !msg.resp_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n)))
        {
            return Err(Error::Conflict(format!(
                "finding {}: it was seen in a {name} header, and the retest's reply (history {row}) sets no \
                 cookie, so it can't tell whether the finding is still there; nothing was marked",
                a.id
            )));
        }
    }
    let outcome = if found { Retest::StillPresent } else { Retest::NotReproduced };
    let state = store.finding_retested(a.id, outcome, Some(row), &detail, !a.no_mark)?;
    let previous = f["state"].as_str().unwrap_or_default();
    // An agent's retest leaves a state a person set (but retest_pending) as it was: say so.
    let kept = !a.no_mark
        && crate::mcp::in_tool_call()
        && brainproxy_core::provenance::by_a_person(f["state_origin"].as_str())
        && previous != "retest_pending"
        && outcome.moves(previous).is_some();
    let data = json!({
        "id": a.id,
        "outcome": outcome.as_str(),
        "state": state,
        "previous_state": f["state"],
        "history_id": row,
        "request": detail,
        "state_kept": kept.then_some("a person set its state; an agent's retest records the outcome only"),
    });
    out.ok(data, || {
        let said = match outcome {
            Retest::StillPresent => "still present",
            Retest::NotReproduced => "not reproduced",
        };
        let kept = if kept { "; a person set its state, so it is kept" } else { "" };
        format!("finding {}: {said} (now {}{kept})", a.id, state.replace('_', " "))
    });
    Ok(())
}

/// Headers that tell a server to act as if the request had another method.
pub(crate) const METHOD_OVERRIDES: &[&str] = &["x-http-method-override", "x-http-method", "x-method-override"];

/// A raw message's header lines, as (name, value).
pub(crate) fn request_headers(raw: &[u8]) -> Vec<(String, String)> {
    let head = raw.split(|&b| b == b'\n').skip(1).take_while(|l| !l.iter().all(|b| b.is_ascii_whitespace()));
    head.filter_map(|l| {
        let l = String::from_utf8_lossy(l);
        let (k, v) = l.split_once(':')?;
        Some((k.trim().to_string(), v.trim().to_string()))
    })
    .collect()
}

/// Set-Cookie, when the evidence was quoted from one: a server sends it only when it sets a
/// cookie (often only to a request without one), so a reply without any can't show the
/// finding. Other headers going away is how they are fixed.
fn evidence_header(response: &[u8], evidence: &str) -> Option<String> {
    let evidence = evidence.trim().to_ascii_lowercase();
    if evidence.is_empty() {
        return None;
    }
    request_headers(response).into_iter().find_map(|(k, v)| {
        let quoted = format!("{k}: {v}").to_ascii_lowercase().contains(&evidence);
        (quoted && k.eq_ignore_ascii_case("set-cookie")).then_some(k)
    })
}

/// How to retest an active finding: run its rule or check again, as a scan of the request the
/// attack was built from. Not of the finding's URL, which is the attack's (`?q=apple%27`): a
/// scan that starts from the payload doesn't see the injection it is looking for, and would
/// report it gone.
/// `also` holds what else the scan needs `--include-methods` for.
fn rescan_hint(id: i64, f: &Value, also: &[String]) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let alert_ref = f["alert_ref"].as_str().unwrap_or_default();
    let script = script::name_in(alert_ref);
    let mut what = match (alert_ref.strip_prefix("check:"), script) {
        (Some(check), _) => format!("--checks SOURCE --check-ids={}", quote(check)),
        (None, Some(name)) => format!("--no-rules --scripts={}", quote(name)),
        (None, None) => format!("--rules={}", f["rule_id"].as_i64().unwrap_or(0)),
    };
    // Found on a name: a scan that leaves names alone can't find it again.
    if f["param"].as_str().is_some_and(|p| p.starts_with("name:")) {
        what.push_str(" --inject-names");
    }
    let mut methods = vec![f["method"].as_str().unwrap_or("GET").to_string()];
    for method in also {
        if !methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            methods.push(method.clone());
        }
    }
    let method = quote(&methods.join(","));
    let (target, aside) = match f["base_history_id"].as_i64() {
        Some(base) => (format!("--history-id {base} --include-methods {method}"), String::new()),
        // From before brainproxy kept the baseline: the URL without the attack's query.
        None => {
            let url = f["url"].as_str().unwrap_or_default();
            let (bare, query) = url.split_once('?').map_or((url, false), |(b, _)| (b, true));
            let param = f["param"].as_str().unwrap_or_default();
            let aside = if query {
                format!(
                    "; the finding's URL carries the attack, so add its query back with ordinary values{}, or name \
                     the request it came from with --history-id",
                    if param.is_empty() { String::new() } else { format!(" ({param} among them)") }
                )
            } else {
                String::new()
            };
            // The URL comes from the target: quoted, so the command can be pasted as it is.
            (format!("{} --include-methods {method}", quote(bare)), aside)
        }
    };
    format!(
        "finding {id} came from an active scan, whose evidence is an attack, not the request it started \
         from: retest it by scanning that request again (`scan active {target} {what}`){aside}, and mark it \
         retest_pending meanwhile; a completed scan that covers it and doesn't find it lists it as gone"
    )
}

/// Sends the request again, recorded with source `retest`; returns its history row.
fn send_again(
    project: &Path,
    store: &Store,
    a: &RetestArgs,
    target: &brainproxy_core::http::Target,
    request: &[u8],
) -> Result<i64, Error> {
    let mut sender = Resender::open(project, store, a.auth.as_deref(), a.timeout)?;
    let sent = sender.send(target, request);
    sender.finish();
    match sent? {
        Resent::Answered(id) => Ok(id),
        Resent::Failed(_, e) => Err(e),
    }
}

/// How a request sent again ended: answered, or failed on the wire (its row records why).
pub(crate) enum Resent {
    Answered(i64),
    Failed(i64, Error),
}

/// Sends recorded requests again as they were recorded, each recorded with source `retest`
/// (which the background passive scan leaves alone), in the engagement's scope, with an auth
/// profile's session when one is given.
pub(crate) struct Resender {
    session: Option<std::sync::Arc<brainproxy_core::auth::AuthSession>>,
    client: Client,
    log: sent::SentLog,
    rt: tokio::runtime::Runtime,
}

impl Resender {
    pub(crate) fn open(project: &Path, store: &Store, auth: Option<&str>, timeout: f64) -> Result<Self, Error> {
        let opts = SendOptions {
            guard: Some(store.guard()?),
            timeout: crate::request_args::secs_arg("--timeout", timeout)?.max(std::time::Duration::from_millis(1)),
            verify_tls: false,
            sni: None,
            http2: false,
            http3: false,
            // Sent again as it was recorded, with whatever Host it had then.
            host: brainproxy_core::http::client::HostPolicy::Allow,
            stream: Default::default(),
        };
        let session = auth_cmd::maybe_session(project, auth, &opts)?;
        let client = Client::new(opts);
        let log = sent::SentLog::open(project, RETEST_SOURCE, false)?.sent_by(&client);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(Error::Io)?;
        Ok(Self { session, client, log, rt })
    }

    /// Sends one request. Fails, sending nothing, for a target out of scope; and when the
    /// request couldn't be recorded or the user interrupted it.
    pub(crate) fn send(&mut self, target: &brainproxy_core::http::Target, request: &[u8]) -> Result<Resent, Error> {
        self.send_keeping(target, request, &Keep::default())
    }

    /// [`Resender::send`], the session leaving what `keep` names as the request has it.
    pub(crate) fn send_keeping(
        &mut self,
        target: &brainproxy_core::http::Target,
        request: &[u8],
        keep: &Keep,
    ) -> Result<Resent, Error> {
        let guard = self.client.options().guard.clone().expect("a resender has a guard");
        crate::require_in_scope(&guard, target)?;
        let req = RawRequest::from_bytes(request.to_vec());
        let client = &self.client;
        let mut rows: Vec<i64> = Vec::new();
        let mut open: Option<(i64, Vec<u8>)> = None;
        let result = {
            let (log, rows, open) = (&mut self.log, &mut rows, &mut open);
            let session = &self.session;
            let sending = async {
                let sending = |log: &mut sent::SentLog, rows: &mut Vec<i64>, open: &mut Option<_>, r: &RawRequest| {
                    let recorded = client.recorded_request(r, target)?;
                    let id = log.pending(target, &recorded)?;
                    rows.push(id);
                    *open = Some((id, recorded));
                    Ok::<_, Error>(())
                };
                match session {
                    Some(s) => {
                        let watch = |at: Attempt<'_>| match at {
                            Attempt::Sending(r) => sending(log, rows, open, r),
                            Attempt::Answered(ex) => match open.take() {
                                Some((id, _)) => log.answered(id, ex),
                                None => Ok(()),
                            },
                        };
                        s.send_as_watched_keeping(brainproxy_core::session::Tool::Send, &req, target, keep, watch).await
                    }
                    None => {
                        sending(log, rows, open, &req)?;
                        let ex = client.send(&req, target).await?;
                        if let Some((id, _)) = open.take() {
                            log.answered(id, &ex)?;
                        }
                        Ok(ex)
                    }
                }
            };
            self.rt.block_on(async {
                tokio::select! {
                    r = sending => Some(r),
                    _ = process::interrupted() => None,
                }
            })
        };
        match (result, open) {
            (Some(Ok(_)), _) => {
                Ok(Resent::Answered(*rows.last().expect("every request is recorded before it is sent")))
            }
            (Some(Err(e)), Some((id, recorded))) => {
                self.log.failed(id, target, &recorded, &e.to_string())?;
                Ok(Resent::Failed(id, e))
            }
            (Some(Err(e)), None) => Err(e),
            (None, Some((id, recorded))) => {
                self.log.failed(id, target, &recorded, sent::CANCELLED).and(Err(sent::cancelled(&rows)))
            }
            (None, None) => Err(sent::cancelled(&rows)),
        }
    }

    /// Keeps the session for next time. One that couldn't be saved logs in again next time;
    /// what was sent stands.
    pub(crate) fn finish(self) {
        if let Some(s) = &self.session {
            let _ = s.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_active_findings_retest_scans_the_request_the_attack_came_from() {
        let f = json!({"alert_ref": "40018", "rule_id": 40018, "method": "GET", "param": "q",
            "url": "http://shop.test/search?q=apple%27", "base_history_id": 7});
        let hint = rescan_hint(3, &f, &[]);
        assert!(hint.contains("`scan active --history-id 7 --include-methods 'GET' --rules=40018`"), "{hint}");
        assert!(!hint.contains("apple"), "{hint}");
        // No baseline recorded: the URL without the attack, and what to add back.
        let f = json!({"alert_ref": "40018", "rule_id": 40018, "method": "GET", "param": "q",
            "url": "http://shop.test/search?q=apple%27"});
        let hint = rescan_hint(3, &f, &[]);
        assert!(
            hint.contains("`scan active 'http://shop.test/search' --include-methods 'GET' --rules=40018`"),
            "{hint}"
        );
        assert!(hint.contains("(q among them)") && !hint.contains("apple"), "{hint}");
        let f = json!({"alert_ref": "40012", "rule_id": 40012, "method": "GET", "param": "name:q",
            "url": "http://shop.test/search?x=1", "base_history_id": 7});
        // The scan starts from the base request: its method needs opting in to as well.
        let based = json!({"method": "GET", "base_history_id": 7, "alert_ref": "active-script:mine:x"});
        let hint = rescan_hint(3, &based, &["DELETE".into(), "get".into(), "MUTATION".into()]);
        assert!(
            hint.contains("--history-id 7 --include-methods 'GET,DELETE,MUTATION' --no-rules --scripts='mine'"),
            "{hint}"
        );
        assert!(rescan_hint(3, &based, &["GET".into()]).contains("--include-methods 'GET' "));
        assert!(rescan_hint(3, &f, &[]).contains("--rules=40012 --inject-names`"), "{}", rescan_hint(3, &f, &[]));
    }
}
