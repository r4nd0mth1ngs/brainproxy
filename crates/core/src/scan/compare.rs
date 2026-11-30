//! Findings against a baseline: new, unchanged, or fixed. Two ways to get there:
//!
//! - Against one scan in the project (`compare_scan`): what it found first, what it found
//!   again, and what it covered but no longer finds. A finding's last sighting is the time
//!   of its `last_history_id` exchange.
//! - Between two sets of findings (`compare_sets`), such as a saved `report json` and this
//!   run, matched by the identity findings are de-duplicated by (alert, method, URL without
//!   its query, parameter).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::scan::active::{script, Threshold};
use crate::scan::findings_db::{fingerprint, MANUAL_SOURCE, REMOVED};
use crate::scan::{Confidence, Risk};
use crate::store::Store;

const FALSE_POSITIVE: &str = "false_positive";
const ACCEPTED_RISK: &str = "accepted_risk";
const FIXED: &str = "fixed";

/// One finding in a comparison. `id` is set only for findings of the open project.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Item {
    pub id: Option<i64>,
    pub alert_ref: String,
    pub name: String,
    pub risk: String,
    pub confidence: String,
    pub source: String,
    pub method: String,
    pub url: String,
    pub param: String,
    pub state: String,
    /// Who or what added it (gui, cli, mcp); None when unknown.
    pub origin: Option<String>,
    /// The ported rule that raised it, for what a scan covered; None from a report written
    /// before reports had it. Not part of the output.
    #[serde(skip)]
    pub rule_id: Option<i64>,
    /// The identity a saved report gives (`fingerprint`), taken before its URL was redacted;
    /// None for the project's own findings and reports written before it was kept.
    #[serde(skip)]
    pub fingerprint: Option<String>,
    /// The identities a finding added by hand had before `findings edit` changed its title,
    /// method, URL or parameter: a baseline from before the edit knows it by one of them.
    #[serde(skip)]
    pub earlier: Vec<String>,
}

impl Item {
    /// The identity findings match by: a hash of the alert, method, URL without its query, and
    /// parameter, or the one a saved report gives.
    pub fn key(&self) -> String {
        self.fingerprint.clone().unwrap_or_else(|| fingerprint(&self.alert_ref, &self.method, &self.url, &self.param))
    }

    pub fn false_positive(&self) -> bool {
        self.state == FALSE_POSITIVE
    }

    /// Not to be fixed: a false positive or an accepted risk. The mark stays with the finding
    /// across a comparison, and a gate never counts it.
    pub fn dismissed(&self) -> bool {
        self.state == FALSE_POSITIVE || self.state == ACCEPTED_RISK
    }

    /// Marked fixed by a person or a retest.
    pub fn marked_fixed(&self) -> bool {
        self.state == FIXED
    }

    /// Added by hand and then removed (`findings remove`): a tombstone, not a finding.
    pub fn removed(&self) -> bool {
        self.state == REMOVED
    }

    /// A risk this build doesn't know (from a file) counts as the highest, so a gate can't miss it.
    pub fn at_least(&self, risk: Risk) -> bool {
        Risk::parse(&self.risk).unwrap_or(Risk::Critical).level() >= risk.level()
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Comparison {
    pub new: Vec<Item>,
    pub unchanged: Vec<Item>,
    pub fixed: Vec<Item>,
    /// Findings of the baseline that someone removed (`findings remove`) rather than fixed.
    pub removed: Vec<Item>,
    /// Findings a scan comparison says nothing about: outside what the scan covered.
    pub other: usize,
}

impl Comparison {
    /// What a severity gate fails on: findings at or above `risk` that are still there, or
    /// only the new ones. A fixed, false-positive or accepted one never counts.
    pub fn gate(&self, risk: Risk, new_only: bool) -> Vec<&Item> {
        let still: &[Item] = if new_only { &[] } else { &self.unchanged };
        self.new.iter().chain(still).filter(|f| !f.dismissed() && !f.marked_fixed() && f.at_least(risk)).collect()
    }

    fn sort(mut self) -> Self {
        for list in [&mut self.new, &mut self.unchanged, &mut self.fixed, &mut self.removed] {
            let level = |f: &Item| Risk::parse(&f.risk).map_or(Risk::Critical.level(), Risk::level);
            list.sort_by(|a, b| {
                level(b).cmp(&level(a)).then_with(|| (&a.alert_ref, &a.url).cmp(&(&b.alert_ref, &b.url)))
            });
        }
        self
    }
}

/// Compares two sets by finding identity. A false-positive or accepted-risk mark on either
/// side stays with the finding: rediscovering a finding triaged in the baseline doesn't reopen
/// it, and one marked here isn't "fixed" just because it is hidden. One marked fixed here is
/// fixed when the baseline has it, and otherwise left out. A finding removed here (a
/// tombstone) that the baseline has is "removed", never "fixed"; tombstones are otherwise left
/// out on both sides.
pub fn compare_sets(baseline: Vec<Item>, current: Vec<Item>) -> Comparison {
    let mut base: HashMap<String, Item> = baseline.into_iter().filter(|f| !f.removed()).map(|f| (f.key(), f)).collect();
    let current: Vec<Item> = current.into_iter().filter(|f| !f.marked_fixed()).collect();
    let (gone, current): (Vec<Item>, Vec<Item>) = current.into_iter().partition(Item::removed);
    let mut out = Comparison::default();
    let mut seen = HashSet::new();
    for mut f in current {
        let key = f.key();
        if !seen.insert(key.clone()) {
            continue;
        }
        // A finding edited since the baseline is the one the baseline knew by its old identity.
        match base.remove(&key).or_else(|| f.earlier.iter().find_map(|k| base.remove(k))) {
            Some(old) => {
                if old.dismissed() && !f.dismissed() {
                    f.state = old.state;
                }
                out.unchanged.push(f);
            }
            None => out.new.push(f),
        }
    }
    // A tombstone stands for the baseline's finding only when nothing current has taken its place.
    for f in gone {
        if base.remove(&f.key()).or_else(|| f.earlier.iter().find_map(|k| base.remove(k))).is_some() {
            out.removed.push(f);
        }
    }
    out.fixed = base.into_values().collect();
    out.sort()
}

/// A scan against a findings set from a file, for a pipeline that starts each run with a fresh
/// project and keeps the known findings between runs. New: found by the scan and not in the
/// set. Unchanged: found by the scan and in the set, keeping a false-positive or accepted-risk
/// mark from the set, as [`compare_sets`] does.
/// Fixed: in the set, covered by the scan, and not found by it. The set's findings the scan
/// didn't cover, and the project's own findings the scan didn't find, count as "other".
pub fn compare_scan_with_set(store: &Store, scope: &ScanScope, baseline: Vec<Item>) -> Result<Comparison> {
    let scan = compare_scan(store, scope)?;
    let mut base: HashMap<String, Item> = baseline.into_iter().filter(|f| !f.removed()).map(|f| (f.key(), f)).collect();
    let mut out = Comparison { other: scan.other + scan.fixed.len(), ..Default::default() };
    let mut seen = HashSet::new();
    for mut f in scan.new.into_iter().chain(scan.unchanged) {
        let key = f.key();
        if !seen.insert(key.clone()) {
            continue;
        }
        match base.remove(&key) {
            Some(old) => {
                if old.dismissed() && !f.dismissed() {
                    f.state = old.state;
                }
                out.unchanged.push(f);
            }
            None => out.new.push(f),
        }
    }
    for f in base.into_values() {
        if scope.covers_item(&f) {
            out.fixed.push(f);
        } else {
            out.other += 1;
        }
    }
    Ok(out.sort())
}

/// What a scan covered. `origins`: its sites (None = everything recorded, empty = only requests
/// picked by a filter, so no whole site). `rules`: the ported rules it ran (None = all of them,
/// less `exclude_rules`). `check_ids`: the declarative checks known to have run: those named by
/// id. Without ids, which checks ran depends on their severity and tags, which findings don't
/// record, so no check finding is taken as covered. `scripts`: the active script checks its
/// result says it covered (they finished everything, and nothing failed), and `tested` where
/// each was answered ([`script::tested_key`]): a script's finding is covered only there,
/// whatever the scan's sites. `end` is None while the scan runs.
/// `new_after`, before `start`, widens "new" to a finding the scan found again that was first
/// seen after then: by a scan that failed in between, say, whose findings no gate looked at.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ScanScope {
    pub start: String,
    pub end: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_after: Option<String>,
    pub origins: Option<Vec<String>>,
    pub rules: Option<Vec<i64>>,
    pub exclude_rules: Vec<i64>,
    pub ported_rules: bool,
    pub check_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<String>,
    #[serde(skip)]
    pub tested: HashSet<String>,
    pub crawled: bool,
    /// The threshold the ported rules raised findings at (a scan policy's, or `--threshold`):
    /// a finding of lower confidence wouldn't have been raised, so it isn't covered.
    /// `rule_thresholds` holds the rules' own.
    #[serde(skip_serializing_if = "is_low")]
    pub threshold: Threshold,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_thresholds: BTreeMap<i64, Threshold>,
}

fn is_low(t: &Threshold) -> bool {
    *t == Threshold::Low
}

/// How one finding relates to a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    New,
    Still,
    Gone,
    Other,
}

/// The facts about a finding that a scan comparison needs.
#[derive(Debug, Clone, Copy)]
pub struct Sighting<'a> {
    pub time: &'a str,
    /// When last seen: the time of its last exchange, or `time` without one.
    pub last: &'a str,
    pub source: &'a str,
    pub rule_id: i64,
    pub alert_ref: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub param: &'a str,
    pub confidence: &'a str,
}

impl ScanScope {
    /// "Gone" needs the scan to have covered the finding: its site, and its rule for an active
    /// finding. A passive finding (headers, cookies, ...) only counts when the scan crawled,
    /// since the attack requests themselves aren't passively scanned.
    fn covers(&self, f: &Sighting) -> bool {
        // The finding's URL starts with a scanned origin and a "/" (so :80 doesn't match :8080).
        let site = self.origins.as_ref().is_none_or(|origins| {
            origins.iter().any(|o| f.url.strip_prefix(o.as_str()).is_some_and(|rest| rest.starts_with('/')))
        });
        // A finding of lower confidence than the threshold it would have been raised at wasn't
        // looked for. Checks have the scan's threshold only.
        let confidence = Confidence::parse(f.confidence).unwrap_or(Confidence::Low);
        // Told by its ref first: its rule id is 0, as a check's and Directory Browsing's are.
        if let Some(name) = script::name_in(f.alert_ref) {
            return f.source == "active"
                && self.scripts.iter().any(|s| s == name)
                && self.tested.contains(&script::tested_key(name, f.method, f.url, f.param))
                && self.threshold.passes(confidence);
        }
        site && match f.source {
            "active" => match f.alert_ref.strip_prefix("check:") {
                Some(id) => self.check_ids.iter().any(|c| c == id) && self.threshold.passes(confidence),
                None => {
                    let threshold = self.rule_thresholds.get(&f.rule_id).copied().unwrap_or(self.threshold);
                    self.ported_rules
                        && self.rules.as_ref().is_none_or(|r| r.contains(&f.rule_id))
                        && !self.exclude_rules.contains(&f.rule_id)
                        && threshold.passes(confidence)
                }
            },
            "passive" => self.crawled && self.rules.is_none(),
            _ => false,
        }
    }

    /// `covers` for a finding from a file. Without its rule id, an active finding of a ported
    /// rule is covered only by a scan that ran every rule.
    fn covers_item(&self, f: &Item) -> bool {
        let rule_id = match f.rule_id {
            Some(id) => id,
            None if self.rules.is_none() && self.exclude_rules.is_empty() => 0,
            None if f.source == "active"
                && !f.alert_ref.starts_with("check:")
                && script::name_in(&f.alert_ref).is_none() =>
            {
                return false
            }
            None => 0,
        };
        self.covers(&Sighting {
            time: "",
            last: "",
            source: &f.source,
            rule_id,
            alert_ref: &f.alert_ref,
            method: &f.method,
            url: &f.url,
            param: &f.param,
            confidence: &f.confidence,
        })
    }

    /// Timestamps are all the same UTC format, so they compare as text. A finding added by
    /// hand is outside every scan: no scan finds it, so it is neither new, unchanged, nor fixed.
    pub fn classify(&self, f: &Sighting) -> Seen {
        if f.source == MANUAL_SOURCE || self.end.as_deref().is_some_and(|end| f.time > end) {
            Seen::Other
        } else if f.time >= self.start.as_str() {
            Seen::New
        } else if f.last >= self.start.as_str() {
            if self.new_after.as_deref().is_some_and(|after| f.time > after) {
                Seen::New
            } else {
                Seen::Still
            }
        } else if self.covers(f) {
            Seen::Gone
        } else {
            Seen::Other
        }
    }
}

/// Every finding of the project against one scan.
pub fn compare_scan(store: &Store, scope: &ScanScope) -> Result<Comparison> {
    let mut stmt = store.conn.prepare(
        "SELECT f.id, f.alert_ref, f.name, f.risk, f.confidence, f.source, f.method, f.url, f.param, f.state,
            f.time, coalesce(h.time, f.time), f.rule_id, f.origin
         FROM findings f LEFT JOIN history h ON h.id = f.last_history_id WHERE f.state != 'removed'",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Comparison::default();
    while let Some(r) = rows.next()? {
        let f = item(r)?;
        let (time, last): (String, String) = (r.get(10)?, r.get(11)?);
        let sighting = Sighting {
            time: &time,
            last: &last,
            source: &f.source,
            rule_id: r.get(12)?,
            alert_ref: &f.alert_ref,
            method: &f.method,
            url: &f.url,
            param: &f.param,
            confidence: &f.confidence,
        };
        match scope.classify(&sighting) {
            Seen::New => out.new.push(f),
            Seen::Still => out.unchanged.push(f),
            Seen::Gone => out.fixed.push(f),
            Seen::Other => out.other += 1,
        }
    }
    Ok(out.sort())
}

fn item(r: &rusqlite::Row) -> rusqlite::Result<Item> {
    Ok(Item {
        id: r.get(0)?,
        alert_ref: r.get(1)?,
        name: r.get(2)?,
        risk: r.get(3)?,
        confidence: r.get(4)?,
        source: r.get(5)?,
        method: r.get(6)?,
        url: r.get(7)?,
        param: r.get(8)?,
        state: r.get(9)?,
        origin: r.get("origin")?,
        rule_id: r.get("rule_id")?,
        fingerprint: None,
        earlier: Vec::new(),
    })
}

/// Every finding of a project, false positives and removed ones (tombstones) included, each
/// with the identities it had before an edit.
pub fn project_items(store: &Store) -> Result<Vec<Item>> {
    let mut stmt = store.conn.prepare(
        "SELECT id, alert_ref, name, risk, confidence, source, method, url, param, state, origin, rule_id
         FROM findings",
    )?;
    let rows = stmt.query_map([], item)?;
    let mut items: Vec<Item> = rows.collect::<std::result::Result<_, _>>()?;
    let mut earlier = crate::scan::findings_db::earlier_identities(&store.conn)?;
    for f in &mut items {
        if let Some(list) = f.id.and_then(|id| earlier.remove(&id)) {
            f.earlier = list;
        }
    }
    Ok(items)
}

/// A findings set read from a file.
#[derive(Debug, Default)]
pub struct LoadedSet {
    pub items: Vec<Item>,
    /// Why the set may be narrower than it looks.
    pub warnings: Vec<String>,
    /// Written with `--state all`, so it has the tombstones of removed findings added by hand.
    /// Without them, a removed finding is missing from the set, as a fixed one is.
    pub tombstones: bool,
}

/// Loads a findings set from `report json` output: the file `--output` writes or a captured JSON
/// envelope. Project files are refused: read-only, a project's latest captures may not have been
/// passively scanned, and over MCP it would reach past the project the server was given. Error
/// messages never quote the file, since over MCP this reads a path an agent chose.
pub fn load_set(path: &Path) -> Result<LoadedSet> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("findings file {}", path.display())));
        }
        Err(e) => return Err(e.into()),
    };
    if bytes.starts_with(b"SQLite format 3\0") {
        return Err(Error::InvalidInput(format!(
            "{} is a project file; write its findings with `report json --state all --output FILE`",
            path.display()
        )));
    }
    let not_report = || Error::InvalidInput(format!("{} is not `report json` output", path.display()));
    let mut v: Value = serde_json::from_slice(&bytes).map_err(|_| not_report())?;
    // `report json > file` when stdout isn't a terminal: the report is the envelope's data.
    if v.get("ok").is_some() && v.get("data").is_some() {
        v = v["data"].take();
    }
    let report: SavedReport = serde_json::from_value(v).map_err(|_| not_report())?;
    if report.summary.truncated {
        return Err(Error::InvalidInput(format!(
            "{} holds only part of its findings, so the rest would look new or fixed; \
             write it again with a higher `report --limit`",
            path.display()
        )));
    }
    let mut warnings = Vec::new();
    let mut narrowed: Vec<&str> = ["min_risk", "min_confidence", "host", "alert", "source"]
        .into_iter()
        .filter(|k| !report.filters[k].is_null())
        .collect();
    // `report` shows open and confirmed findings by default, and false positives only add to that.
    if !matches!(
        report.filters["state"].as_str(),
        None | Some("open,confirmed" | "open,confirmed,retest_pending" | "all")
    ) {
        narrowed.push("state");
    }
    if !narrowed.is_empty() {
        warnings.push(format!(
            "{} was written with filters ({}): findings they left out count as absent from it",
            path.display(),
            narrowed.join(", ")
        ));
    }
    let items = report
        .alerts
        .into_iter()
        .flat_map(|a| {
            let (alert_ref, name, rule_id) = (a.alert_ref, a.name, a.rule_id);
            a.instances.into_iter().map(move |i| Item {
                id: None,
                alert_ref: alert_ref.clone(),
                name: name.clone(),
                risk: i.risk,
                confidence: i.confidence,
                source: i.source,
                method: i.method,
                url: i.url,
                param: i.param,
                state: i.state,
                origin: i.origin,
                rule_id,
                fingerprint: i.fingerprint.filter(|f| !f.trim().is_empty()),
                earlier: Vec::new(),
            })
        })
        .collect();
    let tombstones = report.filters["state"].as_str() == Some("all");
    Ok(LoadedSet { items, warnings, tombstones })
}

/// Findings to copy marks from (`findings mark --from`): a `report json`, as [`load_set`] reads it,
/// or a list of `{"alert_ref", "url", "method", "param", "state"}` (method GET, param empty and
/// state false_positive when left out), such as a team's list of known false positives.
pub fn load_marks(path: &Path) -> Result<LoadedSet> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("findings file {}", path.display())));
        }
        Err(e) => return Err(e.into()),
    };
    if !bytes.trim_ascii_start().starts_with(b"[") {
        let mut set = load_set(path)?;
        // Reports leave false positives, accepted risks and fixed findings out unless --state
        // all: a file without them has none of those marks to copy.
        if !set.tombstones {
            set.warnings.push(format!(
                "{} wasn't written with --state all, so it has no false positives, accepted risks or fixed \
                 findings to copy marks from",
                path.display()
            ));
        }
        return Ok(set);
    }
    let list: Vec<Mark> = serde_json::from_slice(&bytes).map_err(|e| {
        Error::InvalidInput(format!("{}: not a list of findings ({{alert_ref, url, ...}}): {e}", path.display()))
    })?;
    let mut items = Vec::with_capacity(list.len());
    for m in list {
        if !matches!(m.state.as_str(), "open" | "confirmed" | FALSE_POSITIVE | ACCEPTED_RISK) {
            return Err(Error::InvalidInput(format!(
                "{}: state {:?} for {} {}: give open, confirmed, false_positive, or accepted_risk",
                path.display(),
                m.state,
                m.alert_ref,
                m.url
            )));
        }
        items.push(Item {
            id: None,
            name: m.alert_ref.clone(),
            alert_ref: m.alert_ref,
            risk: String::new(),
            confidence: String::new(),
            source: String::new(),
            method: m.method.to_ascii_uppercase(),
            url: m.url,
            param: m.param,
            state: m.state,
            origin: None,
            rule_id: None,
            fingerprint: None,
            earlier: Vec::new(),
        });
    }
    Ok(LoadedSet { items, warnings: vec![], tombstones: false })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    alert_ref: String,
    url: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    param: String,
    #[serde(default = "default_mark")]
    state: String,
    /// Why, for whoever keeps the list; not copied onto the finding.
    #[serde(default, rename = "note")]
    _note: Option<String>,
}

fn default_method() -> String {
    "GET".into()
}

fn default_mark() -> String {
    FALSE_POSITIVE.into()
}

/// A mark to give one of the project's findings.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MarkChange {
    pub id: i64,
    pub alert_ref: String,
    pub url: String,
    pub from: String,
    pub to: String,
}

/// The marks `marks` gives the project's findings with the same key: `state` for every match when
/// given, else each one's own state where it is confirmed or false_positive (an open finding in a
/// report carries no mark). Removed findings, and those that already have the state, are left as
/// they are. Also returns how many of `marks` matched none of the project's findings.
pub fn plan_marks(store: &Store, marks: &[Item], state: Option<&str>) -> Result<(Vec<MarkChange>, usize)> {
    let mut want: HashMap<String, &str> = HashMap::new();
    for m in marks.iter().filter(|m| !m.removed()) {
        let to = match state {
            Some(s) => s,
            None if m.dismissed() || m.state == "confirmed" => m.state.as_str(),
            None => continue,
        };
        // The same finding twice with different marks: a false positive wins, as in
        // `rekey_findings`, then an accepted risk.
        let e = want.entry(m.key()).or_insert(to);
        if to == FALSE_POSITIVE || (to == ACCEPTED_RISK && *e != FALSE_POSITIVE) {
            *e = to;
        }
    }
    let mut changes = Vec::new();
    let mut matched = HashSet::new();
    for f in project_items(store)?.into_iter().filter(|f| !f.removed()) {
        let key = f.key();
        let Some(&to) = want.get(&key) else { continue };
        matched.insert(key);
        if f.state != to {
            changes.push(MarkChange {
                id: f.id.unwrap_or_default(),
                alert_ref: f.alert_ref,
                url: f.url,
                from: f.state,
                to: to.into(),
            });
        }
    }
    changes.sort_by_key(|c| c.id);
    Ok((changes, want.len() - matched.len()))
}

/// The parts of a `report json` that identify its findings.
#[derive(Deserialize)]
struct SavedReport {
    #[serde(default)]
    filters: Value,
    summary: SavedSummary,
    alerts: Vec<SavedAlert>,
}

#[derive(Deserialize)]
struct SavedSummary {
    truncated: bool,
}

#[derive(Deserialize)]
struct SavedAlert {
    alert_ref: String,
    /// Absent from reports written before they had it.
    #[serde(default)]
    rule_id: Option<i64>,
    name: String,
    instances: Vec<SavedInstance>,
}

#[derive(Deserialize)]
struct SavedInstance {
    risk: String,
    confidence: String,
    source: String,
    method: String,
    url: String,
    param: String,
    state: String,
    /// Absent from reports written before origins were kept.
    #[serde(default)]
    origin: Option<String>,
    /// Absent from reports written before fingerprints were kept.
    #[serde(default)]
    fingerprint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Capture;
    use crate::http::Target;
    use crate::scan::passive;
    use crate::scan::report::{self, ReportKind, ReportOptions};

    fn f(alert_ref: &str, url: &str, risk: &str, state: &str) -> Item {
        Item {
            id: None,
            alert_ref: alert_ref.into(),
            name: alert_ref.into(),
            risk: risk.into(),
            confidence: "medium".into(),
            source: "active".into(),
            method: "GET".into(),
            url: url.into(),
            param: String::new(),
            state: state.into(),
            origin: None,
            rule_id: alert_ref.parse().ok(),
            fingerprint: None,
            earlier: Vec::new(),
        }
    }

    fn urls(list: &[Item]) -> Vec<&str> {
        list.iter().map(|f| f.url.as_str()).collect()
    }

    #[test]
    fn sets_compare_by_identity() {
        let c = compare_sets(
            vec![f("1", "http://a/same?x=1", "high", "open"), f("1", "http://a/gone", "low", "open")],
            vec![
                f("1", "http://a/same?x=2", "high", "open"), // The query isn't part of the identity.
                f("1", "http://a/fresh", "medium", "open"),
                f("2", "http://a/same", "low", "open"), // Another alert on the same URL.
            ],
        );
        assert_eq!(urls(&c.unchanged), ["http://a/same?x=2"]);
        assert_eq!(urls(&c.new), ["http://a/fresh", "http://a/same"]);
        assert_eq!(urls(&c.fixed), ["http://a/gone"]);
    }

    #[test]
    fn false_positive_marks_survive_either_side() {
        // Triaged in the baseline, rediscovered open here: stays a false positive.
        let c =
            compare_sets(vec![f("1", "http://a/", "high", FALSE_POSITIVE)], vec![f("1", "http://a/", "high", "open")]);
        assert!(c.unchanged[0].false_positive());
        assert!(c.gate(Risk::Info, false).is_empty());
        // Marked here: still found, so not fixed.
        let c =
            compare_sets(vec![f("1", "http://a/", "high", "open")], vec![f("1", "http://a/", "high", FALSE_POSITIVE)]);
        assert!(c.fixed.is_empty());
        assert!(c.unchanged[0].false_positive());
        assert!(c.gate(Risk::Info, false).is_empty());
    }

    #[test]
    fn gate_is_at_or_above_and_can_be_new_only() {
        let c = compare_sets(
            vec![f("1", "http://a/old", "high", "open"), f("1", "http://a/fixed", "high", "open")],
            vec![
                f("1", "http://a/old", "high", "open"),
                f("1", "http://a/m", "medium", "confirmed"),
                f("1", "http://a/l", "low", "open"),
                f("1", "http://a/fp", "high", FALSE_POSITIVE),
            ],
        );
        let hits = |risk, new_only| c.gate(risk, new_only).iter().map(|f| f.url.as_str()).collect::<Vec<_>>();
        assert_eq!(hits(Risk::High, false), ["http://a/old"]);
        assert!(hits(Risk::High, true).is_empty());
        assert_eq!(hits(Risk::Medium, true), ["http://a/m"]);
        assert_eq!(hits(Risk::Low, true), ["http://a/m", "http://a/l"]);
        // A risk from a file that this build doesn't know can't slip through.
        let odd = compare_sets(vec![], vec![f("1", "http://a/", "catastrophic", "open")]);
        assert_eq!(odd.gate(Risk::Critical, true).len(), 1);
    }

    fn scope() -> ScanScope {
        ScanScope {
            start: "2026-10-22T10:00:00.000Z".into(),
            end: Some("2026-10-22T11:00:00.000Z".into()),
            origins: Some(vec!["http://a.test".into()]),
            rules: Some(vec![40018]),
            ported_rules: true,
            ..Default::default()
        }
    }

    // id, first seen, last seen, source, rule, alert, url.
    const BEFORE: &str = "2026-10-21T09:00:00.000Z";
    const DURING: &str = "2026-10-22T10:10:00.000Z";
    const AFTER: &str = "2026-10-22T12:00:00.000Z";
    const ROWS: &[(i64, &str, &str, &str, i64, &str, &str)] = &[
        (1, DURING, DURING, "active", 40018, "40018", "http://a.test/x"), // First seen by the scan.
        (2, BEFORE, DURING, "active", 40018, "40018", "http://a.test/"),  // Seen before and again.
        (3, BEFORE, BEFORE, "active", 40018, "40018", "http://a.test/y?q=1"), // Not seen again: gone.
        (4, BEFORE, BEFORE, "active", 40018, "40018", "http://a.test:8080/"), // Another service on the host.
        (5, BEFORE, BEFORE, "active", 10020, "10020", "http://a.test/"),  // A rule the scan didn't run.
        (6, BEFORE, BEFORE, "passive", 10020, "10020", "http://a.test/"), // Passive, scan didn't crawl.
        (7, AFTER, AFTER, "active", 40018, "40018", "http://a.test/"),    // After the scan.
        (8, BEFORE, BEFORE, "active", 0, "check:cve-1", "http://a.test/"), // A declarative check.
        (9, DURING, DURING, "manual", 0, "manual:idor", "http://a.test/x"), // Added by hand during the scan.
        (10, BEFORE, DURING, "manual", 0, "manual:idor", "http://a.test/"), // Linked to a request it sent.
        (11, BEFORE, BEFORE, "manual", 0, "manual:idor", "http://a.test/y"), // On a site it covered.
    ];

    fn seen(s: &ScanScope, id: i64) -> Seen {
        seen_at(s, id, "medium")
    }

    fn seen_at(s: &ScanScope, id: i64, confidence: &str) -> Seen {
        let r = ROWS.iter().find(|r| r.0 == id).unwrap();
        s.classify(&Sighting {
            time: r.1,
            last: r.2,
            source: r.3,
            rule_id: r.4,
            alert_ref: r.5,
            method: "GET",
            url: r.6,
            param: "",
            confidence,
        })
    }

    fn all(s: &ScanScope) -> Vec<Seen> {
        ROWS.iter().map(|r| seen(s, r.0)).collect()
    }

    /// A finding from a file is fixed only where the scan covered it, as one in the project is.
    #[test]
    fn findings_from_a_file_are_covered_like_the_projects() {
        let s = scope();
        assert!(s.covers_item(&f("40018", "http://a.test/y", "high", "open")));
        // Another service, a rule the scan didn't run, a check it didn't name, one added by hand.
        assert!(!s.covers_item(&f("40018", "http://a.test:8080/", "high", "open")));
        assert!(!s.covers_item(&f("10020", "http://a.test/", "high", "open")));
        assert!(!s.covers_item(&f("check:cve-1", "http://a.test/", "high", "open")));
        // Nor is a script check's finding, whose rule id is 0 as Directory Browsing's is, unless
        // the scan says it covered that script.
        let mut item = f("active-script:mine:x", "http://a.test/", "high", "open");
        // Covered or not, only where it was tested again: the same method, URL and point.
        let at = |name: &str, method: &str, url: &str, param: &str| ScanScope {
            scripts: vec![name.into()],
            tested: [script::tested_key(name, method, url, param)].into(),
            // Not even a scan of picked requests needs a whole site for this.
            origins: Some(vec![]),
            ..s.clone()
        };
        let (method, param) = (item.method.clone(), item.param.clone());
        for rule_id in [None, Some(0)] {
            item.rule_id = rule_id;
            assert!(!s.covers_item(&item), "{rule_id:?}");
            assert!(!ScanScope { scripts: vec!["mine".into()], ..s.clone() }.covers_item(&item));
            assert!(at("mine", &method, "http://a.test/?x=1", &param).covers_item(&item));
            assert!(!at("mine2", &method, "http://a.test/", &param).covers_item(&item));
            assert!(!at("mine", "PUT", "http://a.test/", &param).covers_item(&item));
            assert!(!at("mine", &method, "http://a.test/other", &param).covers_item(&item));
            assert!(!at("mine", &method, "http://b.test/", &param).covers_item(&item));
            assert!(!at("mine", &method, "http://a.test/", "cookie:q").covers_item(&item));
            let high = ScanScope { threshold: Threshold::High, ..at("mine", &method, "http://a.test/", &param) };
            assert_eq!(high.covers_item(&item), item.confidence == "high");
        }
        assert!(!s
            .covers_item(&Item { source: MANUAL_SOURCE.into(), ..f("manual:idor", "http://a.test/", "high", "open") }));
        // An older report without rule ids: covered only by a scan of every rule.
        let old = Item { rule_id: None, ..f("40018", "http://a.test/y", "high", "open") };
        assert!(!s.covers_item(&old));
        assert!(ScanScope { rules: None, ..scope() }.covers_item(&old));
        assert!(!ScanScope { rules: None, exclude_rules: vec![1], ..scope() }.covers_item(&old));
        // Passive findings need a crawl of every rule, with or without the id.
        let passive = Item { source: "passive".into(), rule_id: None, ..f("10020", "http://a.test/", "low", "open") };
        assert!(!s.covers_item(&passive));
        assert!(ScanScope { rules: None, crawled: true, ..scope() }.covers_item(&passive));
    }

    #[test]
    fn findings_are_new_still_gone_or_outside_the_scan() {
        use Seen::*;
        assert_eq!(all(&scope()), [New, Still, Gone, Other, Other, Other, Other, Other, Other, Other, Other]);
        // A crawl with every rule covers passive findings and every active rule on the site,
        // not checks it didn't run.
        let crawl = ScanScope { rules: None, crawled: true, ..scope() };
        assert_eq!(all(&crawl), [New, Still, Gone, Other, Gone, Gone, Other, Other, Other, Other, Other]);
        // Whatever a scan covered, findings added by hand stay outside it.
        let everything = ScanScope { origins: None, rules: None, crawled: true, end: None, ..scope() };
        assert_eq!([seen(&everything, 9), seen(&everything, 10), seen(&everything, 11)], [Other, Other, Other]);
        // Excluded rules, and ported rules under --no-rules, aren't covered; the checks named are.
        assert_eq!(seen(&ScanScope { rules: None, exclude_rules: vec![40018], ..scope() }, 3), Other);
        let checks_only = ScanScope { rules: None, ported_rules: false, check_ids: vec!["cve-1".into()], ..scope() };
        assert_eq!([seen(&checks_only, 3), seen(&checks_only, 5), seen(&checks_only, 8)], [Other, Other, Gone]);
        // A scan of picked requests covers no site; one of everything recorded covers every site.
        assert_eq!(seen(&ScanScope { origins: Some(vec![]), ..scope() }, 3), Other);
        assert_eq!(seen(&ScanScope { origins: None, ..scope() }, 4), Gone);
        // While a scan runs nothing is after its end.
        assert_eq!(seen(&ScanScope { end: None, ..scope() }, 7), New);
        // A finding below the threshold its rule ran at wasn't looked for.
        let high = ScanScope { threshold: Threshold::High, ..scope() };
        assert_eq!([seen_at(&high, 3, "medium"), seen_at(&high, 3, "high")], [Other, Gone]);
        let own = ScanScope { rule_thresholds: [(40018, Threshold::Medium)].into(), ..high };
        assert_eq!([seen_at(&own, 3, "low"), seen_at(&own, 3, "medium")], [Other, Gone]);
        // Found again, it is still seen whatever its confidence.
        assert_eq!(seen_at(&own, 2, "low"), Still);
        // A check named by id has the scan's threshold.
        let checks = ScanScope { rules: None, ported_rules: false, check_ids: vec!["cve-1".into()], ..scope() };
        let strict = ScanScope { threshold: Threshold::High, ..checks.clone() };
        assert_eq!(
            [seen_at(&checks, 8, "medium"), seen_at(&strict, 8, "medium"), seen_at(&strict, 8, "high")],
            [Gone, Other, Gone]
        );
    }

    #[test]
    fn new_after_an_earlier_scan_counts_what_a_failed_run_saw_first() {
        use Seen::*;
        let after = |end: &str| ScanScope { new_after: Some(end.into()), ..scope() };
        // An earlier scan that ended before /'s first sighting: found again, it is new; not
        // found again, still gone.
        assert_eq!(
            all(&after("2026-10-21T08:00:00.000Z")),
            [New, New, Gone, Other, Other, Other, Other, Other, Other, Other, Other]
        );
        // One that ended as it was first seen found it: unchanged, as without.
        assert_eq!(seen(&after(BEFORE), 2), Still);
        assert_eq!(all(&after("2026-10-21T10:00:00.000Z")), all(&scope()));
    }

    fn store_with_findings() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        let target = Target { scheme: "http".into(), host: "app.test".into(), port: 80 };
        let req = b"GET /a?q=1 HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: PHP/5.1\r\nContent-Length: 13\r\n\r\n<html></html>";
        s.record(&Capture::new("send", &target, req, Some(resp), Some(5), None)).unwrap();
        passive::scan_pending(&mut s).unwrap();
        s
    }

    fn temp(name: &str, content: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bp-compare-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f");
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn a_saved_report_loads_as_the_same_findings() {
        let mut s = store_with_findings();
        // A session id in the path: the redacted report's URL differs from the project's.
        let target = Target { scheme: "http".into(), host: "app.test".into(), port: 80 };
        let req = b"GET /b;jsessionid=ABCDEF123456 HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: PHP/5.1\r\nContent-Length: 13\r\n\r\n<html></html>";
        s.record(&Capture::new("send", &target, req, Some(resp), Some(5), None)).unwrap();
        passive::scan_pending(&mut s).unwrap();
        let live = project_items(&s).unwrap();
        assert!(!live.is_empty());
        let r = report::build(&s, &ReportOptions::default()).unwrap();
        let text = report::render(&r, ReportKind::Json);
        assert!(!text.contains("ABCDEF123456") && r.summary.redacted.unwrap() > 0);

        // Both the file `report --output` writes and a captured envelope.
        let file = temp("report", text.as_bytes());
        let envelope = format!(r#"{{"ok":true,"command":"report","data":{text}}}"#);
        for path in [file, temp("envelope", envelope.as_bytes())] {
            let set = load_set(&path).unwrap();
            assert!(set.warnings.is_empty(), "{:?}", set.warnings);
            let c = compare_sets(set.items, live.clone());
            assert!(c.new.is_empty() && c.fixed.is_empty(), "{c:?}");
            assert_eq!(c.unchanged.len(), live.len());
        }
    }

    #[test]
    fn a_cut_or_narrowed_report_is_not_taken_at_face_value() {
        let s = store_with_findings();
        let cut = report::build(&s, &ReportOptions { limit: 1, ..Default::default() }).unwrap();
        assert!(cut.summary.truncated);
        let path = temp("cut", report::render(&cut, ReportKind::Json).as_bytes());
        assert!(matches!(load_set(&path), Err(Error::InvalidInput(_))));

        let mut opts = ReportOptions::default();
        opts.filter.min_risk = Some(Risk::Low);
        let narrowed = report::build(&s, &opts).unwrap();
        let path = temp("narrowed", report::render(&narrowed, ReportKind::Json).as_bytes());
        assert!(load_set(&path).unwrap().warnings[0].contains("min_risk"));

        let mut opts = ReportOptions::default();
        opts.filter.state = Some("confirmed".into());
        let path = temp("state", report::render(&report::build(&s, &opts).unwrap(), ReportKind::Json).as_bytes());
        assert!(load_set(&path).unwrap().warnings[0].contains("state"));
        opts.filter.state = Some("all".into());
        let path = temp("state-all", report::render(&report::build(&s, &opts).unwrap(), ReportKind::Json).as_bytes());
        assert!(load_set(&path).unwrap().warnings.is_empty());
        // Only --state all keeps the tombstones of removed findings added by hand.
        assert!(load_set(&path).unwrap().tombstones);
        let path = temp(
            "default",
            report::render(&report::build(&s, &ReportOptions::default()).unwrap(), ReportKind::Json).as_bytes(),
        );
        assert!(!load_set(&path).unwrap().tombstones);
    }

    #[test]
    fn bad_files_fail_without_quoting_them() {
        for (name, content) in
            [("empty", ""), ("text", "secret"), ("string", "\"secret\""), ("other", r#"{"a":"secret"}"#)]
        {
            let e = load_set(&temp(name, content.as_bytes())).unwrap_err();
            assert!(matches!(e, Error::InvalidInput(_)), "{e}");
            assert!(!e.to_string().contains("secret"), "{e}");
        }
        assert!(matches!(load_set(Path::new("/no/such/file")), Err(Error::NotFound(_))));
        let e = load_set(&temp("sqlite", b"SQLite format 3\0rest")).unwrap_err();
        assert!(e.to_string().contains("report json"), "{e}");
    }

    #[test]
    fn compare_scan_reads_the_project() {
        let s = store_with_findings();
        let total = project_items(&s).unwrap().len();
        // Everything recorded so far is before a scan starting in the future, and passive
        // findings count as covered when it crawled.
        let later = ScanScope {
            start: "2999-01-01T00:00:00.000Z".into(),
            crawled: true,
            ported_rules: true,
            ..Default::default()
        };
        let c = compare_scan(&s, &later).unwrap();
        assert_eq!((c.new.len(), c.unchanged.len(), c.fixed.len(), c.other), (0, 0, total, 0));
        assert!(c.fixed[0].id.is_some());
        // And all of it is inside a window from the start of time.
        let c =
            compare_scan(&s, &ScanScope { start: "2000-01-01T00:00:00.000Z".into(), ..Default::default() }).unwrap();
        assert_eq!((c.new.len(), c.fixed.len()), (total, 0));
    }

    #[test]
    fn a_scan_keeps_the_sets_accepted_risks_as_well_as_its_false_positives() {
        let s = store_with_findings();
        let live = project_items(&s).unwrap();
        assert!(live.len() >= 2, "{live:?}");
        let mut known = live.clone();
        known[0].state = ACCEPTED_RISK.into();
        known[1].state = FALSE_POSITIVE.into();
        let (accepted, false_positive) = (known[0].key(), known[1].key());
        let window = ScanScope { start: "2000-01-01T00:00:00.000Z".into(), ..Default::default() };
        let c = compare_scan_with_set(&s, &window, known.clone()).unwrap();
        assert_eq!(c.unchanged.len(), live.len(), "{c:?}");
        let state = |key: &str| c.unchanged.iter().find(|f| f.key() == key).map(|f| f.state.clone());
        assert_eq!(state(&accepted).as_deref(), Some(ACCEPTED_RISK));
        assert_eq!(state(&false_positive).as_deref(), Some(FALSE_POSITIVE));
        // The gate counts what the set alone would.
        let gated = |c: &Comparison| c.gate(Risk::Info, false).iter().map(|f| f.key()).collect::<HashSet<_>>();
        assert_eq!(gated(&c), gated(&compare_sets(known, live.clone())));
        assert_eq!(gated(&c).len(), live.len() - 2);
    }

    #[test]
    fn findings_added_by_hand_are_outside_scans_but_in_sets() {
        let mut s = store_with_findings();
        let scanned = project_items(&s).unwrap();
        let manual = crate::scan::findings_db::ManualFinding {
            title: "IDOR on orders".into(),
            risk: Risk::High,
            confidence: crate::scan::Confidence::High,
            url: None,
            method: None,
            param: "id".into(),
            evidence: String::new(),
            description: String::new(),
            solution: String::new(),
            cwe: None,
            history: vec![1],
            replace_text: false,
        };
        s.finding_add(&manual).unwrap();
        // No scan finds it, so it is never fixed and never trips a --scan gate.
        let window = ScanScope { start: "2000-01-01T00:00:00.000Z".into(), ..Default::default() };
        let later =
            ScanScope { start: "2999-01-01T00:00:00.000Z".into(), crawled: true, ported_rules: true, ..window.clone() };
        for scope in [window, later] {
            let c = compare_scan(&s, &scope).unwrap();
            assert_eq!(c.other, 1, "{c:?}");
            assert!(c.new.iter().chain(&c.unchanged).chain(&c.fixed).all(|f| f.source != "manual"));
        }
        // Against a saved set it is new until a baseline has it, and the plain gate sees it.
        let c = compare_sets(scanned.clone(), project_items(&s).unwrap());
        assert_eq!((c.new.len(), c.new[0].source.as_str()), (1, "manual"));
        assert_eq!(c.gate(Risk::High, true).len(), 1);
        let c = compare_sets(project_items(&s).unwrap(), scanned.clone());
        assert_eq!(c.fixed.len(), 1);
    }

    #[test]
    fn a_removed_finding_is_removed_not_fixed() {
        let mut s = store_with_findings();
        let scanned = project_items(&s).unwrap();
        let manual = |param: &str| crate::scan::findings_db::ManualFinding {
            title: "IDOR on orders".into(),
            risk: Risk::High,
            confidence: crate::scan::Confidence::High,
            url: Some("http://a.test/orders/7".into()),
            method: None,
            param: param.into(),
            evidence: String::new(),
            description: String::new(),
            solution: String::new(),
            cwe: None,
            history: vec![],
            replace_text: false,
        };
        let id = s.finding_add(&manual("id")).unwrap();
        let other = s.finding_add(&manual("owner")).unwrap();
        let baseline = project_items(&s).unwrap();
        s.findings_remove(&[id]).unwrap();
        let c = compare_sets(baseline.clone(), project_items(&s).unwrap());
        assert!(c.fixed.is_empty(), "{c:?}");
        assert_eq!(c.removed.iter().map(|f| (f.id, f.state.as_str())).collect::<Vec<_>>(), [(Some(id), "removed")]);
        assert!(c.gate(Risk::Info, false).iter().all(|f| f.id != Some(id)));
        assert!(c.unchanged.iter().any(|f| f.id == Some(other)));
        // A tombstone in the baseline isn't a finding there: added again, the issue is new.
        let with_tombstone = project_items(&s).unwrap();
        let again = s.finding_add(&manual("id")).unwrap();
        let c = compare_sets(with_tombstone.clone(), project_items(&s).unwrap());
        assert_eq!((c.new.len(), c.new[0].id), (1, Some(again)));
        assert!(c.removed.is_empty() && c.fixed.is_empty(), "{c:?}");
        // Against the first baseline, the finding added again is unchanged; its tombstone isn't counted.
        let c = compare_sets(baseline, project_items(&s).unwrap());
        assert!(c.removed.is_empty() && c.fixed.is_empty(), "{c:?}");
        assert!(c.unchanged.iter().any(|f| f.id == Some(again)));
        // Tombstones that no baseline had say nothing, and no scan sees them.
        let c = compare_sets(scanned, with_tombstone);
        assert!(c.removed.is_empty() && c.new.iter().all(|f| f.id != Some(id)), "{c:?}");
        let window = ScanScope { start: "2000-01-01T00:00:00.000Z".into(), ..Default::default() };
        let c = compare_scan(&s, &window).unwrap();
        assert_eq!(c.other, 2, "{c:?}");
    }
}
