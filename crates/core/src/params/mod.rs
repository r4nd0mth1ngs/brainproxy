//! Parameter mining: the query and body parameters, headers and cookies a page reads that
//! nothing on the site shows.
//!
//! Many names go in one request, each with a value of its own. What decides is always a
//! comparison with names that are made up on the spot:
//!
//! 1. **Calibrate.** Requests with made-up names, one and a whole batch of them, show what the
//!    page does with any name at all: what varies by itself, how often a value is sent back,
//!    and how many names a request may carry. Only what stays the same is compared.
//! 2. **Search.** A value that comes back names its parameter. Any other change halves the
//!    batch until one name is left. There are two rounds: a random value, then `1` (`true`
//!    in JSON), which is what switches such as `debug` look for.
//! 3. **Confirm.** Each name is sent alone, twice, next to a made-up one of the same length.
//!    It counts only if it changes the page both times and the made-up name never does.
//! 4. **Cache.** For GET and HEAD, whether a response changed by the name is served to a
//!    request without it: an unkeyed input, the root of web cache poisoning.
//!
//! Each GET and HEAD has a random query parameter, so that a cache in front of the site keeps
//! the guesses under URLs nobody else asks for. Where the cache ignores the query string, that
//! doesn't hold and other visitors could be served the guesses: nothing is mined there.

mod names;
mod probe;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use probe::{build, describe, Feature, Given, Pair, Print, Profile};
pub use probe::{Echo, Place};

use crate::auth::AuthSession;
use crate::error::{Error, Result};
use crate::http::{Client, RawRequest, SendOptions, Target};
use crate::jobs::JobControl;
use crate::scan::active::{rand_u64, Limiter, Response};
use crate::sent::Rows;
use crate::session::Tool;
use crate::store::Store;

/// The history source of the requests sent.
pub const SOURCE: &str = "params";

/// The fewest names a request is calibrated down to.
const SMALLEST: usize = 8;
/// How often a place is calibrated again because the page changed under it.
const RECALIBRATIONS: usize = 3;
/// Failed requests after which the run gives up.
const MOST_ERRORS: usize = 50;
/// Waits for a server that asks to slow down (429, 503), and the longest one.
const PATIENCE: u32 = 3;
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// Statuses of a request that was turned away rather than answered.
const TURNED_AWAY: &[u16] = &[403, 406, 429, 451, 501];

#[derive(Clone)]
pub struct ParamsConfig {
    /// Where to guess; None is everywhere the request allows.
    pub places: Option<Vec<Place>>,
    /// Names to guess in place of the built-in lists.
    pub names: Option<Vec<String>>,
    /// Also guess the names the site's recorded requests and responses use.
    pub site_names: bool,
    /// Also guess names that sound like they destroy something (`delete`, `logout`).
    pub allow_destructive: bool,
    pub concurrency: usize,
    pub rate: Option<f64>,
    pub max_requests: usize,
    pub max_duration: Option<Duration>,
    pub send: SendOptions,
    pub auth: Option<Arc<AuthSession>>,
}

/// One parameter found.
#[derive(Debug, Clone, Serialize)]
pub struct Found {
    pub name: String,
    pub place: Place,
    /// The value it was found with.
    pub value: String,
    /// What it does to the response, in words.
    pub effects: Vec<String>,
    /// How often its value comes back, and the text around it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reflected: Option<Echo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Whether a cache serves its effect to requests without it; None when that wasn't tested.
    pub unkeyed: Option<bool>,
    /// `site` (seen in the project's history) or `wordlist`.
    pub from: &'static str,
    /// The request with the name, and the one next to it with a made-up name.
    pub history_id: Option<i64>,
    pub control_history_id: Option<i64>,
    #[serde(skip)]
    given: Option<Given>,
    #[serde(skip)]
    changes: Vec<Feature>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PlaceSummary {
    pub place: String,
    /// `done`, `partial` or `skipped`.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub names: usize,
    pub names_per_request: usize,
    /// The page sends any value back at this place, so coming back alone says nothing.
    pub reflects_anything: bool,
    /// The page differs each time: only its status, headers and reflected values were compared.
    pub varies: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CacheSummary {
    /// Whether a cache was seen to answer.
    pub seen: bool,
    /// The cache ignores the query string, so nothing was mined (see the module docs).
    pub ignores_query: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ParamsSummary {
    pub method: String,
    pub url: String,
    pub found: Vec<Found>,
    /// Names that got the request turned away (403, 406, ...): often a filter that matches the
    /// name rather than a parameter.
    pub blocked: Vec<Found>,
    /// Names that changed the page once but couldn't be confirmed, as the page changed too.
    pub unsure: Vec<String>,
    pub places: Vec<PlaceSummary>,
    /// None for a method caches don't store.
    pub cache: Option<CacheSummary>,
    /// Names left out because they sound like they destroy something.
    pub names_left_out: usize,
    pub requests: usize,
    pub errors: usize,
    /// How often the server asked to slow down.
    pub throttled: usize,
    pub stopped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_because: Option<String>,
}

/// Why a request wasn't answered.
enum Fail {
    /// The run is over: stopped, out of time or out of requests.
    Over,
    Error(Error),
}

type Tried<T> = std::result::Result<T, Fail>;

struct Shot {
    print: Print,
    id: Option<i64>,
}

struct Miner {
    request: RawRequest,
    target: Target,
    client: Client,
    auth: Option<Arc<AuthSession>>,
    rows: Rows,
    limiter: Option<Limiter>,
    slots: Semaphore,
    /// Responses may be cached: every request gets a query parameter of its own.
    cacheable: bool,
    max_requests: usize,
    deadline: Option<Instant>,
    ctl: JobControl,
    sent: AtomicUsize,
    errors: AtomicUsize,
    throttled: AtomicUsize,
}

/// A made-up name of `len` letters, but at least eight, so that no site has it.
fn made_up(place: Place, len: usize) -> String {
    let prefix = if place == Place::Header { "x-" } else { "" };
    let mut n = 0;
    let letters = (0..len.max(8 + prefix.len()) - prefix.len()).map(|i| {
        if i % 12 == 0 {
            n = rand_u64();
        }
        let c = b'a' + (n % 26) as u8;
        n /= 26;
        c as char
    });
    prefix.chars().chain(letters).collect()
}

impl Miner {
    fn over(&self) -> Option<String> {
        if self.ctl.stopped() {
            Some("stopped".into())
        } else if self.deadline.is_some_and(|d| Instant::now() >= d) {
            Some("out of time (--max-minutes)".into())
        } else if self.sent.load(Ordering::Relaxed) >= self.max_requests {
            Some(format!("{} requests sent (--max-requests)", self.max_requests))
        } else if self.errors.load(Ordering::Relaxed) >= MOST_ERRORS {
            Some(format!("{MOST_ERRORS} requests failed"))
        } else {
            None
        }
    }

    async fn shot(&self, place: Place, pairs: &[Pair], buster: Option<&str>) -> Tried<Shot> {
        let own = self.cacheable.then(probe::canary);
        let request = build(&self.request, place, pairs, buster.or(own.as_deref()));
        let mut waits = 0;
        loop {
            let _slot = self.slots.acquire().await.expect("the semaphore is never closed");
            if self.over().is_some() {
                return Err(Fail::Over);
            }
            if let Some(l) = &self.limiter {
                l.wait().await;
            }
            // Again after the wait, and the request claimed in one step: others passed the check
            // above at the same time.
            if self.over().is_some() {
                return Err(Fail::Over);
            }
            if self.sent.fetch_add(1, Ordering::Relaxed) >= self.max_requests {
                self.sent.fetch_sub(1, Ordering::Relaxed);
                return Err(Fail::Over);
            }
            let sent = self.rows.send_with(&self.client, self.auth.as_deref(), Tool::Fuzz, &request, &self.target);
            let (ids, answer) = Box::pin(sent).await;
            let exchange = match answer {
                Ok(ex) => ex,
                Err(e) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    return Err(Fail::Error(e));
                }
            };
            let took = Duration::from_millis(exchange.duration_ms);
            let response = Response::parse(exchange.request, exchange.response, took).map_err(Fail::Error)?;
            if matches!(response.status, 429 | 503) && waits < PATIENCE {
                waits += 1;
                self.throttled.fetch_add(1, Ordering::Relaxed);
                let asked = response.header("retry-after").and_then(|v| v.trim().parse().ok()).map(Duration::from_secs);
                let wait = asked.unwrap_or(Duration::from_secs(1 << waits)).min(LONGEST_WAIT);
                // The slot is held while waiting, so the others slow down too.
                tokio::time::sleep(wait).await;
                continue;
            }
            return Ok(Shot { print: Print::of(&response), id: ids.last().copied() });
        }
    }

    /// One request per group, `slots` at a time; the answers are in the groups' order.
    async fn shots(self: &Arc<Self>, place: Place, groups: &[Vec<Pair>]) -> Vec<Tried<Shot>> {
        let mut running = JoinSet::new();
        for (i, group) in groups.iter().cloned().enumerate() {
            let me = self.clone();
            running.spawn(async move { (i, me.shot(place, &group, None).await) });
        }
        let mut out: Vec<Option<Tried<Shot>>> = groups.iter().map(|_| None).collect();
        while let Some(done) = running.join_next().await {
            if let Ok((i, shot)) = done {
                out[i] = Some(shot);
            }
        }
        let lost = || Err(Fail::Error(Error::Protocol("a mining request ended unexpectedly".into())));
        out.into_iter().map(|s| s.unwrap_or_else(lost)).collect()
    }

    /// Whether a cache answers, and whether it keeps the query string apart.
    async fn cache(&self) -> Tried<CacheSummary> {
        let (one, two) = (probe::canary(), probe::canary());
        let first = self.shot(Place::Query, &[], Some(&one)).await?.print;
        let second = self.shot(Place::Query, &[], Some(&two)).await?.print;
        let again = self.shot(Place::Query, &[], Some(&two)).await?.print;
        // Nobody asked for either URL before, so an answer from the cache was another URL's. One is
        // enough: an empty cache keeps the first answer and gives it to the second. So is an
        // answer that has the other request's value in it.
        // ponytail: a cache that ignores the query, sends no header that says so, and holds a
        // page without its URL in it isn't noticed. Worth another look if one turns up.
        let ignores_query = first.cache_hit || second.cache_hit || second.echoes.contains_key(&one);
        Ok(CacheSummary { seen: first.cache_hit || second.cache_hit || again.cache_hit, ignores_query })
    }

    /// Learns what made-up names do, and how many names a request may carry.
    async fn calibrate(
        self: &Arc<Self>,
        place: Place,
        given: Given,
        like: &[String],
        mut size: usize,
    ) -> Tried<(Profile, usize)> {
        let made = |n: usize, from: usize| -> Vec<Pair> {
            let len = |i: usize| like.get((from + i) % like.len().max(1)).map_or(8, String::len);
            (0..n).map(|i| Pair::new(&made_up(place, len(i)), given)).collect()
        };
        let mut alone = Vec::new();
        for shot in self.shots(place, &[made(1, 0), made(1, 1)]).await {
            alone.push(shot?.print);
        }
        let status = alone[0].status;
        loop {
            let mut prints = alone.clone();
            let mut fits = true;
            for shot in self.shots(place, &[made(size, 0), made(size, size), made(size, size * 2)]).await {
                match shot {
                    Ok(s) => prints.push(s.print),
                    Err(Fail::Over) => return Err(Fail::Over),
                    Err(Fail::Error(_)) => fits = false,
                }
            }
            fits &= prints.iter().all(|p| p.status == status);
            if fits || size <= SMALLEST {
                return Ok((Profile::learn(&prints), size));
            }
            size = (size / 2).max(SMALLEST);
        }
    }

    /// The names among `names` that seem to change the page, to be confirmed.
    async fn search(
        self: &Arc<Self>,
        place: Place,
        given: Given,
        names: &[String],
        size: &mut usize,
    ) -> Tried<(Vec<String>, Profile, bool)> {
        let (mut profile, fits) = self.calibrate(place, given, names, *size).await?;
        *size = fits;
        let mut suspects = Vec::new();
        let mut recalibrated = 0;
        let pairs = |names: &[String]| names.iter().map(|n| Pair::new(n, given)).collect::<Vec<_>>();
        let mut groups: Vec<Vec<Pair>> = names.chunks(*size).map(pairs).collect();
        while !groups.is_empty() {
            let shots = self.shots(place, &groups).await;
            let mut next: Vec<Vec<Pair>> = Vec::new();
            let mut changed = 0;
            for (group, shot) in groups.iter().zip(shots) {
                let print = match shot {
                    Ok(s) => s.print,
                    Err(Fail::Over) => return Err(Fail::Over),
                    // One of the names may be why: find it, or do without.
                    Err(Fail::Error(_)) if group.len() > 1 => {
                        next.extend(group.chunks(group.len().div_ceil(2)).map(<[Pair]>::to_vec));
                        continue;
                    }
                    Err(Fail::Error(_)) => continue,
                };
                let (back, rest): (Vec<Pair>, Vec<Pair>) =
                    group.iter().cloned().partition(|p| given == Given::Canary && profile.echoed(&print, &p.value));
                let differs = !profile.changes(&print).is_empty();
                changed += (differs && back.is_empty()) as usize;
                suspects.extend(back.iter().map(|p| p.name.clone()));
                match (differs, rest.len()) {
                    (false, _) | (_, 0) => {}
                    // The names that came back may be the whole change: the rest goes again.
                    _ if !back.is_empty() => next.push(rest),
                    (_, 1) => suspects.push(rest[0].name.clone()),
                    (_, n) => next.extend(rest.chunks(n.div_ceil(2)).map(<[Pair]>::to_vec)),
                }
            }
            // Most of them at once is the page changing, not the names: a made-up name says.
            if changed >= 4 && changed * 2 > groups.len() {
                let control = self.shot(place, &[Pair::new(&made_up(place, 8), given)], None).await?;
                if !profile.changes(&control.print).is_empty() {
                    recalibrated += 1;
                    if recalibrated > RECALIBRATIONS {
                        return Ok((suspects, profile, false));
                    }
                    (profile, *size) = self.calibrate(place, given, names, *size).await?;
                    continue;
                }
            }
            groups = next;
        }
        Ok((suspects, profile, true))
    }

    /// Sends `name` alone, twice, each time next to a made-up name. `Err(true)` when the
    /// made-up name changed the page too, so nothing can be said.
    async fn confirm(
        &self,
        place: Place,
        given: Given,
        name: &str,
        profile: &Profile,
    ) -> Tried<std::result::Result<Found, bool>> {
        let mut found: Option<Found> = None;
        for _ in 0..2 {
            let made = Pair::new(&made_up(place, name.len()), given);
            let control = self.shot(place, std::slice::from_ref(&made), None).await?;
            let pair = Pair::new(name, given);
            let with = self.shot(place, std::slice::from_ref(&pair), None).await?;
            if !profile.changes(&control.print).is_empty() || profile.echoed(&control.print, &made.value) {
                return Ok(Err(true));
            }
            let mut changes = profile.changes(&with.print);
            let mut echoed = given == Given::Canary && profile.echoed(&with.print, &pair.value);
            if let Some(before) = &found {
                changes.retain(|c| before.changes.contains(c));
                echoed &= before.reflected.is_some();
            }
            if changes.is_empty() && !echoed {
                return Ok(Err(false));
            }
            let reflected = echoed.then(|| with.print.echo(&pair.value));
            let mut effects = describe(&changes, &control.print, &with.print);
            if let Some(e) = reflected {
                let at = match (e.headers > profile.echo.headers, e.body > profile.echo.body) {
                    (true, true) => "a response header and the body",
                    (true, false) => "a response header",
                    _ => "the body",
                };
                effects.insert(0, format!("its value comes back in {at}"));
            }
            found = Some(Found {
                name: name.into(),
                place,
                value: if place == Place::Body && given == Given::On && self.json_body() {
                    "true".into()
                } else {
                    pair.value
                },
                effects,
                reflected,
                evidence: reflected.and(with.print.echo_text),
                unkeyed: None,
                from: "wordlist",
                history_id: with.id,
                control_history_id: control.id,
                given: Some(given),
                changes,
            });
        }
        Ok(found.ok_or(false))
    }

    fn json_body(&self) -> bool {
        probe::body_kind(&self.request) == Ok(probe::BodyKind::Json)
    }

    /// Whether a response `found` changed is then served to the same URL without it, twice.
    async fn unkeyed(&self, found: &Found, profile: &Profile) -> Tried<bool> {
        let Some(given) = found.given else { return Ok(false) };
        for _ in 0..2 {
            let url = probe::canary();
            let pair = Pair::new(&found.name, given);
            self.shot(found.place, std::slice::from_ref(&pair), Some(&url)).await?;
            let after = self.shot(found.place, &[], Some(&url)).await?.print;
            let carried = match found.reflected {
                Some(_) => after.echoes.contains_key(&pair.value),
                None => {
                    let changes = profile.changes(&after);
                    // A page that has just changed for everyone isn't a cached one.
                    !changes.is_empty()
                        && found.changes.iter().all(|c| changes.contains(c))
                        && profile.changes(&self.shot(found.place, &[], None).await?.print).is_empty()
                }
            };
            if !carried {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The names to guess at each place, the site's own first, and how many were left out as
/// destructive. `from_site` gets the site's.
fn candidates(
    cfg: &ParamsConfig,
    request: &RawRequest,
    site: &[String],
    places: &[Place],
) -> (BTreeMap<&'static str, Vec<String>>, usize) {
    let mut left_out = HashSet::new();
    let mut out = BTreeMap::new();
    for &place in places {
        let list = if place == Place::Header { "headers" } else { "parameters" };
        let builtin = || crate::wordlists::get(list).into_iter().flatten().map(str::to_string).collect::<Vec<_>>();
        let words = cfg.names.clone().unwrap_or_else(builtin);
        // A site's parameter names tell nothing about its headers.
        let own = site.iter().filter(|_| place != Place::Header).cloned();
        let have = probe::present(request, place);
        // Case matters in a parameter's name, not in a header's.
        let key = |n: &str| if place == Place::Header { n.to_ascii_lowercase() } else { n.to_string() };
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        for n in own.chain(words) {
            let n = n.trim().to_string();
            if !names::usable(&n, place) || have.contains(&n.to_ascii_lowercase()) || !seen.insert(key(&n)) {
                continue;
            }
            if !cfg.allow_destructive && names::destructive(&n) {
                left_out.insert(n);
                continue;
            }
            names.push(n);
        }
        out.insert(place.as_str(), names);
    }
    (out, left_out.len())
}

/// Mines `request` for parameters. Every request sent is in history (source [`SOURCE`]).
pub async fn run(
    project: &Path,
    request: RawRequest,
    target: Target,
    cfg: ParamsConfig,
    ctl: JobControl,
) -> Result<ParamsSummary> {
    let head = request.head()?;
    let site = match cfg.site_names {
        true => names::from_history(&Store::open(project)?, &target.host)?,
        false => Vec::new(),
    };
    let asked = cfg.places.clone().unwrap_or_else(|| Place::ALL.to_vec());
    let (mut names, left_out) = candidates(&cfg, &request, &site, &asked);
    let site: BTreeSet<String> = site.into_iter().collect();

    if let Some(a) = &cfg.auth {
        a.ensure().await?;
    }
    let (save, writer) = crate::crawl::spawn_writer(project)?;
    let client = Client::new(cfg.send.clone());
    let miner = Arc::new(Miner {
        rows: crate::crawl::rows(SOURCE, &save).sent_by(&client),
        cacheable: matches!(head.method.as_str(), "GET" | "HEAD"),
        request,
        target,
        client,
        auth: cfg.auth.clone(),
        limiter: Limiter::new(cfg.rate),
        slots: Semaphore::new(cfg.concurrency.clamp(1, 100)),
        max_requests: cfg.max_requests,
        deadline: cfg.max_duration.and_then(|d| Instant::now().checked_add(d)),
        ctl: ctl.clone(),
        sent: AtomicUsize::new(0),
        errors: AtomicUsize::new(0),
        throttled: AtomicUsize::new(0),
    });
    drop(save);

    let mut out = ParamsSummary {
        method: head.method.clone(),
        url: if head.target.starts_with('/') {
            format!("{}{}", miner.target.origin(), head.target)
        } else {
            head.target.clone()
        },
        names_left_out: left_out,
        ..Default::default()
    };
    let mined = mine(&miner, &asked, &mut names, &site, &mut out).await;
    out.requests = miner.sent.load(Ordering::Relaxed);
    out.errors = miner.errors.load(Ordering::Relaxed);
    out.throttled = miner.throttled.load(Ordering::Relaxed);
    if matches!(mined, Err(Fail::Over)) {
        out.stopped = true;
        out.stopped_because = miner.over();
    }
    // Its rows hold the writer's queue open.
    drop(miner);
    crate::crawl::join_writer(writer).await?;
    match mined {
        Err(Fail::Error(e)) => Err(e),
        _ => Ok(out),
    }
}

async fn mine(
    miner: &Arc<Miner>,
    asked: &[Place],
    names: &mut BTreeMap<&'static str, Vec<String>>,
    site: &BTreeSet<String>,
    out: &mut ParamsSummary,
) -> Tried<()> {
    let skipped = |p: &Place, why: String| PlaceSummary {
        place: p.as_str().into(),
        state: "skipped",
        reason: Some(why),
        ..Default::default()
    };
    if miner.cacheable {
        let cache = miner.cache().await?;
        out.cache = Some(cache.clone());
        if cache.ignores_query {
            let why = "a cache in front of this page ignores the query string, so it could serve the guesses to \
                       other visitors";
            out.places = asked.iter().map(|p| skipped(p, why.into())).collect();
            return Ok(());
        }
    }
    for place in asked {
        let names = names.remove(place.as_str()).unwrap_or_default();
        if *place == Place::Body {
            if let Err(why) = probe::body_kind(&miner.request) {
                out.places.push(skipped(place, why.into()));
                continue;
            }
        }
        if names.is_empty() {
            out.places.push(skipped(place, "no names to guess".into()));
            continue;
        }
        let at = out.places.len();
        out.places.push(PlaceSummary {
            place: place.as_str().into(),
            state: "partial",
            names: names.len(),
            names_per_request: place.batch(),
            ..Default::default()
        });
        let mut done = true;
        for given in [Given::Canary, Given::On] {
            miner.ctl.set_progress(json!({
                "requests": miner.sent.load(Ordering::Relaxed),
                "place": place.as_str(),
                "round": if given == Given::Canary { 1 } else { 2 },
                "names": names.len(),
                "found": out.found.len(),
            }));
            let known: HashSet<String> =
                out.found.iter().chain(&out.blocked).filter(|f| f.place == *place).map(|f| f.name.clone()).collect();
            let round: Vec<String> = names.iter().filter(|n| !known.contains(*n)).cloned().collect();
            let mut size = out.places[at].names_per_request;
            let (suspects, profile, settled) = miner.search(*place, given, &round, &mut size).await?;
            out.places[at].names_per_request = size;
            out.places[at].reflects_anything |= profile.echo != Echo::default();
            out.places[at].varies |= profile.varies();
            if !settled {
                done = false;
                out.places[at].reason = Some("the page kept changing by itself".into());
            }
            let mut seen = HashSet::new();
            for name in suspects.into_iter().filter(|n| seen.insert(n.clone())) {
                match miner.confirm(*place, given, &name, &profile).await {
                    Ok(Ok(mut found)) => {
                        if site.contains(&found.name) {
                            found.from = "site";
                        }
                        if turned_away(&found, &profile) {
                            out.blocked.push(found);
                            continue;
                        }
                        if miner.cacheable {
                            match miner.unkeyed(&found, &profile).await {
                                Ok(u) => found.unkeyed = Some(u),
                                Err(Fail::Error(_)) => {}
                                Err(Fail::Over) => {
                                    out.found.push(found);
                                    return Err(Fail::Over);
                                }
                            }
                        }
                        out.found.push(found);
                    }
                    Ok(Err(true)) => out.unsure.push(name),
                    Ok(Err(false)) => {}
                    Err(Fail::Error(_)) => out.unsure.push(name),
                    Err(Fail::Over) => return Err(Fail::Over),
                }
            }
        }
        if done {
            out.places[at].state = "done";
        }
    }
    Ok(())
}

/// Whether the name got the request refused where a made-up one is answered.
fn turned_away(found: &Found, profile: &Profile) -> bool {
    found.changes.contains(&Feature::Status)
        && TURNED_AWAY.iter().any(|s| {
            profile.status() != Some(*s) && found.effects.iter().any(|e| e.starts_with(&format!("status {s} ")))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_up_names_fit_their_place() {
        assert_eq!(made_up(Place::Query, 20).len(), 20);
        assert!(made_up(Place::Query, 2).len() >= 8);
        let header = made_up(Place::Header, 3);
        assert!(header.starts_with("x-") && header.len() == 10, "{header}");
        assert_ne!(made_up(Place::Query, 8), made_up(Place::Query, 8));
    }
}
