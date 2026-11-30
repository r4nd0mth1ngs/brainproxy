//! Ported from ZAP SqlInjectionSqLiteTimingScanRule (ascanrulesAlpha, Apache License 2.0).
//!
//! SQLite has no `sleep()`. ZAP makes it slow with `randomblob(N)` for N from 100 KB up to
//! 1 GB, and reports when the time keeps rising with N. Allocating a gigabyte on someone's
//! database server is a load test, so this port keeps ZAP's injection contexts but makes
//! the work a counting loop that holds no memory (a recursive CTE of N rows), and it reuses
//! the timing check the other time based rules share ([`check_timing`]):
//!
//! 1. Calibrate: with N = 1, then 100,000 and ten times more each step (to 100 million at
//!    most), until the answer takes 0.4 s longer than with N = 1. That gives the rows a
//!    second; a step only goes ten times past one that was too fast to see, so no request of
//!    this step asks for more than a few seconds of work.
//! 2. Measure again with the rows of the longest delay. Anything else that delays a counting
//!    answer (a late wake-up, a busy host, the network) makes the rate too low, and a timed
//!    answer then comes back sooner than asked, which the check takes for a page that doesn't
//!    count. Such a delay is a smaller part of a longer answer, so the higher of the two
//!    rates is used (see [`CONFIRMED`] for how high). An answer that took less than two
//!    thirds of the delay doesn't look like the loop.
//! 3. Ask for whole seconds of it, high and low, twice over, as the sleep based rules do.
//!
//! A SQLite syntax error the payload provokes (`near "...": syntax error`) is reported too,
//! as in ZAP. ZAP sends nothing at LOW strength; here LOW tries one template.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use super::common::{by_strength, point, SQL_DESC, SQL_REFS, SQL_SOLN, SQL_TIMING_TAGS};
use super::timing::{answer_time, assemble, check_timing, fractional_seconds, sleep_seconds, TimingOutcome};
use crate::scan::active::{ActiveRule, BoxFuture, Cx, RuleScope};
use crate::scan::{AlertDef, Confidence, Risk};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40024",
    name: "SQL Injection - SQLite (Time Based)",
    risk: Risk::High,
    confidence: Confidence::Medium,
    cwe: 89,
    wasc: 19,
    description: SQL_DESC,
    solution: SQL_SOLN,
    references: SQL_REFS,
    tags: SQL_TIMING_TAGS,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Work of `<<<<SLEEP>>>>` rows, as a number (ZAP's `case randomblob(..) when not null then
/// 1 else 1 end`) and as a string (`then "" else "" end`).
macro_rules! rows {
    () => {
        concat!(
            "(with recursive bp(i) as (select 1 union all select i+1 from bp limit ",
            sleep_token!(),
            ") select count(*) from bp)"
        )
    };
}
macro_rules! work_int {
    () => {
        concat!("case ", rows!(), " when 0 then 1 else 1 end ")
    };
}
macro_rules! work_str {
    () => {
        concat!("case ", rows!(), " when 0 then \"\" else \"\" end")
    };
}

/// ZAP's injection contexts, in its order: replacing the value, then after it; integer,
/// single and double quoted; with and without a trailing comment.
const TEMPLATES: [&str; 12] = [
    work_int!(),
    concat!("' | ", work_str!(), " | '"),
    concat!("\" | ", work_str!(), " | \""),
    concat!(work_int!(), "--"),
    concat!("' | ", work_str!(), " --"),
    concat!("\" | ", work_str!(), " --"),
    concat!(orig_value!(), " * ", work_int!()),
    concat!(orig_value!(), "' | ", work_str!(), " | '"),
    concat!(orig_value!(), "\" | ", work_str!(), " | \""),
    concat!(orig_value!(), " * ", work_int!(), "--"),
    concat!(orig_value!(), "' | ", work_str!(), " --"),
    concat!(orig_value!(), "\" | ", work_str!(), " --"),
];

/// Templates tried at LOW, MEDIUM, HIGH and INSANE.
const LIMITS: [usize; 4] = [1, 3, 6, TEMPLATES.len()];

/// The extra time that counts as the loop being run.
const SEEN: f64 = 0.4;
/// How much more work than the requested seconds is asked for.
const WORK_MARGIN: f64 = 1.1;
/// How much of the delay the second measurement has to take. So it raises the rate at most
/// about `WORK_MARGIN / CONFIRMED` = 1.65 times, and a high request asks for at most about
/// nine seconds of work at the first rate.
const CONFIRMED: f64 = 2.0 / 3.0;
/// The most rows asked for while calibrating.
const MAX_ROWS: u64 = 100_000_000;

static SYNTAX_ERROR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)near ".+": syntax error"#).expect("static regex compiles"));

enum Calibration {
    /// Rows a second, and the seconds an answer takes without the loop.
    Rate {
        rate: f64,
        quick: f64,
    },
    /// The payload provoked a SQLite error (already reported).
    Error,
    NotSlowed,
}

/// How long the payload asking for `rows` took. A SQLite error it provoked is reported
/// (`Err(Error)`); a request that failed is `Err(NotSlowed)`.
async fn timed(cx: &Cx, template: &str, value: &str, param: &str, rows: u64) -> Result<Duration, Calibration> {
    let payload = assemble(template, value, &rows.to_string());
    let Ok(resp) = cx.send_payload(&payload).await else { return Err(Calibration::NotSlowed) };
    if let Some(m) = SYNTAX_ERROR.find(resp.body_str()) {
        if !SYNTAX_ERROR.is_match(cx.base_response().body_str()) {
            let info = format!("The following known SQLite error message was provoked: [{}].", SYNTAX_ERROR.as_str());
            cx.report(ALERT.raise(param, m.as_str()).attack(payload).other_info(info), &resp);
            return Err(Calibration::Error);
        }
    }
    Ok(answer_time(&resp))
}

/// Finds how many rows a second the loop runs at for `template`, if it runs at all.
async fn calibrate(cx: &Cx, template: &str, value: &str, param: &str) -> Calibration {
    let quick = match timed(cx, template, value, param, 1).await {
        Ok(d) => d,
        Err(c) => return c,
    };
    let mut rows = 100_000;
    while rows <= MAX_ROWS && !cx.stopped() {
        let took = match timed(cx, template, value, param, rows).await {
            Ok(d) => d,
            Err(c) => return c,
        };
        if took.as_secs_f64() - quick.as_secs_f64() >= SEEN {
            let quick = quick.as_secs_f64();
            return Calibration::Rate { rate: rows as f64 / (took.as_secs_f64() - quick), quick };
        }
        rows *= 10;
    }
    Calibration::NotSlowed
}

/// Measures `rate` again with the rows of the `high` delay (see the module's step 2), and
/// returns the one to use. None when the answer doesn't look like the loop, or the request
/// failed. It only times the answer, as the check does: the calibration's answers, with the
/// same payload but for the number of rows, are the ones read for a SQLite error.
async fn confirm(cx: &Cx, template: &str, value: &str, rate: f64, quick: f64, high: f64) -> Option<f64> {
    // The check's first request asks for at least one row more (its rate is the same or
    // higher), so a cache can't answer it with this answer.
    let rows = rows_for(rate, high).saturating_sub(1).max(1);
    let resp = cx.send_payload(&assemble(template, value, &rows.to_string())).await.ok()?;
    let work = answer_time(&resp).as_secs_f64() - quick;
    (work >= high * CONFIRMED).then(|| rate.max(rows as f64 / work))
}

/// The rows to ask for when the server should count for `seconds`. A tenth more than `rate`
/// says: the check needs each answer to take at least as long as asked, and a rate measured
/// once can be a little off. The slope stays near 1.
fn rows_for(rate: f64, seconds: f64) -> u64 {
    ((rate * seconds * WORK_MARGIN).round() as u64).max(1)
}

pub struct SqlInjectionSqLiteTiming;

impl ActiveRule for SqlInjectionSqLiteTiming {
    fn id(&self) -> u32 {
        40024
    }

    fn name(&self) -> &'static str {
        "SQL Injection - SQLite (Time Based)"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }

    fn scan<'a>(&'a self, cx: &'a Cx) -> BoxFuture<'a> {
        Box::pin(async move {
            let (param, value) = point(cx);
            let sleep = sleep_seconds();
            for template in TEMPLATES.iter().take(by_strength(cx.strength(), LIMITS)) {
                if cx.stopped() {
                    return;
                }
                let (rate, quick) = match calibrate(cx, template, &value, &param).await {
                    Calibration::Rate { rate, quick } => (rate, quick),
                    Calibration::Error => return,
                    Calibration::NotSlowed => continue,
                };
                let Some(rate) = confirm(cx, template, &value, rate, quick, f64::from(sleep)).await else { continue };
                let rows = |seconds: f64| rows_for(rate, seconds).to_string();
                let outcome =
                    check_timing(cx, sleep, |x| assemble(template, &value, &rows(x)), fractional_seconds).await;
                if let TimingOutcome::Injectable(t) = outcome {
                    let low = assemble(template, &value, &rows(1.0));
                    let info = format!(
                        "The query time is controllable using parameter value [{}], which caused the request to take \
                         [{}] milliseconds, parameter value [{low}], which caused the request to take [{}] \
                         milliseconds, when the original unmodified query with value [{value}] took [{}] \
                         milliseconds.",
                        t.first_payload,
                        t.first.duration.as_millis(),
                        t.last.duration.as_millis(),
                        cx.base_response().duration.as_millis()
                    );
                    let finding = ALERT.raise(param, "").attack(t.first_payload.clone()).other_info(info);
                    cx.report(finding, &t.first);
                    return;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use super::super::timing::TEST_TOOK_MS;
    use super::*;
    use crate::scan::active::rules::test_app::{get, html, resp, scan, serve, Found, Opts};
    use crate::scan::active::Strength;

    #[test]
    fn templates() {
        assert_eq!(
            assemble(TEMPLATES[7], "7", "500"),
            "7' | case (with recursive bp(i) as (select 1 union all select i+1 from bp limit 500) select count(*) from \
             bp) when 0 then \"\" else \"\" end | '"
        );
        assert!(TEMPLATES.iter().all(|t| t.contains(sleep_token!())));
    }

    /// The rows a payload asks a vulnerable SQLite to count.
    fn rows(id: &str) -> Option<u64> {
        id.split("limit ").nth(1)?.split(')').next()?.parse().ok()
    }

    /// A server whose answer to the `n`th request asking for `rows` rows takes `ms(n, rows)`,
    /// exactly (it says so, rather than waiting), and the rows it was asked for.
    fn exact(ms: impl Fn(usize, u64) -> u64 + Send + Sync + 'static) -> (u16, Arc<Mutex<Vec<u64>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        let port = serve(move |r| {
            let Some(n) = rows(&r.param("id").unwrap_or_default()) else { return html("<p>item</p>") };
            let nth = {
                let mut log = log.lock().unwrap();
                log.push(n);
                log.len()
            };
            resp(200, "text/html", &[(TEST_TOOK_MS, &ms(nth, n).to_string())], "<p>item</p>")
        });
        (port, asked)
    }

    /// Scans with one template: the rows each request asked for, and what was found.
    async fn scan_exact(ms: impl Fn(usize, u64) -> u64 + Send + Sync + 'static) -> (Vec<u64>, Vec<Found>) {
        let (port, asked) = exact(ms);
        let opts = Opts { strength: Some(Strength::Low), ..Default::default() };
        let (s, found) = scan(40024, vec![get(port, "/?id=1")], opts).await;
        let asked = asked.lock().unwrap().clone();
        assert_eq!(s.requests as usize, asked.len(), "{s:?}");
        (asked, found)
    }

    /// The time of a million rows a second, with nothing else in it, to the nearest
    /// millisecond. Cut off instead, one row fewer would look quicker.
    fn count(rows: u64) -> u64 {
        (rows + 500) / 1000
    }

    #[tokio::test]
    async fn a_steady_server_is_asked_for_a_tenth_more_than_the_seconds() {
        let (asked, found) = scan_exact(|_, rows| 5 + count(rows)).await;
        assert_eq!(found.len(), 1);
        // Calibration and the second measurement; then two sequences of four.
        assert_eq!(asked[..4], [1, 100_000, 1_000_000, 2_199_999]);
        assert_eq!(asked[4..], [2_200_000, 1_100_000, 2_200_000, 1_100_000].repeat(2));
        assert_eq!(rows(&found[0].attack), Some(2_200_000));
    }

    /// The failure on the macOS runner: the calibration answer is later than the others, so
    /// the rate is too low and an answer comes back before its two seconds. Without the second
    /// measurement neither of these is found.
    #[tokio::test]
    async fn a_late_calibration_answer_does_not_hide_the_injection() {
        // Every other answer is on time: the first timed one would be early.
        let (asked, found) = scan_exact(|n, rows| count(rows) + if n == 3 { 150 } else { 0 }).await;
        assert_eq!(found.len(), 1, "{asked:?}");
        assert_eq!(asked[3], 1_913_042);
        assert!(asked[4] >= 2_198_000, "{asked:?}");
        assert_eq!(asked.len(), 4 + 8);
        // As late as that runner's were (105 ms, then 148 and 24), up to the last of a first
        // sequence. The answers after it are on time, so the second one's first would be early.
        let late = |n| match n {
            1 | 2 => 0,
            3 => 105,
            4 => 148,
            5..=7 => 24,
            _ => 0,
        };
        let (asked, found) = scan_exact(move |n, rows| count(rows) + late(n)).await;
        assert_eq!(found.len(), 1, "{asked:?}");
        assert_eq!(asked[3], 1_990_949);
        assert!(asked[4] > 2_040_000, "{asked:?}");
        assert_eq!(asked.len(), 4 + 8);
    }

    #[tokio::test]
    async fn the_second_measurement_has_to_look_like_the_loop() {
        // The server got quicker after the calibration.
        let (asked, found) = scan_exact(|n, rows| count(rows) * if n < 4 { 5 } else { 4 } / 5).await;
        assert_eq!(found.len(), 1, "{asked:?}");
        assert_eq!(asked[4], 2_749_999);
        // Less than two thirds of the two seconds: nothing else is sent. A bit more, and the
        // rate is higher, by 1.65 times at most.
        let (asked, found) = scan_exact(|n, rows| if n == 4 { 1333 } else { count(rows) }).await;
        assert!(found.is_empty());
        assert_eq!(asked.len(), 4, "{asked:?}");
        let (asked, _) = scan_exact(|n, rows| if n == 4 { 1334 } else { count(rows) }).await;
        assert!((3_600_000..=3_630_000).contains(&asked[4]), "{asked:?}");
        // What an answer takes without the loop doesn't count: two thirds of two seconds on
        // top of it, and not less.
        let (asked, found) = scan_exact(|n, rows| 700 + if n == 4 { 1333 } else { count(rows) }).await;
        assert!(found.is_empty());
        assert_eq!(asked.len(), 4, "{asked:?}");
        let (asked, _) = scan_exact(|n, rows| 700 + if n == 4 { 1500 } else { count(rows) }).await;
        assert!((3_220_000..=3_230_000).contains(&asked[4]), "{asked:?}");
        // A slow answer doesn't lower the rate.
        let (asked, _) = scan_exact(|n, rows| count(rows) + if n == 4 { 900 } else { 0 }).await;
        assert_eq!(asked[4], 2_200_000);
    }

    #[tokio::test]
    async fn a_cache_that_keeps_answers_for_a_moment_does_not_hide_the_injection() {
        // It answers a request for the same rows as the one before it.
        let last = AtomicU64::new(0);
        let cached = move |rows| last.swap(rows, Ordering::Relaxed) == rows;
        let (asked, found) = scan_exact(move |_, rows| if cached(rows) { 5 } else { count(rows) }).await;
        assert_eq!(found.len(), 1, "{asked:?}");
        assert_eq!(asked.len(), 4 + 8);
    }

    /// An error on a page that only now has one isn't reported on one timed answer.
    #[tokio::test]
    async fn an_error_on_the_second_measurement_is_not_reported() {
        let seen = AtomicU64::new(0);
        let port = serve(move |r| {
            let Some(n) = rows(&r.param("id").unwrap_or_default()) else { return html("<p>item</p>") };
            if seen.fetch_add(1, Ordering::Relaxed) == 3 {
                return resp(200, "text/html", &[(TEST_TOOK_MS, "5")], "near \"x\": syntax error");
            }
            resp(200, "text/html", &[(TEST_TOOK_MS, &count(n).to_string())], "<p>item</p>")
        });
        let opts = Opts { strength: Some(Strength::Low), ..Default::default() };
        let (s, found) = scan(40024, vec![get(port, "/?id=1")], opts).await;
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(s.requests, 4);
    }

    /// Latency that follows the order of the requests, not the rows: two backends taking
    /// turns, for example. With one request between the slow calibration answer and the check,
    /// every high request gets the slow backend. That one request is the second measurement:
    /// it gets the fast backend, and ends it. These are the short cycles; a long one that fits
    /// every request the rule sends can still pass, as it could without that measurement.
    #[tokio::test]
    async fn two_backends_taking_turns_and_other_short_cycles_are_not_found() {
        let (slow, fast) = (2200, 1100);
        for turns in [
            vec![slow, fast],
            vec![slow, slow, fast],
            vec![slow, fast, fast],
            vec![slow, slow, fast, fast],
            vec![slow, fast, slow, 5],
        ] {
            for phase in 0..turns.len() {
                let ms = turns.clone();
                let (asked, found) = scan_exact(move |n, _| ms[(n + phase) % ms.len()]).await;
                assert!(found.is_empty(), "{turns:?} from {phase}: {asked:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_safe_page_is_asked_at_most_the_calibration_steps() {
        let (port, asked) = exact(|_, _| 5);
        let (s, found) = scan(40024, vec![get(port, "/safe?id=1")], Opts::default()).await;
        assert!(found.is_empty());
        // Three templates, each 1 + 4 calibration requests up to 100 million rows.
        assert_eq!(s.requests, 15);
        assert_eq!(asked.lock().unwrap().iter().max(), Some(&MAX_ROWS));
    }

    /// The same against a clock. The server's sleeps end late, by a different amount each
    /// time on a busy machine (24 and 148 ms were seen on a macOS CI runner), which is what
    /// the second measurement is for. The exact numbers are tested above.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_counting_loop_slows_the_query_and_a_safe_page_does_not() {
        // What the server was asked for and how long it took, for a failure's message.
        let log = Arc::new(Mutex::new(Vec::new()));
        let times = log.clone();
        let started = Instant::now();
        // A million rows a second; an identifier-safe endpoint answers at once.
        let port = serve(move |r| {
            let id = r.param("id").unwrap_or_default();
            if let Some(n) = rows(&id).filter(|_| r.path == "/sqlite") {
                let at = Instant::now();
                std::thread::sleep(Duration::from_secs_f64(n as f64 / 1e6));
                times.lock().unwrap().push(format!(
                    "at {} ms: {n} rows took {} ms",
                    at.duration_since(started).as_millis(),
                    at.elapsed().as_millis()
                ));
            }
            html("<p>item</p>")
        });
        let (s, found) =
            scan(40024, vec![get(port, "/sqlite?id=1")], Opts { strength: Some(Strength::Low), ..Default::default() })
                .await;
        assert_eq!(found.len(), 1, "{:#?}\n{s:?}", log.lock().unwrap());

        let (_, found) = scan(40024, vec![get(port, "/safe?id=1")], Opts::default()).await;
        assert!(found.is_empty());
    }

    /// The payloads are SQL a real SQLite takes in the query each is meant for, and it counts
    /// the rows. That is checked by the steps it takes, which a busy machine doesn't change.
    #[test]
    fn sqlite_counts_the_rows_in_every_context() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("create table item (id, name); insert into item values (1, 'one')").unwrap();
        // How many times the handler ran, once in 1,000 steps.
        let mut steps = |sql: &str| {
            let ticks = Arc::new(AtomicU64::new(0));
            let seen = ticks.clone();
            conn.progress_handler(
                1000,
                Some(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
            let mut query = conn.prepare(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let mut rows = query.query([]).unwrap();
            while rows.next().unwrap_or_else(|e| panic!("{sql}: {e}")).is_some() {}
            ticks.load(Ordering::Relaxed)
        };
        for template in TEMPLATES {
            let quote = ["'", "\""].into_iter().find(|q| template.contains(&format!("{q} |"))).unwrap_or("");
            let sql = |rows: u64| {
                let payload = assemble(template, "1", &rows.to_string());
                format!("select name from item where id = {quote}{payload}{quote}")
            };
            let (few, many) = (steps(&sql(10_000)), steps(&sql(100_000)));
            assert!(few > 0 && (9 * few..=11 * few).contains(&many), "{template}: {few} {many}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sqlite_syntax_error() {
        let port = serve(|r| {
            let id = r.param("id").unwrap_or_default();
            if id.contains("with recursive") {
                html("<b>Error</b>: near \"with\": syntax error")
            } else {
                html("<p>item</p>")
            }
        });
        let (s, found) = scan(40024, vec![get(port, "/old?id=1")], Opts::default()).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence, "near \"with\": syntax error");
        assert_eq!(s.requests, 1);
    }
}
