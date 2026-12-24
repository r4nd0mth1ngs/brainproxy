//! CLI for parameter mining.

use std::path::Path;

use brainproxy_core::params::{self, ParamsConfig, Place};
use brainproxy_core::store::Store;
use brainproxy_core::{fuzz, Error};
use clap::ValueEnum;
use serde_json::json;

use crate::output::Out;
use crate::request_args::RequestArgs;

#[derive(clap::Args)]
#[command(
    after_help = "Sends the request again and again with guessed names in it, many per request, and compares the \
    responses with those to made-up names, so what a page does with any unknown name isn't taken for a find. Each find \
    is confirmed alone, twice. For GET and HEAD it also says whether a cache serves the effect to requests without the \
    name (unkeyed: true), which is web cache poisoning when the effect is harmful.\n\
    Names: those in the project's history of the same host (parameters, JSON keys, form fields), then the built-in \
    parameters and headers lists. The default is about 250 requests. The request is repeated as it is: a POST that \
    creates something creates it every time.\n\
    Every GET and HEAD gets a random query parameter, so a cache keeps the guesses away from other visitors. Where a \
    cache ignores the query string nothing is mined. Names that sound destructive (delete, logout, reset) are left out \
    unless --allow-destructive.\n\
    To scan a find, use its request: brainproxy scan active --history-id HISTORY_ID."
)]
pub struct ParamsArgs {
    #[command(flatten)]
    req: RequestArgs,
    /// Use a recorded request instead of a file or --url.
    #[arg(long, value_name = "ID", conflicts_with_all = ["file", "url", "target", "headers", "data", "remove_header", "environment"])]
    history_id: Option<i64>,

    /// Where to guess (default: everywhere the request allows; the body only if it is a form or a JSON object).
    #[arg(long = "in", value_enum, value_delimiter = ',', value_name = "PLACE")]
    places: Vec<PlaceArg>,
    /// Names to guess instead of the built-in lists: list:a,b | file:PATH | wordlist:NAME. Repeatable.
    /// Through MCP a file:PATH is read only from the project's folder.
    #[arg(short = 'w', long, value_name = "SOURCE")]
    wordlist: Vec<String>,
    /// Don't guess the names the project's history has for this host.
    #[arg(long)]
    no_site_names: bool,
    /// Also guess names that sound destructive (delete, logout, reset, ...).
    #[arg(long)]
    allow_destructive: bool,

    /// Send logged in with this auth profile; re-logs in when the session is lost.
    #[arg(long, value_name = "NAME")]
    auth: Option<String>,
    /// Concurrent requests.
    #[arg(short = 'c', long, default_value_t = 5)]
    concurrency: usize,
    /// Maximum requests per second.
    #[arg(long)]
    rate: Option<f64>,
    /// Stop after this many requests, with what was found until then.
    #[arg(long, default_value_t = 3000)]
    max_requests: usize,
    /// Stop after this many minutes, with what was found until then.
    #[arg(long)]
    max_minutes: Option<f64>,
    /// Run detached; returns a job id for `job wait|status|stop`.
    #[arg(long)]
    background: bool,
    #[arg(long, hide = true)]
    job_id: Option<i64>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PlaceArg {
    Query,
    Body,
    Header,
    Cookie,
}

impl PlaceArg {
    fn get(self) -> Place {
        match self {
            PlaceArg::Query => Place::Query,
            PlaceArg::Body => Place::Body,
            PlaceArg::Header => Place::Header,
            PlaceArg::Cookie => Place::Cookie,
        }
    }
}

pub fn params(project: &Path, home: &Path, mut args: ParamsArgs, out: &Out) -> Result<(), Error> {
    crate::request_args::check_rate("--rate", args.rate)?;
    let max_duration = args.max_minutes.map(|m| crate::request_args::minutes_arg("--max-minutes", m)).transpose()?;
    if args.background && args.history_id.is_none() && args.req.reads_stdin() {
        return Err(Error::InvalidInput("--background can't read the request from stdin; use a file or --url".into()));
    }
    let names = names(project, &args.wordlist)?;
    let (request, target) = match args.history_id {
        Some(id) => {
            let item = Store::open(project)?.get(id)?;
            (brainproxy_core::http::RawRequest::from_bytes(item.request), item.target)
        }
        None => {
            args.req.resolve_file(project)?;
            let mut variables = args.req.variables(project, None)?;
            args.req.prepare(None, variables.as_mut())?
        }
    };
    let guard = crate::project_guard(project)?;
    crate::require_in_scope(&guard, &target)?;
    let sni = brainproxy_core::http::client::sent_sni(args.req.sni.as_deref(), &target);
    guard.vault.check_environments(request.as_bytes(), &target, sni.as_deref())?;
    let send = args.req.send_options(guard)?;
    send.check_sni(&target)?;
    let host_warning =
        crate::mcp::check_host_header(&send, request.as_bytes(), &target, args.req.host_header_test, out)?;
    if args.background {
        return crate::jobs_cmd::spawn_background("params", project, home, out);
    }
    let auth = crate::auth_cmd::maybe_session(project, args.auth.as_deref(), &send)?;
    let cfg = ParamsConfig {
        places: (!args.places.is_empty()).then(|| {
            let asked: Vec<Place> = args.places.iter().map(|p| p.get()).collect();
            Place::ALL.into_iter().filter(|p| asked.contains(p)).collect()
        }),
        names,
        site_names: !args.no_site_names,
        allow_destructive: args.allow_destructive,
        concurrency: args.concurrency,
        rate: args.rate,
        max_requests: args.max_requests,
        max_duration,
        send,
        auth: auth.clone(),
    };
    let mut summary = crate::jobs_cmd::run_job(project, args.job_id, |ctl| {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
        let s = rt.block_on(params::run(project, request, target, cfg, ctl)).map(|s| json!(s));
        if let Some(a) = &auth {
            a.save()?;
        }
        s
    })?;
    if let Some(w) = host_warning {
        summary["host_warning"] = json!(w);
    }
    out.ok(summary.clone(), || text(&summary));
    Ok(())
}

/// The names of `--wordlist`, None without one.
fn names(project: &Path, specs: &[String]) -> Result<Option<Vec<String>>, Error> {
    if specs.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for spec in specs {
        if !["list:", "file:", "wordlist:"].iter().any(|k| spec.starts_with(k)) || spec == "file:-" {
            return Err(Error::InvalidInput(format!("--wordlist {spec:?}: list:a,b, file:PATH or wordlist:NAME")));
        }
        let spec = crate::fuzz_cmd::payload_source(project, "--wordlist", spec)?;
        match fuzz::load_payloads(&spec, &mut || Err(Error::InvalidInput("no stdin here".into())))? {
            fuzz::Set::List(names) => out.extend(names.iter().map(|n| String::from_utf8_lossy(n).into_owned())),
            _ => return Err(Error::InvalidInput(format!("--wordlist {spec:?}: not a list of names"))),
        }
    }
    Ok(Some(out))
}

fn text(s: &serde_json::Value) -> String {
    let list = |key: &str| s[key].as_array().cloned().unwrap_or_default();
    let str = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let mut lines = vec![format!("{} hidden parameters found, {} requests", list("found").len(), s["requests"])];
    for (key, note) in [("found", ""), ("blocked", " (turned away: a filter may match the name)")] {
        for f in list(key) {
            let effects: Vec<String> = f["effects"].as_array().into_iter().flatten().map(str).collect();
            let cached = if f["unkeyed"] == true { "; UNKEYED: a cache serves this to others" } else { "" };
            lines.push(format!(
                "  {:<6} {}: {}{cached}{note} (history {})",
                str(&f["place"]),
                str(&f["name"]),
                effects.join("; "),
                f["history_id"]
            ));
        }
    }
    for p in list("places").iter().filter(|p| p["state"] != "done") {
        lines.push(format!("  {}: {} {}", str(&p["place"]), str(&p["state"]), str(&p["reason"])));
    }
    if let Some(why) = s["stopped_because"].as_str() {
        lines.push(format!("stopped early: {why}"));
    }
    lines.join("\n")
}
