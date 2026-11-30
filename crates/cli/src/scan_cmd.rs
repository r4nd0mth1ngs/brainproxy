//! CLI for the passive scanner and findings.

use std::path::{Path, PathBuf};

use brainproxy_core::scan::active::script::{self, ActiveScript, ScriptSettings};
use brainproxy_core::scan::active::{self, ActiveSettings, RuleScope};
use brainproxy_core::scan::compare;
use brainproxy_core::scan::findings_db::{FindingEdit, FindingFilter, ManualFinding};
use brainproxy_core::scan::passive::{self, PassiveSettings, SETTINGS_KEY};
use brainproxy_core::store::Store;
use brainproxy_core::Error;
use clap::{Subcommand, ValueEnum};
use serde_json::json;

use crate::output::Out;

#[derive(Subcommand)]
pub enum ScanCmd {
    /// Active scan: attack targets with the active rules (all requests stay inside the engagement scope).
    #[command(after_help = "From history, GET, HEAD, OPTIONS and POST requests are attacked by default; others \
        need --include-methods or --history-id. POST requests are replayed with attack payloads, often many \
        times, and can change data or trigger side effects such as email. \
        When any are attacked, the result has post_targets (how many) and post_hint.")]
    Active(Box<crate::active_cmd::ActiveArgs>),
    /// Run the passive rules over captures not scanned yet (this also happens
    /// automatically after send, proxy traffic, and before `findings`).
    Passive {
        /// Rescan all history and count passive findings again. Findings found again keep their
        /// id, state, note and who set them; ones not found again are removed, except triaged
        /// ones (state changed or a note), which are kept with 0 hits.
        #[arg(long)]
        rescan: bool,
    },
    /// List passive rules (or active rules with --active) and whether they're enabled.
    Rules {
        /// Only rules whose name or id contains this text.
        #[arg(long)]
        filter: Option<String>,
        /// List the active rules instead.
        #[arg(long)]
        active: bool,
    },
    /// Enable passive rules by id, or checks by check id (a passive script check: script:NAME, an
    /// active one, which then runs in the scans that name it, an agent's too: active-script:NAME).
    Enable { ids: Vec<String> },
    /// Disable passive rules by id, or checks by check id (a passive script check: script:NAME, an
    /// active one: active-script:NAME).
    Disable { ids: Vec<String> },
    /// Checks you write as scripts, in JavaScript: passive ones, whose check(exchange) is given
    /// each recorded request and response and returns findings, and active ones, whose
    /// scan(unit) also says what requests to send.
    #[command(subcommand)]
    Script(ScriptCmd),
    /// Saved scan policies: which active rules run, at what strength and threshold, for
    /// `scan active --policy NAME`.
    #[command(subcommand)]
    Policy(crate::policy_cmd::PolicyCmd),
    /// ZAP data files the rules read (error patterns, hidden files, sensitive names): status, update, reset.
    #[command(subcommand)]
    Data(DataCmd),
    /// Show, or with SOURCES replace, which history sources are passively scanned (default: proxy,send,crawl,crawl-browser).
    Sources {
        #[arg(value_delimiter = ',')]
        sources: Vec<String>,
    },
    /// Show, or with on|off set, whether active scans keep only the attack requests that back
    /// a finding (default off: every request is kept). `scan active --prune|--no-prune`
    /// overrides it for one scan.
    #[command(
        after_help = "With it on, a scan deletes when it ends (finished, `job stop`, or --max-minutes; not if the process dies \
        or the scan fails) the history rows of its own attacks that nothing refers to: no finding, finding \
        event, note, tag, fuzz, authz, WebSocket, auth macro or out-of-band record. The requests a scan starts from are never deleted. Through MCP it can be turned \
        off, not on, and an agent's scans keep every request."
    )]
    Prune {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ScriptCmd {
    /// Add a script as a passive check of this project (with --active, an active one, which has
    /// scans send requests), or with a name it already has, name its file again (after you
    /// changed it). Not offered through MCP.
    #[command(
        after_help = "A passive check's file defines check(exchange). exchange has id, method, url, scheme, host, port, \
        path, query, status, and request and response, each with headers ([name, value] pairs) and body (text; \
        bodyBase64 when it isn't text; cut at 2 MiB, with bodyTruncated). It returns nothing, a finding or a list \
        of findings: { name, risk (info, low, medium, high, critical; default info), confidence (low, medium, high; \
        default medium), param, evidence, info, description, solution, cwe, id }. Only name is needed; findings \
        with the same id (or, without one, the same name) are one alert type, script:NAME:ID.\n\
        This runs code from that file for every exchange the passive scanner reads, with no file or network \
        access and each call under a time limit. It sends nothing. A call that fails finds nothing, and `scan \
        passive` lists it under script_errors. The file is pinned by its sha256: if it changes, the check stops \
        running until you add it again. Switch it off and on with `scan disable script:NAME` and `scan enable \
        script:NAME`; `scan passive --rescan` runs it over the history there already is.\n\n\
        With --active the file defines scan(unit), called for each insertion point, request or site. unit has \
        round (from 0), scope, strength, base (the exchange above, bodies cut at 192 KiB), point (kind, name, \
        value; null without one), exchanges (the last round's answers: index, method, target, status, headers, \
        body, ms, or error), state and left (rounds, requests). It returns nothing when done, or { requests, \
        findings, state }. A request is { payload } (at the insertion point), or changes to the base request: \
        method, target (a path on the same site), body or bodyBase64; either may have headers (null removes one). \
        Findings are as above, with exchange (the index they are in) and attack. state comes back in the next call. \
        At most 8 requests a round, 5 rounds and 20 requests a unit, and 5000 requests a scan.\n\
        The script sends nothing itself: the scanner builds and checks each request, and sends it to the base \
        request's target under the scan's scope, rate, session and --include-methods. Redirects aren't followed. \
        It runs only in a scan that names it (`scan active --scripts NAME`, or a policy): a person's, or an \
        agent's, through MCP. Switch it off and on with `scan disable active-script:NAME` and `scan enable active-script:NAME`."
    )]
    Add {
        /// Its name: letters, digits, '_', '-' and '.'. Its findings' alert refs start with
        /// script:NAME (active-script:NAME for an active one).
        name: String,
        /// The JavaScript file.
        file: PathBuf,
        /// The sha256 the file must have: the one of the text you read.
        #[arg(long, value_name = "HEX")]
        sha256: Option<String>,
        /// An active check, which has scans send requests: run once for each insertion point
        /// (param), each request attacked (page) or each site (host).
        #[arg(long, value_enum, value_name = "PER")]
        active: Option<PerArg>,
    },
    /// List the script checks, passive and active (kind): file, sha256, whether each is on, and
    /// why one doesn't run.
    List,
    /// Remove a script check. Its findings stay until a rescan (`scan passive --rescan`), which
    /// removes the ones nobody triaged, as it does for a rule that is switched off.
    Remove { name: String },
    /// Run a script's check on a history row and print the findings it returns, saving none.
    /// Nothing is sent, except with --active and --send. Not offered through MCP.
    #[command(after_help = "With --active alone, the requests of the script's first round are built, checked and \
        shown, and NOTHING IS SENT. With --active and --send, REQUESTS ARE SENT to the row's target, as a scan \
        sends them: inside the engagement scope, recorded in history (source scan), and with a method other than \
        GET, HEAD, OPTIONS and POST only with --include-methods. At most 100.")]
    Test {
        /// The JavaScript file.
        file: PathBuf,
        /// The history row whose request and response it is given.
        #[arg(long)]
        history: i64,
        /// Test it as an active check, run once for each insertion point (param), the request
        /// (page) or the site (host). Shows the requests it would send first; sends nothing
        /// without --send.
        #[arg(long, value_enum, value_name = "PER")]
        active: Option<PerArg>,
        /// With --active: send the requests, at the row's target.
        #[arg(long, requires = "active")]
        send: bool,
        /// With --send: the auth profile to send them as.
        #[arg(long, value_name = "NAME", requires = "send")]
        auth: Option<String>,
        /// With --active: also use a row, and with --send also send requests, with these
        /// methods (comma-separated, or `all`), as `scan active --include-methods` does.
        #[arg(long, value_delimiter = ',', value_name = "METHODS", requires = "active")]
        include_methods: Vec<String>,
    },
}

/// What one unit of an active script check covers.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum PerArg {
    Param,
    Page,
    Host,
}

impl PerArg {
    fn get(self) -> RuleScope {
        match self {
            PerArg::Param => RuleScope::Param,
            PerArg::Page => RuleScope::Page,
            PerArg::Host => RuleScope::Host,
        }
    }
}

#[derive(Subcommand)]
pub enum DataCmd {
    /// Which copy (embedded or downloaded) each data file uses, with entry counts.
    Status,
    /// Fetch the data files from zap-extensions at a ref (resolved to a commit), validate, and store them.
    #[command(after_help = "Files go to <home>/rules with a manifest (commit, sha256). Each file is parsed with the \
        rules' own parser and must keep at least half the embedded entries; a rejected file keeps the previous \
        copy. Downloads go only to GitHub over verified TLS and respect the system scope; offline, use --from \
        with a zap-extensions checkout or a directory holding the files. New data applies to commands started \
        afterwards (restart a running proxy).")]
    Update {
        /// Branch, tag, or commit of zaproxy/zap-extensions. A full 40-character commit id needs
        /// no GitHub API request.
        #[arg(long = "ref", default_value = "main")]
        reference: String,
        /// A zap-extensions checkout or a folder holding the files, instead of downloading.
        /// Refused through MCP.
        #[arg(long, value_name = "DIR")]
        from: Option<std::path::PathBuf>,
    },
    /// Delete the downloaded copies; rules use the embedded data again.
    Reset,
}

#[derive(Subcommand)]
pub enum FindingsCmd {
    /// Findings grouped by alert type (default), or one row per instance with --all.
    List {
        /// Minimum risk.
        #[arg(long, value_enum)]
        risk: Option<RiskArg>,
        /// Minimum confidence.
        #[arg(long, value_enum)]
        confidence: Option<crate::report_cmd::ConfidenceArg>,
        #[arg(long)]
        host: Option<String>,
        /// Alert ref or rule id, e.g. 10020 or 10020-1.
        #[arg(long)]
        alert: Option<String>,
        /// open, confirmed, false_positive, fixed, accepted_risk, retest_pending, removed, or all,
        /// or several separated by commas (default: work still to do, so it hides false
        /// positives, fixed and accepted findings, and removed findings added by hand).
        #[arg(long, value_parser = StatesParser)]
        state: Option<String>,
        /// Only findings from this scanner, or those added by hand (manual).
        #[arg(long, value_parser = ["passive", "active", "authz", "manual"])]
        source: Option<String>,
        /// One row per instance instead of grouping.
        #[arg(long)]
        all: bool,
        /// Only the findings of this issue (`findings issues`).
        #[arg(long, value_name = "ISSUE")]
        issue: Option<i64>,
        /// Example URLs per group.
        #[arg(long, default_value_t = 3)]
        examples: usize,
        /// Most rows (instances with --all, else alert types) to return; `total` counts them
        /// all and `truncated` says more are left.
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// Skip this many rows first, to page through: the next page starts at offset + limit.
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Compare findings with a baseline (new, unchanged, fixed) and optionally fail on a risk (exit code 5).
    #[command(
        after_help = "The baseline is a file (`report json --state all --no-evidence`), a background active scan of this project (--scan), or nothing, when every finding is new. Findings \
        match by alert, method, URL without its query or path parameters, and parameter. A false-positive or accepted-risk mark on either side stays \
        with the finding. Findings added by hand are outside every --scan (no scan looks for them); against a \
        file they compare like any other. Exit codes: 5 when --fail-on finds something; 4 when the baseline, project, or job \
        doesn't exist (--allow-missing-baseline treats a missing baseline file as empty); 2 for a baseline that \
        isn't usable or a --fail-on on a scan that didn't complete. The full result is printed in every case."
    )]
    Compare(crate::compare_cmd::CompareArgs),
    /// One finding with description, solution, references, and evidence.
    Show { id: i64 },
    /// Issues: one root cause (an alert type on one host) with the findings it was seen at,
    /// riskiest first.
    Issues {
        /// Minimum risk.
        #[arg(long, value_enum)]
        risk: Option<RiskArg>,
        /// Minimum confidence.
        #[arg(long, value_enum)]
        confidence: Option<crate::report_cmd::ConfidenceArg>,
        #[arg(long)]
        host: Option<String>,
        /// Alert ref or rule id, e.g. 10020 or 10020-1.
        #[arg(long)]
        alert: Option<String>,
        /// States of the findings counted, as for `findings list` (default: work still to do).
        #[arg(long, value_parser = StatesParser)]
        state: Option<String>,
        /// Only findings from this scanner, or those added by hand (manual).
        #[arg(long, value_parser = ["passive", "active", "authz", "manual"])]
        source: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Show, split, merge, or rename an issue.
    #[command(subcommand)]
    Issue(IssueCmd),
    /// Suppression rules: an alert on a host (under a path, of a parameter) is a false positive
    /// wherever a scan finds it, now and later.
    #[command(subcommand)]
    Suppress(SuppressCmd),
    /// Alert filters: an alert (on a host, under a path, of a parameter, by URL or parameter
    /// regex) gets the risk and/or confidence you give it wherever a scan finds it, now and later.
    #[command(subcommand)]
    Filter(FilterCmd),
    /// A finding's timeline: found, triaged, noted, retested, moved between issues, seen again
    /// after it was fixed, removed; each with who did it and when.
    Timeline { id: i64 },
    /// Dismiss an agent's suggestion on a finding (`findings mark --suggest`) without taking it up:
    /// it stops waiting for a decision, here and in the app, and nothing else changes.
    #[command(after_help = "The dismissal goes on the finding's timeline (kind dismissed, old the \
        suggestion's event id). Dismissing one already dismissed changes nothing (dismissed false). A suggestion \
        is also settled when the finding's state or note changes after it. Refused through MCP: whether a \
        suggestion is wanted is the person's call.")]
    Dismiss {
        /// Finding id.
        id: i64,
        /// The suggestion's event id (`findings timeline`, kind suggested).
        #[arg(long, value_name = "EVENT_ID")]
        event: i64,
    },
    /// Send a finding's request again and record whether it is still there.
    #[command(after_help = "Passive findings: the latest request is sent again (history source retest) \
        and the finding's own rule reads that response. Not reproduced marks it fixed, and a fixed or \
        retest_pending finding still there is open again (--no-mark records the outcome only; false \
        positives and accepted risks keep their state). A rule that is switched off is refused (kind \
        conflict), and so is a reply of another status class than the finding's request had (a \
        login redirect, an error page) that doesn't show it. Only GET, HEAD and OPTIONS are sent unless --allow-unsafe. Active findings are \
        retested by scanning again (the error gives the command), findings added by hand by hand, and \
        access-control findings with authz run. The outcome is on the finding's timeline.")]
    Retest(crate::retest_cmd::RetestArgs),
    /// Send a finding's request with and without its payload, now, and show what differs.
    #[command(after_help = "For an active scan's finding: the request the scan built the attack from \
        (base_history_id; for a finding from before brainproxy recorded it, a request in history that the \
        attack repeats with only the payload changed) and the attack request are sent again as recorded, \
        alternately --repeat times, each recorded in history with source retest. The output gives, for each \
        side (without, with), every send's history id, status, body length, time and whether the finding's \
        evidence is in the response, and what differs: status, length, time (a second or more), the \
        evidence only with the payload, and the body's changed lines. A finding with no baseline is \
        refused (kind invalid_input), and so is a request refused for the scope when it was recorded. Only \
        GET, HEAD and OPTIONS are sent unless --allow-unsafe. --request - reads an edited attack from \
        stdin. The finding itself doesn't change: judge it, then findings mark.")]
    Verify(crate::verify_cmd::VerifyArgs),
    /// What an agent did for a finding: the requests it sent to that host around it, its
    /// changes to the finding, and the first change a person made after them.
    Trail { id: i64 },
    /// A repro pack: the request (secrets masked), a curl command, the response around the
    /// evidence, what the rule looks for, and the command that checks it again.
    Repro {
        id: i64,
        /// Quote cookies, credentials and tokens as recorded.
        #[arg(long)]
        no_redact: bool,
        /// Mask VALUE too, as `report --mask` does (repeatable).
        #[arg(long, value_name = "VALUE", conflicts_with = "no_redact")]
        mask: Vec<String>,
        /// Write the pack to FILE (JSON).
        #[arg(short, long, value_name = "FILE")]
        output: Option<std::path::PathBuf>,
        /// Overwrite an existing --output file (not through MCP).
        #[arg(long)]
        force: bool,
    },
    /// Write a finding up for GitHub or Jira (nothing is sent): a title, a Markdown body with
    /// what it is, where, how to fix and reproduce it, and its fingerprint, plus the command
    /// that files it. --record keeps the ticket's link on the finding.
    Ticket {
        id: i64,
        #[arg(long = "to", value_parser = ["github", "jira"], default_value = "github")]
        tracker: String,
        /// GitHub repository (owner/name) for the command.
        #[arg(long)]
        repo: Option<String>,
        /// Jira project key, e.g. SEC.
        #[arg(long)]
        key: Option<String>,
        /// The filed ticket's link, kept on the finding's timeline and in reports.
        #[arg(long, value_name = "URL")]
        record: Option<String>,
    },
    /// Open work at a glance: open issues and findings by risk, findings by state, risk ×
    /// confidence, the hosts with most open findings, what each active scan found new and no
    /// longer found, retest outcomes and regressions.
    Posture,
    /// Triage one or more findings, or every finding of an issue: all of them change, or none
    /// does. Or the findings that match those of a file (--from).
    #[command(after_help = "--from takes a `report json` (such as the findings an earlier run kept) or a \
        list of findings: [{\"alert_ref\": \"40018\", \"url\": \"https://a.test/item\", \"method\": \"GET\", \
        \"param\": \"id\", \"state\": \"false_positive\", \"note\": \"why\"}] (method GET, param empty \
        and state false_positive when left out; the note is for the list's readers). Findings match as \
        `findings compare` matches them: alert, method, URL without its query or path parameters, and parameter (a \
        report's fingerprint when it has one, so a redacted report still matches). Each match gets \
        --state when given, else the file's mark where it is confirmed, false_positive or \
        accepted_risk. Removed findings are left as they are. Refused through MCP: an agent marks \
        findings by id, with a note. Through MCP an agent can't change or clear a state or note a person \
        set last (kind conflict); --suggest puts its proposal on the finding's timeline (kind suggested) \
        for the person to decide, and changes nothing. --if-state refuses (kind conflict) when any of the \
        findings is no longer in that state, so a decision made meanwhile isn't overwritten.")]
    Mark {
        /// One or more finding ids. (Named `id`, so an agent's `{"id": 5}` keeps working.)
        #[arg(value_name = "ID", required_unless_present_any = ["issue", "from"], conflicts_with = "from", num_args = 1..)]
        id: Vec<i64>,
        /// Every finding of this issue (`findings issues`), as well as any IDs given. Repeatable.
        /// Marked false_positive or accepted_risk this way, the state is the issue's decision:
        /// findings of the issue found later arrive in it, with the note; another state given
        /// to the whole issue ends the decision. Findings marked by id leave it as it is.
        #[arg(long, value_name = "ISSUE", conflicts_with = "from")]
        issue: Vec<i64>,
        #[arg(long, value_enum)]
        state: Option<StateArg>,
        /// A note on the finding, shown in reports; an empty note clears it. Either way the
        /// finding counts as triaged, so a rescan that no longer finds it keeps it.
        #[arg(long)]
        note: Option<String>,
        /// Mark the findings that match those of FILE (see below).
        #[arg(long, value_name = "FILE")]
        from: Option<PathBuf>,
        /// Change only findings still in this state (as read): any other fails the call (kind
        /// conflict) and nothing changes.
        #[arg(long, value_enum, value_name = "STATE", conflicts_with = "from")]
        if_state: Option<StateArg>,
        /// Suggest --state and/or --note instead of setting them: the suggestion goes on each
        /// finding's timeline for a person to decide, and nothing else changes.
        #[arg(long, conflicts_with_all = ["from", "if_state"])]
        suggest: bool,
    },
    /// Rate scanner findings yourself: a risk and/or confidence in place of the scanner's, with
    /// a reason. Lists, filters, reports and gates use it. Or give them the scanner's back.
    #[command(after_help = "The scanner's own rating is kept beside the person's (rated.scanner_risk and \
        rated.scanner_confidence in `findings list --all`; scanner_risk in `findings show`), and goes on \
        being raised by higher sightings, so --clear gives back what the scanner rates now. Each change is \
        on the finding's timeline (kind rated: old and new are risk/confidence, text the reason). With \
        --issue the whole issue is rated: its findings found later take the rating too (`findings issues` \
        gives rating); --clear --issue ends that. Findings added by hand have their own risk \
        (`findings edit --risk`) and are refused by id, skipped with --issue. Refused through MCP: \
        rating is a person's call; an agent suggests one (`findings mark ID --suggest --note ...`).")]
    Rate {
        /// Finding ids.
        #[arg(value_name = "ID", required_unless_present = "issue")]
        id: Vec<i64>,
        /// Every scanner finding of this issue, and those it gets later. Repeatable.
        #[arg(long, value_name = "ISSUE")]
        issue: Vec<i64>,
        #[arg(long, value_enum, required_unless_present_any = ["confidence", "clear"])]
        risk: Option<RiskArg>,
        #[arg(long, value_enum)]
        confidence: Option<crate::report_cmd::ConfidenceArg>,
        /// Why (required unless --clear).
        #[arg(long, required_unless_present = "clear")]
        reason: Option<String>,
        /// Give them the scanner's rating back.
        #[arg(long, conflicts_with_all = ["risk", "confidence", "reason"])]
        clear: bool,
    },
    /// Record a finding by hand, such as one from a manual test (source manual). Nothing is sent.
    #[command(after_help = "Findings with the same title share an alert type (manual:<title>), which holds the \
        description and solution: leaving one out keeps the type's, and one that differs from it is refused \
        (kind conflict) unless --replace-text, which keeps the earlier text (findings show lists it in \
        replaced_texts). The same title, method, URL without its query or path parameters, and parameter as an existing finding \
        is refused (kind conflict). Without --url, the URL and method are the first --history-id entry's; a \
        linked entry on another host or port is warned about. The first linked entry is the report's \
        evidence. Through MCP, the *-file flags only take '-' (the call's stdin) and --replace-text is \
        refused. Text on the command line is visible in the process list; --input-json keeps the URL, \
        evidence and write-ups off it.")]
    Add(Box<AddArgs>),
    /// Change a finding added by hand in place. Only the fields given change; its id, state, note,
    /// origin and timeline stay. Nothing is sent.
    #[command(after_help = "The flags are those of `findings add`; --history-id replaces the linked entries \
        (--no-history unlinks them all) and --cwe 0 clears the CWE. An edit that changes something is on the \
        finding's timeline (kind edited: who, which fields, their old and new values). With a new title or a \
        URL on another host it joins the issue of the findings of that title and host; the only finding of \
        its issue takes the issue (its title, CVSS and write-up) with it instead, and a host change alone keeps \
        it in an issue merged across hosts. `findings compare` still knows it by its earlier identities. The \
        description and solution \
        are shared by every finding with the same title: a given one fills a blank one, and one that differs \
        from the shared one (an empty one too) is refused (kind conflict) unless --replace-text, which keeps \
        the earlier text in replaced_texts. A new title takes the write-up of the findings it joins, or this \
        finding's when they have none. The same title, method, URL without its query or path parameters, and \
        parameter as another finding is refused (kind conflict). --if-revision takes the revision `findings \
        show` gives and refuses (kind conflict) a finding changed since. Through MCP an agent edits only the \
        findings it added that no person has changed since (its state, note or fields, a ticket, or its \
        issue's write-up), the *-file flags only take '-' and --replace-text is refused.")]
    Edit(Box<EditArgs>),
    /// Remove findings added by hand (`findings add`); scanner findings can only be marked.
    #[command(after_help = "A removed finding is kept with state removed, hidden unless --state all, so a \
        compare against a baseline that had it lists it as removed, not fixed. findings show says when it \
        was removed and the state it had. The same issue can be added again. Refused through MCP: an agent \
        marks a finding false_positive with a note instead.")]
    Remove {
        #[arg(required = true)]
        ids: Vec<i64>,
    },
}

#[derive(Subcommand)]
pub enum IssueCmd {
    /// One issue with its findings and its own timeline (title changes).
    Show { id: i64 },
    /// Move findings out of their issue into a new one: two bugs that share a rule and host.
    Split {
        /// Findings of one issue.
        #[arg(required = true)]
        findings: Vec<i64>,
        /// The new issue's title (default: the alert's name).
        #[arg(long)]
        title: Option<String>,
    },
    /// Move every finding of the other issues into the first: one bug seen on several hosts.
    Merge {
        into: i64,
        #[arg(required = true)]
        from: Vec<i64>,
    },
    /// Give an issue a title of its own, shown in place of the alert's name; "" restores it.
    Title { id: i64, title: String },
    /// Rate an issue with a CVSS 4.0 vector (CVSS:4.0/AV:N/AC:L/...); "" removes it. Reports
    /// show its score, and SARIF's security-severity is the score.
    Cvss { id: i64, vector: String },
    /// Write an issue's narrative for reports ("" clears it). It is a draft, left out of
    /// reports (unless report --drafts), until a person reviews it.
    Narrative {
        id: i64,
        #[arg(long, conflicts_with = "file")]
        text: Option<String>,
        /// Read it from FILE ('-' for stdin; through MCP only '-').
        #[arg(long, value_name = "FILE")]
        file: Option<String>,
    },
    /// Mark an issue's narrative reviewed: reports then print it, saying who drafted it and
    /// who reviewed it. A person does this; it isn't offered through MCP.
    Review {
        id: i64,
        /// The hash of the text you read (`findings issue show` gives it as narrative.hash), so a
        /// text changed since isn't approved in its place.
        #[arg(long)]
        hash: String,
    },
}

#[derive(Subcommand)]
pub enum SuppressCmd {
    /// Add a rule. The findings it matches that are open and nobody triaged become false
    /// positives at once, and so does each one a scanner finds later.
    #[command(after_help = "A matching finding is stored as usual and marked false_positive, with the \
        reason as its note (unless it has one), suppressed_by naming the rule, and a state event on its \
        timeline (\"suppressed by rule N: reason\"), all recorded as the person who added the rule set them. \
        So it stays out of `findings list` and reports by default (which count it among the false \
        positives left out), out of `findings compare --fail-on`, and survives a rescan, while `--state \
        all` still shows it. Findings added by hand and findings a person or agent triaged are left as \
        they are. --alert matches an alert ref or a rule id (10020 or 10020-1), --host the finding's \
        host exactly (with :PORT, only findings on that port), --path-prefix the start of its URL's path, --param its parameter exactly. Refused \
        through MCP: an agent suggests marks on findings instead (`findings mark ID --suggest`).")]
    Add {
        /// Alert ref or rule id, e.g. 10020 or 10020-1.
        #[arg(long)]
        alert: String,
        /// The host, e.g. app.test, or with a port to match only that one, e.g. 127.0.0.1:3000.
        #[arg(long)]
        host: String,
        /// Only findings whose URL path starts with this, e.g. /static/.
        #[arg(long, value_name = "PATH")]
        path_prefix: Option<String>,
        /// Only findings of this parameter, header or cookie.
        #[arg(long)]
        param: Option<String>,
        /// Why these are false positives; each finding it marks gets it as its note.
        #[arg(long)]
        reason: String,
    },
    /// The rules, with how many findings each has marked that are still false positives by it.
    List,
    /// Remove a rule: findings found later are no longer marked by it. Refused through MCP.
    Remove {
        id: i64,
        /// Also open again the findings it marked that are still false positives by it
        /// (otherwise they keep the state).
        #[arg(long)]
        reopen: bool,
    },
}

#[derive(Subcommand)]
pub enum FilterCmd {
    /// Add a filter. The open scanner findings it matches that nobody rated take its rating at
    /// once, and so does each one a scanner finds later.
    #[command(after_help = "A matching finding is stored as usual and rated as the person who added the \
        filter: risk and/or confidence in place of the scanner's (kept beside it, as with `findings rate`), \
        the reason as its rating reason, rated.filter (rated_by in `findings show`) naming the filter, and a \
        rated event on its timeline (\"re-rated by filter N: reason\"). Lists, filters, reports and gates use \
        the rating, and a later sighting keeps it. A finding a suppression rule marks a false positive isn't \
        rated, an issue rated as a whole (`findings rate --issue`) gives its own rating instead, and when \
        several filters match, the oldest rates. Findings a person rated and findings added by hand are left \
        as they are. --alert matches an alert ref or a rule id (10020 or 10020-1), --host the finding's host \
        exactly (with :PORT, only findings on that port; any host when left out), --path-prefix the start of \
        its URL's path, --param its parameter exactly; --url-regex and --param-regex find a match anywhere in \
        its URL (query included) and parameter. To mark findings false positives use `findings suppress`. \
        Refused through MCP: an agent suggests a rating on findings instead (`findings mark ID --suggest`).")]
    Add {
        /// Alert ref or rule id, e.g. 10020 or 10020-1.
        #[arg(long)]
        alert: String,
        /// Only findings on this host, e.g. app.test, or on one port of it, e.g. 127.0.0.1:3000
        /// (default: any host).
        #[arg(long)]
        host: Option<String>,
        /// Only findings whose URL path starts with this, e.g. /static/.
        #[arg(long, value_name = "PATH")]
        path_prefix: Option<String>,
        /// Only findings whose URL (query included) this regex finds a match in.
        #[arg(long, value_name = "REGEX")]
        url_regex: Option<String>,
        /// Only findings of this parameter, header or cookie.
        #[arg(long)]
        param: Option<String>,
        /// Only findings whose parameter, header or cookie this regex finds a match in.
        #[arg(long, value_name = "REGEX")]
        param_regex: Option<String>,
        /// The risk to give: info, low, medium, high or critical.
        #[arg(long, value_parser = filter_risk, required_unless_present = "confidence")]
        risk: Option<String>,
        /// The confidence to give.
        #[arg(long, value_enum)]
        confidence: Option<crate::report_cmd::ConfidenceArg>,
        /// Why; each finding it rates gets it as its rating reason.
        #[arg(long)]
        reason: String,
    },
    /// The filters, with how many findings still have each one's rating (holds).
    List,
    /// Remove a filter: findings found later are no longer rated by it. Refused through MCP.
    Remove {
        id: i64,
        /// Also give the findings that still have its rating the scanner's back (otherwise
        /// they keep it).
        #[arg(long)]
        unrate: bool,
    },
}

/// `findings filter add --risk`: a risk level. A false positive isn't a rating.
fn filter_risk(s: &str) -> std::result::Result<String, String> {
    match s {
        "info" | "low" | "medium" | "high" | "critical" => Ok(s.to_string()),
        "false_positive" | "false-positive" => {
            Err("a filter re-rates; to mark findings false positives use findings suppress".into())
        }
        _ => Err("one of info, low, medium, high, critical".into()),
    }
}

/// One alert filter as `findings filter list` prints it.
fn filter_line(f: &serde_json::Value) -> String {
    let text = |k: &str| f[k].as_str().map(crate::output::escape_lines);
    let mut place = match (text("host"), f["port"].as_u64()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h,
        (None, _) => "any host".into(),
    };
    place.push_str(&text("path_prefix").unwrap_or_default());
    for (k, label) in [("url_regex", "url ~"), ("param", "param"), ("param_regex", "param ~")] {
        if let Some(v) = text(k) {
            place.push_str(&format!(" {label} {v}"));
        }
    }
    let rating = format!(
        "{}/{}",
        text("risk").unwrap_or_else(|| "as found".into()),
        text("confidence").unwrap_or_else(|| "as found".into())
    );
    format!(
        "{:>4}  {:<10} {place}  -> {rating}  holds {}  {}",
        f["id"],
        text("alert_ref").unwrap_or_default(),
        f["holds"],
        text("reason").unwrap_or_default()
    )
}

#[derive(clap::Args)]
pub struct AddArgs {
    /// The issue's name, as reports show it.
    #[arg(long)]
    title: String,
    #[arg(long, value_enum)]
    risk: RiskArg,
    #[arg(long, value_enum, default_value = "medium")]
    confidence: crate::report_cmd::ConfidenceArg,
    /// Where it is: an http(s) or ws(s) URL. Default: the first --history-id entry's.
    #[arg(long)]
    url: Option<String>,
    /// Request method. Default: the first --history-id entry's, else GET.
    #[arg(long)]
    method: Option<String>,
    /// Affected parameter, header, or cookie.
    #[arg(long, default_value = "")]
    param: String,
    #[arg(long, value_name = "ID")]
    cwe: Option<u32>,
    /// History entries that show it (repeatable or comma-separated); the first is the evidence.
    #[arg(long = "history-id", value_name = "ID", value_delimiter = ',')]
    history: Vec<i64>,
    /// What the issue is and why it matters.
    #[arg(long, conflicts_with = "description_file")]
    description: Option<String>,
    /// Read the description from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    description_file: Option<String>,
    /// How to fix it.
    #[arg(long, conflicts_with = "solution_file")]
    solution: Option<String>,
    /// Read the solution from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    solution_file: Option<String>,
    /// What shows it, such as a line of the response.
    #[arg(long, conflicts_with = "evidence_file")]
    evidence: Option<String>,
    /// Read the evidence from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    evidence_file: Option<String>,
    /// Read JSON from stdin: {"description": "...", "solution": "...", "evidence": "...", "url":
    /// "...", "method": "..."}. Each is optional; use it instead of the text flags above (and of
    /// --url and --method, to keep a token in the URL out of the process list).
    #[arg(long, conflicts_with_all = [
        "description", "description_file", "solution", "solution_file", "evidence", "evidence_file",
    ])]
    input_json: bool,
    /// Replace the description or solution that findings with this title share when the one
    /// given differs (the earlier text is kept). Refused through MCP.
    #[arg(long)]
    replace_text: bool,
}

/// What `--input-json` reads from stdin.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TextInput {
    #[serde(default)]
    description: String,
    #[serde(default)]
    solution: String,
    #[serde(default)]
    evidence: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    method: Option<String>,
}

impl AddArgs {
    /// The finding, with long texts read from their files or stdin.
    fn finding(self) -> Result<ManualFinding, Error> {
        let stdin_readers = [&self.description_file, &self.solution_file, &self.evidence_file]
            .iter()
            .filter(|f| f.as_deref() == Some("-"))
            .count();
        if stdin_readers > 1 {
            return Err(Error::InvalidInput(
                "only one of --description-file, --solution-file and --evidence-file can read stdin".into(),
            ));
        }
        // An agent can't tell whose write-up it would replace, so it can't replace one.
        if self.replace_text && crate::mcp::in_tool_call() {
            return Err(Error::InvalidInput(
                "--replace-text is refused through MCP: the shared write-up may be a person's; leave the \
                 description and solution out, or use another title"
                    .into(),
            ));
        }
        let texts: TextInput = if self.input_json {
            serde_json::from_slice(&crate::read_input(None)?)
                .map_err(|e| Error::InvalidInput(format!("--input-json: {e}")))?
        } else {
            TextInput {
                description: text_arg("--description-file", self.description, self.description_file)?,
                solution: text_arg("--solution-file", self.solution, self.solution_file)?,
                evidence: text_arg("--evidence-file", self.evidence, self.evidence_file)?,
                url: None,
                method: None,
            }
        };
        for (flag, given, from_json) in [("--url", &self.url, &texts.url), ("--method", &self.method, &texts.method)] {
            if given.is_some() && from_json.is_some() {
                return Err(Error::InvalidInput(format!(
                    "give the {} either as {flag} or in --input-json, not both",
                    &flag[2..]
                )));
            }
        }
        Ok(ManualFinding {
            title: self.title,
            risk: self.risk.get(),
            confidence: self.confidence.get(),
            url: self.url.or(texts.url),
            method: self.method.or(texts.method),
            param: self.param,
            evidence: texts.evidence,
            description: texts.description,
            solution: texts.solution,
            cwe: self.cwe,
            history: self.history,
            replace_text: self.replace_text,
        })
    }
}

#[derive(clap::Args)]
pub struct EditArgs {
    /// The finding (added by hand).
    id: i64,
    /// The issue's name, as reports show it.
    #[arg(long)]
    title: Option<String>,
    #[arg(long, value_enum)]
    risk: Option<RiskArg>,
    #[arg(long, value_enum)]
    confidence: Option<crate::report_cmd::ConfidenceArg>,
    /// Where it is: an http(s) or ws(s) URL.
    #[arg(long)]
    url: Option<String>,
    /// Request method.
    #[arg(long)]
    method: Option<String>,
    /// Affected parameter, header, or cookie; empty for none.
    #[arg(long)]
    param: Option<String>,
    /// CWE id; 0 clears it.
    #[arg(long, value_name = "ID")]
    cwe: Option<u32>,
    /// History entries that show it, in place of the linked ones (repeatable or comma-separated);
    /// the first is the evidence.
    #[arg(long = "history-id", value_name = "ID", value_delimiter = ',')]
    history: Option<Vec<i64>>,
    /// Unlink every history entry.
    #[arg(long, conflicts_with = "history")]
    no_history: bool,
    /// What the issue is and why it matters (shared by the findings with this title).
    #[arg(long, conflicts_with = "description_file")]
    description: Option<String>,
    /// Read the description from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    description_file: Option<String>,
    /// How to fix it (shared by the findings with this title).
    #[arg(long, conflicts_with = "solution_file")]
    solution: Option<String>,
    /// Read the solution from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    solution_file: Option<String>,
    /// What shows it, such as a line of the response.
    #[arg(long, conflicts_with = "evidence_file")]
    evidence: Option<String>,
    /// Read the evidence from FILE ('-' reads stdin).
    #[arg(long, value_name = "FILE")]
    evidence_file: Option<String>,
    /// Read JSON from stdin: {"description": "...", "solution": "...", "evidence": "...", "url":
    /// "...", "method": "..."}. Each is optional and changes only what it gives; use it instead
    /// of the text flags above (and of --url and --method, to keep a token in the URL out of
    /// the process list).
    #[arg(long, conflicts_with_all = [
        "description", "description_file", "solution", "solution_file", "evidence", "evidence_file",
    ])]
    input_json: bool,
    /// Replace the description or solution that findings with this title share when the one
    /// given differs (the earlier text is kept). Refused through MCP.
    #[arg(long)]
    replace_text: bool,
    /// Edit only if the finding is still at this revision (`revision` from `findings show` or an
    /// earlier edit); otherwise fail with a conflict and change nothing.
    #[arg(long, value_name = "REV")]
    if_revision: Option<String>,
}

/// What `findings edit --input-json` reads from stdin: only what it gives changes.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EditInput {
    description: Option<String>,
    solution: Option<String>,
    evidence: Option<String>,
    url: Option<String>,
    method: Option<String>,
}

impl EditArgs {
    /// The edit, with long texts read from their files or stdin.
    fn edit(self) -> Result<(i64, FindingEdit), Error> {
        let stdin_readers = [&self.description_file, &self.solution_file, &self.evidence_file]
            .iter()
            .filter(|f| f.as_deref() == Some("-"))
            .count();
        if stdin_readers > 1 {
            return Err(Error::InvalidInput(
                "only one of --description-file, --solution-file and --evidence-file can read stdin".into(),
            ));
        }
        if self.replace_text && crate::mcp::in_tool_call() {
            return Err(Error::InvalidInput(
                "--replace-text is refused through MCP: the shared write-up may be a person's; leave the \
                 description and solution out"
                    .into(),
            ));
        }
        // Only a text given (as a flag or its file) changes.
        let text = |flag: &str, text: Option<String>, file: Option<String>| -> Result<Option<String>, Error> {
            match (&text, &file) {
                (None, None) => Ok(None),
                _ => text_arg(flag, text, file).map(Some),
            }
        };
        let texts: EditInput = if self.input_json {
            serde_json::from_slice(&crate::read_input(None)?)
                .map_err(|e| Error::InvalidInput(format!("--input-json: {e}")))?
        } else {
            EditInput {
                description: text("--description-file", self.description, self.description_file)?,
                solution: text("--solution-file", self.solution, self.solution_file)?,
                evidence: text("--evidence-file", self.evidence, self.evidence_file)?,
                url: None,
                method: None,
            }
        };
        for (flag, given, from_json) in [("--url", &self.url, &texts.url), ("--method", &self.method, &texts.method)] {
            if given.is_some() && from_json.is_some() {
                return Err(Error::InvalidInput(format!(
                    "give the {} either as {flag} or in --input-json, not both",
                    &flag[2..]
                )));
            }
        }
        let edit = FindingEdit {
            title: self.title,
            risk: self.risk.map(RiskArg::get),
            confidence: self.confidence.map(|c| c.get()),
            url: self.url.or(texts.url),
            method: self.method.or(texts.method),
            param: self.param,
            cwe: self.cwe.map(|c| Some(c).filter(|&c| c > 0)),
            history: if self.no_history { Some(Vec::new()) } else { self.history },
            evidence: texts.evidence,
            description: texts.description,
            solution: texts.solution,
            replace_text: self.replace_text,
            if_revision: self.if_revision,
            only_own: crate::mcp::in_tool_call(),
        };
        let given = [
            edit.title.is_some(),
            edit.risk.is_some(),
            edit.confidence.is_some(),
            edit.url.is_some(),
            edit.method.is_some(),
            edit.param.is_some(),
            edit.cwe.is_some(),
            edit.history.is_some(),
            edit.evidence.is_some(),
            edit.description.is_some(),
            edit.solution.is_some(),
        ];
        if !given.contains(&true) {
            return Err(Error::InvalidInput(
                "findings edit: give what to change (--title, --risk, --url, --evidence, ...)".into(),
            ));
        }
        Ok((self.id, edit))
    }
}

/// A text flag's value, or its file's ('-' reads stdin). Through MCP only stdin: a file would
/// copy anything the server can read into the project, for the agent to read back.
pub(crate) fn text_arg(flag: &str, text: Option<String>, file: Option<String>) -> Result<String, Error> {
    match file.as_deref() {
        None => Ok(text.unwrap_or_default()),
        Some("-") => String::from_utf8(crate::read_input(None)?)
            .map_err(|_| Error::InvalidInput(format!("{flag}: stdin is not UTF-8 text"))),
        Some(_) if crate::mcp::in_tool_call() => Err(Error::InvalidInput(format!(
            "{flag}: through MCP only '-' is accepted (pass the text as the call's stdin)"
        ))),
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => String::from_utf8(bytes).map_err(|_| Error::InvalidInput(format!("{flag}: not UTF-8 text"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NotFound(format!("{flag} {path}"))),
            Err(e) => Err(e.into()),
        },
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum RiskArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// What `--state` takes where one state picks findings (report, compare).
pub const STATE_VALUES: [&str; 11] = [
    "open",
    "confirmed",
    "false_positive",
    "false-positive",
    "fixed",
    "accepted_risk",
    "accepted-risk",
    "retest_pending",
    "retest-pending",
    "removed",
    "all",
];

/// `--state` where several states pick findings (`findings list`, `findings issues`): each of
/// the comma-separated values must be one of [`STATE_VALUES`], refused as `report` refuses one.
#[derive(Clone)]
pub(crate) struct StatesParser;

impl clap::builder::TypedValueParser for StatesParser {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        let text = clap::builder::StringValueParser::new().parse_ref(cmd, arg, value)?;
        let one = clap::builder::PossibleValuesParser::new(STATE_VALUES);
        let mut states = text.split(',').map(str::trim).filter(|s| !s.is_empty()).peekable();
        if states.peek().is_none() {
            one.parse_ref(cmd, arg, value)?;
        }
        for state in states {
            one.parse_ref(cmd, arg, std::ffi::OsStr::new(state))?;
        }
        Ok(text)
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum StateArg {
    Open,
    Confirmed,
    #[value(alias = "false_positive")]
    FalsePositive,
    /// No longer there (a retest that doesn't reproduce it sets this too).
    Fixed,
    /// Known and accepted, not to be fixed; left out of gates like a false positive.
    #[value(alias = "accepted_risk")]
    AcceptedRisk,
    /// Fixed by the developers, waiting for a retest.
    #[value(alias = "retest_pending")]
    RetestPending,
}

impl StateArg {
    pub fn as_str(self) -> &'static str {
        match self {
            StateArg::Open => "open",
            StateArg::Confirmed => "confirmed",
            StateArg::FalsePositive => "false_positive",
            StateArg::Fixed => "fixed",
            StateArg::AcceptedRisk => "accepted_risk",
            StateArg::RetestPending => "retest_pending",
        }
    }
}

/// `findings mark --from FILE`: the marks of FILE's findings onto the project's that match them.
fn mark_from(store: &Store, path: &Path, state: Option<&str>, note: Option<&str>, out: &Out) -> Result<(), Error> {
    if crate::mcp::in_tool_call() {
        return Err(Error::InvalidInput(
            "findings mark --from is refused through MCP: mark findings one at a time, with a note".into(),
        ));
    }
    let set = compare::load_marks(path)?;
    let (changes, unmatched) = compare::plan_marks(store, &set.items, state)?;
    for c in &changes {
        store.finding_mark(c.id, Some(&c.to), note)?;
    }
    let data = json!({"marked": changes, "unmatched": unmatched, "warnings": set.warnings});
    out.ok(data, || {
        let mut lines: Vec<String> =
            changes.iter().map(|c| format!("{:<6} {} -> {}  {} {}", c.id, c.from, c.to, c.alert_ref, c.url)).collect();
        lines.push(format!("marked {} finding(s); {unmatched} in the file matched none", changes.len()));
        lines.extend(set.warnings.iter().map(|w| format!("warning: {w}")));
        lines.join("\n")
    });
    Ok(())
}

pub fn scan(project: &Path, home: &Path, cmd: ScanCmd, out: &Out) -> Result<(), Error> {
    if let ScanCmd::Active(args) = cmd {
        return crate::active_cmd::active(project, home, *args, out);
    }
    if let ScanCmd::Data(cmd) = cmd {
        return data_cmd(home, cmd, out);
    }
    if let ScanCmd::Policy(cmd) = cmd {
        return crate::policy_cmd::policy(project, cmd, out);
    }
    if let ScanCmd::Script(cmd) = cmd {
        return script_cmd(project, cmd, out);
    }
    let mut store = Store::open(project)?;
    match cmd {
        ScanCmd::Active(_) | ScanCmd::Data(_) | ScanCmd::Policy(_) | ScanCmd::Script(_) => unreachable!(),
        ScanCmd::Passive { rescan } => {
            let stats = if rescan { passive::rescan(&mut store)? } else { passive::scan_pending(&mut store)? };
            out.ok(json!(stats), || {
                let mut text = format!("scanned {} captures, {} new findings", stats.scanned, stats.new_findings);
                if let (Some(removed), Some(kept)) = (stats.removed, stats.kept_not_found) {
                    text += &format!(
                        "; {removed} not found again and removed, {kept} triaged ones not found again and kept"
                    );
                }
                for e in &stats.script_errors {
                    text += &match e.history_id {
                        0 => format!("\nwarning: script check {} didn't run: {}", e.script, e.error),
                        id => format!(
                            "\nwarning: script check {} failed on {} exchange(s), first history {id}: {}",
                            e.script, e.count, e.error
                        ),
                    };
                }
                if let Some(p) = &stats.checks_problem {
                    text += &format!("\nwarning: {p}");
                }
                for id in &stats.failed_checks {
                    text += &format!("\nwarning: passive check {id} failed on an exchange and found nothing there");
                }
                text
            });
        }
        ScanCmd::Rules { filter, active: true } => {
            let rules: Vec<_> = brainproxy_core::scan::active::all_rules()
                .iter()
                .filter(|r| {
                    filter.as_deref().is_none_or(|f| {
                        r.name().to_ascii_lowercase().contains(&f.to_ascii_lowercase()) || r.id().to_string().contains(f)
                    })
                })
                .map(|r| {
                    let max_risk = r.alerts().iter().map(|a| a.risk).max().map(|r| r.as_str());
                    json!({"id": r.id(), "name": r.name(), "scope": r.scope(), "max_risk": max_risk, "opt_in": r.opt_in(),
                        "alerts": r.alerts().iter().map(|a| json!({"alert_ref": a.alert_ref, "name": a.name, "risk": a.risk.as_str()})).collect::<Vec<_>>()})
                })
                .collect();
            // Apart from the rules, whose ids are numbers: a script check is named with --scripts.
            let saved: ScriptSettings = store.setting(script::SETTINGS_KEY)?;
            let scripts: Vec<_> = saved
                .scripts
                .iter()
                .filter(|s| {
                    filter.as_deref().is_none_or(|f| s.id().to_ascii_lowercase().contains(&f.to_ascii_lowercase()))
                })
                .map(active_script_item)
                .collect();
            out.ok(json!({"count": rules.len(), "rules": rules, "scripts": scripts}), || {
                rules
                    .iter()
                    .map(|r| {
                        format!(
                            "{:>6}  {:<6} {:<7} {}{}",
                            r["id"],
                            r["scope"].as_str().unwrap_or(""),
                            r["max_risk"].as_str().unwrap_or(""),
                            r["name"].as_str().unwrap_or(""),
                            if r["opt_in"] == true {
                                " (opt-in: runs only when named or enabled in a policy)"
                            } else {
                                ""
                            }
                        )
                    })
                    .chain(scripts.iter().map(|s| {
                        format!(
                            "{:>6}  {:<6} {:<7} {} ({}: runs only when named with --scripts or in a policy)",
                            "script",
                            s["scope"].as_str().unwrap_or(""),
                            "",
                            s["name"].as_str().unwrap_or(""),
                            if s["enabled"] == true { "on" } else { "off" }
                        )
                    }))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ScanCmd::Rules { filter, .. } => {
            let settings: PassiveSettings = store.setting(SETTINGS_KEY)?;
            let rules: Vec<_> = passive::all_rules()
                .iter()
                .filter(|r| {
                    filter.as_deref().is_none_or(|f| {
                        r.name().to_ascii_lowercase().contains(&f.to_ascii_lowercase()) || r.id().to_string().contains(f)
                    })
                })
                .map(|r| {
                    let max_risk = r.alerts().iter().map(|a| a.risk).max().map(|r| r.as_str());
                    json!({
                        "id": r.id(),
                        "name": r.name(),
                        "enabled": !settings.disabled.contains(&r.id()),
                        "max_risk": max_risk,
                        "alerts": r.alerts().iter().map(|a| json!({"alert_ref": a.alert_ref, "name": a.name, "risk": a.risk.as_str()})).collect::<Vec<_>>(),
                    })
                })
                .chain(passive::checks().iter().filter(|c| {
                    filter.as_deref().is_none_or(|f| {
                        let f = f.to_ascii_lowercase();
                        c.def().name.to_ascii_lowercase().contains(&f) || c.id().to_ascii_lowercase().contains(&f)
                    })
                }).map(|c| {
                    let d = c.def();
                    json!({
                        "id": c.id(),
                        "name": d.name,
                        "check": true,
                        "enabled": !settings.disabled_checks.iter().any(|x| x == c.id()),
                        "max_risk": d.risk.as_str(),
                        "alerts": [{"alert_ref": d.alert_ref, "name": d.name, "risk": d.risk.as_str()}],
                    })
                }))
                // A script's alert types are whatever it returns: none can be listed before it runs.
                .chain(settings.scripts.iter().filter(|c| {
                    filter.as_deref().is_none_or(|f| c.id().to_ascii_lowercase().contains(&f.to_ascii_lowercase()))
                }).map(|c| {
                    json!({
                        "id": c.id(),
                        "name": format!("Script check {}", c.name),
                        "check": true,
                        "script": true,
                        "enabled": !settings.disabled_checks.contains(&c.id()),
                        "max_risk": null,
                        "alerts": [],
                    })
                }))
                .collect();
            out.ok(json!({"count": rules.len(), "sources": settings.sources, "rules": rules}), || {
                rules
                    .iter()
                    .map(|r| {
                        format!(
                            "{:>6}  {:<4} {:<7} {}",
                            r["id"],
                            if r["enabled"] == true { "on" } else { "off" },
                            r["max_risk"].as_str().unwrap_or(""),
                            r["name"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ScanCmd::Enable { ids } => update_disabled(&store, &ids, false, out)?,
        ScanCmd::Disable { ids } => update_disabled(&store, &ids, true, out)?,
        ScanCmd::Sources { sources } => {
            let mut settings: PassiveSettings = store.setting(SETTINGS_KEY)?;
            // No arguments shows the current list; it used to clear it.
            if !sources.is_empty() {
                // A retest's reply is read by the finding's own rule only: a background scan of
                // it would reopen a finding a retest recorded without marking.
                if sources.iter().any(|s| s == passive::RETEST_SOURCE) {
                    return Err(Error::InvalidInput(
                        "retest traffic can't be a passive source: a retest reads its own reply".into(),
                    ));
                }
                settings.sources = sources;
                store.set_setting(SETTINGS_KEY, &settings)?;
            }
            out.ok(json!(settings), || format!("passive sources: {}", settings.sources.join(",")));
        }
        ScanCmd::Prune { state } => {
            let mut settings: ActiveSettings = store.setting(active::SETTINGS_KEY)?;
            if let Some(state) = state {
                let on = state == "on";
                // Through MCP everything sent is recorded: an agent can't have a person's scans
                // delete what they sent.
                if on {
                    crate::mcp::check_records_all("scan prune on")?;
                }
                if settings.prune != on {
                    settings.prune = on;
                    store.set_setting(active::SETTINGS_KEY, &settings)?;
                }
            }
            out.ok(json!(settings), || {
                if settings.prune {
                    "active scans keep only the attack requests that back a finding".into()
                } else {
                    "active scans keep every request".into()
                }
            });
        }
    }
    Ok(())
}

/// `ids` are rule ids (numbers) or passive check ids.
fn update_disabled(store: &Store, ids: &[String], disable: bool, out: &Out) -> Result<(), Error> {
    if ids.is_empty() {
        return Err(Error::InvalidInput("give at least one rule id".into()));
    }
    let known: Vec<u32> = passive::all_rules().iter().map(|r| r.id()).collect();
    let mut settings: PassiveSettings = store.setting(SETTINGS_KEY)?;
    let mut active: ScriptSettings = store.setting(script::SETTINGS_KEY)?;
    let (mut rules, mut checks) = (Vec::new(), Vec::new());
    let mut switched = Vec::new();
    for id in ids {
        match id.parse::<u32>() {
            Ok(n) if known.contains(&n) => rules.push(n),
            Ok(_) => return Err(Error::NotFound(format!("passive rule {id}"))),
            Err(_) if passive::checks().iter().any(|c| c.id() == id) => checks.push(id.clone()),
            Err(_) if settings.scripts.iter().any(|c| &c.id() == id) => {
                // Switching a script on has it run: a person's to do, as adding it is.
                if !disable && settings.disabled_checks.contains(id) {
                    crate::mcp::check_script(&format!("scan enable {id}: a script check"))?;
                }
                checks.push(id.clone())
            }
            Err(_) if active.scripts.iter().any(|s| &s.id() == id) => {
                for s in active.scripts.iter_mut().filter(|s| &s.id() == id) {
                    // A person's to do too: it has scans send requests.
                    if !disable && !s.enabled {
                        crate::mcp::check_script(&format!("scan enable {id}: an active script check"))?;
                    }
                    s.enabled = !disable;
                }
                switched.push(id.clone())
            }
            Err(_) => return Err(Error::NotFound(format!("passive rule or check {id}"))),
        }
    }
    settings.disabled.retain(|d| !rules.contains(d));
    settings.disabled_checks.retain(|d| !checks.contains(d));
    if disable {
        settings.disabled.extend_from_slice(&rules);
        settings.disabled_checks.extend(checks);
    }
    settings.disabled.sort_unstable();
    settings.disabled_checks.sort();
    // Each setting is saved only when it was one of its own that was switched.
    if switched.len() < ids.len() {
        store.set_setting(SETTINGS_KEY, &settings)?;
    }
    let mut data = json!(settings);
    if !switched.is_empty() {
        store.set_setting(script::SETTINGS_KEY, &active)?;
        data["active_scripts"] = json!(active.scripts.iter().map(active_script_item).collect::<Vec<_>>());
    }
    out.ok(data, || {
        let mut lines = vec![format!("disabled rules: {:?}", settings.disabled)];
        lines.extend(switched.iter().map(|id| format!("{id} is {}", if disable { "off" } else { "on" })));
        lines.join("\n")
    });
    Ok(())
}

/// An active script check as it is listed: with whether it is on and why it doesn't run.
fn active_script_item(s: &ActiveScript) -> serde_json::Value {
    let mut item = json!(s);
    item["id"] = json!(s.id());
    item["kind"] = json!("active");
    if let Err(problem) = s.check.script().read() {
        item["problem"] = json!(problem);
    }
    item
}

/// `scan script`: the checks a person wrote as scripts, passive and active.
fn script_cmd(project: &Path, cmd: ScriptCmd, out: &Out) -> Result<(), Error> {
    use brainproxy_core::hooks::{Hook, HookKind, ScriptRef};
    use brainproxy_core::provenance::Outcome;
    use passive::ScriptCheck;
    let store = Store::open(project)?;
    let mut settings: PassiveSettings = store.setting(SETTINGS_KEY)?;
    let mut saved: ScriptSettings = store.setting(script::SETTINGS_KEY)?;
    // The checks as `scan script list` gives them: with whether each is on and why one doesn't run.
    let listed = |settings: &PassiveSettings, saved: &ScriptSettings| -> Vec<serde_json::Value> {
        settings
            .scripts
            .iter()
            .map(|c| {
                let mut item = json!(c);
                item["kind"] = json!("passive");
                item["id"] = json!(c.id());
                item["enabled"] = json!(!settings.disabled_checks.contains(&c.id()));
                if let Err(problem) = c.script().read() {
                    item["problem"] = json!(problem);
                }
                item
            })
            .chain(saved.scripts.iter().map(active_script_item))
            .collect()
    };
    let text = |items: &[serde_json::Value]| -> String {
        if items.is_empty() {
            return "no script checks".into();
        }
        let line = |i: &serde_json::Value| {
            let mut line = format!(
                "{:<24} {:<4} {}  sha256 {}",
                i["id"].as_str().unwrap_or(""),
                if i["enabled"] == true { "on" } else { "off" },
                i["file"].as_str().unwrap_or(""),
                i["sha256"].as_str().unwrap_or("")
            );
            if let Some(per) = i["scope"].as_str() {
                line.push_str(&format!("  active, per {per}: sends requests"));
            }
            if let Some(problem) = i["problem"].as_str() {
                line.push_str(&format!("\n  warning: it doesn't run: {problem}"));
            }
            line
        };
        items.iter().map(line).collect::<Vec<_>>().join("\n")
    };
    match cmd {
        ScriptCmd::List => {}
        ScriptCmd::Add { name, file, sha256, active } => {
            crate::mcp::check_script("scan script add")?;
            // One name is one check, so `remove` and what replaces a file mean one thing.
            let (taken, other) = match active {
                Some(_) => (settings.scripts.iter().any(|c| c.name == name), "a passive"),
                None => (saved.scripts.iter().any(|s| s.check.name == name), "an active"),
            };
            if taken {
                return Err(Error::Conflict(format!(
                    "{name} is {other} script check: remove it first, or use another name"
                )));
            }
            if active.is_some() && ScriptCheck::valid_name(&name) && !ActiveScript::valid_name(&name) {
                return Err(Error::InvalidInput(format!(
                    "{name:?} can't name an active script check: `--scripts` reads all and none its own way"
                )));
            }
            if !ScriptCheck::valid_name(&name) {
                return Err(Error::InvalidInput(format!(
                    "{name:?} can't name a script check: use up to 40 letters, digits, '_', '-' and '.'"
                )));
            }
            let script = ScriptRef::pin(&file, sha256.as_deref())?;
            // Started now, so a script that throws as it loads or has no check (or scan) function
            // says so here.
            let kind = if active.is_some() { HookKind::Scan } else { HookKind::Check };
            let hook = Hook::load(kind, &script).map_err(Error::InvalidInput)?;
            hook.verify().map_err(|e| Error::InvalidInput(format!("script {}: {e}", hook.name())))?;
            let check = ScriptCheck {
                name: name.clone(),
                file: script.file,
                sha256: script.sha256,
                origin: Some(brainproxy_core::provenance::origin().to_string()),
            };
            if let Some(per) = active {
                let scope = per.get();
                match saved.scripts.iter_mut().find(|s| s.check.name == name) {
                    // A switch a person set stays as it was, as a passive check's does.
                    Some(old) => *old = ActiveScript { check, scope, enabled: old.enabled },
                    None => saved.scripts.push(ActiveScript { check, scope, enabled: true }),
                }
                store.set_setting(script::SETTINGS_KEY, &saved)?;
            } else {
                match settings.scripts.iter_mut().find(|c| c.name == name) {
                    Some(old) => *old = check,
                    None => settings.scripts.push(check),
                }
                store.set_setting(SETTINGS_KEY, &settings)?;
            }
        }
        ScriptCmd::Remove { name } if saved.scripts.iter().any(|s| s.check.name == name) => {
            crate::mcp::check_script("scan script remove")?;
            saved.scripts.retain(|s| s.check.name != name);
            store.set_setting(script::SETTINGS_KEY, &saved)?;
        }
        ScriptCmd::Remove { name } => {
            crate::mcp::check_script("scan script remove")?;
            let before = settings.scripts.len();
            settings.scripts.retain(|c| c.name != name);
            if settings.scripts.len() == before {
                return Err(Error::NotFound(format!("script check {name}")));
            }
            let id = format!("{}{name}", passive::SCRIPT_PREFIX);
            settings.disabled_checks.retain(|d| *d != id);
            store.set_setting(SETTINGS_KEY, &settings)?;
        }
        ScriptCmd::Test { file, history, active: Some(per), send, auth, include_methods } => {
            crate::mcp::check_script("scan script test")?;
            let trial = crate::active_cmd::ScriptTrial { file, history, per: per.get(), send, auth, include_methods };
            return trial.run(project, out);
        }
        ScriptCmd::Test { file, history, .. } => {
            crate::mcp::check_script("scan script test")?;
            let script = ScriptRef::pin(&file, None)?;
            let name = "test".to_string();
            let tried = PassiveSettings {
                disabled: passive::all_rules().iter().map(|r| r.id()).collect(),
                disabled_checks: passive::checks().iter().map(|c| c.id().to_string()).collect(),
                scripts: vec![ScriptCheck { name, file: script.file, sha256: script.sha256.clone(), origin: None }],
                ..Default::default()
            };
            let item = store.get(history)?;
            if item.response.is_empty() {
                return Err(Error::InvalidInput(format!("history {history} has no response to check")));
            }
            // A response a request rule's script made up: what is found there is said to be the script's.
            let answered =
                item.entry.edited_by.iter().find(|e| e.outcome == Some(Outcome::Answered)).and_then(|e| e.rule);
            let msg =
                brainproxy_core::scan::Message::from_exchange(history, &item.target, &item.request, &item.response)
                    .answered_by(answered);
            let scripts = passive::ScriptChecks::load(&tried);
            let found: Vec<serde_json::Value> = passive::scan_message_with(&msg, &tried, &scripts)
                .iter()
                .map(|f| {
                    json!({
                        "alert_ref": f.def.alert_ref, "name": f.def.name, "risk": f.risk.as_str(),
                        "confidence": f.confidence.as_str(), "param": f.param, "evidence": f.evidence,
                        "info": f.other_info, "description": f.def.description, "solution": f.def.solution,
                        "cwe": f.def.cwe,
                    })
                })
                .collect();
            let errors = scripts.errors();
            let data = json!({"history": history, "sha256": script.sha256, "findings": found, "errors": errors});
            out.ok(data, || {
                let mut lines: Vec<String> = found
                    .iter()
                    .map(|f| {
                        let line = format!(
                            "{} [{}] {} {}",
                            f["alert_ref"].as_str().unwrap_or(""),
                            f["risk"].as_str().unwrap_or(""),
                            f["name"].as_str().unwrap_or(""),
                            f["evidence"].as_str().unwrap_or("")
                        );
                        // What a script found is the target's text: none of it moves the cursor.
                        crate::output::escape_controls(&line).into_owned()
                    })
                    .collect();
                lines.extend(errors.iter().map(|e| format!("error: {}", e.error)));
                if lines.is_empty() {
                    lines.push("no findings".into());
                }
                lines.join("\n")
            });
            return Ok(());
        }
    }
    let items = listed(&settings, &saved);
    out.ok(json!({"scripts": items}), || text(&items));
    Ok(())
}

pub fn findings(project: &Path, cmd: FindingsCmd, out: &Out) -> Result<(), Error> {
    if let FindingsCmd::Compare(args) = cmd {
        return crate::compare_cmd::compare(project, args, out);
    }
    if let FindingsCmd::Retest(args) = cmd {
        return crate::retest_cmd::retest(project, args, out);
    }
    if let FindingsCmd::Verify(args) = cmd {
        return crate::verify_cmd::verify(project, args, out);
    }
    if let FindingsCmd::Repro { id, no_redact, mask, output, force } = &cmd {
        // Any file the server can write: an agent writes new files only.
        crate::mcp::check_force(*force, "findings repro", "write the pack to a new file, or leave out --output")?;
        crate::report_cmd::check_mask(mask)?;
        let store = Store::open(project)?;
        let pack = brainproxy_core::scan::report::repro(&store, *id, !no_redact, mask)?;
        match output {
            Some(path) => {
                let text = serde_json::to_string_pretty(&pack).unwrap_or_default() + "\n";
                crate::output::write_file(path, text.as_bytes(), *force)?;
                out.ok(json!({"id": id, "path": path.display().to_string()}), || {
                    format!("wrote the repro pack of finding {id} to {}", path.display())
                });
            }
            None => out.ok(pack.clone(), || serde_json::to_string_pretty(&pack).unwrap_or_default()),
        }
        return Ok(());
    }
    let mut store = Store::open(project)?;
    // Findings always reflect everything captured so far.
    passive::scan_pending(&mut store)?;
    match cmd {
        FindingsCmd::Compare(_) | FindingsCmd::Retest(_) | FindingsCmd::Verify(_) | FindingsCmd::Repro { .. } => {
            unreachable!()
        }
        FindingsCmd::Trail { id } => {
            let t = store.agent_trail(id)?;
            out.ok(json!(t), || {
                if !t.agent_involved {
                    return format!("finding {id}: no agent added or changed it");
                }
                let mut lines = vec![format!(
                    "finding {id}: {} request(s) by the agent; {}",
                    t.requests_total,
                    match (&t.reviewed_by, &t.reviewed_at) {
                        (Some(by), Some(at)) => format!("reviewed by a person {by} at {at}"),
                        _ => "not reviewed by a person since".into(),
                    }
                )];
                lines.extend(t.requests.iter().map(|r| {
                    format!(
                        "  #{} {} {} {}",
                        r.history_id,
                        r.method,
                        r.url,
                        r.status.map(|s| s.to_string()).unwrap_or_default()
                    )
                }));
                lines.join("\n")
            });
        }
        FindingsCmd::Ticket { id, tracker, repo, key, record } => {
            if let Some(url) = &record {
                // A link in every report: an agent's would reach them without a person reading it.
                if crate::mcp::in_tool_call() {
                    return Err(Error::InvalidInput(
                        "findings ticket --record is refused through MCP: a person records the ticket they filed"
                            .into(),
                    ));
                }
                store.finding_ticket_recorded(id, &tracker, url)?;
                out.ok(json!({"id": id, "tracker": tracker, "url": url}), || {
                    format!("recorded {tracker} ticket for finding {id}")
                });
            } else {
                let target = if tracker == "github" { repo.as_deref() } else { key.as_deref() };
                let t = brainproxy_core::scan::report::ticket(&store, id, &tracker, target)?;
                out.ok(t.clone(), || {
                    format!(
                        "{}\n\n{}\n\n# file it with:\n{}",
                        crate::output::escape_lines(t["title"].as_str().unwrap_or("")),
                        crate::output::escape_lines(t["body"].as_str().unwrap_or("")),
                        crate::output::escape_lines(t["command"].as_str().unwrap_or(""))
                    )
                });
            }
        }
        FindingsCmd::Issues { risk, confidence, host, alert, state, source, limit } => {
            let filter = FindingFilter {
                min_risk: risk.map(RiskArg::get),
                min_confidence: confidence.map(|c| c.get()),
                host,
                alert_ref: alert,
                state,
                source,
                ids: None,
                issue: None,
                examples: 0,
            };
            let issues = store.issues_list(&filter, limit)?;
            out.ok(json!({"count": issues.len(), "issues": issues}), || {
                issues
                    .iter()
                    .map(|i| {
                        format!(
                            "{:>5}  {:<8} {:<50} {}  {} instance(s)",
                            i["id"],
                            i["risk"].as_str().unwrap_or(""),
                            i["title"].as_str().unwrap_or(""),
                            i["host"].as_str().unwrap_or(""),
                            i["instances"]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        FindingsCmd::Issue(cmd) => match cmd {
            IssueCmd::Show { id } => {
                let issue = store.issue_get(id)?;
                out.ok(issue.clone(), || serde_json::to_string_pretty(&issue).unwrap_or_default());
            }
            IssueCmd::Split { findings, title } => {
                let id = store.issue_split(&findings, title.as_deref())?;
                out.ok(json!({"issue": id, "findings": findings}), || {
                    format!("moved {} finding(s) to new issue {id}", findings.len())
                });
            }
            IssueCmd::Merge { into, from } => {
                let moved = store.issues_merge(into, &from)?;
                out.ok(json!({"into": into, "from": from, "moved": moved}), || {
                    format!("moved {moved} finding(s) into issue {into}")
                });
            }
            IssueCmd::Cvss { id, vector } => {
                let score = store.issue_set_cvss(id, &vector)?;
                let issue = store.issue_get(id).ok();
                let cvss = issue.map(|i| i["cvss"].clone()).unwrap_or(serde_json::Value::Null);
                out.ok(json!({"id": id, "cvss": cvss}), || match score {
                    Some(s) => format!("issue {id}: CVSS 4.0 {s:.1} ({})", brainproxy_core::scan::cvss::severity(s)),
                    None => format!("issue {id}: no CVSS rating"),
                });
            }
            IssueCmd::Narrative { id, text, file } => {
                let text = text_arg("--text", text, file)?;
                store.issue_set_narrative(id, &text)?;
                let n = store.issue_narrative(id)?;
                out.ok(json!({"id": id, "narrative": n}), || match &n {
                    Some(n) => format!(
                        "issue {id}: narrative saved as a draft; a person reviews it with \
                         `findings issue review {id} --hash {}`",
                        n.hash()
                    ),
                    None => format!("issue {id}: narrative cleared"),
                });
            }
            IssueCmd::Review { id, hash } => {
                store.issue_review_narrative(id, &hash)?;
                let n = store.issue_narrative(id)?;
                out.ok(json!({"id": id, "narrative": n}), || format!("issue {id}: narrative reviewed"));
            }
            IssueCmd::Title { id, title } => {
                store.issue_set_title(id, &title)?;
                let issue = store.issue_get(id).ok();
                let shown = issue.as_ref().map(|i| i["title"].clone()).unwrap_or(json!(title));
                out.ok(json!({"id": id, "title": shown}), || format!("issue {id} is now {shown}"));
            }
        },
        FindingsCmd::Dismiss { id, event } => {
            if crate::mcp::in_tool_call() {
                return Err(Error::InvalidInput(
                    "findings dismiss is refused through MCP: whether a suggestion is wanted is the person's call"
                        .into(),
                ));
            }
            let dismissed = store.finding_dismiss(id, event)?;
            out.ok(json!({"id": id, "event": event, "dismissed": dismissed}), || {
                if dismissed {
                    format!("suggestion {event} on finding {id} dismissed")
                } else {
                    format!("suggestion {event} on finding {id} was already dismissed")
                }
            });
        }
        FindingsCmd::Rate { id, issue, risk, confidence, reason, clear } => {
            if crate::mcp::in_tool_call() {
                return Err(Error::InvalidInput(
                    "findings rate is refused through MCP: rating a finding is a person's call; suggest one with \
                     `findings mark ID --suggest --note ...`"
                        .into(),
                ));
            }
            let reason = reason.unwrap_or_default();
            let rating = brainproxy_core::scan::findings_db::Rating {
                risk: risk.map(|r| r.get().as_str()),
                confidence: confidence.map(|c| c.get().as_str()),
                reason: &reason,
            };
            let changed = store.findings_rate(&id, &issue, (!clear).then_some(&rating))?;
            let n = changed.len();
            let mut data = json!({"ids": changed, "issues": issue, "cleared": clear});
            if !clear {
                data["risk"] = json!(rating.risk);
                data["confidence"] = json!(rating.confidence);
                data["reason"] = json!(reason);
            }
            out.ok(data, || {
                if clear {
                    format!("{n} finding(s) have the scanner's rating again")
                } else {
                    format!("rated {n} finding(s)")
                }
            });
        }
        FindingsCmd::Suppress(cmd) => match cmd {
            SuppressCmd::Add { alert, host, path_prefix, param, reason } => {
                if crate::mcp::in_tool_call() {
                    return Err(Error::InvalidInput(
                        "findings suppress add is refused through MCP: a person decides what is suppressed; \
                         suggest marks on the findings instead (`findings mark ID --suggest --state false_positive \
                         --note ...`)"
                            .into(),
                    ));
                }
                let rule = brainproxy_core::scan::findings_db::Suppression {
                    alert,
                    host,
                    path_prefix: path_prefix.unwrap_or_default(),
                    param,
                    reason,
                };
                let (id, marked) = store.suppression_add(&rule)?;
                out.ok(json!({"id": id, "marked": marked}), || {
                    format!("added suppression rule {id}; it marked {marked} finding(s) false positive")
                });
            }
            SuppressCmd::List => {
                let rules = store.suppressions_list()?;
                out.ok(json!({"count": rules.len(), "suppressions": rules}), || {
                    if rules.is_empty() {
                        return "no suppression rules".into();
                    }
                    rules
                        .iter()
                        .map(|r| {
                            format!(
                                "{:>4}  {:<10} {} {}{}  {} finding(s)  {}",
                                r["id"],
                                r["alert_ref"].as_str().unwrap_or(""),
                                r["host"].as_str().unwrap_or(""),
                                r["path_prefix"].as_str().unwrap_or(""),
                                r["param"].as_str().map(|p| format!(" param {p}")).unwrap_or_default(),
                                r["findings"],
                                crate::output::escape_lines(r["reason"].as_str().unwrap_or(""))
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            SuppressCmd::Remove { id, reopen } => {
                if crate::mcp::in_tool_call() {
                    return Err(Error::InvalidInput(
                        "findings suppress remove is refused through MCP: a person's rule stays theirs".into(),
                    ));
                }
                let reopened = store.suppression_remove(id, reopen)?;
                out.ok(json!({"id": id, "reopened": reopened}), || {
                    format!("removed suppression rule {id}; {reopened} finding(s) open again")
                });
            }
        },
        FindingsCmd::Filter(cmd) => match cmd {
            FilterCmd::Add { alert, host, path_prefix, url_regex, param, param_regex, risk, confidence, reason } => {
                if crate::mcp::in_tool_call() {
                    return Err(Error::InvalidInput(
                        "findings filter add is refused through MCP: a person decides how findings are rated; \
                         suggest a rating on the findings instead (`findings mark ID --suggest --note ...`)"
                            .into(),
                    ));
                }
                let filter = brainproxy_core::scan::findings_db::AlertFilter {
                    alert,
                    host,
                    path_prefix: path_prefix.unwrap_or_default(),
                    url_regex,
                    param,
                    param_regex,
                    risk,
                    confidence: confidence.map(|c| c.get().as_str().to_string()),
                    reason,
                };
                let (id, rated) = store.filter_add(&filter)?;
                out.ok(json!({"id": id, "rated": rated}), || {
                    format!("added alert filter {id}; it re-rated {rated} finding(s)")
                });
            }
            FilterCmd::List => {
                let filters = store.filters_list()?;
                out.ok(json!({"count": filters.len(), "filters": filters}), || {
                    if filters.is_empty() {
                        return "no alert filters".into();
                    }
                    filters.iter().map(filter_line).collect::<Vec<_>>().join("\n")
                });
            }
            FilterCmd::Remove { id, unrate } => {
                if crate::mcp::in_tool_call() {
                    return Err(Error::InvalidInput(
                        "findings filter remove is refused through MCP: a person's filter stays theirs".into(),
                    ));
                }
                let unrated = store.filter_remove(id, unrate)?;
                out.ok(json!({"id": id, "unrated": unrated}), || {
                    format!("removed alert filter {id}; {unrated} finding(s) have the scanner's rating again")
                });
            }
        },
        FindingsCmd::Timeline { id } => {
            let events = store.finding_events(id)?;
            out.ok(json!({"id": id, "events": events}), || {
                events
                    .iter()
                    .map(|e| {
                        let change = match (e["old"].as_str(), e["new"].as_str()) {
                            (Some(o), Some(n)) => format!("{o} -> {n}"),
                            (None, Some(n)) => n.to_string(),
                            _ => String::new(),
                        };
                        format!(
                            "{}  {:<9} {change} {}  ({})",
                            e["time"].as_str().unwrap_or(""),
                            e["kind"].as_str().unwrap_or(""),
                            e["text"].as_str().unwrap_or(""),
                            e["by"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        FindingsCmd::Posture => {
            let p = store.posture()?;
            out.ok(p.clone(), || serde_json::to_string_pretty(&p).unwrap_or_default());
        }
        FindingsCmd::List { risk, confidence, host, alert, state, source, issue, all, examples, limit, offset } => {
            let filter = FindingFilter {
                min_risk: risk.map(RiskArg::get),
                min_confidence: confidence.map(|c| c.get()),
                host,
                alert_ref: alert,
                state,
                source,
                ids: None,
                issue,
                examples,
            };
            if all {
                let items = store.findings_page(&filter, limit, offset)?;
                let total = store.findings_count(&filter)?;
                let truncated = offset.saturating_add(items.len()) < total;
                let data = json!({"count": items.len(), "items": items, "total": total, "offset": offset,
                    "truncated": truncated});
                out.ok(data, || {
                    items
                        .iter()
                        .map(|f| {
                            format!(
                                "{:>5}  {:<6} {:<45} {} {}  (added {})",
                                f["id"],
                                f["risk"].as_str().unwrap_or(""),
                                f["name"].as_str().unwrap_or(""),
                                f["url"].as_str().unwrap_or(""),
                                f["param"].as_str().unwrap_or(""),
                                brainproxy_core::provenance::describe(f["origin"].as_str())
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            } else {
                let mut groups = store.findings_grouped(&filter)?;
                let mut by_risk = serde_json::Map::new();
                for g in &groups {
                    let r = g["risk"].as_str().unwrap_or("info").to_string();
                    let n = by_risk.get(&r).and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                    by_risk.insert(r, json!(n));
                }
                // The counts are of every alert type; only the list is cut at --offset and --limit.
                let alert_types = groups.len();
                let groups: Vec<serde_json::Value> = groups.drain(..).skip(offset).take(limit).collect();
                let data = json!({
                    "alert_types": alert_types,
                    "by_risk": by_risk,
                    "groups": groups,
                    "count": groups.len(),
                    "total": alert_types,
                    "offset": offset,
                    "truncated": offset.saturating_add(groups.len()) < alert_types,
                });
                out.ok(data, || {
                    groups
                        .iter()
                        .map(|g| {
                            format!(
                                "{:<6} {:<8} {:<50} {} instance(s)",
                                g["risk"].as_str().unwrap_or(""),
                                g["alert_ref"].as_str().unwrap_or(""),
                                g["name"].as_str().unwrap_or(""),
                                g["instances"]
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
        }
        FindingsCmd::Show { id } => {
            let f = store.finding_get(id)?;
            out.ok(f.clone(), || serde_json::to_string_pretty(&f).unwrap_or_default());
        }
        FindingsCmd::Mark { id: mut ids, issue, state, note, from, if_state, suggest } => {
            let state = state.map(StateArg::as_str);
            if let Some(path) = from {
                return mark_from(&store, &path, state, note.as_deref(), out);
            }
            if state.is_none() && note.is_none() {
                return Err(Error::InvalidInput("give --state and/or --note".into()));
            }
            if !suggest {
                let ids =
                    store.findings_mark_issues(&ids, &issue, state, note.as_deref(), if_state.map(StateArg::as_str))?;
                // `note` is as given: "" when it was cleared, null when it was left alone.
                let mut data = json!({"ids": ids, "state": state, "note": note});
                if let [id] = ids.as_slice() {
                    data["id"] = json!(id);
                }
                if !issue.is_empty() {
                    data["issues"] = json!(issue);
                }
                let n = ids.len();
                out.ok(data, || match (ids.as_slice(), issue.is_empty()) {
                    ([id], true) => format!("updated finding {id}"),
                    (_, true) => format!("updated {n} findings"),
                    (_, false) => format!("updated {n} finding(s) of issue(s) {issue:?}"),
                });
                return Ok(());
            }
            for i in issue {
                ids.extend(store.issue_finding_ids(i)?);
            }
            ids.sort_unstable();
            ids.dedup();
            store.findings_suggest(&ids, state, note.as_deref())?;
            let n = ids.len();
            out.ok(json!({"ids": ids, "suggested": true, "state": state, "note": note}), || {
                format!("suggested on {n} finding(s); nothing changed")
            });
        }
        FindingsCmd::Add(args) => {
            let f = args.finding()?;
            let replaced = store.manual_texts_replaced(&f)?;
            let id = store.finding_add(&f)?;
            let finding = store.finding_get(id)?;
            let url = finding["url"].as_str().unwrap_or_default();
            let mut warnings: Vec<String> = outside_scope(&store, url).into_iter().collect();
            if !replaced.is_empty() {
                warnings.push(format!(
                    "replaced the {} that every finding titled {:?} shares (the earlier text is kept in replaced_texts)",
                    replaced.join(" and "),
                    f.title.trim()
                ));
            }
            // An entry on another site may be linked by mistake, and would be the report's evidence.
            let links = store.finding_links(id)?;
            for l in links.iter().filter(|l| l["other_site"] == true) {
                warnings.push(format!(
                    "history entry {} is {} {}, not on the finding's host and port",
                    l["id"],
                    l["method"].as_str().unwrap_or_default(),
                    l["url"].as_str().unwrap_or_default()
                ));
            }
            let text = format!("added finding {id} ({})", finding["alert_ref"].as_str().unwrap_or_default());
            out.ok(json!({"id": id, "finding": finding, "history": links, "warnings": warnings}), || {
                warnings.iter().map(|w| format!("warning: {w}\n")).collect::<String>() + &text
            });
        }
        FindingsCmd::Edit(args) => {
            let (id, edit) = args.edit()?;
            let edited = store.finding_edit(id, &edit)?;
            let finding = store.finding_get(id)?;
            let mut warnings: Vec<String> = Vec::new();
            if edited.changed.contains(&"url") {
                let url = finding["url"].as_str().unwrap_or_default();
                warnings.extend(outside_scope(&store, url));
            }
            if !edited.replaced.is_empty() {
                warnings.push(format!(
                    "replaced the {} that every finding titled {:?} shares (the earlier text is kept in replaced_texts)",
                    edited.replaced.join(" and "),
                    finding["name"].as_str().unwrap_or_default()
                ));
            }
            // An entry on another site may be linked by mistake, and would be the report's evidence.
            let links = store.finding_links(id)?;
            if edited.changed.iter().any(|c| matches!(*c, "url" | "history_ids")) {
                for l in links.iter().filter(|l| l["other_site"] == true) {
                    warnings.push(format!(
                        "history entry {} is {} {}, not on the finding's host and port",
                        l["id"],
                        l["method"].as_str().unwrap_or_default(),
                        l["url"].as_str().unwrap_or_default()
                    ));
                }
            }
            let text = match edited.changed.as_slice() {
                [] => format!("finding {id} unchanged"),
                changed => format!("edited finding {id} ({})", changed.join(", ")),
            };
            let data = json!({
                "id": id,
                "changed": edited.changed,
                "revision": edited.revision,
                "finding": finding,
                "history": links,
                "warnings": warnings,
            });
            out.ok(data, || warnings.iter().map(|w| format!("warning: {w}\n")).collect::<String>() + &text);
        }
        FindingsCmd::Remove { ids } => {
            // An agent can't tell a person's finding from its own, so it marks rather than removes.
            if crate::mcp::in_tool_call() {
                return Err(Error::InvalidInput(
                    "findings remove is refused through MCP: mark the finding false_positive with a note instead"
                        .into(),
                ));
            }
            let removed = store.findings_remove(&ids)?;
            out.ok(json!({"removed": removed, "ids": ids}), || format!("removed {removed} finding(s)"));
        }
    }
    Ok(())
}

/// A warning when a finding's URL can't be in the engagement scope. Nothing is sent, so it is
/// recorded anyway; the report would still show a site that wasn't to be tested.
fn outside_scope(store: &Store, url: &str) -> Option<String> {
    store.engagement().ok().flatten()?;
    let http = url.strip_prefix("ws").map_or_else(|| url.to_string(), |rest| format!("http{rest}"));
    let target = brainproxy_core::http::Target::from_url(&http).ok()?;
    let guard = store.guard().ok()?;
    (!guard.may_allow(&target.host, target.port))
        .then(|| format!("{}:{} is outside the engagement scope", target.host, target.port))
}

fn data_cmd(home: &Path, cmd: DataCmd, out: &Out) -> Result<(), Error> {
    use brainproxy_core::data;
    match cmd {
        DataCmd::Status => {
            let s = data::status(home);
            let v = json!(s);
            out.ok(v, || {
                let mut lines = vec![format!("embedded copies from zap-extensions {}", s.embedded_commit)];
                for f in &s.files {
                    lines.push(format!("  {:<42} {:<10} {} entries", f.name, f.active, f.entries));
                }
                lines.join("\n")
            });
        }
        DataCmd::Update { reference, from } => {
            if from.is_some() {
                crate::mcp::check_local_folder("data update --from", "run it without --from to download the data")?;
            }
            let source = match from {
                Some(d) => data::Source::Dir(d),
                None => data::Source::GitHub { reference },
            };
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            let r = rt.block_on(data::update(home, source))?;
            let v = json!(r);
            out.ok(v, || {
                let mut s = format!("updated {:?}, unchanged {:?}", r.updated, r.unchanged);
                for (f, why) in &r.rejected {
                    s.push_str(&format!("\nrejected {f}: {why}"));
                }
                s
            });
        }
        DataCmd::Reset => {
            let removed = data::reset(home)?;
            out.ok(json!({"removed": removed}), || {
                if removed {
                    "removed downloaded data; using embedded copies".into()
                } else {
                    "nothing to remove".into()
                }
            });
        }
    }
    Ok(())
}
