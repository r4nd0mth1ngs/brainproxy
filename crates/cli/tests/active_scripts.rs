//! Active script checks end to end: what one finds and how it is filed, what it can't have
//! sent, the limits it runs under, what a scan it failed in says it covered, and what a caller
//! through MCP may do with one. Every server here is this test's own, on this machine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const AGENT: (&str, &str) = ("BRAINPROXY_MCP_CALL", "1");

struct Env {
    project: PathBuf,
    home: PathBuf,
    dir: PathBuf,
}

impl Env {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bp-active-scripts-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = Env { project: dir.join("p.bpdb"), home: dir.join("home"), dir: dir.clone() };
        env.ok(&["engagement", "start", "--target", "127.0.0.1"]);
        env
    }

    fn run_as(&self, vars: &[(&str, &str)], args: &[&str]) -> (i32, Value) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_brainproxy"));
        cmd.env_remove(AGENT.0)
            .env_remove("BRAINPROXY_CLIENT")
            .env_remove("BRAINPROXY_SYSTEM_SCOPE")
            .envs(vars.iter().copied());
        cmd.args(["--format", "json", "--project"]).arg(&self.project).arg("--home").arg(&self.home).args(args);
        let out = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output().unwrap();
        (out.status.code().unwrap(), serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (code, v) = self.run_as(&[], args);
        assert_eq!(code, 0, "{args:?} -> {v}");
        v["data"].clone()
    }

    /// The error message of a command that must fail.
    fn refused(&self, vars: &[(&str, &str)], args: &[&str]) -> String {
        let (code, v) = self.run_as(vars, args);
        assert_ne!(code, 0, "{args:?} -> {v}");
        v["error"]["message"].as_str().unwrap_or_default().to_string()
    }

    fn script(&self, name: &str, text: &str) -> String {
        let file = self.dir.join(name);
        std::fs::write(&file, text).unwrap();
        file.display().to_string()
    }

    /// Adds `text` as the active script check `name`, run per `per`.
    fn add(&self, name: &str, per: &str, text: &str) -> String {
        let file = self.script(&format!("{name}.js"), text);
        self.ok(&["scan", "script", "add", name, &file, "--active", per]);
        file
    }

    /// Scans `url` with only these scripts.
    fn scan(&self, url: &str, names: &str, more: &[&str]) -> Value {
        self.ok(&[&["scan", "active", url, "--no-rules", "--no-oob", "--scripts", names][..], more].concat())
    }

    /// The same, as a job that has ended: its id and result.
    fn job(&self, url: &str, names: &str, more: &[&str]) -> (String, Value) {
        let started = self.scan(url, names, &[more, &["--background"]].concat());
        let id = started["job"].to_string();
        self.ok(&["job", "wait", &id, "--timeout", "60"]);
        let result = self.ok(&["job", "status", &id])["result"].clone();
        (id, result)
    }

    /// A system scope that leaves every server here out.
    fn elsewhere(&self) -> String {
        self.script("scope.json", r#"{"include": ["10.9.8.7"]}"#)
    }

    fn rows(&self, sql: &str) -> Vec<Value> {
        self.ok(&["query", sql])["rows"].as_array().unwrap().clone()
    }

    fn count(&self, sql: &str) -> i64 {
        self.rows(sql)[0][0].as_i64().unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

type Seen = Arc<Mutex<Vec<String>>>;

/// A server that keeps every request it got. `/echo` shows its query back unescaped, `/same`
/// never does, `/rows` answers as a database that evaluates `id` would, `/redirect` sends the
/// client to `/landed`, `/slow` takes a second, and `/secret` shows the Authorization header.
/// Once `fixed` is set, `/echo` escapes nothing because it shows nothing.
fn serve() -> (u16, Seen, Arc<std::sync::atomic::AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Default::default();
    let fixed: Arc<std::sync::atomic::AtomicBool> = Default::default();
    let (log, quiet) = (seen.clone(), fixed.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let (log, quiet) = (log.clone(), quiet.clone());
            std::thread::spawn(move || answer(s, &log, quiet.load(std::sync::atomic::Ordering::SeqCst)));
        }
    });
    (port, seen, fixed)
}

fn answer(mut s: TcpStream, log: &Seen, quiet: bool) {
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if got.len() >= end + 4 + length {
                break;
            }
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let request = String::from_utf8_lossy(&got).into_owned();
    log.lock().unwrap().push(request.clone());
    let target = request.split(' ').nth(1).unwrap_or("").to_string();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let mut more = String::new();
    let mut status = "200 OK";
    let body = match path {
        "/echo" if !quiet => format!("<p>{}</p>", query.replace("%3C", "<").replace("%3E", ">")),
        "/rows" if query.contains("1%3D2") || query.contains("%27") => "no rows".to_string(),
        "/rows" => "one row: first".to_string(),
        "/redirect" => {
            status = "302 Found";
            more = "Location: /landed\r\n".into();
            String::new()
        }
        "/slow" => {
            std::thread::sleep(Duration::from_secs(1));
            "slow".to_string()
        }
        "/secret" => request.lines().find(|l| l.starts_with("Authorization")).unwrap_or("none").to_string(),
        "/drop" if query.contains("drop") => return,
        _ => "<p>same</p>".to_string(),
    };
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// What the server got since `from`, by request line.
fn lines(seen: &Seen, from: usize) -> Vec<String> {
    seen.lock().unwrap()[from..].iter().map(|r| r.lines().next().unwrap_or("").to_string()).collect()
}

/// Looks for its marker shown back unescaped: one request for each insertion point.
const REFLECTED: &str = r#"
function scan(unit) {
  if (unit.round === 0) return { requests: [{ payload: "<bp7>" }] };
  const [x] = unit.exchanges;
  if (x.body.includes("<bp7>")) {
    return { findings: { name: "Input shown unescaped", id: "reflected", risk: "medium", evidence: "<bp7>", info: "As it was sent" } };
  }
}"#;

/// Two rounds: a true and a false condition that must differ, then the true one again, which
/// must be as it was. Keeps the first round's bodies in its state.
const BOOLEAN: &str = r#"
function scan(unit) {
  const v = unit.point.value;
  if (unit.round === 0) return { requests: [{ payload: v + " AND 1=1" }, { payload: v + " AND 1=2" }] };
  const bodies = unit.exchanges.map((x) => x.body);
  if (unit.round === 1) {
    if (bodies[0] !== unit.base.response.body || bodies[0] === bodies[1]) return;
    return { requests: [{ payload: v + " AND 2=2" }], state: { yes: bodies[0], no: bodies[1], left: unit.left } };
  }
  if (bodies[0] === unit.state.yes) {
    return { findings: [{ name: "Condition evaluated", risk: "high", confidence: "high", exchange: 0,
                          evidence: bodies[0], info: JSON.stringify(unit.state.left) }] };
  }
}"#;

#[test]
fn a_script_finds_what_is_there_and_nothing_that_is_not() {
    let (port, seen, _) = serve();
    let env = Env::new("finds");
    let file = env.add("reflected", "param", REFLECTED);
    env.add("boolean", "param", BOOLEAN);
    let url = |path: &str| format!("http://127.0.0.1:{port}{path}");

    // Not named, not run: adding one changes no scan.
    let s = env.ok(&["scan", "active", &url("/echo?q=1"), "--rules", "40012", "--no-oob"]);
    assert!(s.get("scripts").is_none() && s["raised"].get("active-script:reflected:reflected").is_none(), "{s}");

    let from = seen.lock().unwrap().len();
    let s = env.scan(&url("/echo?q=1"), "reflected", &[]);
    assert_eq!(s["raised"], json!({"active-script:reflected:reflected": 1}), "{s}");
    let run = &s["scripts"][0];
    assert_eq!(
        (&run["status"], &run["covered"], &run["units"], &run["units_done"], &run["requests"], &run["findings"]),
        (&json!("completed"), &json!(true), &json!(1), &json!(1), &json!(1), &json!(1)),
        "{run}"
    );
    assert_eq!(run["sha256"], env.ok(&["scan", "script", "list"])["scripts"][0]["sha256"]);
    // The baseline, then the script's one request, sent as the scan's own.
    assert_eq!(lines(&seen, from), ["GET /echo?q=1 HTTP/1.1", "GET /echo?q=%3Cbp7%3E HTTP/1.1"]);
    let found = env.rows(
        "SELECT f.source, f.alert_ref, f.risk, f.param, f.attack, f.evidence, f.other_info, h.source, h.url, f.id, \
         h.origin FROM findings f JOIN history h ON h.id = f.history_id WHERE f.alert_ref LIKE 'active-script:%'",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(
        [&f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[7], &f[10]],
        ["active", "active-script:reflected:reflected", "medium", "query:q", "<bp7>", "<bp7>", "scan", "cli"],
        "{f}"
    );
    assert!(f[6].as_str().unwrap().starts_with("As it was sent\n\nActive script check reflected (sha256 "), "{f}");
    assert_eq!(f[8], url("/echo?q=%3Cbp7%3E"));
    let id = f[9].to_string();
    let shown = env.ok(&["findings", "show", &id]).to_string();
    assert!(shown.contains("Raised by the active check script \\\"reflected\\\""), "{shown}");
    // How to look for it again is to run the script, not rule 0.
    let hint = env.refused(&[], &["findings", "retest", &id]);
    assert!(hint.contains("--no-rules --scripts='reflected'") && !hint.contains("--rules="), "{hint}");
    let repro = env.ok(&["findings", "repro", &id]).to_string();
    assert!(repro.contains("--no-rules --scripts=") && !repro.contains("--rules=0"), "{repro}");
    let verified = env.ok(&["findings", "verify", &id]).to_string();
    assert!(verified.contains("bp7"), "{verified}");

    // A page that never shows it.
    let s = env.scan(&url("/same?q=1"), "reflected", &[]);
    assert_eq!((&s["raised"], &s["scripts"][0]["covered"]), (&json!({}), &json!(true)), "{s}");

    // Three rounds in all, the second with the first one's state, and only where it is so.
    let from = seen.lock().unwrap().len();
    let s = env.scan(&url("/rows?id=1"), "boolean", &[]);
    assert_eq!(s["raised"], json!({"active-script:boolean:condition-evaluated": 1}), "{s}");
    assert_eq!(s["scripts"][0]["requests"], 3, "{s}");
    assert_eq!(lines(&seen, from).len(), 4);
    let info = env.rows("SELECT other_info FROM findings WHERE alert_ref LIKE 'active-script:boolean:%'");
    assert!(info[0][0].as_str().unwrap().starts_with("{\"rounds\":4,\"requests\":18}"), "{info:?}");
    let s = env.scan(&url("/same?id=1"), "boolean", &[]);
    assert_eq!((&s["raised"], &s["scripts"][0]["requests"]), (&json!({}), &json!(2)), "{s}");

    // A scan's threshold applies, as to any check.
    let s = env.scan(&url("/echo?z=1"), "reflected", &["--threshold", "high"]);
    assert_eq!((&s["raised"], &s["below_threshold"]["active-script:reflected:reflected"]), (&json!({}), &json!(1)));

    // Listed apart from the rules, with no rule's id.
    let rules = env.ok(&["scan", "rules", "--active", "--filter", "active-script:reflected"]);
    assert_eq!((&rules["count"], &rules["rules"]), (&json!(0), &json!([])), "{rules}");
    let listed = &rules["scripts"][0];
    assert_eq!(
        [&listed["id"], &listed["kind"], &listed["scope"], &listed["origin"], &listed["enabled"], &listed["file"]],
        [
            &json!("active-script:reflected"),
            &json!("active"),
            &json!("param"),
            &json!("cli"),
            &json!(true),
            &json!(std::fs::canonicalize(file).unwrap())
        ],
        "{rules}"
    );
}

#[test]
fn a_script_cant_send_anywhere_else_or_any_other_way() {
    let (port, seen, _) = serve();
    let (other, reached, _) = serve();
    let env = Env::new("elsewhere");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    let requests = [
        json!({"target": format!("http://127.0.0.1:{other}/x")}),
        json!({"target": format!("//127.0.0.1:{other}/x")}),
        json!({"target": format!("/x HTTP/1.1\r\nHost: 127.0.0.1:{other}\r\n\r\nGET /y")}),
        json!({"headers": {"Host": format!("127.0.0.1:{other}")}}),
        json!({"headers": {"X-A": "1\r\nHost: evil.test"}}),
        json!({"headers": {"Transfer-Encoding": "chunked"}}),
        json!({"headers": {"Content_Length": "0"}}),
        json!({"headers": {"Connection": "Upgrade"}}),
        json!({"method": "CONNECT", "target": "/"}),
        json!({"method": "GET / HTTP/1.1\r\nX: "}),
        json!({"url": format!("http://127.0.0.1:{other}/")}),
        json!({"host": "127.0.0.1", "port": other}),
        json!({"headers": {"X-A": "\u{ab}auth:admin:token\u{bb}"}}),
        json!("GET / HTTP/1.1"),
    ];
    for (n, request) in requests.iter().enumerate() {
        // With one that is fine before it: nothing of a round with a bad request is sent.
        let script = format!(
            "function scan(unit) {{ if (unit.round === 0) return {{ requests: [{{ target: '/fine' }}, {request}] }}; }}"
        );
        env.add(&format!("bad{n}"), "page", &script);
        let from = seen.lock().unwrap().len();
        let s = env.scan(&url, &format!("bad{n}"), &[]);
        let run = &s["scripts"][0];
        assert_eq!(
            (&run["status"], &run["covered"], &run["requests"], &run["problems"][0]["count"]),
            (&json!("incomplete"), &json!(false), &json!(0), &json!(1)),
            "{request}: {run}"
        );
        assert_eq!(lines(&seen, from), ["GET /echo?q=1 HTTP/1.1"], "{request}: only the baseline");
    }
    // A script has nothing to send with.
    for (n, way) in
        ["fetch('http://127.0.0.1/')", "new XMLHttpRequest()", "require('net')", "require('fs')"].iter().enumerate()
    {
        env.add(&format!("out{n}"), "page", &format!("function scan() {{ {way}; return {{}}; }}"));
        let s = env.scan(&url, &format!("out{n}"), &[]);
        assert_eq!(s["scripts"][0]["status"], "incomplete", "{way}: {s}");
    }

    // A redirect is the script's to read, and isn't followed.
    env.add(
        "redirected",
        "page",
        "function scan(unit) {
            if (unit.round === 0) return { requests: [{ target: '/redirect' }] };
            const [x] = unit.exchanges;
            const to = x.headers.find(([name]) => name.toLowerCase() === 'location');
            return { findings: { name: 'Redirect ' + x.status, evidence: to[1] } };
        }",
    );
    let from = seen.lock().unwrap().len();
    let s = env.scan(&url, "redirected", &[]);
    assert_eq!(s["raised"], json!({"active-script:redirected:redirect-302": 1}), "{s}");
    assert_eq!(lines(&seen, from)[1..], ["GET /redirect HTTP/1.1"]);

    // Out of scope, nothing is sent at all: the scan doesn't start, and a recorded row isn't
    // a target.
    let elsewhere = env.elsewhere();
    let scope = [("BRAINPROXY_SYSTEM_SCOPE", elsewhere.as_str())];
    let from = seen.lock().unwrap().len();
    for target in [&[url.as_str()][..], &["--history-id", "1"]] {
        let args = [&["scan", "active", "--no-rules", "--scripts", "redirected"][..], target].concat();
        assert!(!env.refused(&scope, &args).is_empty());
    }
    assert_eq!(lines(&seen, from), [""; 0]);
    assert!(reached.lock().unwrap().is_empty(), "{:?}", reached.lock().unwrap());
}

#[test]
fn a_method_that_can_change_data_needs_opting_in_to() {
    let (port, seen, _) = serve();
    let env = Env::new("methods");
    let url = format!("http://127.0.0.1:{port}/same");
    let script = |request: &str| {
        format!(
            "function scan(unit) {{
                if (unit.round === 0) return {{ requests: [{request}, {{ target: '/after' }}] }};
                return {{ findings: {{ name: 'Saw ' + unit.exchanges.map((x) => x.error || x.status), exchange: 1 }} }};
            }}"
        )
    };
    env.add("put", "page", &script("{ method: 'put', body: 'x' }"));
    env.add("override", "page", &script("{ method: 'POST', headers: { 'X_HTTP_Method-Override': 'Delete' } }"));
    env.add(
        "param",
        "page",
        &script(
            "{ method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: '_method=DELETE' }",
        ),
    );
    env.add(
        "mutation",
        "page",
        &script(
            "{ method: 'POST', headers: { 'Content-Type': 'application/json' }, \
             body: '{\"query\":\"mutation { drop }\"}' }",
        ),
    );
    for (name, opt_in, line) in [
        ("put", "PUT", "PUT /same HTTP/1.1"),
        ("override", "DELETE", "POST /same HTTP/1.1"),
        ("param", "DELETE", "POST /same HTTP/1.1"),
        ("mutation", "MUTATION", "POST /same HTTP/1.1"),
    ] {
        let from = seen.lock().unwrap().len();
        let s = env.scan(&url, name, &[]);
        let run = &s["scripts"][0];
        // It is told, and the rest of its round is sent; what it covered isn't known.
        assert_eq!(lines(&seen, from), ["GET /same HTTP/1.1", "GET /after HTTP/1.1"], "{name}");
        assert_eq!(
            (&run["status"], &run["covered"], &run["refused"], &run["requests"], &run["units_done"]),
            (&json!("incomplete"), &json!(false), &json!(1), &json!(1), &json!(1)),
            "{run}"
        );
        assert!(run["problems"][0]["error"].as_str().unwrap().contains(&format!("--include-methods {opt_in}")));
        assert_eq!(s["raised"], json!({format!("active-script:{name}:saw-invalid-input-200"): 1}), "{s}");
        assert_eq!((&s["check_skipped_methods"], s["check_methods_hint"].is_string()), (&json!(1), true), "{s}");

        let from = seen.lock().unwrap().len();
        let s = env.scan(&url, name, &["--include-methods", opt_in]);
        assert_eq!(lines(&seen, from)[1], line, "{name}");
        assert_eq!(s["scripts"][0]["covered"], true, "{s}");
    }
}

#[test]
fn a_script_that_fails_or_goes_past_a_limit_fails_alone() {
    let (port, seen, _) = serve();
    let env = Env::new("limits");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    env.add("reflected", "param", REFLECTED);
    let bad = [
        ("throws", "throw new Error('no\\u001b[2J\\nluck');", "Error: no\\u{1b}[2J\\nluck"),
        ("hangs", "/^(a+)+$/.test('a'.repeat(40) + 'b');", "time limit"),
        ("wrong", "return 5;", "it returned a number"),
        ("promises", "return Promise.resolve({});", "promise"),
        ("unknown", "return { request: {} };", "has no \"request\""),
        ("many", "return { requests: Array(9).fill({ payload: 'x' }) };", "at most 8 in a round"),
        ("endless", "return { requests: [{ payload: 'x' }] };", "more than 5 rounds"),
        ("total", "return { requests: Array(8).fill({ payload: 'x' }) };", "20 in all"),
        ("state", "return { requests: [{ payload: 'x' }], state: 'x'.repeat(70000) };", "state is over 64 KiB"),
        ("big", "return { requests: [{ body: 'x'.repeat(1100000) }] };", "body is over 1024 KiB"),
        ("unsent", "return { findings: [{ name: 'Guess' }] };", "needs the exchange it is in"),
        (
            "findings",
            "return unit.round ? { findings: Array(11).fill({ name: 'F' }) } : { requests: [{ payload: 'x' }] };",
            "at most 10",
        ),
        (
            "where",
            "return unit.round ? { findings: [{ name: 'F', exchange: 1 }] } : { requests: [{ payload: 'x' }] };",
            "isn't one of unit.exchanges",
        ),
        (
            "field",
            "return unit.round ? { findings: [{ name: 'F', severity: 'high' }] } : { requests: [{ payload: 'x' }] };",
            "has no \"severity\"",
        ),
    ];
    for (name, body, _) in bad {
        env.add(name, "param", &format!("function scan(unit) {{ {body} }}"));
    }
    let names: Vec<&str> = bad.iter().map(|b| b.0).collect();
    let started = Instant::now();
    let s = env.scan(&url, &format!("{},reflected", names.join(",")), &[]);
    assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
    let run = |name: &str| s["scripts"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap().clone();
    for (name, _, why) in bad {
        let r = run(name);
        assert_eq!((&r["status"], &r["covered"], &r["units_done"]), (&json!("incomplete"), &json!(false), &json!(0)));
        let error = r["problems"][0]["error"].as_str().unwrap();
        assert!(error.contains(why), "{name}: {error}");
        assert!(!error.chars().any(char::is_control), "{name}: {error:?}");
    }
    // Five rounds were sent, then no more; of twenty requests, the two whole rounds.
    assert_eq!((&run("endless")["requests"], &run("total")["requests"]), (&json!(5), &json!(16)));
    // The scan went on, and only what is there was found.
    assert_eq!(s["raised"], json!({"active-script:reflected:reflected": 1}), "{s}");
    assert_eq!((&run("reflected")["covered"], &s["errors"]), (&json!(true), &json!(0)));
    assert!(seen.lock().unwrap().len() < 40);

    // One that can't be an active check isn't added.
    let file = env.script("check.js", "function check(x) {}");
    let e = env.refused(&[], &["scan", "script", "add", "check", &file, "--active", "page"]);
    assert!(e.contains("it defines no scan function"), "{e}");
    // A request that got no answer tells nothing of what it would have shown.
    env.add("dropped", "page", "function scan(u) { if (!u.round) return { requests: [{ target: '/drop?drop' }] }; }");
    let s = env.scan(&url, "dropped", &[]);
    let r = &s["scripts"][0];
    assert_eq!((&r["unanswered"], &r["covered"], &r["units_done"]), (&json!(1), &json!(false), &json!(1)), "{s}");
}

#[test]
fn only_a_script_that_finished_lets_its_findings_be_gone() {
    let (port, _, fixed) = serve();
    let env = Env::new("coverage");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    let file = env.add("reflected", "param", REFLECTED);
    let (_, first) = env.job(&url, "reflected", &[]);
    assert_eq!(first["new_findings"], 1, "{first}");
    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    let gone = |job: &str| {
        let v = env.ok(&["findings", "compare", "--scan", job]);
        (
            v["summary"]["fixed"].as_u64().unwrap(),
            env.count("SELECT count(*) FROM scan_observations WHERE seen = 'gone'"),
        )
    };

    // Not asked for, switched off, gone, changed: none of them looked.
    let more = ["scan", "active", &url, "--no-oob", "--rules", "0", "--background"];
    let id = env.ok(&more)["job"].to_string();
    env.ok(&["job", "wait", &id, "--timeout", "60"]);
    assert_eq!(gone(&id), (0, 0), "Directory Browsing, whose id is 0, is another check");
    env.ok(&["scan", "disable", "active-script:reflected"]);
    let (id, s) = env.job(&url, "reflected", &[]);
    assert_eq!((&s["scripts"][0]["status"], &s["units"]), (&json!("skipped"), &json!(0)), "{s}");
    assert!(s["scripts"][0]["reason"].as_str().unwrap().contains("switched off"), "{s}");
    assert_eq!(gone(&id), (0, 0));
    env.ok(&["scan", "enable", "active-script:reflected"]);
    std::fs::write(&file, REFLECTED.replace("<bp7>", "<changed>")).unwrap();
    let (id, s) = env.job(&url, "reflected", &[]);
    assert!(s["scripts"][0]["reason"].as_str().unwrap().contains("changed since it was named"), "{s}");
    assert_eq!((&s["requests"], gone(&id)), (&json!(0), (0, 0)), "nothing of the changed file ran");
    let listed = env.ok(&["scan", "script", "list"]);
    assert!(listed["scripts"][0]["problem"].as_str().unwrap().contains("changed since"), "{listed}");

    // One that fails on something, however much else it did.
    let half = REFLECTED.replace("const [x]", "if (unit.point.name === 'q') throw new Error('half'); const [x]");
    env.add("reflected", "param", &half);
    let (id, s) = env.job(&format!("{url}&r=2"), "reflected", &[]);
    assert_eq!(
        (&s["scripts"][0]["units"], &s["scripts"][0]["units_done"], gone(&id)),
        (&json!(2), &json!(1), (0, 0)),
        "{s}"
    );
    // One with nothing to run on.
    env.add("reflected", "param", REFLECTED);
    let (id, s) = env.job(&format!("http://127.0.0.1:{port}/same"), "reflected", &[]);
    assert_eq!((&s["scripts"][0]["units"], &s["scripts"][0]["covered"]), (&json!(0), &json!(false)), "{s}");
    assert_eq!(gone(&id), (0, 0));
    // A higher threshold than its confidence wouldn't have raised it.
    let (id, _) = env.job(&url, "reflected", &["--threshold", "high"]);
    assert_eq!(gone(&id), (0, 0));

    // It finished, on something else: another page, another parameter, another kind of input
    // of the same name, or the same page of what --max-targets left out.
    for (path, more) in [
        ("/same?q=1", &[][..]),
        ("/echo?other=1", &[]),
        ("/echo?other=1", &["--inject-header", "q"]),
        ("/echo?other=1", &["--inject-names"]),
    ] {
        let (id, s) = env.job(&format!("http://127.0.0.1:{port}{path}"), "reflected", more);
        assert_eq!(s["scripts"][0]["covered"], true, "{path} {more:?}: {s}");
        assert_eq!(gone(&id), (0, 0), "{path} {more:?}");
    }
    let both = ["--max-targets", "1", &url];
    let (id, s) = env.job(&format!("http://127.0.0.1:{port}/same?q=1"), "reflected", &both);
    assert_eq!((&s["targets"], &s["scripts"][0]["covered"]), (&json!(1), &json!(true)), "{s}");
    assert_eq!(gone(&id), (0, 0));

    // It finished, and found nothing there any more. What it tested is kept for this alone.
    let (id, s) = env.job(&url, "reflected", &[]);
    assert_eq!(s["scripts"][0]["covered"], true, "{s}");
    assert!(s.get("scripts_tested").is_none(), "{s}");
    assert_eq!(gone(&id), (1, 1));
    // A scan of the recorded request is enough, as `findings retest` says to run.
    let base =
        env.rows("SELECT base_history_id FROM findings WHERE alert_ref LIKE 'active-script:%'")[0][0].to_string();
    let args = ["scan", "active", "--history-id", &base, "--no-rules", "--no-oob", "--scripts", "reflected"];
    let id = env.ok(&[&args[..], &["--background"]].concat())["job"].to_string();
    env.ok(&["job", "wait", &id, "--timeout", "60"]);
    assert_eq!(env.ok(&["findings", "compare", "--scan", &id])["summary"]["fixed"], 1);
}

#[test]
fn what_a_finding_keeps_is_cut_and_still_says_where_it_is_from() {
    let (port, _, _) = serve();
    let env = Env::new("cut");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    // Cut by bytes when it is stored, so four for each of these.
    let long = "function scan(unit) {
        if (!unit.round) return { requests: [{ payload: 'p'.repeat(5000) }] };
        return { findings: { name: 'Long', info: '\u{1f525}'.repeat(2000), param: unit.point.name } };
    }";
    let file = env.add("long", "param", long);
    env.scan(&url, "long", &[]);
    let kept =
        env.rows("SELECT substr(other_info, -130), param FROM findings WHERE alert_ref = 'active-script:long:long'");
    let sha = env.ok(&["scan", "script", "list"])["scripts"][0]["sha256"].as_str().unwrap().to_string();
    assert!(kept[0][0].as_str().unwrap().ends_with(&format!("Active script check long (sha256 {sha})")), "{kept:?}");
    assert_eq!(kept[0][1], "query:q", "the point's own name is the point");
    let t = env.ok(&["scan", "script", "test", &file, "--history", "1", "--active", "param", "--send"]);
    assert_eq!(t["findings"][0]["attack"].as_str().unwrap().len(), 4000);
}

#[test]
fn refused_requests_count_towards_the_limit() {
    let (port, seen, _) = serve();
    let env = Env::new("refused");
    let query: Vec<String> = (0..8).map(|n| format!("p{n}=1")).collect();
    env.ok(&["send", "--url", &format!("http://127.0.0.1:{port}/same?{}", query.join("&"))]);
    let file = env.script(
        "put.js",
        "function scan(unit) {
            if (unit.round < 2) return { requests: Array(8).fill({ method: 'PUT' }) };
        }",
    );
    // 16 for each of 8 insertion points, none of them sent.
    let t = env.ok(&["scan", "script", "test", &file, "--history", "1", "--active", "param", "--send"]);
    assert_eq!((&t["refused"], t["requests"].as_array().unwrap().len()), (&json!(100), 100), "{}", t["problems"]);
    assert!(t["problems"].to_string().contains("limit of 100 requests"), "{}", t["problems"]);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_stopped_scan_covers_no_script() {
    let (port, seen, fixed) = serve();
    let env = Env::new("stopped");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    env.add("reflected", "param", REFLECTED);
    env.job(&url, "reflected", &[]);
    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    // Each round takes a second, so a stop comes between two of them.
    let slow = "function scan(unit) { if (unit.round < 5) return { requests: Array(4).fill({ target: '/slow' }) }; }";
    env.add("slow", "page", slow);
    let started = env.scan(&url, "reflected,slow", &["--background"]);
    let id = started["job"].to_string();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !lines(&seen, 0).iter().any(|l| l.contains("/slow")) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    env.ok(&["job", "stop", &id]);
    env.ok(&["job", "wait", &id, "--timeout", "30"]);
    let job = env.ok(&["job", "status", &id]);
    assert_eq!(job["state"], "stopped", "{job}");
    let sent = lines(&seen, 0).iter().filter(|l| l.contains("/slow")).count();
    assert!(sent < 16, "{sent}");
    let run = job["result"]["scripts"].as_array().unwrap().iter().find(|r| r["name"] == "slow").unwrap();
    assert_eq!((&run["status"], &run["covered"]), (&json!("incomplete"), &json!(false)), "{run}");
    // Not even the one that had finished: a scan that was stopped vouches for nothing of it.
    let v = env.ok(&["findings", "compare", "--scan", &id]);
    assert_eq!(v["summary"]["fixed"], 0, "{v}");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(lines(&seen, 0).iter().filter(|l| l.contains("/slow")).count() <= sent + 1, "nothing more is sent");

    // Out of time is no different.
    let (id, s) = env.job(&url, "reflected,slow", &["--max-minutes", "0.03"]);
    assert_eq!(s["timed_out"], true, "{s}");
    assert_eq!(env.ok(&["findings", "compare", "--scan", &id])["summary"]["fixed"], 0);
}

#[test]
fn what_a_script_says_has_the_projects_secrets_masked() {
    let (port, _, _) = serve();
    let env = Env::new("masked");
    let secret = "s3cr3t-Token-000417";
    env.ok(&["auth", "add", "app", "-H", &format!("Authorization: Bearer {secret}")]);
    let url = format!("http://127.0.0.1:{port}/secret?q=1");
    // The response shows what the session put on. What the script is given of the request is
    // the placeholder; what it makes of the response is masked.
    env.add(
        "leaky",
        "page",
        "function scan(unit) {
            if (JSON.stringify(unit.base.request).includes('s3cr3t')) throw new Error('it was given the secret');
            if (unit.round === 0) return { requests: [{ headers: { 'X-A': '1' } }] };
            const body = unit.exchanges[0].body;
            return { findings: { name: 'Shown ' + body, id: body, evidence: body, info: btoa(body.split(' ').pop()),
                                 param: body, attack: body, description: body, solution: body } };
        }",
    );
    env.add(
        "throws",
        "page",
        "function scan(unit) {
            if (unit.round === 0) return { requests: [{}] };
            throw new Error('got ' + unit.exchanges[0].body);
        }",
    );
    let s = env.scan(&url, "leaky,throws", &["--auth", "app"]);
    assert_eq!(s["scripts"][0]["findings"], 1, "{s}");
    let error = s["scripts"][1]["problems"][0]["error"].as_str().unwrap();
    assert!(error.contains("got Authorization: [redacted]"), "{error}");
    let text = s.to_string();
    for shown in [
        text.clone(),
        json!(env.rows("SELECT * FROM findings")).to_string(),
        json!(env.rows("SELECT * FROM finding_types")).to_string(),
    ] {
        assert!(!shown.to_ascii_lowercase().contains("s3cr3t"), "{shown}");
        assert!(!shown.contains("czNjcjN0"), "not in base64 either: {shown}");
    }
    assert!(json!(env.rows("SELECT evidence FROM findings")).to_string().contains("[redacted]"));
    // The request went out with it, and is recorded with the placeholder.
    let sent =
        env.rows("SELECT req_headers, resp_body_text FROM history WHERE source = 'scan' ORDER BY id DESC LIMIT 1");
    let (request, response) = (sent[0][0].as_str().unwrap(), sent[0][1].as_str().unwrap());
    assert!(request.contains("\u{ab}auth:app:header:Authorization\u{bb}") && !request.contains(secret), "{request}");
    assert!(response.contains(secret), "{response}");
}

#[test]
fn a_test_sends_nothing_unless_told_to_and_files_no_finding() {
    let (port, seen, _) = serve();
    let env = Env::new("test");
    env.ok(&["send", "--url", &format!("http://127.0.0.1:{port}/echo?q=1&r=2")]);
    let file = env.script("reflected.js", REFLECTED);
    let test = |more: &[&str]| {
        env.ok(&[&["scan", "script", "test", &file, "--history", "1", "--active", "param"][..], more].concat())
    };
    let rows = env.count("SELECT count(*) FROM history");

    let t = test(&[]);
    assert_eq!((&t["sent"], &t["units"], &t["findings"]), (&json!(false), &json!(2), &json!([])), "{t}");
    let targets: Vec<&Value> = t["requests"].as_array().unwrap().iter().map(|r| &r["target"]).collect();
    assert_eq!(targets.len(), 2);
    assert!(targets.contains(&&json!("/echo?q=%3Cbp7%3E&r=2")), "{t}");
    assert!(t["requests"][0]["request"].as_str().unwrap().starts_with("GET /echo?"), "{t}");
    assert_eq!((seen.lock().unwrap().len(), env.count("SELECT count(*) FROM history")), (1, rows), "nothing was sent");

    let t = test(&["--send"]);
    assert_eq!(
        (&t["sent"], &t["target"], t["findings"].as_array().unwrap().len()),
        (&json!(true), &json!(format!("http://127.0.0.1:{port}")), 2),
        "{t}"
    );
    assert_eq!(t["findings"][0]["alert_ref"], "active-script:test:reflected", "{t}");
    // Each is on record, as any request of a scan is; no finding is.
    let row = t["requests"][0]["history_id"].to_string();
    assert_eq!(env.rows(&format!("SELECT source FROM history WHERE id = {row}"))[0][0], "scan");
    assert_eq!((seen.lock().unwrap().len(), env.count("SELECT count(*) FROM history")), (3, rows + 2));
    assert_eq!(env.count("SELECT count(*) FROM findings WHERE alert_ref LIKE 'active-script:%'"), 0);
    assert_eq!(env.ok(&["scan", "script", "list"])["scripts"], json!([]), "nothing was added");
    assert!(t.get("covered").is_none(), "{t}");

    // The same rules as a scan: a method, the scope.
    let put = env.script("put.js", "function scan(u) { if (!u.round) return { requests: [{ method: 'PUT' }] }; }");
    let t = env.ok(&["scan", "script", "test", &put, "--history", "1", "--active", "page", "--send"]);
    assert_eq!((&t["refused"], &t["requests"][0]["error"]), (&json!(1), &json!("invalid_input")), "{t}");
    assert_eq!(seen.lock().unwrap().len(), 3);
    // --send means nothing for a passive check, which sends nothing.
    let (code, v) = env.run_as(&[], &["scan", "script", "test", &file, "--history", "1", "--send"]);
    assert_eq!((code, &v["error"]["kind"]), (2, &json!("usage")), "{v}");
    let elsewhere = env.elsewhere();
    for more in [&[][..], &["--send"]] {
        let args = [&["scan", "script", "test", &file, "--history", "1", "--active", "param"][..], more].concat();
        let e = env.refused(&[("BRAINPROXY_SYSTEM_SCOPE", elsewhere.as_str())], &args);
        assert!(e.contains("out of scope"), "{e}");
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[test]
fn a_policy_runs_the_scripts_a_person_put_in_it() {
    let (port, _, _) = serve();
    let env = Env::new("policy");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    env.add("reflected", "param", REFLECTED);
    env.add("other", "page", "function scan() {}");
    let e = env.refused(&[], &["scan", "policy", "save", "mine", "--scripts", "nobody"]);
    assert!(e.contains("active script check nobody"), "{e}");
    let saved = env.ok(&["scan", "policy", "save", "mine", "--others", "off", "--scripts", "reflected,other"]);
    assert_eq!(saved["scripts"], json!(["other", "reflected"]), "{saved}");
    // What else is changed leaves them, and `none` takes them out.
    let saved = env.ok(&["scan", "policy", "save", "mine", "--from", "mine", "--strength", "low"]);
    assert_eq!(saved["scripts"], json!(["other", "reflected"]));
    assert_eq!(env.ok(&["scan", "policy", "save", "no", "--from", "mine", "--scripts", "none"])["scripts"], json!([]));
    let json = r#"{"enabled": false, "scripts": ["reflected"]}"#;
    assert_eq!(env.ok(&["scan", "policy", "save", "json", "--json", json])["scripts"], json!(["reflected"]));

    let scan = |more: &[&str]| env.ok(&[&["scan", "active", &url, "--no-oob", "--policy", "mine"][..], more].concat());
    env.ok(&["scan", "script", "remove", "other"]);
    // One that is gone keeps nobody from changing the rest, as the app does (all of it as
    // JSON); a name the policy never had is still refused, and so is a new policy's.
    let edited = r#"{"enabled": false, "strength": "medium", "scripts": ["other", "reflected"]}"#;
    let saved = env.ok(&["scan", "policy", "save", "mine", "--json", edited]);
    assert_eq!((&saved["strength"], &saved["scripts"]), (&json!("medium"), &json!(["other", "reflected"])));
    for (name, scripts) in [("mine", "nobody"), ("fresh", "other")] {
        assert!(env.refused(&[], &["scan", "policy", "save", name, "--scripts", scripts]).contains(scripts));
    }
    let s = scan(&[]);
    assert_eq!(s["raised"], json!({"active-script:reflected:reflected": 1}), "{s}");
    assert_eq!(s["policy"]["scripts"], json!(["other", "reflected"]));
    let of = |name: &str| s["scripts"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
    assert_eq!((&of("reflected")["status"], &of("other")["status"]), (&json!("completed"), &json!("skipped")), "{s}");
    // Named again beside the policy's own (as the app does once another is ticked), it is
    // skipped, not a scan that doesn't start.
    let again = scan(&["--scripts", "other,reflected"]);
    assert_eq!(again["scripts"].as_array().unwrap().len(), 2, "{again}");
    // --scripts wins over it.
    let s = scan(&["--scripts", "none", "--rules", "40012"]);
    assert!(s.get("scripts").is_none(), "{s}");
    assert_eq!(s["policy"]["flags_over_policy"], json!(["--rules", "--scripts"]));
    assert_eq!(scan(&["--scripts", "all"])["scripts"].as_array().unwrap().len(), 1);
    assert!(env.refused(&[], &["scan", "active", &url, "--scripts", "other"]).contains("active script check other"));
    assert!(env.refused(&[], &["scan", "active", &url, "--no-rules"]).contains("--checks or --scripts"));
}

#[test]
fn an_agent_runs_what_a_person_switched_on_and_sets_up_nothing() {
    let (port, seen, _) = serve();
    let env = Env::new("agent");
    let url = format!("http://127.0.0.1:{port}/echo?q=1");
    let file = env.add("reflected", "param", REFLECTED);
    env.add("off", "param", REFLECTED);
    env.ok(&["scan", "disable", "active-script:off"]);
    env.ok(&["send", "--url", &url]);
    env.ok(&["scan", "policy", "save", "person", "--others", "off", "--scripts", "reflected,off"]);
    let why = "runs code from a file, so it isn't offered through MCP";
    let refused = |args: &[&str]| {
        let e = env.refused(&[AGENT], args);
        assert!(e.contains(why), "{args:?}: {e}");
    };
    let from = seen.lock().unwrap().len();
    refused(&["scan", "script", "add", "mine", &file, "--active", "page"]);
    refused(&["scan", "script", "add", "reflected", &file, "--active", "page"]);
    refused(&["scan", "script", "test", &file, "--history", "1", "--active", "page"]);
    refused(&["scan", "script", "test", &file, "--history", "1", "--active", "page", "--send"]);
    refused(&["scan", "script", "remove", "reflected"]);
    refused(&["scan", "enable", "active-script:off"]);
    // A policy may name scripts, as a scan may: switching one on was the person's consent.
    let saved = |args: &[&str]| {
        let (code, v) = env.run_as(&[AGENT], args);
        assert_eq!(code, 0, "{args:?}: {v}");
        v["data"]["scripts"].clone()
    };
    assert_eq!(
        saved(&["scan", "policy", "save", "its", "--others", "off", "--scripts", "reflected,off"]),
        json!(["off", "reflected"])
    );
    assert_eq!(saved(&["scan", "policy", "save", "copy", "--from", "person"]), json!(["off", "reflected"]));
    assert_eq!(
        saved(&["scan", "policy", "save", "json", "--json", r#"{"scripts": ["reflected"]}"#]),
        json!(["reflected"])
    );
    assert_eq!(saved(&["scan", "policy", "save", "plain", "--from", "person", "--scripts", "none"]), json!([]));
    let (code, v) = env.run_as(&[AGENT], &["scan", "policy", "save", "nobody", "--scripts", "nobody"]);
    assert_eq!((code, v["error"]["kind"].as_str()), (4, Some("not_found")), "{v}");
    assert_eq!(lines(&seen, from), [""; 0]);

    // It runs one that is on by naming it, with `all`, or under a person's policy; never one
    // that is off. In the background too, where another process runs it.
    let status = |v: &Value, name: &str| {
        let run = v["scripts"].as_array().unwrap().iter().find(|r| r["name"] == name).cloned().unwrap_or_default();
        (run["status"].clone(), run["requests"].clone(), run["reason"].clone())
    };
    let scan = |more: &[&str]| {
        let args = [&["scan", "active", &url, "--no-oob", "--no-rules"][..], more].concat();
        let (code, v) = env.run_as(&[AGENT], &args);
        assert_eq!(code, 0, "{more:?}: {v}");
        v["data"].clone()
    };
    let ran = |v: &Value| assert_eq!(status(v, "reflected").0, "completed", "{v}");
    ran(&scan(&["--scripts", "reflected"]));
    let all = scan(&["--scripts", "all"]);
    ran(&all);
    assert_eq!(all["scripts"].as_array().unwrap().len(), 1, "{all}");
    for more in [&["--scripts", "reflected,off"][..], &["--policy", "person"], &["--policy", "its"]] {
        let v = scan(more);
        ran(&v);
        let (off, requests, reason) = status(&v, "off");
        assert_eq!((off, requests), (json!("skipped"), json!(0)), "{v}");
        assert!(reason.as_str().unwrap().contains("switched off"), "{reason}");
    }
    let id = scan(&["--policy", "person", "--background"])["job"].to_string();
    env.ok(&["job", "wait", &id, "--timeout", "60"]);
    ran(&env.ok(&["job", "status", &id])["result"]);
    let origins = env.rows("SELECT DISTINCT origin FROM history WHERE source = 'scan' AND url LIKE '%bp7%'");
    assert_eq!(origins, [json!(["mcp"])], "what it had sent is on record as an agent's");
    // A changed file runs for nobody.
    std::fs::write(&file, REFLECTED.replace("<bp7>", "<changed>")).unwrap();
    let changed = scan(&["--scripts", "reflected"]);
    assert_eq!(status(&changed, "reflected").0, "skipped", "{changed}");
    assert!(!lines(&seen, 0).iter().any(|l| l.contains("changed")));
    env.add("reflected", "param", REFLECTED);

    // The rules on methods and the Host header are the same as for its other requests.
    let host =
        "function scan(u) { if (!u.round) return { requests: [{ headers: { 'X-Forwarded-Host': 'evil.test' } }] }; }";
    env.add("host", "page", host);
    let put = "function scan(u) { if (!u.round) return { requests: [{ method: 'PUT' }] }; }";
    env.add("put", "page", put);
    let from = seen.lock().unwrap().len();
    let v = scan(&["--scripts", "host,put"]);
    for (name, why) in [("host", "--host-header-test"), ("put", "--include-methods PUT")] {
        let run = v["scripts"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
        assert_eq!((&run["covered"], &run["requests"]), (&json!(false), &json!(0)), "{run}");
        assert!(run["problems"][0]["error"].as_str().unwrap().contains(why), "{run}");
    }
    assert_eq!(lines(&seen, from), ["GET /echo?q=1 HTTP/1.1"], "only the baseline");
    assert_eq!(status(&scan(&["--scripts", "host", "--host-header-test"]), "host").1, 1);
    assert_eq!(env.scan(&url, "host", &[])["scripts"][0]["requests"], 1, "a person's scan sends it");

    // It may read them and switch one off, and not on again.
    let (code, v) = env.run_as(&[AGENT], &["scan", "script", "list"]);
    assert_eq!((code, &v["data"]["scripts"][0]["id"]), (0, &json!("active-script:reflected")), "{v}");
    assert_eq!(env.run_as(&[AGENT], &["scan", "disable", "active-script:reflected"]).0, 0);
    refused(&["scan", "enable", "active-script:reflected"]);
    assert_eq!(env.ok(&["scan", "script", "list"])["scripts"][0]["enabled"], false);
    let on = env.ok(&["scan", "enable", "active-script:reflected"]);
    assert_eq!(on["active_scripts"][0]["enabled"], true, "{on}");
}

#[test]
fn passive_scripts_stay_as_they_were_beside_active_ones() {
    let (port, _, _) = serve();
    let env = Env::new("passive");
    let passive = env.script("check.js", "function check(x) { return { name: 'Seen', evidence: x.path }; }");
    env.ok(&["scan", "script", "add", "seen", &passive]);
    let stored = env.rows("SELECT value FROM meta WHERE key = 'setting.passive'");
    env.add("reflected", "param", REFLECTED);
    // One name is one check.
    let e = env.refused(&[], &["scan", "script", "add", "seen", &passive, "--active", "page"]);
    assert!(e.contains("seen is a passive script check"), "{e}");
    let e = env.refused(&[], &["scan", "script", "add", "reflected", &passive]);
    assert!(e.contains("reflected is an active script check"), "{e}");
    let e = env.refused(&[], &["scan", "script", "add", "all", &passive, "--active", "page"]);
    assert!(e.contains("all and none"), "{e}");

    let listed = env.ok(&["scan", "script", "list"])["scripts"].clone();
    assert_eq!(
        (&listed[0]["id"], &listed[0]["kind"], listed[0].get("scope")),
        (&json!("script:seen"), &json!("passive"), None)
    );
    assert_eq!((&listed[1]["id"], &listed[1]["kind"]), (&json!("active-script:reflected"), &json!("active")));
    env.ok(&["scan", "disable", "active-script:reflected"]);
    env.ok(&["scan", "enable", "active-script:reflected"]);
    assert_eq!(env.rows("SELECT value FROM meta WHERE key = 'setting.passive'"), stored, "its setting is untouched");

    env.ok(&["send", "--url", &format!("http://127.0.0.1:{port}/echo?q=1")]);
    let stats = env.ok(&["scan", "passive", "--rescan"]);
    assert!(stats.get("script_errors").is_none(), "an active script is no passive check: {stats}");
    assert_eq!(env.count("SELECT count(*) FROM findings WHERE alert_ref = 'script:seen:seen'"), 1);
    // A rescan of the passive findings leaves an active script's.
    env.scan(&format!("http://127.0.0.1:{port}/echo?q=1"), "reflected", &[]);
    env.ok(&["scan", "passive", "--rescan"]);
    assert_eq!(env.count("SELECT count(*) FROM findings WHERE alert_ref LIKE 'active-script:%'"), 1);
    env.ok(&["scan", "script", "remove", "reflected"]);
    let left = env.ok(&["scan", "script", "remove", "seen"]);
    assert_eq!(left["scripts"], json!([]));
    assert!(env.refused(&[], &["scan", "script", "remove", "reflected"]).contains("script check reflected"));
}
