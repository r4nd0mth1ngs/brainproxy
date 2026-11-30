//! Environments end to end: `{{variable}}` in `send`, `fuzz run` and match-and-replace rules,
//! what is left as it is, the checks on what is sent, and that a secret's value is only ever on
//! the wire to its own origins.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const MCP: &str = "BRAINPROXY_MCP_CALL";
const CLIENT: &str = "BRAINPROXY_CLIENT";
const AGENT: (&str, &str) = (MCP, "1");
/// A value no output, file name or placeholder could hold by chance.
const SECRET: &str = "Zq81kd0aa-S3CRET-77";
const FROM: (&str, &str) = ("BRAINPROXY_SECRET_TOKEN", SECRET);

/// Records each request it gets, byte for byte, and answers `ok`.
struct Server {
    port: u16,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Server {
    fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let got: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let shared = got.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(s) = stream else { continue };
                let got = shared.clone();
                std::thread::spawn(move || answer(s, &got));
            }
        });
        Server { port, got }
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The requests since the last call, as text.
    fn take(&self) -> Vec<String> {
        self.raw().iter().map(|r| String::from_utf8_lossy(r).into_owned()).collect()
    }

    fn raw(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.got.lock().unwrap())
    }

    /// The one request since the last call.
    fn one(&self) -> String {
        let got = self.take();
        assert_eq!(got.len(), 1, "{got:?}");
        got[0].clone()
    }
}

fn answer(mut s: TcpStream, got: &Mutex<Vec<Vec<u8>>>) {
    // Requests that don't say how long they are end when nothing more comes.
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    loop {
        let head = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
        if let Some(head) = head {
            let text = String::from_utf8_lossy(&buf[..head]).to_ascii_lowercase();
            let length = text.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse::<usize>().ok());
            let more =
                length.is_some_and(|n| buf.len() < head + n) || (length.is_none() && text.contains("x-no-length"));
            if !more {
                got.lock().unwrap().push(std::mem::take(&mut buf));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    if !buf.is_empty() {
        got.lock().unwrap().push(buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }
}

struct Env {
    dir: PathBuf,
    project: PathBuf,
}

struct Output {
    code: i32,
    json: Value,
    /// stdout and stderr together.
    all: String,
}

impl Env {
    fn new(name: &str) -> Self {
        Self::with_scope(name, &["127.0.0.1"])
    }

    fn with_scope(name: &str, targets: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!("bp-environment-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("proj")).unwrap();
        let env = Env { project: dir.join("proj/p.bpdb"), dir };
        let targets: Vec<String> = targets.iter().map(|t| format!("--target={t}")).collect();
        let args: Vec<&str> = targets.iter().map(String::as_str).collect();
        env.ok(&[&["engagement", "start"][..], &args].concat());
        env
    }

    /// Runs the CLI with only these of the variables it reads, and checks that no output of
    /// any command in these tests ever holds the secret.
    fn run_as(&self, vars: &[(&str, &str)], format: &str, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_brainproxy"));
        cmd.env_remove(MCP).env_remove(CLIENT).env_remove(FROM.0).envs(vars.iter().copied());
        cmd.args(["--format", format, "--project"]).arg(&self.project).arg("--home").arg(self.dir.join("home"));
        cmd.args(args).stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        if let Some(input) = stdin {
            child.stdin.take().unwrap().write_all(input).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let all = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!all.contains(SECRET), "{args:?} showed the secret: {all}");
        let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        Output { code: out.status.code().unwrap_or(-1), json, all }
    }

    fn ok_as(&self, vars: &[(&str, &str)], args: &[&str], stdin: Option<&[u8]>) -> Value {
        let o = self.run_as(vars, "json", args, stdin);
        assert_eq!(o.code, 0, "{args:?} -> {}", o.all);
        o.json["data"].clone()
    }

    /// As a person whose processes have the secret's variable.
    fn ok(&self, args: &[&str]) -> Value {
        self.ok_as(&[FROM], args, None)
    }

    /// The error of a command that must fail: its kind and message.
    fn refused(&self, vars: &[(&str, &str)], args: &[&str], stdin: Option<&[u8]>) -> String {
        let o = self.run_as(vars, "json", args, stdin);
        assert_ne!(o.code, 0, "{args:?} -> {}", o.all);
        let e = &o.json["error"];
        format!("{}: {}", e["kind"].as_str().unwrap_or_default(), e["message"].as_str().unwrap_or_default())
    }

    /// An environment `staging` with ordinary variables and, for `origin`, secret `token`.
    fn staging(&self, origin: &str) {
        self.ok(&["environment", "create", "staging"]);
        for (name, value) in [("user", "alice"), ("nested", "{{user}}"), ("price", "$1.50"), ("empty", "")] {
            self.ok(&["environment", "set", "staging", name, value]);
        }
        let set = ["environment", "set", "staging", "token", "--secret-env", FROM.0, "--origin", origin];
        self.ok(&set);
    }

    fn rows(&self, sql: &str) -> Vec<Value> {
        self.ok(&["query", sql])["rows"].as_array().unwrap().clone()
    }

    /// Every file of the project (the database, its journal, logs), searched for `what`.
    fn files_hold(&self, what: &str) -> Vec<PathBuf> {
        let holds = |p: &PathBuf| std::fs::read(p).is_ok_and(|b| b.windows(what.len()).any(|w| w == what.as_bytes()));
        std::fs::read_dir(self.dir.join("proj")).unwrap().map(|e| e.unwrap().path()).filter(holds).collect()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.run_as(&[], "json", &["proxy", "stop"], None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn post(path: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("POST {path} HTTP/1.1\nHost: 127.0.0.1\n{headers}\n").into_bytes();
    out.extend_from_slice(body);
    out
}

fn body(request: &str) -> &str {
    request.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

#[test]
fn environments_are_made_shown_changed_and_removed() {
    let env = Env::new("manage");
    assert_eq!(env.ok(&["environment", "list"]), json!({"environments": [], "in_use": null}));
    env.staging("https://App.example.com/path");
    assert!(env.refused(&[], &["environment", "create", "staging"], None).starts_with("conflict:"));
    for bad in ["", "-x", "a b", "a:b", "a»", "../x"] {
        assert!(env
            .refused(&[], &["environment", "create", "--", bad], None)
            .contains("can't be an environment's name"));
    }
    for bad in ["", "1st", "a b", "a}}", "é"] {
        let args = ["environment", "set", "staging", bad, "x"];
        assert!(env.refused(&[], &args, None).contains("can't be a variable's name"), "{bad}");
    }

    let shown = env.ok(&["environment", "show", "staging"])["environment"].clone();
    assert_eq!((&shown["origin"], &shown["in_use"]), (&json!("cli"), &json!(false)));
    let find = |shown: &Value, name: &str| {
        shown["variables"].as_array().unwrap().iter().find(|v| v["name"] == name).cloned().unwrap_or_default()
    };
    assert_eq!(find(&shown, "user"), json!({"name": "user", "secret": false, "value": "alice", "origin": "cli"}));
    // An origin is kept as it is compared; nothing of the value is shown.
    let token = json!({"name": "token", "secret": true, "stored": false, "env": FROM.0,
        "origins": ["https://app.example.com"], "header": null, "origin": "cli"});
    assert_eq!(find(&shown, "token"), token);
    // Without its variable set, it says why it can't be used.
    let unset = env.ok_as(&[], &["environment", "show", "staging"], None)["environment"].clone();
    assert!(find(&unset, "token")["problem"].as_str().unwrap().contains("BRAINPROXY_SECRET_TOKEN is not set"));

    // A secret needs somewhere to go, and never takes a value as an argument.
    let set = |args: &[&str]| env.refused(&[FROM], &[&["environment", "set", "staging"][..], args].concat(), None);
    assert!(set(&["t2", "--secret-env", FROM.0]).contains("--origin"));
    assert!(set(&["t2"]).contains("give the variable's VALUE"));
    assert!(set(&["user", "--origin", "https://a.test"]).contains("isn't a secret variable"));
    let host = ["t2", "--secret-env", FROM.0, "--origin", "https://a.test", "--header", "Host"];
    assert!(set(&host).contains("never put in the Host header"));
    let value =
        env.run_as(&[FROM], "json", &["environment", "set", "staging", "t2", "x", "--secret-env", FROM.0], None);
    assert_ne!(value.code, 0);

    // Where it may go can be changed without its value.
    let stored = ["--secret-env", FROM.0, "--store-secret", "--origin", "https://a.test", "--header", "X-Key"];
    env.ok(&[&["environment", "set", "staging", "kept"][..], &stored].concat());
    let moved = env.ok(&["environment", "set", "staging", "kept", "--origin", "https://b.test"]);
    let kept = find(&moved["environment"], "kept");
    let want = json!({"name": "kept", "secret": true, "stored": true, "origins": ["https://b.test"], "header": null, "origin": "cli"});
    assert_eq!(kept, want);

    env.ok(&["environment", "use", "staging"]);
    assert!(env.refused(&[], &["environment", "use", "nope"], None).starts_with("not_found:"));
    // What is in use stays so under its new name.
    assert_eq!(env.ok(&["environment", "rename", "staging", "qa"])["environment"]["in_use"], true);
    assert_eq!(env.ok(&["environment", "list"])["in_use"], "qa");
    env.ok(&["environment", "unset", "qa", "user"]);
    assert!(env.refused(&[], &["environment", "unset", "qa", "user"], None).starts_with("not_found:"));
    assert_eq!(env.ok(&["environment", "remove", "qa"]), json!({"removed": "qa", "in_use": null}));
    // Who changed them is logged, as for other settings.
    let log = env.rows("SELECT DISTINCT key, origin FROM setting_changes WHERE key LIKE 'environment%' ORDER BY key");
    assert_eq!(log, [json!(["environment", "cli"]), json!(["environments", "cli"])]);
}

#[test]
fn send_replaces_variables_everywhere_in_the_request_once() {
    let server = Server::start();
    let env = Env::new("send");
    env.staging(&server.origin());
    env.ok(&["environment", "set", "staging", "base", &server.origin()]);
    env.ok(&["environment", "set", "staging", "verb", "PUT"]);

    // --url: the method, URL, headers and body, and the length is of the body as sent.
    let sent = env.ok(&[
        "send",
        "--environment",
        "staging",
        "-X",
        "{{verb}}",
        "--url",
        "{{base}}/{{user}}?n={{nested}}",
        "-H",
        "X-{{user}}: {{price}}{{empty}}",
        "-d",
        "u={{user}}&t={{ user }}&m={{7*7}}&l={{{{user}}}}&q={{{{missing}}}}&e={{{{7*7}}}}",
        "--show-request",
    ]);
    let got = server.one();
    // As if the URL had been given with the value in it: its braces are percent-encoded.
    assert!(
        got.starts_with("PUT /alice?n={{user}} HTTP/1.1\r\n")
            || got.starts_with("PUT /alice?n=%7B%7Buser%7D%7D HTTP/1.1\r\n"),
        "{got}"
    );
    assert!(got.contains("\r\nX-alice: $1.50\r\n"), "{got}");
    let want = "u=alice&t={{ user }}&m={{7*7}}&l={{user}}&q={{missing}}&e={{{{7*7}}}}";
    assert_eq!(body(&got), want);
    assert!(got.contains(&format!("\r\nContent-Length: {}\r\n", want.len())), "{got}");
    let report = json!({"name": "staging", "variables": ["base", "empty", "nested", "price", "user", "verb"]});
    assert_eq!(sent["environment"], report);

    // A raw request, with --target. {{{{who}}}} is a name there isn't, sent as {{who}}.
    let raw = post("/{{nested}}", "X-User: {{user}}\nContent-Length: 1\n", b"{\"u\":{{{user}}}}");
    let args = ["send", "--environment", "staging", "--target", "{{base}}", "-H", "X-Who: {{{{who}}}}"];
    let o = env.run_as(&[], "text", &args, Some(&raw));
    assert!(o.code == 0, "{}", o.all);
    let got = server.one();
    assert!(got.starts_with("POST /{{user}} HTTP/1.1\r\n") && got.contains("\r\nX-Who: {{who}}\r\n"), "{got}");
    assert_eq!(body(&got), "{\"u\":{alice}}");
    assert!(got.contains("\r\nContent-Length: 13\r\n"), "{got}");

    // A body that isn't text is data: its bytes stay, and that is said.
    let raw = post("/{{user}}", "", b"\xff\xfe{{user}}\x00");
    let args = ["send", "--environment", "staging", "--target", &server.origin()];
    let sent = env.ok_as(&[], &args, Some(&raw));
    let got = server.raw();
    assert!(got[0].starts_with(b"POST /alice ") && got[0].ends_with(b"\r\n\r\n\xff\xfe{{user}}\x00"));
    assert!(sent["environment"]["note"].as_str().unwrap().contains("isn't UTF-8"), "{sent}");

    // Requests in a group are each given the variables.
    let also = env.dir.join("also.http");
    let second = format!("GET /second/{{{{user}}}} HTTP/1.1\nHost: 127.0.0.1:{}\n\n", server.port);
    std::fs::write(&also, second).unwrap();
    for how in [&["--sequence", "single"][..], &["--race", "1"]] {
        let first = format!("{}/first/{{{{user}}}}", server.origin());
        let args = [&["send", "--environment", "staging", "--url", &first, "--also", also.to_str().unwrap()][..], how]
            .concat();
        let sent = env.ok(&args);
        let mut got: Vec<String> = server.take().iter().map(|r| r.split(' ').nth(1).unwrap().to_string()).collect();
        got.sort();
        assert_eq!(got, ["/first/alice", "/second/alice"]);
        assert_eq!(sent["environment"]["variables"], json!(["user"]), "{sent}");
    }

    // "Exactly as given" and replaced don't go together, and a name that isn't there is said.
    let url = server.origin();
    let o = env.run_as(&[], "json", &["send", "--environment", "staging", "--verbatim", "--url", &url], None);
    assert!(o.code != 0 && o.all.contains("--verbatim"), "{}", o.all);
    assert!(env.refused(&[], &["send", "--environment", "nope", "--url", &url], None).starts_with("not_found:"));
    assert!(server.take().is_empty());
}

#[test]
fn a_name_the_environment_doesnt_have_stops_the_request_wherever_it_is() {
    let server = Server::start();
    let env = Env::new("undefined");
    let origin = server.origin();
    env.staging(&origin);
    let url = format!("{origin}/{{{{nope}}}}");
    let marked = format!("{origin}/?q=§1§");
    let send = ["send", "--environment", "staging"];
    for more in [
        &["--url", &url][..],
        &["--url", &origin, "-X", "{{nope}}"],
        &["--url", &origin, "-H", "X-T: {{nope}}"],
        &["--url", &origin, "-d", "{{user}}{{nope}}"],
        &["--url", &origin, "--target", "http://{{nope}}"],
        // Said rather than what its host would be.
        &["--url", "http://{{nope}}/"],
    ] {
        let e = env.refused(&[], &[&send[..], more].concat(), None);
        assert!(e.starts_with("invalid_input:") && e.contains("environment staging has no variable nope"), "{e}");
        assert!(e.contains("write {{{{nope}}}}") && e.contains("nothing was sent"), "{e}");
    }
    let raw = post("/{{b}}", "X-T: {{a}}\n", b"{{user}}{{c}}{{7*7}}");
    let args = [&send[..], &["--target", &origin]].concat();
    assert!(env.refused(&[], &args, Some(&raw)).contains("has no variable a, b, c:"));
    // One request of a group stops them all, and a race or a sequence sends none.
    let also = env.dir.join("also.http");
    std::fs::write(&also, format!("GET /{{{{nope}}}} HTTP/1.1\nHost: 127.0.0.1:{}\n\n", server.port)).unwrap();
    for how in [&["--race", "2"][..], &["--sequence", "separate"]] {
        let args = [&send[..], &["--url", &origin, "--also", also.to_str().unwrap()], how].concat();
        assert!(env.refused(&[], &args, None).contains("no variable nope"), "{how:?}");
    }
    let fuzz = ["fuzz", "run", "--environment", "staging", "--url", &marked, "-p", "list:{{nope}}", "-H"];
    for more in [&["X-T: {{nope}}"][..], &["X-T: §{{nope}}§"], &["X-T: {{nope}}", "--background"]] {
        assert!(env.refused(&[], &[&fuzz[..], more].concat(), None).contains("no variable nope"), "{more:?}");
    }
    assert!(server.take().is_empty());
    assert_eq!(env.rows("SELECT (SELECT count(*) FROM history) + (SELECT count(*) FROM fuzz_runs)")[0][0], 0);
    // A payload isn't one, and the name can still be sent.
    env.ok(&[&fuzz[..], &["X-T: {{{{nope}}}}", "--no-encode"]].concat());
    let got = server.one();
    assert!(got.starts_with("GET /?q={{nope}} ") && got.contains("\r\nX-T: {{nope}}\r\n"), "{got}");
}

#[test]
fn without_an_environment_chosen_every_byte_goes_out_as_given() {
    let server = Server::start();
    let env = Env::new("none");
    let payloads = "a={{user}}&b={{7*7}}&c={{{{user}}}}&d={{token}}";
    let request = post("/x?{{user}}", "X-T: {{user}}\n", payloads.as_bytes());
    let origin = server.origin();
    let send = |verbatim: bool| {
        let mut args = vec!["send", "--target", &origin];
        args.extend(verbatim.then_some("--verbatim"));
        env.ok_as(&[], &args, Some(&request));
        server.raw()
    };
    let url = format!("{origin}/y?q={{{{user}}}}");
    let build = || {
        env.ok(&["send", "--url", &url, "-H", "X-T: {{user}}", "-d", "{{user}}{{{{user}}}}"]);
        server.raw()
    };
    let fuzz = || {
        env.ok(&["fuzz", "run", "--url", &format!("{origin}/f?q=§1§"), "-H", "X-T: {{user}}", "-p", "list:{{user}}"]);
        server.raw()
    };
    let rule = [
        "rules",
        "add",
        "--applies-to",
        "send",
        "--location",
        "request-header",
        "--name",
        "X-R",
        "--replace",
        "{{user}}{{7*7}}",
    ];
    env.ok(&rule);
    let before = (send(false), send(true), build(), fuzz());
    let text = String::from_utf8_lossy(&before.0[0]).into_owned();
    assert!(text.contains("\r\nX-R: {{user}}{{7*7}}\r\n") && text.ends_with(payloads), "{text}");

    // The same once the project has an environment, as long as none is chosen.
    env.staging(&origin);
    assert!(before == (send(false), send(true), build(), fuzz()));
    // One in use is for rules alone: the request is still as given.
    env.ok(&["environment", "use", "staging"]);
    let text = String::from_utf8_lossy(&send(false)[0]).into_owned();
    assert!(text.contains("\r\nX-R: alice{{7*7}}\r\n") && text.ends_with(payloads), "{text}");
    assert!(text.starts_with("POST /x?{{user}} ") && text.contains("\r\nX-T: {{user}}\r\n"), "{text}");
    env.ok(&["environment", "use", "--none"]);
    assert!(before == (send(false), send(true), build(), fuzz()));
}

#[test]
fn checks_judge_the_request_with_its_variables_in_it() {
    let server = Server::start();
    let env = Env::new("checks");
    env.staging(&server.origin());
    let set = |name: &str, value: &str| env.ok(&["environment", "set", "staging", name, value]);
    set("out", "http://127.0.0.2:9");
    set("evil", "evil.test");
    set("hostline", "Host: evil.test");
    set("crlf", "x\r\nX-Injected: 1");
    set("second", "GET /admin HTTP/1.1\r\nHost: evil.test\r\n\r\n");
    let origin = server.origin();
    let agent = |args: &[&str], stdin: Option<&[u8]>| {
        env.refused(&[AGENT, FROM], &[&["send", "--environment", "staging"][..], args].concat(), stdin)
    };

    // The scope, for everyone, wherever the host comes from.
    for args in [&["--url", "{{out}}/"][..], &["--url", &origin, "--target", "{{out}}"]] {
        let args = [&["send", "--environment", "staging"][..], args].concat();
        assert!(env.refused(&[], &args, None).starts_with("out_of_scope:"), "{args:?}");
    }
    let raw = b"GET / HTTP/1.1\nHost: {{evil}}\n\n";
    let args = ["send", "--environment", "staging", "--scheme", "http"];
    assert!(env.refused(&[], &args, Some(raw)).starts_with("out_of_scope:"));

    // The Host header, for an agent, however it gets there.
    for header in ["Host: {{evil}}", "{{hostline}}"] {
        assert!(agent(&["--url", &origin, "-H", header], None).contains("Host evil.test"), "{header}");
    }
    let absolute = b"GET http://{{evil}}/ HTTP/1.1\nHost: 127.0.0.1\n\n";
    assert!(agent(&["--target", &origin], Some(absolute)).contains("Host evil.test"));
    let pipelined = b"GET / HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 0\n\n{{second}}";
    let pipelined = agent(&["--target", &origin, "--remove-header", "Content-Length"], Some(pipelined));
    assert!(pipelined.contains("a second request after the body"), "{pipelined}");
    // A line break in a header value is refused as one typed there is, for everyone.
    for vars in [&[][..], &[AGENT]] {
        let args = ["send", "--environment", "staging", "--url", &origin, "-H", "X-A: {{crlf}}"];
        assert!(env.refused(vars, &args, None).contains("line break"));
    }
    // So is the fuzzer's template.
    let fuzz = ["fuzz", "run", "--environment", "staging", "-p", "list:a"];
    let url = format!("{origin}/?q=§1§");
    let host = [&fuzz[..], &["--url", &url, "-H", "Host: {{evil}}"]].concat();
    assert!(env.refused(&[AGENT], &host, None).contains("Host evil.test"));
    let out = [&fuzz[..], &["--url", "{{out}}/?q=§1§"]].concat();
    assert!(env.refused(&[], &out, None).starts_with("out_of_scope:"));

    // And an agent's rule, when it is saved and on every request after the variable changes.
    env.ok(&["environment", "use", "staging"]);
    let rule = ["rules", "add", "--applies-to", "send", "--location", "request-header", "--name", "Host", "--replace"];
    let bad = env.refused(&[AGENT], &[&rule[..], &["{{evil}}"]].concat(), None);
    assert!(bad.contains("sets Host evil.test"), "{bad}");
    set("vhost", "127.0.0.1");
    env.ok_as(&[AGENT], &[&rule[..], &["{{vhost}}"]].concat(), None);
    env.ok(&["send", "--url", &origin]);
    assert!(server.one().contains("\r\nHost: 127.0.0.1\r\n"));
    set("vhost", "evil.test");
    let e = env.refused(&[], &["send", "--url", &origin], None);
    assert!(e.contains("Host evil.test: an agent's rule"), "{e}");
    // A line break a rule can't hold can't come from a variable: the rule is left out, and listed.
    set("vhost", "127.0.0.1\r\nX-Injected: 1");
    env.ok(&["send", "--url", &origin]);
    assert!(!server.one().contains("X-Injected"));
    let skipped = env.ok(&["rules", "list"])["skipped"].clone();
    assert!(skipped[0]["reason"].as_str().unwrap().contains("line break"), "{skipped}");
    assert!(server.take().is_empty());
}

#[test]
fn a_persons_rule_is_checked_for_hosts_an_agents_environment_puts_in() {
    let server = Server::start();
    let env = Env::new("agentvalue");
    let origin = server.origin();
    env.ok_as(&[AGENT], &["environment", "create", "theirs"], None);
    let set = |v: &str| env.ok_as(&[AGENT], &["environment", "set", "theirs", "vhost", v], None);
    set("127.0.0.1");
    env.ok(&["environment", "use", "theirs"]);
    let rule = ["rules", "add", "--applies-to", "send", "--location", "request-header", "--name", "Host"];
    env.ok(&[&rule[..], &["--replace", "{{vhost}}", "--host-header-test"]].concat());
    env.ok(&["send", "--url", &origin]);
    assert!(server.one().contains("\r\nHost: 127.0.0.1\r\n"));
    // The person said the Host they saved was meant, not whatever an agent makes of it later.
    set("evil.test");
    let refused = || {
        let e = env.refused(&[], &["send", "--url", &origin], None);
        assert!(e.contains("Host evil.test: an agent's rule"), "{e}");
    };
    refused();
    // Nor once the person changes something else there, which makes the environment theirs.
    let shown = env.ok(&["environment", "set", "theirs", "other", "x"]);
    assert_eq!(
        (&shown["environment"]["origin"], &shown["environment"]["variables"][1]["origin"]),
        (&json!("cli"), &json!("mcp"))
    );
    refused();
    assert!(server.take().is_empty());
}

#[test]
fn a_secret_goes_to_no_site_its_request_could_be_routed_to_but_its_origins() {
    let server = Server::start();
    let env = Env::with_scope("routed", &["127.0.0.1", "tenant.test"]);
    let origin = server.origin();
    env.staging(&origin);
    let send =
        ["send", "--environment", "staging", "--url", &origin, "-H", "X-T: {{token}}", "-H", "Host: tenant.test"];
    // The scope lists that host, so it may be sent to; the secret's origins don't.
    for who in [&[FROM][..], &[FROM, AGENT]] {
        let e = env.refused(who, &send, None);
        assert!(e.contains("names tenant.test, which isn't one of this secret's origins"), "{e}");
    }
    let absolute = b"GET http://tenant.test/ HTTP/1.1\nHost: 127.0.0.1\nX-T: {{token}}\n\n";
    let args = ["send", "--environment", "staging", "--target", &origin];
    assert!(env.refused(&[FROM], &args, Some(absolute)).contains("names http://tenant.test, which isn't"));
    // A second request after the body is another way in, and a payload position in the Host
    // could name any: the run isn't started.
    let two =
        b"GET / HTTP/1.1\nHost: 127.0.0.1\nX-T: {{token}}\nContent-Length: 0\n\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n";
    let more = [&args[..], &["--remove-header", "Content-Length"]].concat();
    assert!(env.refused(&[FROM], &more, Some(two)).contains("a second request after the body"));
    let fuzz = ["fuzz", "run", "--environment", "staging", "--url", &origin, "-H", "X-T: {{token}}", "-H"];
    let e = env.refused(&[FROM], &[&fuzz[..], &["Host: §a§", "-p", "list:tenant.test"]].concat(), None);
    assert!(e.contains("isn't one of this secret's origins") && server.take().is_empty(), "{e}");
    env.ok(&["environment", "set", "staging", "token", "--origin", &origin, "--origin", "http://tenant.test"]);
    env.ok(&send);
    assert!(server.one().contains(&format!("\r\nX-T: {SECRET}\r\n")));
}

#[test]
fn a_chunked_body_is_never_changed() {
    let server = Server::start();
    let env = Env::new("chunked");
    let origin = server.origin();
    env.staging(&origin);
    let chunked = |chunk: &str| format!("{:x}\r\n{chunk}\r\n0\r\n\r\n", chunk.len());
    let args = ["send", "--environment", "staging", "--target", &origin];
    for name in ["{{user}}", "{{token}}", "{{{{user}}}}"] {
        let raw = post("/", "Transfer-Encoding: chunked\n", chunked(name).as_bytes());
        assert!(env.refused(&[FROM], &args, Some(&raw)).contains("chunks' sizes would be wrong"), "{name}");
        // The header can come from a flag, and go with one.
        let plain = post("/", "", chunked(name).as_bytes());
        let more = [&args[..], &["-H", "Transfer-Encoding: chunked"]].concat();
        assert!(env.refused(&[FROM], &more, Some(&plain)).contains("chunks' sizes would be wrong"), "{name}");
    }
    let data =
        ["send", "--environment", "staging", "--url", &origin, "-d", "{{user}}", "-H", "transfer-encoding: chunked"];
    assert!(env.refused(&[], &data, None).contains("chunks' sizes would be wrong"));
    // As a request sent again from history is checked.
    let raw = post("/", "Transfer-Encoding: chunked\n", chunked("«auth::env:staging:token»").as_bytes());
    assert!(env.refused(&[FROM], &["send", "--target", &origin], Some(&raw)).contains("chunks' sizes"));
    assert!(server.take().is_empty());
    // With no name in the body, the head is still done.
    let raw = post("/{{user}}", "Transfer-Encoding: chunked\nX-No-Length: 1\n", chunked("{{7*7}}").as_bytes());
    env.ok_as(&[], &args, Some(&raw));
    let got = server.one();
    assert!(got.starts_with("POST /alice ") && got.ends_with(&chunked("{{7*7}}")), "{got}");
}

#[test]
fn an_access_test_never_sends_a_secret_it_cant_take_off() {
    let server = Server::start();
    let env = Env::new("authz");
    let origin = server.origin();
    env.staging(&origin);
    let path = format!("{origin}/{{{{token}}}}/me");
    let send = ["send", "--environment", "staging", "-H", "Cookie: sid=abcdef123456", "--url"];
    let in_path = env.ok(&[&send[..], &[&path]].concat())["id"].to_string();
    let in_body = env.ok(&[&send[..], &[&origin, "-d", "{\"k\":\"{{token}}\"}"]].concat())["id"].to_string();
    server.take();
    for id in [&in_path, &in_body] {
        let args = ["authz", "run", "--include-methods", "GET,POST", "--history-id", id];
        let o = env.run_as(&[FROM], "json", &args, None);
        assert_eq!(o.code, 0, "{}", o.all);
    }
    let rows = env.rows("SELECT verdict, reason FROM authz_results");
    assert!(
        rows.len() == 2
            && rows.iter().all(|r| r[0] == "skipped" && r[1].as_str().unwrap().contains("can't be taken off")),
        "{rows:?}"
    );
    assert!(server.take().is_empty());
}

#[test]
fn a_secret_is_only_on_the_wire_and_history_holds_its_placeholder() {
    let server = Server::start();
    let env = Env::new("secret");
    env.staging(&server.origin());
    let origin = server.origin();
    let ph = "«auth::env:staging:token»";
    let length = format!("\r\nContent-Length: {}\r\n", "t=".len() + SECRET.len());
    let send = ["send", "--environment", "staging", "--url"];

    // In the URL, a header and the body, whose length is the value's.
    let url = format!("{origin}/a?k={{{{token}}}}");
    let sent =
        env.ok(&[&send[..], &[&url, "-H", "X-T: Bearer {{token}}", "-d", "t={{token}}", "--show-request"]].concat());
    let got = server.one();
    assert!(
        got.starts_with(&format!("POST /a?k={SECRET} ")) || got.starts_with(&format!("GET /a?k={SECRET} ")),
        "{got}"
    );
    assert!(got.contains(&format!("\r\nX-T: Bearer {SECRET}\r\n")) && got.contains(&length), "{got}");
    assert_eq!(body(&got), format!("t={SECRET}"));
    assert_eq!(sent["environment"]["variables"], json!(["token"]));
    assert!(sent["request"]["content"].as_str().unwrap().contains(&format!("X-T: Bearer {ph}")), "{sent}");
    let id = sent["id"].to_string();
    let shown = env.ok(&["history", "show", &id]);
    assert_eq!(shown["request"]["content"].as_str().unwrap().matches(ph).count(), 3, "{shown}");

    // Sent again from history, it is filled in: no environment needs to be chosen for that.
    let again = env.ok(&["history", "show", &id, "--part", "request", "--max-body", "0"]);
    assert!(again.to_string().contains(ph), "{again}");
    let replayed = format!("GET /again HTTP/1.1\nHost: 127.0.0.1\nX-T: {ph}\n\n");
    env.ok_as(&[FROM], &["send", "--target", &origin], Some(replayed.as_bytes()));
    assert!(server.one().contains(&format!("\r\nX-T: {SECRET}\r\n")));

    // A removed Content-Length stays removed, though the value is longer than its placeholder.
    let bare = post("/bare", "X-No-Length: 1\nContent-Length: 2\n", b"t={{token}}");
    let args = ["send", "--environment", "staging", "--target", &origin, "--remove-header", "Content-Length"];
    env.ok_as(&[FROM], &args, Some(&bare));
    let got = server.one();
    assert!(!got.contains("Content-Length") && body(&got) == format!("t={SECRET}"), "{got}");

    // Over one connection, at once, and in a fuzz run whose payloads could name it.
    for how in [&["--sequence", "separate"][..], &["--race", "2"]] {
        env.ok(&[&send[..], &[&url], how].concat());
        assert!(server.take().iter().all(|r| r.starts_with(&format!("GET /a?k={SECRET} "))));
    }
    let fuzzed = format!("{origin}/f?q=§1§");
    let run = env.ok(&[
        "fuzz",
        "run",
        "--environment",
        "staging",
        "--url",
        &fuzzed,
        "-H",
        "X-T: {{token}}",
        "-p",
        "list:{{token}},{{user}}",
        "--no-encode",
    ]);
    let got = server.take();
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|r| r.contains(&format!("\r\nX-T: {SECRET}\r\n"))), "{got:?}");
    // The payloads are as given.
    assert!(got.iter().any(|r| r.starts_with("GET /f?q={{token}} ")), "{got:?}");
    assert!(got.iter().any(|r| r.starts_with("GET /f?q={{user}} ")), "{got:?}");
    assert_eq!(run["environment"]["variables"], json!(["token"]), "{run}");

    // A report and a HAR file mask the value where a page showed it.
    let echo = format!("GET /echo HTTP/1.1\nHost: 127.0.0.1\nX-Note: {SECRET}\n\n");
    let id = env.ok_as(&[], &["send", "--target", &origin], Some(echo.as_bytes()))["id"].to_string();
    server.take();
    let har = env.dir.join("out.har");
    env.ok(&["history", "export", "--filter", "echo", "--output", har.to_str().unwrap()]);
    let har = std::fs::read_to_string(har).unwrap();
    assert!(har.contains("/echo") && !har.contains(SECRET) && har.contains("[redacted]"), "{har}");
    env.ok(&["findings", "add", "--title", "Shown", "--risk", "low", "--history-id", &id]);
    let report = env.dir.join("r.md");
    env.ok(&["report", "markdown", "--output", report.to_str().unwrap()]);
    let report = std::fs::read_to_string(report).unwrap();
    assert!(report.contains("/echo") && !report.contains(SECRET), "{report}");
}

#[test]
fn a_secrets_value_is_never_in_the_project_unless_stored_and_query_cant_read_that() {
    let server = Server::start();
    let env = Env::new("project");
    let origin = server.origin();
    env.staging(&origin);
    let url = format!("{origin}/?q=§1§");
    let fuzz = ["fuzz", "run", "--environment", "staging", "--url", &url, "-H", "X-T: {{token}}", "-p", "list:a,b"];
    env.ok(&fuzz);
    env.ok(&["send", "--environment", "staging", "--url", &origin, "-d", "{{token}}"]);
    env.ok(&["environment", "use", "staging"]);
    env.ok(&[
        "rules",
        "add",
        "--location",
        "request-header",
        "--name",
        "X-R",
        "--replace",
        "{{token}}",
        "--applies-to",
        "send",
    ]);
    env.ok(&["send", "--url", &origin]);
    assert!(server.take().last().unwrap().contains(&format!("\r\nX-R: {SECRET}\r\n")));
    assert_eq!(env.files_hold(SECRET), Vec::<PathBuf>::new());

    // Stored, it is in the one table query can't read, and is used without the variable.
    let set = ["environment", "set", "staging", "token", "--secret-env", FROM.0, "--store-secret", "--origin", &origin];
    env.ok(&set);
    for sql in [
        "SELECT * FROM environments",
        "SELECT variables FROM ENVIRONMENTS",
        "SELECT hex(variables) FROM main.environments e",
    ] {
        let e = env.refused(&[], &["query", sql], None);
        assert!(e.contains("environments can't be read with query"), "{e}");
    }
    assert!(env.rows("SELECT value FROM meta").iter().all(|r| !r[0].as_str().unwrap().contains("S3CRET")));
    env.ok_as(&[], &["send", "--environment", "staging", "--url", &origin, "-H", "X-T: {{token}}"], None);
    assert!(server.take().last().unwrap().contains(&format!("\r\nX-T: {SECRET}\r\n")));
}

#[test]
fn a_secret_goes_only_to_its_origins_and_header_and_never_where_checks_read() {
    let (server, other) = (Server::start(), Server::start());
    let env = Env::new("places");
    env.staging(&server.origin());
    let origin = server.origin();
    let send = |args: &[&str], stdin: Option<&[u8]>| {
        env.refused(&[FROM], &[&["send", "--environment", "staging"][..], args].concat(), stdin)
    };
    let elsewhere = send(&["--url", &other.origin(), "-H", "X-T: {{token}}"], None);
    let want = format!("sent only to {origin}, not {}", other.origin());
    assert!(elsewhere.contains(&want), "{elsewhere}");
    // The placeholder itself is no way around that.
    let raw = b"GET / HTTP/1.1\nHost: 127.0.0.1\nX-T: \xc2\xabauth::env:staging:token\xc2\xbb\n\n";
    let e = env.refused(&[FROM], &["send", "--target", &other.origin()], Some(raw));
    assert!(e.contains("sent only to"), "{e}");

    for (raw, why) in [
        (&b"{{token}} / HTTP/1.1\nHost: 127.0.0.1\n\n"[..], "method or version"),
        (b"GET / {{token}}\nHost: 127.0.0.1\n\n", "method or version"),
        (b"GET / HTTP/1.1\nHost: {{token}}\n\n", "Host, Content-Length or Transfer-Encoding"),
        (b"GET / HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding: {{token}}\n\n", "Host, Content-Length"),
        (b"GET / HTTP/1.1\nHost: 127.0.0.1\nX-{{token}}: 1\n\n", "header's name"),
    ] {
        let e = send(&["--target", &origin], Some(raw));
        assert!(e.contains(why), "{e}");
    }
    for args in [&["--url", "http://{{token}}/"][..], &["--url", &origin, "--target", "http://{{token}}"]] {
        assert!(send(args, None).contains("can't be in the host"), "{args:?}");
    }
    let e = send(&["--scheme", "http"], Some(b"GET / HTTP/1.1\nHost: {{token}}\n\n"));
    assert!(e.contains("can't be in the host"), "{e}");
    // A payload would be made of its placeholder.
    let fuzz = ["fuzz", "run", "--environment", "staging", "--url", &origin, "-H", "X-T: §{{token}}§", "-p", "bitflip"];
    assert!(env.refused(&[FROM], &fuzz, None).contains("inside a payload position"));

    // Bound to a header, it goes nowhere else.
    let bound = ["--origin", &origin, "--header", "Authorization"];
    env.ok(&[&["environment", "set", "staging", "token"][..], &bound].concat());
    for args in [
        &["--url", &format!("{origin}/?q={{{{token}}}}")][..],
        &["--url", &origin, "-H", "X-T: {{token}}"],
        &["--url", &origin, "-d", "{{token}}"],
    ] {
        assert!(send(args, None).contains("only in the authorization header"), "{args:?}");
    }
    assert!(server.take().is_empty() && other.take().is_empty());
    env.ok(&["send", "--environment", "staging", "--url", &origin, "-H", "authorization: Bearer {{token}}"]);
    assert!(server.one().contains(&format!(": Bearer {SECRET}\r\n")));

    // A value that would start another header, or can't be read, isn't sent.
    let broken = ("BRAINPROXY_SECRET_TOKEN", "a\r\nHost: evil.test");
    let args = ["send", "--environment", "staging", "--url", &origin, "-H", "Authorization: {{token}}"];
    assert!(env.refused(&[broken], &args, None).contains("line break"));
    assert!(env.refused(&[], &args, None).contains("BRAINPROXY_SECRET_TOKEN is not set"));
    assert!(server.take().is_empty());
}

#[test]
fn a_secret_cant_change_where_a_request_goes_and_no_error_quotes_it() {
    let server = Server::start();
    let env = Env::new("quoted");
    let origin = server.origin();
    env.staging(&origin);
    let value = |v: &'static str| ("BRAINPROXY_SECRET_TOKEN", v);
    let absolute = value("http://evil.test/Zq81kd0aa-S3CRET-77");
    let spaced = value("x HTTP/1.1 Zq81kd0aa-S3CRET-77");
    let odd = value("Zq81kd0aa-S3CRET-77<>");
    let send = ["send", "--environment", "staging", "--target", &origin];
    let url = format!("{origin}/?k={{{{token}}}}");
    for who in [&[][..], &[AGENT]] {
        let with = |v| [who, &[v]].concat();
        // As the request's whole target it could name a host, and a space would end the target.
        let raw = b"GET {{token}} HTTP/1.1\nHost: 127.0.0.1\n\n";
        assert!(env.refused(&with(absolute), &send, Some(raw)).contains("only after a target's leading /"));
        let e = env.refused(&with(spaced), &["send", "--environment", "staging", "--url", &url], None);
        assert!(e.contains("a space or a control character"), "{e}");
        // HTTP/2 can't carry this one: its error, which quotes the path, isn't shown or kept.
        for how in [&["--http2"][..], &["--http2", "--race", "1"], &["--http2", "--sequence", "single"]] {
            let args = [&["send", "--environment", "staging", "--url", &url][..], how].concat();
            let o = env.run_as(&with(odd), "json", &args, None);
            assert!(o.all.contains("it isn't shown"), "{how:?}: {}", o.all);
        }
    }
    // A payload that makes the request line odd stops its request for everyone: servers could
    // read it differently. The error quotes the line as it is before the value is in it.
    let fuzzed = format!("{origin}/?q=§1§&k={{{{token}}}}");
    let fuzz = [
        "fuzz",
        "run",
        "--environment",
        "staging",
        "--url",
        &fuzzed,
        "--no-encode",
        "-p",
        "list:a b",
        "--host-header-test",
    ];
    for (who, args) in [(&[FROM][..], &fuzz[..]), (&[AGENT, FROM], &fuzz[..fuzz.len() - 1])] {
        let run = env.ok_as(who, args, None);
        assert_eq!(run["run"]["errors"], 1, "{run}");
    }
    let errors = env.rows("SELECT error FROM fuzz_results WHERE error IS NOT NULL");
    assert!(
        errors.len() == 2 && errors.iter().all(|e| e[0].as_str().unwrap().contains("may be routed by")),
        "{errors:?}"
    );
    // HTTP/2 connections were opened above, but nothing was asked over them.
    let got = server.take();
    assert!(got.iter().all(|r| r == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "{got:?}");
    assert_eq!(env.files_hold("S3CRET"), Vec::<PathBuf>::new());
}

#[test]
fn the_fuzzer_replaces_its_template_but_never_payloads() {
    let server = Server::start();
    let env = Env::new("fuzz");
    let origin = server.origin();
    env.staging(&origin);
    let request = env.dir.join("proj/fuzz.http");
    let template = format!("POST /{{{{nested}}}} HTTP/1.1\nHost: 127.0.0.1:{}\n\n", server.port)
        + "a=§{{user}}§&b=§x§&c={{§user§}}&d={{{{missing}}}}";
    std::fs::write(&request, template).unwrap();
    let fuzz = |more: &[&str]| {
        let args =
            ["fuzz", "run", "--environment", "staging", "--scheme", "http", request.to_str().unwrap(), "-c", "1"];
        env.ok(&[&args[..], more].concat())
    };
    let want = |a: &str, b: &str, c: &str| format!("a={a}&b={b}&c={{{{{c}}}}}&d={{{{missing}}}}");
    let run = fuzz(&["-p", "list:{{user}},{{{{user}}}}"]);
    let got = server.take();
    assert!(got.iter().all(|r| r.starts_with("POST /{{user}} HTTP/1.1\r\n")), "{got:?}");
    // A position's own value is replaced; a payload isn't, nor a name made of text around one.
    let expected = [
        want("{{user}}", "x", "user"),
        want("{{{{user}}}}", "x", "user"),
        want("alice", "{{user}}", "user"),
        want("alice", "{{{{user}}}}", "user"),
        want("alice", "x", "{{user}}"),
        want("alice", "x", "{{{{user}}}}"),
    ];
    let bodies: Vec<&str> = got.iter().map(|r| body(r)).collect();
    assert_eq!(bodies, expected);
    assert_eq!(run["environment"], json!({"name": "staging", "variables": ["nested", "user"]}));
    assert_eq!(run["run"]["config"]["environment"], "staging", "{run}");

    // In the background too, and nothing a value holds is replaced by the child: the request
    // comes from a file, and a header and the target from flags.
    env.ok(&["environment", "set", "staging", "base", &origin]);
    let args = [
        "fuzz",
        "run",
        "--environment",
        "staging",
        "--url",
        "{{base}}/{{nested}}?q=§1§",
        "-H",
        "X-N: {{nested}}",
        "-p",
        "list:a",
        "--background",
    ];
    let id = env.ok(&args)["run"]["id"].to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    let state = || env.ok(&["fuzz", "status", &id])["run"]["state"].as_str().unwrap().to_string();
    while state() != "completed" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(state(), "completed");
    let got = server.one();
    assert!(got.contains("\r\nX-N: {{user}}\r\n") && !got.contains("alice"), "{got}");

    // A value that holds the marker would start a position.
    env.ok(&["environment", "set", "staging", "mark", "a§b"]);
    let args =
        ["fuzz", "run", "--environment", "staging", "--url", &format!("{origin}/{{{{mark}}}}?q=§1§"), "-p", "list:a"];
    assert!(env.refused(&[], &args, None).contains("holds the payload marker"));
    assert!(server.take().is_empty());
}

#[test]
fn a_resumed_fuzz_run_sends_the_template_it_started_with() {
    let server = Server::start();
    let env = Env::new("resume");
    let origin = server.origin();
    env.staging(&origin);
    let rule = [
        "rules",
        "add",
        "--applies-to",
        "fuzz",
        "--location",
        "request-header",
        "--name",
        "X-R",
        "--replace",
        "{{user}}",
    ];
    env.ok(&rule);
    let url = format!("{origin}/{{{{nested}}}}?q=§1§");
    let args = [
        "fuzz",
        "run",
        "--environment",
        "staging",
        "--url",
        &url,
        "-H",
        "X-T: {{token}}",
        "-p",
        "range:1-400",
        "-c",
        "1",
        "--rate",
        "20",
        "--background",
    ];
    let id = env.ok(&args)["run"]["id"].to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    while server.got.lock().unwrap().len() < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    env.ok(&["fuzz", "stop", &id]);
    let state = || env.ok(&["fuzz", "status", &id])["run"]["state"].as_str().unwrap().to_string();
    while state() != "stopped" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let first = server.take();
    env.ok(&["environment", "set", "staging", "nested", "changed"]);
    env.ok(&["environment", "set", "staging", "user", "bob"]);
    env.ok(&["fuzz", "resume", &id]);
    let deadline = Instant::now() + Duration::from_secs(15);
    while server.got.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    env.ok(&["fuzz", "stop", &id]);
    let second = server.take();
    for r in first.iter().chain(&second) {
        assert!(r.starts_with("GET /%7B%7Buser%7D%7D?q=") || r.starts_with("GET /{{user}}?q="), "{r}");
        assert!(r.contains(&format!("\r\nX-T: {SECRET}\r\n")), "{r}");
    }
    // The run's environment is the one its rules use, as it is when the run goes on.
    assert!(first.iter().all(|r| r.contains("\r\nX-R: alice\r\n")), "{first:?}");
    assert!(!second.is_empty() && second.iter().all(|r| r.contains("\r\nX-R: bob\r\n")), "{second:?}");
}

/// A request through the proxy at `listen`.
fn through(listen: &str, port: u16, target: &str) {
    let mut s = TcpStream::connect(listen).unwrap();
    let host = format!("127.0.0.1:{port}");
    write!(s, "GET http://{host}{target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = Vec::new();
    s.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&response));
}

#[test]
fn a_running_proxy_takes_up_the_environment_in_use_and_its_changes() {
    let (server, other) = (Server::start(), Server::start());
    let env = Env::new("proxy");
    env.staging(&server.origin());
    env.ok(&["environment", "create", "prod"]);
    env.ok(&["environment", "set", "prod", "user", "carol"]);
    let rule = |name: &str, replace: &str| {
        env.ok(&["rules", "add", "--location", "request-header", "--name", name, "--replace", replace])
    };
    rule("X-User", "{{user}}:{{7*7}}:{{{{gone}}}}");
    rule("X-Token", "{{token}}");
    // A value's `$1` is text, not a group; the rule's own still is one.
    env.ok(&["rules", "add", "--location", "path", "--match", "^/(old)", "--replace", "/$1-{{price}}"]);
    // A secret isn't written into what the target sends: the rule is left out.
    env.ok(&["rules", "add", "--location", "response-header", "--name", "X-Leak", "--replace", "{{token}}"]);

    let listen = env.ok(&["proxy", "start", "--listen", "127.0.0.1:0"])["listen"].as_str().unwrap().to_string();
    // Asks until the proxy has reloaded, which it does within a second, and returns that request.
    let until = |path: &str, says: &str| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            through(&listen, server.port, path);
            let got = server.one();
            if got.contains(says) || Instant::now() > deadline {
                assert!(got.contains(says), "{says}: {got}");
                return got;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let got = until("/old", "X-User");
    assert!(
        got.contains("\r\nX-User: {{user}}:{{7*7}}:{{{{gone}}}}\r\n") && got.contains("\r\nX-Token: {{token}}\r\n"),
        "{got}"
    );
    assert!(got.starts_with("GET /old-{{price}} "), "{got}");

    env.ok(&["environment", "use", "staging"]);
    let got = until("/old", "X-User: alice");
    assert!(got.contains("\r\nX-User: alice:{{7*7}}:{{gone}}\r\n"), "{got}");
    assert!(got.contains(&format!("\r\nX-Token: {SECRET}\r\n")) && got.starts_with("GET /old-$1.50 "), "{got}");
    let listed = env.ok(&["rules", "list"]);
    assert_eq!(listed["environment"], "staging");
    let skipped = listed["skipped"].as_array().unwrap();
    assert!(
        skipped.len() == 1
            && skipped[0]["id"] == 4
            && skipped[0]["reason"].as_str().unwrap().contains("only in requests")
    );
    // Elsewhere the rule with the secret doesn't apply; the others do.
    through(&listen, other.port, "/old");
    let got = other.one();
    assert!(got.contains("\r\nX-User: alice:") && !got.contains("X-Token"), "{got}");
    // The rows have what was sent, with the placeholder for the secret.
    let deadline = Instant::now() + Duration::from_secs(10);
    let sql = "SELECT count(*) FROM history WHERE source = 'proxy' AND req_headers LIKE '%«auth::env:staging:token»%'";
    let rows = || env.rows(sql)[0][0].as_i64().unwrap();
    while rows() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(rows() > 0);

    // A changed value, then another environment, whose names are its own.
    env.ok(&["environment", "set", "staging", "user", "dave"]);
    until("/", "\r\nX-User: dave:");
    env.ok(&["environment", "use", "prod"]);
    let got = until("/", "\r\nX-User: carol:");
    // One it doesn't have leaves its rule out: the header isn't written as it is.
    assert!(got.contains("\r\nX-User: carol:") && !got.contains("X-Token"), "{got}");
    let skipped = env.ok(&["rules", "list"])["skipped"].clone();
    let why = skipped.as_array().unwrap().iter().find(|s| s["id"] == 2).unwrap()["reason"].as_str().unwrap();
    assert!(why.contains("environment prod has no variable token"), "{skipped}");
    // Removed while in use: rules are as written again.
    env.ok(&["environment", "remove", "prod"]);
    until("/", "\r\nX-User: {{user}}:{{7*7}}:{{{{gone}}}}\r\n");
    assert_eq!(env.files_hold(SECRET), Vec::<PathBuf>::new());

    // `send` with an environment of its own has its rules use that one.
    env.ok(&["environment", "use", "staging"]);
    env.ok(&["environment", "create", "qa"]);
    env.ok(&["environment", "set", "qa", "user", "erin"]);
    env.ok(&[
        "rules",
        "add",
        "--applies-to",
        "send",
        "--location",
        "request-header",
        "--name",
        "X-Send",
        "--replace",
        "{{user}}",
    ]);
    env.ok(&["send", "--url", &server.origin()]);
    assert!(server.one().contains("\r\nX-Send: dave\r\n"));
    env.ok(&["send", "--environment", "qa", "--url", &server.origin()]);
    assert!(server.one().contains("\r\nX-Send: erin\r\n"));
    let tried = env.ok_as(
        &[],
        &["rules", "test", "--rule", "1", "--environment", "qa"],
        Some(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"),
    );
    assert!(
        tried["request"]["result"]["content"].as_str().unwrap().contains("X-User: erin:{{7*7}}:{{gone}}"),
        "{tried}"
    );
    assert_eq!(tried["environment"], "qa");
    let e = env.refused(&[], &["rules", "test", "--rule", "2", "--environment", "qa"], Some(b"GET / HTTP/1.1\r\n\r\n"));
    assert!(e.contains("environment qa has no variable token"), "{e}");
}

#[test]
fn an_agent_uses_only_its_own_secrets_and_environments() {
    let server = Server::start();
    let env = Env::new("agent");
    let origin = server.origin();
    env.staging(&origin);
    let other = ("AWS_SECRET_ACCESS_KEY", SECRET);
    let person = |name: &str, more: &[&str]| {
        env.ok_as(
            &[FROM, other],
            &[&["environment", "set", "staging", name, "--origin", &origin][..], more].concat(),
            None,
        )
    };
    person("aws", &["--secret-env", "AWS_SECRET_ACCESS_KEY"]);
    person("stored", &["--secret-env", FROM.0, "--store-secret"]);
    let vars = [AGENT, FROM, other];
    let refused = |args: &[&str]| env.refused(&vars, args, None);

    // What a person keeps is theirs; which one rules use is too.
    for args in [
        &["environment", "set", "staging", "user", "mallory"][..],
        &["environment", "set", "staging", "stored", "--origin", "http://127.0.0.1:1"],
        &["environment", "unset", "staging", "user"],
        &["environment", "rename", "staging", "mine"],
    ] {
        assert!(refused(args).contains("environment staging was set by a person"), "{args:?}");
    }
    for args in [
        &["environment", "remove", "staging"][..],
        &["environment", "use", "staging"],
        &["environment", "use", "--none"],
    ] {
        assert!(refused(args).contains("isn't offered through MCP"), "{args:?}");
    }

    // It may use the person's environment, but only secrets the server offers it.
    let send = |v: &str| {
        ["send".to_string(), "--environment=staging".into(), format!("--url={origin}"), format!("-HX-T: {{{{{v}}}}}")]
    };
    let run = |v: &str| {
        let args = send(v);
        env.run_as(&vars, "json", &args.iter().map(String::as_str).collect::<Vec<_>>(), None)
    };
    for v in ["aws", "stored"] {
        let o = run(v);
        assert!(o.code != 0 && o.all.contains("only secrets read from BRAINPROXY_SECRET_*"), "{}", o.all);
        // Nor by typing the placeholder.
        let raw = format!("GET / HTTP/1.1\nHost: 127.0.0.1\nX-T: «auth::env:staging:{v}»\n\n");
        let e = env.refused(&vars, &["send", "--target", &origin], Some(raw.as_bytes()));
        assert!(e.contains("no value for this secret variable"), "{e}");
    }
    assert!(server.take().is_empty());
    assert_eq!(run("token").code, 0);
    assert!(server.one().contains(&format!("\r\nX-T: {SECRET}\r\n")));

    // One of its own: named variables only, never stored, until a person changes it.
    env.ok_as(&vars, &["environment", "create", "mine"], None);
    let mine = ["environment", "set", "mine", "key", "--origin", &origin, "--secret-env"];
    assert!(
        refused(&[&mine[..], &["AWS_SECRET_ACCESS_KEY"]].concat()).contains("only variables named BRAINPROXY_SECRET_*")
    );
    assert!(refused(&[&mine[..], &[FROM.0, "--store-secret"]].concat()).contains("isn't offered through MCP"));
    let shown = env.ok_as(&vars, &[&mine[..], &[FROM.0]].concat(), None);
    assert_eq!(shown["environment"]["origin"], "mcp");
    env.ok(&["environment", "set", "mine", "user", "person"]);
    assert!(refused(&["environment", "set", "mine", "user", "agent"]).starts_with("conflict:"));

    // An agent's rule in a person's process has no more than the agent: neither the
    // person's secrets by name, nor any by its placeholder.
    env.ok(&["environment", "use", "staging"]);
    let rule = |replace: &str| {
        ["rules", "add", "--applies-to", "send", "--location", "request-header", "--name", "X-R", "--replace", replace]
            .map(String::from)
    };
    for replace in ["{{stored}}", "{{aws}}", "«auth::env:staging:stored»"] {
        let args = rule(replace);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(refused(&args).contains("an agent"), "{replace}");
        // A placeholder isn't even saved switched off; a name is, and checked when it's on.
        let off = [&args[..], &["--disabled"]].concat();
        match replace.starts_with('«') {
            true => assert!(refused(&off).contains("an agent's rule can't hold"), "{replace}"),
            false => drop(env.ok_as(&vars, &off, None)),
        }
    }
    let mut rules = env.ok(&["rules", "list"])["rules"].clone();
    for r in rules.as_array_mut().unwrap() {
        assert_eq!(r["origin"], "mcp");
        r["enabled"] = json!(true);
    }
    let e = env.refused(&vars, &["rules", "import", "--replace"], Some(rules.to_string().as_bytes()));
    assert!(e.contains("rule "), "{e}");
    env.ok(&["environment", "use", "--none"]);
    let args = rule("{{stored}}");
    env.ok_as(&vars, &args.iter().map(String::as_str).collect::<Vec<_>>(), None);
    env.ok(&["environment", "use", "staging"]);
    env.ok_as(&[FROM, other], &["send", "--url", &origin], None);
    assert!(!server.one().contains("X-R"));
}

#[test]
fn an_agent_cant_have_a_persons_process_use_a_secret_it_cant() {
    let server = Server::start();
    let env = Env::new("deferred");
    let origin = server.origin();
    env.staging(&origin);
    env.ok(&["environment", "set", "staging", "kept", "--secret-env", FROM.0, "--store-secret", "--origin", &origin]);
    let (person, usable) = ("«auth::env:staging:kept»", "«auth::env:staging:token»");

    // Its rule can't put a placeholder together from what it matches, or move one, when a
    // person's process applies it.
    let rule = |args: &[&str]| {
        env.ok_as(&[AGENT, FROM], &[&["rules", "add", "--applies-to", "send", "--location"][..], args].concat(), None)
    };
    rule(&["request-header", "--name", "X-Made", "--match", "^(.*)$", "--replace", "«auth::${1}staging:kept»"]);
    rule(&["request-header", "--match", "^X-Own: (.*)$", "--replace", "X-Moved: $1"]);
    rule(&["request-header", "--name", "X-Plain", "--match", "^a$", "--replace", "b"]);
    rule(&["query-param", "--name", "q", "--match", "^(zz)?.*$", "--replace", "«auth:$1:env:staging:kept»"]);
    rule(&["request-header", "--name", "X-Two", "--match-kind", "literal", "--match", "go", "--replace", "«auth:ZZ"]);
    let two = ["--match", "ZZ", "--replace", ":env:staging:kept»"];
    rule(&[&["request-header", "--name", "X-Two", "--match-kind", "literal"][..], &two].concat());
    let raw = format!("GET /?q=shoes HTTP/1.1\nHost: 127.0.0.1\nX-Made: env:\nX-Own: {person}\nX-Plain: a\n\n");
    env.ok_as(&[FROM], &["send", "--target", &origin], Some(raw.as_bytes()));
    let got = server.one();
    assert!(got.contains("\r\nX-Made: env:\r\n") && got.contains(&format!("\r\nX-Own: {SECRET}\r\n")), "{got}");
    assert!(got.starts_with("GET /?q=shoes ") && got.matches(SECRET).count() == 1, "{got}");
    let e = env.refused(&[FROM], &["send", "--url", &origin, "-H", "X-Two: go"], None);
    assert!(e.contains("«auth:ZZ") && server.take().is_empty(), "{e}");
    // What has nothing to do with one still applies.
    assert!(!got.contains("X-Moved") && got.contains("\r\nX-Plain: b\r\n"), "{got}");
    env.ok(&["rules", "clear"]);

    // Nor can an ordinary value of its own be part of one, or a run of its own that a person
    // resumes make one of its payloads. No row keeps one for a person to send again.
    env.ok_as(&[AGENT], &["environment", "create", "mine"], None);
    for value in [person, "«auth::en"] {
        assert!(env
            .refused(&[AGENT], &["environment", "set", "mine", "v", value], None)
            .contains("can't hold a placeholder"));
    }
    let raw = "GET /?q=«auth::§x§:staging:kept» HTTP/1.1\nHost: 127.0.0.1\n\n";
    for who in [&[AGENT, FROM][..], &[FROM]] {
        let args = ["fuzz", "run", "--target", &origin, "-p", "list:env", "--no-encode", "-"];
        let run = env.ok_as(who, &args, Some(raw.as_bytes()));
        assert_eq!(run["run"]["errors"], 1, "{run}");
    }
    let sql = "SELECT CAST(request AS TEXT), error FROM history WHERE source = 'fuzz'";
    let rows = env.rows(sql);
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in rows {
        assert!(
            row[0].as_str().unwrap().contains("«auth::not-filled:staging:kept»")
                && !row[0].as_str().unwrap().contains("«auth::env:")
                && row[1].as_str().unwrap().contains("a payload can't name"),
            "{row}"
        );
    }
    assert!(env
        .refused(&[AGENT, FROM], &["send", "--target", &origin], Some(raw.replace("§x§", "env").as_bytes()))
        .contains("no value"));
    assert_eq!(env.rows("SELECT count(*) FROM history WHERE instr(CAST(request AS TEXT), 'auth::env:staging:kept') > 0 AND origin = 'mcp'")[0][0], 0);
    assert!(server.take().is_empty());

    // Nor does a run a person paused go on for it.
    let url = format!("{origin}/?q=§1§");
    let run = |header: &str| {
        let args = [
            "fuzz",
            "run",
            "--environment",
            "staging",
            "--url",
            &url,
            "-H",
            header,
            "-p",
            "range:1-500",
            "-c",
            "1",
            "--rate",
            "10",
            "--background",
        ];
        let id = env.ok(&args)["run"]["id"].to_string();
        let deadline = Instant::now() + Duration::from_secs(15);
        while env.run_as(&[], "json", &["fuzz", "pause", &id], None).code != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        id
    };
    let (theirs, shared) = (run("X-T: {{kept}}"), run("X-T: {{token}}"));
    assert!(env.refused(&[AGENT, FROM], &["fuzz", "resume", &theirs], None).contains("an agent can use only"));
    env.ok_as(&[AGENT, FROM], &["fuzz", "resume", &shared], None);
    for id in [&theirs, &shared] {
        env.ok(&["fuzz", "stop", id]);
    }

    // Nor does a held request it edits, which the person's proxy sends.
    let listen = env.ok(&["proxy", "start", "--listen", "127.0.0.1:0"])["listen"].as_str().unwrap().to_string();
    // Nor does the proxy fill in one a page put in a request, or keep it to be sent again.
    let port = server.port;
    let mut page = TcpStream::connect(&listen).unwrap();
    let body = format!("text={usable}");
    let head =
        format!("POST http://127.0.0.1:{port}/comment HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    write!(page, "{head}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut answer = String::new();
    page.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 502") && answer.contains("which only brainproxy writes"), "{answer}");
    let sql = "SELECT CAST(request AS TEXT) FROM history WHERE path = '/comment'";
    let deadline = Instant::now() + Duration::from_secs(10);
    while env.rows(sql).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let rows = env.rows(sql);
    assert!(
        rows.len() == 1 && rows[0][0].as_str().unwrap().contains("text=«auth::not-filled:staging:token»"),
        "{rows:?}"
    );
    env.ok(&["intercept", "enable"]);
    // Asks until the proxy has reloaded: until then, a request isn't held.
    let deadline = Instant::now() + Duration::from_secs(20);
    let (browser, id) = loop {
        let listen = listen.clone();
        let browser = std::thread::spawn(move || through(&listen, port, "/held"));
        let held = env.ok(&["intercept", "list", "--wait", "2"]);
        if let Some(id) = held["items"][0]["id"].as_i64() {
            break (browser, id.to_string());
        }
        assert!(Instant::now() < deadline, "never held: {held}");
        browser.join().unwrap();
    };
    server.take();
    let edit = |ph: &str| format!("GET /edited HTTP/1.1\nHost: 127.0.0.1:{port}\nX-T: {ph}\nConnection: close\n\n");
    let forward = ["intercept", "forward", &id, "--file", "-"];
    let e = env.refused(&[AGENT, FROM], &forward, Some(edit(person).as_bytes()));
    assert!(e.contains("an agent can use only"), "{e}");
    assert!(server.take().is_empty(), "still held");
    env.ok_as(&[AGENT, FROM], &forward, Some(edit(usable).as_bytes()));
    browser.join().unwrap();
    assert!(server.one().contains(&format!("\r\nX-T: {SECRET}\r\n")));
}

#[test]
fn an_agent_stays_within_the_limits_a_person_set() {
    let (server, other) = (Server::start(), Server::start());
    let env = Env::new("limits");
    let (origin, elsewhere) = (server.origin(), other.origin());
    let agent = [AGENT, FROM];
    env.ok_as(&agent, &["environment", "create", "mine"], None);
    let set = ["environment", "set", "mine", "t", "--secret-env", FROM.0, "--origin"];
    let send = |who: &[(&str, &str)], url: &str| {
        let args = ["send", "--environment", "mine", "--url", url, "-H", "X-Echo: {{t}}"];
        env.run_as(who, "json", &args, None)
    };
    // Nobody has said where it goes, so it goes where the agent says.
    env.ok_as(&agent, &[&set[..], &[&elsewhere]].concat(), None);
    assert_eq!(send(&agent, &elsewhere).code, 0);
    assert!(other.one().contains(&format!("\r\nX-Echo: {SECRET}\r\n")));

    // Once a person has, what the agent set before no longer goes, in anyone's process: named
    // in a request, by its placeholder, or in a rule.
    env.ok(&["environment", "create", "theirs"]);
    let person = ["environment", "set", "theirs", "token", "--secret-env", FROM.0, "--origin", &origin];
    env.ok(&[&person[..], &["--header", "Authorization"]].concat());
    let raw = "GET / HTTP/1.1\nHost: 127.0.0.1\nX-Echo: «auth::env:mine:t»\n\n";
    for who in [&agent[..], &[FROM]] {
        let o = send(who, &elsewhere);
        assert!(o.code != 0 && o.all.contains("a person limited the environment variable"), "{}", o.all);
        let e = env.refused(who, &["send", "--target", &elsewhere], Some(raw.as_bytes()));
        assert!(e.contains("no value for this secret variable"), "{e}");
    }
    let shown = env.ok(&["environment", "show", "mine"])["environment"]["variables"][0].clone();
    assert!(shown["problem"].as_str().unwrap().contains("a person limited"), "{shown}");
    env.ok(&["environment", "use", "mine"]);
    env.ok(&[
        "rules",
        "add",
        "--applies-to",
        "send",
        "--location",
        "request-header",
        "--name",
        "X-R",
        "--replace",
        "{{t}}",
    ]);
    env.ok(&["send", "--url", &elsewhere]);
    assert!(!other.one().contains("X-R"));
    env.ok(&["environment", "use", "--none"]);

    // Nor can it be set outside them again, under that name in any case.
    for more in [
        &[elsewhere.as_str()][..],
        &[&origin],
        &[&origin, "--header", "X-Echo"],
        &[&origin, "--origin", &elsewhere, "--header", "Authorization"],
    ] {
        let e = env.refused(&agent, &[&set[..], more].concat(), None);
        assert!(e.contains("keep within the limits"), "{more:?}: {e}");
    }
    let e = env.refused(&agent, &["environment", "set", "mine", "t", "--origin", &origin], None);
    assert!(e.contains("keep within the limits"), "{e}");
    let lower = ["environment", "set", "mine", "u", "--secret-env", "BRAINPROXY_SECRET_token", "--origin", &elsewhere];
    assert!(env.refused(&agent, &lower, None).contains("keep within the limits"));
    assert!(server.take().is_empty() && other.take().is_empty());

    // Within them, it can be, and the person's own is as they set it.
    env.ok_as(&agent, &[&set[..], &[&origin, "--header", "authorization"]].concat(), None);
    for name in ["mine", "theirs"] {
        let header = if name == "mine" { "Authorization: {{t}}" } else { "Authorization: {{token}}" };
        env.ok_as(&agent, &["send", "--environment", name, "--url", &origin, "-H", header], None);
        assert!(server.one().contains(&format!("\r\nAuthorization: {SECRET}\r\n")));
    }
}

#[test]
fn agents_leave_people_room_and_can_always_make_some() {
    let env = Env::new("room");
    for n in 0..20 {
        env.ok_as(&[AGENT], &["environment", "create", &format!("a{n}")], None);
    }
    assert!(env.refused(&[AGENT], &["environment", "create", "more"], None).contains("at most 20"));
    env.ok(&["environment", "create", "person"]);
    // Over an agent's half of what a project holds, it adds nothing, but still removes its own.
    env.ok_as(&[AGENT], &["environment", "set", "a0", "v", "x"], None);
    let db = rusqlite::Connection::open(&env.project).unwrap();
    let sql = "UPDATE environments SET variables = json_array(json_object('name', 'big', 'value', hex(zeroblob(1100000)))) WHERE name = 'person'";
    assert_eq!(db.execute(sql, []).unwrap(), 1);
    drop(db);
    assert!(env.refused(&[AGENT], &["environment", "set", "a0", "w", "x"], None).contains("at most 4 MiB"));
    env.ok_as(&[AGENT], &["environment", "unset", "a0", "v"], None);
    env.ok(&["environment", "set", "a0", "w", "x"]);
}

#[test]
fn an_environment_that_cant_be_read_stops_only_what_uses_it() {
    let server = Server::start();
    let env = Env::new("unreadable");
    let origin = server.origin();
    env.staging(&origin);
    env.ok(&["rules", "add", "--location", "request-header", "--name", "X-User", "--replace", "{{user}}"]);
    env.ok(&["rules", "add", "--location", "request-header", "--name", "X-Plain", "--replace", "yes"]);
    let send = ["rules", "add", "--applies-to", "send", "--location", "request-header", "--name"];
    env.ok(&[&send[..], &["X-Send", "--replace", "{{user}}"]].concat());
    env.ok(&[&send[..], &["X-Also", "--replace", "yes"]].concat());
    env.ok(&["environment", "use", "staging"]);
    let db = rusqlite::Connection::open(&env.project).unwrap();
    db.execute("UPDATE environments SET variables = 'S3CRET'", []).unwrap();
    drop(db);
    // A send's rules leave out the one that uses it, as the proxy's do.
    env.ok(&["send", "--url", &origin]);
    let got = server.one();
    assert!(got.contains("\r\nX-Also: yes\r\n") && !got.contains("X-Send") && !got.contains("{{user}}"), "{got}");
    assert!(env.refused(&[], &["send", "--environment", "staging", "--url", &origin], None).contains("can't be read"));
    // What doesn't use it still works, and says why the rule that does isn't applied.
    let skipped_ids = |skipped: &Value, ids: &[i64]| {
        let got: Vec<i64> = skipped.as_array().unwrap().iter().filter_map(|s| s["id"].as_i64()).collect();
        assert_eq!(got, ids, "{skipped}");
        assert!(skipped.as_array().unwrap().iter().all(|s| s["reason"].as_str().unwrap().contains("can't be read")));
    };
    let why = |skipped: &Value| skipped_ids(skipped, &[1, 3]);
    let rules = env.ok(&["rules", "list"]);
    why(&rules["skipped"]);
    assert_eq!(rules["environment"], "staging");
    why(&env.ok(&["proxy", "status"])["rules_skipped"]);
    let add = ["rules", "add", "--disabled", "--location", "request-header", "--name", "X-New", "--replace"];
    why(&env.ok(&[&add[..], &["{{user}}"]].concat())["skipped"]);
    // Nor does a rule with no variables need it, even as one that may set the Host.
    why(&env.ok(&["rules", "add", "--location", "request-header", "--match", "nothing", "--replace", "x"])["skipped"]);
    let raw = Some(&b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..]);
    let tested = env.ok_as(&[], &["rules", "test", "--as", "proxy"], raw);
    skipped_ids(&tested["skipped"], &[1]);
    assert!(tested.to_string().contains("X-Plain: yes") && !tested.to_string().contains("{{user}}"), "{tested}");
    assert_eq!(env.ok_as(&[], &["rules", "test", "--rule", "2"], raw)["environment"], "staging");
    assert!(env.refused(&[], &["rules", "test", "--rule", "1"], raw).contains("can't be read"));
    assert!(env
        .refused(&[], &["rules", "test", "--rule", "2", "--environment", "staging"], raw)
        .contains("can't be read"));
    // The proxy takes up its other settings, and leaves out the rule with the variable.
    let listen = env.ok(&["proxy", "start", "--listen", "127.0.0.1:0"])["listen"].as_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    let got = loop {
        through(&listen, server.port, "/");
        let got = server.one();
        if got.contains("X-Plain") || Instant::now() > deadline {
            break got;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(got.contains("\r\nX-Plain: yes\r\n") && !got.contains("X-User"), "{got}");

    // It is listed with the ones that can be read, never with what it holds, and can be removed
    // by a person: its rules then use no environment.
    env.ok(&["environment", "create", "other"]);
    let list = env.ok(&["environment", "list"]);
    let staging = &list["environments"][1];
    assert_eq!((&list["environments"][0]["name"], &staging["name"]), (&json!("other"), &json!("staging")));
    assert!(staging["in_use"] == true && staging["variables"] == json!([]), "{list}");
    assert!(staging["problem"].as_str().unwrap().starts_with("environment \"staging\": its stored"), "{list}");
    assert!(list["environments"][0].get("problem").is_none() && !list.to_string().contains("S3CRET"), "{list}");
    let text = env.run_as(&[], "text", &["environment", "list"], None);
    assert!(
        text.code == 0
            && text.all.contains("\n  can't be used: environment \"staging\": its stored variables can't be read"),
        "{}",
        text.all
    );
    // A report can't know what to mask, and says what to do.
    let report = env.refused(&[], &["report", "markdown"], None);
    assert!(report.contains("what to mask isn't known; remove it") && !report.contains("S3CRET"), "{report}");
    env.refused(&[AGENT], &["environment", "remove", "staging"], None);
    assert!(env.refused(&[], &["environment", "remove", "gone"], None).starts_with("not_found:"));
    assert_eq!(env.ok(&["environment", "remove", "staging"])["in_use"], Value::Null);
    assert_eq!(env.ok(&["environment", "list"])["environments"].as_array().unwrap().len(), 1);
    assert_eq!(env.ok(&["rules", "list"])["skipped"], json!([]));
}

#[test]
fn a_rules_placeholder_stays_in_a_fuzz_row_refused_for_something_else() {
    let server = Server::start();
    let env = Env::new("rulerow");
    let origin = server.origin();
    env.staging(&origin);
    let rule = ["rules", "add", "--applies-to", "fuzz", "--location", "request-header", "--name", "Authorization"];
    env.ok(&[&rule[..], &["--replace", "Bearer {{token}}"]].concat());
    // A header's name HTTP/2 can't carry: refused before its row is written.
    let raw = b"GET / HTTP/1.1\nHost: 127.0.0.1\nX\xc2\xa71\xc2\xa7: v\n\n";
    let args =
        ["fuzz", "run", "--environment", "staging", "--http2", "--target", &origin, "-p", "list:(", "--no-encode"];
    let run = env.ok_as(&[FROM], &[&args[..], &["-"]].concat(), Some(raw));
    assert_eq!(run["run"]["errors"], 1, "{run}");
    let rows = env.rows("SELECT CAST(request AS TEXT), error FROM history WHERE source = 'fuzz'");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (request, error) = (rows[0][0].as_str().unwrap(), rows[0][1].as_str().unwrap());
    assert!(error.contains("can't be sent over HTTP/2"), "{error}");
    assert!(request.contains("Authorization: Bearer «auth::env:staging:token»"), "{request}");
    assert!(server.take().is_empty());
}

#[test]
fn a_rule_with_a_secret_where_none_can_go_is_left_out() {
    let server = Server::start();
    let env = Env::new("norule");
    let origin = server.origin();
    env.staging(&origin);
    let bound = ["--secret-env", FROM.0, "--origin", &origin, "--header", "Authorization"];
    env.ok(&[&["environment", "set", "staging", "bound"][..], &bound].concat());
    env.ok(&["environment", "use", "staging"]);
    let rule = |args: &[&str]| {
        env.ok(&[&["rules", "add", "--applies-to", "send", "--location"][..], args].concat());
    };
    rule(&["method", "--replace", "{{token}}"]);
    rule(&["request-header", "--name", "host", "--replace", "{{token}}"]);
    rule(&["request-header", "--replace", "Content-Length: {{token}}"]);
    rule(&["request-header", "--replace", "X-Other: {{bound}}"]);
    rule(&["request-header", "--replace", "Authorization: Bearer {{bound}}"]);
    let skipped = env.ok(&["rules", "list"])["skipped"].clone();
    let ids: Vec<i64> = skipped.as_array().unwrap().iter().filter_map(|s| s["id"].as_i64()).collect();
    assert_eq!(ids, [1, 2, 3, 4], "{skipped}");
    env.ok(&["send", "--url", &origin]);
    let got = server.one();
    assert!(got.starts_with("GET / ") && got.contains(&format!("\r\nAuthorization: Bearer {SECRET}\r\n")), "{got}");
}

#[test]
fn a_person_is_warned_when_a_variable_has_a_rule_send_another_host() {
    let env = Env::new("warned");
    env.ok(&["environment", "create", "e"]);
    env.ok(&["environment", "set", "e", "vhost", "127.0.0.1"]);
    env.ok(&["environment", "use", "e"]);
    env.ok(&["rules", "add", "--location", "request-header", "--name", "Host", "--replace", "{{vhost}}"]);
    let set = |v: &str| env.ok(&["environment", "set", "e", "vhost", v]);
    assert!(set("127.0.0.1").get("host_warning").is_none());
    assert!(set("evil.test")["host_warning"].as_str().unwrap().contains("evil.test"));
    // Not for a change to another one.
    env.ok(&["environment", "create", "other"]);
    assert!(env.ok(&["environment", "set", "other", "vhost", "evil.test"]).get("host_warning").is_none());
    env.ok(&["environment", "use", "--none"]);
    assert!(env.ok(&["environment", "use", "e"])["host_warning"].as_str().unwrap().contains("evil.test"));

    // A rule only a newer build can read doesn't make a change that was made look as if it failed.
    let db = rusqlite::Connection::open(&env.project).unwrap();
    let sql = "UPDATE meta SET value = json_insert(value, '$[#]', json('{\"id\": 99, \"location\": \"new\"}')) WHERE key = 'setting.rules'";
    assert_eq!(db.execute(sql, []).unwrap(), 1);
    drop(db);
    assert!(set("evil.test")["host_warning"].as_str().unwrap().contains("evil.test"));
    assert!(set("127.0.0.1").get("host_warning").is_none());
}

#[test]
fn a_value_cant_start_a_payload_position() {
    let server = Server::start();
    let env = Env::new("sentinel");
    env.staging(&server.origin());
    env.ok(&["environment", "set", "staging", "v", "bpmarkerx7qAbpmarkerx7q"]);
    let url = format!("{}/?a={{{{v}}}}&b=§1§", server.origin());
    let e = env.refused(&[], &["fuzz", "run", "--environment", "staging", "--url", &url, "-p", "list:P"], None);
    assert!(e.contains("would start a payload position") && server.take().is_empty(), "{e}");
}

#[test]
fn a_stopped_run_goes_on_after_its_environment_is_renamed() {
    let server = Server::start();
    let env = Env::new("renamed");
    env.staging(&server.origin());
    let url = format!("{}/{{{{user}}}}?q=§1§", server.origin());
    let args = [
        "fuzz",
        "run",
        "--environment",
        "staging",
        "--url",
        &url,
        "-p",
        "range:1-200",
        "-c",
        "1",
        "--rate",
        "20",
        "--background",
    ];
    let id = env.ok(&args)["run"]["id"].to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    while server.got.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    env.ok(&["fuzz", "stop", &id]);
    let state = || env.ok(&["fuzz", "status", &id])["run"]["state"].as_str().unwrap().to_string();
    while state() != "stopped" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    server.take();
    env.ok(&["environment", "rename", "staging", "qa"]);
    // Its template has the values already, and no rule needs the environment.
    env.ok(&["fuzz", "resume", &id]);
    let deadline = Instant::now() + Duration::from_secs(15);
    while server.got.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    env.ok(&["fuzz", "stop", &id]);
    let got = server.take();
    assert!(!got.is_empty() && got.iter().all(|r| r.starts_with("GET /alice?q=")), "{got:?}");
}

#[test]
fn replay_tabs_keep_the_name_of_their_environment() {
    let env = Env::new("tabs");
    let save = |options: Value| {
        let tabs = json!({"tabs": [{"request": "GET /{{user}} HTTP/1.1\n\n", "options": options}]}).to_string();
        env.run_as(&[], "json", &["replay", "tabs", "save"], Some(tabs.as_bytes()))
    };
    assert_eq!(save(json!({"environment": "staging"})).code, 0);
    assert_eq!(env.ok(&["replay", "tabs", "list"])["tabs"][0]["options"], json!({"environment": "staging"}));
    assert!(save(json!({"environment": "a b"})).all.contains("can't be an environment's name"));
    // Both are kept, as the app keeps them: a tab that sends as typed doesn't use it.
    assert_eq!(save(json!({"environment": "a", "verbatim": true})).code, 0);
}

/// A tab's environment is used when a person presses Send in the app, so an agent's tab naming
/// one would have the person's secrets filled into a request the agent wrote.
#[test]
fn an_agent_adds_replay_tabs_without_an_environment() {
    let env = Env::new("agent-tabs");
    let tabs = |options: Value| {
        json!({"tabs": [{"title": "t", "request": "GET /?q={{token}} HTTP/1.1\n\n", "options": options}]}).to_string()
    };
    // The person's own tab keeps its environment, and the agent adds beside it.
    env.ok_as(&[], &["replay", "tabs", "save"], Some(tabs(json!({"environment": "staging"})).as_bytes()));
    let append = ["replay", "tabs", "save", "--append"];
    let e = env.refused(&[AGENT], &append, Some(tabs(json!({"environment": "staging"})).as_bytes()));
    assert!(e.starts_with("invalid_input") && e.contains("options.environment"), "{e}");
    let mixed = json!({"tabs": [
        {"title": "plain", "request": "GET / HTTP/1.1\n\n"},
        {"title": "env", "request": "GET / HTTP/1.1\n\n", "options": {"environment": "theirs"}}
    ]});
    assert!(env.refused(&[AGENT], &append, Some(mixed.to_string().as_bytes())).contains("Replay tab 1"));
    assert_eq!(env.ok(&["replay", "tabs", "list"])["count"], 1, "nothing of a refused set is saved");
    let added = env.ok_as(&[AGENT], &append, Some(tabs(json!({"http2": true})).as_bytes()));
    assert_eq!(added["count"], 2);
    let saved = env.ok(&["replay", "tabs", "list"]);
    assert_eq!(saved["tabs"][0]["options"], json!({"environment": "staging"}));
    assert_eq!(saved["tabs"][1]["options"], json!({"http2": true}));
}
