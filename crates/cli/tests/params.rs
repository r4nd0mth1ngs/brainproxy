//! End-to-end tests for `params`: hidden inputs are found and told apart from what a page does
//! with any name, and a cache that others share is left alone.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;

/// One request as the test site sees it.
struct Req {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Req {
    fn param(&self, name: &str) -> Option<String> {
        url_pairs(&self.query).into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn cookie(&self, name: &str) -> Option<String> {
        let all = self.header("cookie")?.to_string();
        all.split("; ").find_map(|c| c.strip_prefix(&format!("{name}="))).map(str::to_string)
    }
}

fn url_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn read(s: &mut TcpStream) -> Option<Req> {
    let (mut buf, mut req) = ([0u8; 16384], Vec::new());
    loop {
        let text = String::from_utf8_lossy(&req).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let mut lines = head.lines();
            let mut first = lines.next()?.split(' ');
            let headers: Vec<(String, String)> =
                lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.to_string(), v.trim().to_string())).collect();
            let len = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length"));
            if body.len() >= len.and_then(|(_, v)| v.parse().ok()).unwrap_or(0) {
                let method = first.next()?.to_string();
                let target = first.next()?;
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                return Some(Req { method, path: path.into(), query: query.into(), headers, body: body.into() });
            }
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
}

fn page(status: &str, extra: &str, ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// The site: each path is one kind of page. Returns its port and the number of requests.
fn serve() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let cache: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (cache, seen) = (cache.clone(), seen.clone());
            std::thread::spawn(move || {
                let Some(r) = read(&mut s) else { return };
                let n = seen.fetch_add(1, Ordering::Relaxed);
                let _ = s.write_all(answer(&r, n, &cache).as_bytes());
            });
        }
    });
    (port, count)
}

fn answer(r: &Req, n: usize, cache: &Mutex<HashMap<String, String>>) -> String {
    let html = |body: &str| page("200 OK", "", "text/html", body);
    match r.path.as_str() {
        // Hidden inputs of every kind, on a page that has another token each time.
        "/hidden" => {
            let mut body = format!("<html><p>Hello</p><input type=hidden value=tok{n}>");
            if r.param("debug").as_deref() == Some("1") {
                body.push_str("<pre>debug on</pre>");
            }
            if let Some(v) = r.param("callback") {
                body.push_str(&format!("<script>{v}()</script>"));
            }
            if let Some(v) = r.param("zebraMode") {
                body.push_str(&format!("<i>{v}</i>"));
            }
            if let Some(v) = r.cookie("theme") {
                body.push_str(&format!("<link href=/css/{v}.css>"));
            }
            if r.param("url").is_some() {
                return page("302 Found", "Location: /elsewhere\r\n", "text/html", "");
            }
            html(&body)
        }
        // Shows the whole request back, sizes and all, and takes no parameter.
        "/echo" => {
            let headers: Vec<String> = r.headers.iter().map(|(k, v)| format!("<li>{k}: {v}</li>")).collect();
            html(&format!("<a href=\"?{}\">{n}</a><ul>{}</ul>{}", r.query, headers.concat(), "x ".repeat(n % 7)))
        }
        // A filter that refuses requests naming `passwd`.
        "/filter" if r.query.contains("passwd=") => page("403 Forbidden", "", "text/html", "blocked"),
        "/filter" => html("<p>fine</p>"),
        "/api" if r.method == "POST" => {
            let v: Value = serde_json::from_str(&r.body).unwrap_or_default();
            let role = if v["isAdmin"] == true { "admin" } else { "user" };
            page("200 OK", "", "application/json", &format!("{{\"name\":{},\"role\":\"{role}\"}}", v["name"]))
        }
        // Takes 20 headers at most.
        "/small" if r.headers.len() > 20 => page("431 Too Many", "", "text/plain", ""),
        "/small" => html(&format!("<p>{}</p>", r.header("x-original-url").unwrap_or("home"))),
        // Builds a link from a header, behind a cache keyed by the URL (`/cached`) or by the path
        // alone (`/shared`).
        "/cached" | "/shared" => {
            let key = if r.path == "/cached" { format!("{}?{}", r.path, r.query) } else { r.path.clone() };
            if let Some(hit) = cache.lock().unwrap().get(&key) {
                return page("200 OK", "X-Cache: HIT\r\n", "text/html", hit);
            }
            let body = format!(
                "<script src=\"//{}/a.js\"></script><b>{}</b>",
                r.header("x-forwarded-host").unwrap_or("site.test"),
                r.param("lang").unwrap_or_default(),
            );
            cache.lock().unwrap().insert(key, body.clone());
            page("200 OK", "X-Cache: MISS\r\n", "text/html", &body)
        }
        _ => page("404 Not Found", "", "text/plain", "no"),
    }
}

fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bp-params-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("p.bpdb");
    assert_eq!(run(&p, &["engagement", "start", "--target", "127.0.0.1"]).0, 0);
    p
}

fn run(project: &Path, args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_brainproxy"))
        .args(["--format", "json", "--project"])
        .arg(project)
        .arg("--home")
        .arg(project.with_file_name("home"))
        .args(args)
        .output()
        .unwrap();
    let v = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code().unwrap(), v)
}

fn mine(project: &Path, args: &[&str]) -> Value {
    let (code, v) = run(project, &[&["params"], args].concat());
    assert_eq!(code, 0, "{v}");
    v["data"].clone()
}

/// `place:name` of each find, sorted.
fn found(d: &Value, list: &str) -> Vec<String> {
    let label = |f: &Value| format!("{}:{}", f["place"].as_str().unwrap(), f["name"].as_str().unwrap());
    let mut all: Vec<String> = d[list].as_array().unwrap().iter().map(label).collect();
    all.sort();
    all
}

fn one<'a>(d: &'a Value, name: &str) -> &'a Value {
    d["found"].as_array().unwrap().iter().find(|f| f["name"] == name).unwrap_or_else(|| panic!("{name}: {d}"))
}

#[test]
fn hidden_inputs_are_found_with_the_built_in_lists() {
    let (port, sent) = serve();
    let p = project("hidden");
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/hidden")]);
    assert_eq!(found(&d, "found"), ["cookie:theme", "query:callback", "query:debug", "query:url"], "{d}");
    assert_eq!(one(&d, "debug")["value"], "1");
    assert!(one(&d, "callback")["evidence"].as_str().unwrap().contains("<script>bpq"), "{d}");
    assert!(one(&d, "url")["effects"].to_string().contains("redirects to /elsewhere"), "{d}");
    assert!(d["places"].as_array().unwrap().iter().any(|p| p["place"] == "body" && p["state"] == "skipped"), "{d}");
    // Thousands of names in a few hundred requests, all of them in history.
    let requests = d["requests"].as_u64().unwrap() as usize;
    assert!(requests < 600, "{requests}");
    assert_eq!(requests, sent.load(Ordering::Relaxed));
    let (_, q) = run(&p, &["query", "SELECT count(*) FROM history WHERE source = 'params'"]);
    assert_eq!(q["data"]["rows"][0][0], requests);
    // The request to scan is the one with the name alone in it.
    let id = one(&d, "callback")["history_id"].to_string();
    let (_, q) = run(&p, &["query", &format!("SELECT query FROM history WHERE id = {id}")]);
    assert_eq!(q["data"]["rows"][0][0].as_str().unwrap().matches('&').count(), 1, "{q}");
}

#[test]
fn a_page_that_shows_everything_back_has_nothing_hidden() {
    let (port, _) = serve();
    let p = project("echo");
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/echo")]);
    assert_eq!((found(&d, "found"), found(&d, "blocked")), (vec![], vec![]), "{d}");
    assert_eq!(d["places"][0]["reflects_anything"], true, "{d}");
}

#[test]
fn a_name_a_filter_refuses_is_not_a_find() {
    let (port, _) = serve();
    let p = project("filter");
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/filter"), "--in", "query"]);
    assert_eq!((found(&d, "found"), found(&d, "blocked")), (vec![], vec!["query:passwd".to_string()]), "{d}");
}

#[test]
fn json_keys_are_guessed_as_switches_and_the_sites_own_names_are_tried() {
    let (port, _) = serve();
    let p = project("json");
    let url = format!("http://127.0.0.1:{port}");
    let api = format!("{url}/api");
    let post = ["--url", &api, "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"name\":\"ann\"}"];
    let d = mine(&p, &[&post[..], &["--in", "body", "-w", "list:id,isAdmin,delete,role"]].concat());
    assert_eq!(found(&d, "found"), ["body:isAdmin"], "{d}");
    assert_eq!((one(&d, "isAdmin")["value"].as_str(), d["names_left_out"].as_u64()), (Some("true"), Some(1)), "{d}");
    assert!(d["cache"].is_null(), "{d}");

    // `zebraMode` is in no list, but another page of the site uses it.
    let hidden = format!("{url}/hidden");
    let (code, v) = run(&p, &["send", "--url", &format!("{url}/other?zebraMode=on")]);
    assert_eq!(code, 0, "{v}");
    let args = ["--url", &hidden, "--in", "query", "-w", "list:nothing"];
    let d = mine(&p, &args);
    assert_eq!(found(&d, "found"), ["query:zebraMode"], "{d}");
    assert_eq!(one(&d, "zebraMode")["from"], "site");
    assert_eq!(found(&mine(&p, &[&args[..], &["--no-site-names"]].concat()), "found"), [""; 0]);
}

#[test]
fn a_server_that_takes_few_headers_gets_few() {
    let (port, _) = serve();
    let p = project("small");
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/small"), "--in", "header"]);
    assert_eq!(found(&d, "found"), ["header:x-original-url"], "{d}");
    assert!(d["places"][0]["names_per_request"].as_u64().unwrap() <= 20, "{d}");
}

#[test]
fn an_unkeyed_header_is_told_and_a_shared_cache_is_left_alone() {
    let (port, sent) = serve();
    let p = project("cache");
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/cached"), "--in", "header,query"]);
    assert_eq!(found(&d, "found"), ["header:x-forwarded-host", "query:lang"], "{d}");
    assert_eq!(one(&d, "x-forwarded-host")["unkeyed"], true, "{d}");
    assert_eq!(one(&d, "lang")["unkeyed"], false, "{d}");
    assert_eq!((d["cache"]["seen"].as_bool(), d["cache"]["ignores_query"].as_bool()), (Some(true), Some(false)));

    // The cache there answers every visitor with one page: a guess would reach them.
    let before = sent.load(Ordering::Relaxed);
    let d = mine(&p, &["--url", &format!("http://127.0.0.1:{port}/shared")]);
    assert_eq!(d["cache"]["ignores_query"], true, "{d}");
    assert!(d["places"].as_array().unwrap().iter().all(|p| p["state"] == "skipped"), "{d}");
    assert!(sent.load(Ordering::Relaxed) - before <= 3);
}

#[test]
fn a_run_keeps_to_its_scope_and_its_limits() {
    let (port, sent) = serve();
    let p = project("limits");
    let url = format!("http://127.0.0.1:{port}/hidden");
    let d = mine(&p, &["--url", &url, "--max-requests", "20"]);
    assert_eq!((d["stopped"].as_bool(), d["requests"].as_u64()), (Some(true), Some(20)), "{d}");
    assert_eq!(sent.load(Ordering::Relaxed), 20);
    // Also when several wait their turn under a rate at the moment the last one is sent.
    let d = mine(&p, &["--url", &url, "--max-requests", "20", "-c", "10", "--rate", "40"]);
    assert_eq!((d["requests"].as_u64(), sent.load(Ordering::Relaxed)), (Some(20), 40), "{d}");
    let (code, v) = run(&p, &["params", "--url", "http://127.0.0.2/"]);
    assert_eq!((code != 0, v["error"]["kind"].as_str()), (true, Some("out_of_scope")), "{v}");
    let (_, v) = run(&p, &["params", "--url", &url, "--in", "query", "--background"]);
    let job = v["data"]["job"].to_string();
    let (code, v) = run(&p, &["job", "wait", &job, "--timeout", "100"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(found(&v["data"]["result"], "found"), ["query:callback", "query:debug", "query:url"], "{v}");
}
