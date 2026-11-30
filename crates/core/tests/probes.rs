//! End-to-end tests for the page/host probe rules: run them through the real
//! active-scan engine against tiny in-test HTTP servers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use brainproxy_core::guard::{Guard, ScopeSpec};
use brainproxy_core::http::{SendOptions, Target};
use brainproxy_core::jobs::JobControl;
use brainproxy_core::scan::active::{self, ActiveConfig, ActiveSummary, PointOptions, ScanTarget, Strength};

/// Spawns an HTTP server; `respond` maps a request path to a raw HTTP response.
fn spawn<F>(respond: F) -> u16
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    spawn_raw(move |req| respond(req.split(' ').nth(1).unwrap_or("/")))
}

/// Like `spawn`, but `respond` gets the whole request.
fn spawn_raw<F>(respond: F) -> u16
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let respond = std::sync::Arc::new(respond);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let respond = respond.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let _ = s.write_all(respond(&req).as_bytes());
            });
        }
    });
    port
}

fn ok(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn not_found() -> String {
    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
}

fn project() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bp-probes-{}-{}", std::process::id(), rand_tag()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("p.bpdb")
}

fn rand_tag() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::time::SystemTime::now().elapsed().map(|d| d.as_nanos() as u64).unwrap_or(0));
    h.write_usize(&0u8 as *const u8 as usize);
    h.finish()
}

/// Runs the given rule ids against one baseline (GET path, 200 html by default).
fn run_scan(port: u16, path: &str, rules: &[u32], baseline: Option<&str>) -> ActiveSummary {
    run_scan_paths(port, &[path], rules, baseline)
}

/// Like `run_scan`, with one target per path.
fn run_scan_paths(port: u16, paths: &[&str], rules: &[u32], baseline: Option<&str>) -> ActiveSummary {
    let base = format!("http://127.0.0.1:{port}");
    let response =
        baseline.map(str::to_string).unwrap_or_else(|| ok("200 OK", "text/html", "<html><body>base</body></html>"));
    let guard =
        Guard::from_specs(vec![ScopeSpec { name: None, include: vec!["127.0.0.1".into()], exclude: vec![] }]).unwrap();
    let cfg = ActiveConfig {
        strength: Strength::Medium,
        tuning: Default::default(),
        concurrency: 4,
        rate: None,
        send: SendOptions {
            timeout: Duration::from_secs(5),
            verify_tls: false,
            sni: None,
            guard: Some(guard),
            http2: false,
            http3: false,
            host: brainproxy_core::http::client::HostPolicy::Allow,
            stream: Default::default(),
        },
        points: PointOptions::default(),
        rules: Some(rules.to_vec()),
        exclude_rules: vec![],
        no_rules: false,
        checks: vec![],
        scripts: Default::default(),
        max_duration: None,
        auth: None,
        oob: None,
        oob_wait: std::time::Duration::ZERO,
        check_methods: vec![],
        prune: false,
    };
    let targets = paths
        .iter()
        .map(|path| ScanTarget {
            history_id: None,
            target: Target::from_url(&format!("{base}{path}")).unwrap(),
            request: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: brainproxy-test\r\n\r\n")
                .into_bytes(),
            response: response.clone().into_bytes(),
            duration_ms: None,
        })
        .collect();
    let project = project();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(active::run(&project, targets, cfg, JobControl::default())).unwrap()
}

#[test]
fn finds_hidden_file_and_directory_listing() {
    // A server exposing a readable .git/config and a directory listing at /files/.
    let port = spawn(|path| match path {
        "/.git/config" => ok("200 OK", "text/plain", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"),
        "/files/" => ok(
            "200 OK",
            "text/html",
            "<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>\
             <a href=\"../\">Parent Directory</a><a href=\"a.txt\">a.txt</a></body></html>",
        ),
        _ => not_found(),
    });

    // Hidden File Finder (host rule) locates .git/config.
    let s = run_scan(port, "/", &[40035], None);
    assert_eq!(s.raised.get("40035").copied(), Some(1), "hidden file should be found once: {s:?}");

    // Directory Browsing (page rule) flags the listing at /files/.
    let s = run_scan(port, "/files", &[0], None);
    assert_eq!(s.raised.get("0").copied(), Some(1), "directory listing should be found: {s:?}");
}

fn origin_of(req: &str) -> Option<&str> {
    req.lines().find_map(|l| l.strip_prefix("Origin: ")).map(str::trim)
}

fn with_headers(headers: &str) -> String {
    format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n")
}

#[test]
fn cors_risk_follows_what_the_server_allows() {
    // Reflects any origin and allows credentials.
    let reflect = spawn_raw(|req| {
        let origin = origin_of(req).unwrap_or("");
        with_headers(&format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"))
    });
    let s = run_scan(reflect, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-3"), Some(&1), "{s:?}");
    assert_eq!(s.requests, 1, "stops at the first answer: {s:?}");

    // A wildcard.
    let any = spawn(|_| with_headers("Access-Control-Allow-Origin: *\r\n"));
    let s = run_scan(any, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-2"), Some(&1), "{s:?}");

    // Trusts the null origin, not the random one.
    let null = spawn_raw(|req| match origin_of(req) {
        Some("null") => with_headers("Access-Control-Allow-Origin: null\r\n"),
        _ => with_headers(""),
    });
    let s = run_scan(null, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-2"), Some(&1), "{s:?}");
    assert_eq!(s.requests, 2, "{s:?}");

    // A fixed trusted origin for most, which doesn't hide that `null` is accepted too.
    let fixed = spawn_raw(|req| match origin_of(req) {
        Some("null") => with_headers("Access-Control-Allow-Origin: null\r\n"),
        _ => with_headers("Access-Control-Allow-Origin: https://trusted.example\r\n"),
    });
    let s = run_scan(fixed, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-2"), Some(&1), "{s:?}");
    assert_eq!(s.raised.get("40040-1"), None, "{s:?}");
    assert_eq!(s.requests, 2, "{s:?}");

    // Allows anything starting with its host, on a port: the origin must still parse.
    let prefix = spawn_raw(|req| match origin_of(req) {
        Some(o)
            if o.starts_with("http://127.0.0.1.")
                && o.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) =>
        {
            with_headers(&format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"))
        }
        _ => with_headers(""),
    });
    let s = run_scan(prefix, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-3"), Some(&1), "{s:?}");
    assert_eq!(s.requests, 3, "no prefix on an IP address: {s:?}");

    // Two origins in one answer: browsers refuse it, so it proves nothing.
    let list = spawn_raw(|req| {
        match origin_of(req) {
        Some(o) => with_headers(&format!(
            "Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Origin: https://trusted.example\r\nAccess-Control-Allow-Credentials: true\r\n"
        )),
        None => with_headers(""),
    }
    });
    let s = run_scan(list, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-1"), Some(&1), "{s:?}");
    assert_eq!(s.raised.len(), 1, "{s:?}");

    // Only its own origin: CORS is in use, nothing is wrong.
    let own = spawn_raw(move |req| match origin_of(req) {
        Some(o) if !o.contains("bp") && o != "null" && !o.contains("%60") => {
            with_headers(&format!("Access-Control-Allow-Origin: {o}\r\n"))
        }
        _ => with_headers(""),
    });
    let s = run_scan(own, "/", &[40040], None);
    assert_eq!(s.raised.get("40040-1"), Some(&1), "{s:?}");
    assert_eq!(s.requests, 6, "{s:?}");

    // No CORS headers at all.
    let none = spawn(|_| with_headers(""));
    let s = run_scan(none, "/", &[40040], None);
    assert!(s.raised.is_empty(), "{s:?}");
    assert_eq!(s.requests, 6, "{s:?}");
}

/// A wildcard is a header the whole host sends: one finding, not one per page.
#[test]
fn cors_wildcard_is_reported_once_per_host() {
    let any = spawn(|_| with_headers("Access-Control-Allow-Origin: *\r\n"));
    let s = run_scan_paths(any, &["/", "/api/a", "/api/b"], &[40040], None);
    assert_eq!(s.raised.get("40040-2"), Some(&1), "{s:?}");
}

#[test]
fn clean_and_soft_404_servers_raise_nothing() {
    // A server that answers 200 with the same body for every path (soft 404).
    let soft = spawn(|_| ok("200 OK", "text/html", "<html><body>Welcome to our site</body></html>"));
    let s = run_scan(soft, "/", &[40035, 40032, 40029, 40028], None);
    assert!(s.raised.is_empty(), "soft-404 server must not produce file findings: {s:?}");

    // A clean server: 404 for every probe path.
    let clean = spawn(|path| if path == "/" { ok("200 OK", "text/html", "<html>home</html>") } else { not_found() });
    let s = run_scan(clean, "/", &[40035, 40032, 40029, 40028, 0], None);
    assert!(s.raised.is_empty(), "clean server must raise nothing: {s:?}");
}

#[test]
fn spring_actuator_health_leak() {
    let port = spawn(|path| match path {
        "/actuator/health" => ok("200 OK", "application/vnd.spring-boot.actuator.v3+json", r#"{"status":"UP"}"#),
        _ => not_found(),
    });
    let s = run_scan(port, "/", &[40042], None);
    assert_eq!(s.raised.get("40042").copied(), Some(1), "spring actuator leak should be found: {s:?}");
}

#[test]
fn https_as_http_not_applicable_over_http() {
    // The HTTPS-as-HTTP rule only applies to https baselines, so an http target raises nothing.
    let port = spawn(|_| ok("200 OK", "text/html", "<html>home</html>"));
    let s = run_scan(port, "/", &[10047], None);
    assert!(s.raised.is_empty(), "https-as-http should not fire on an http target: {s:?}");
}

/// A TLS server stub: answers a ClientHello with ServerHelloDone, then the heartbeat
/// request with an over-long heartbeat (vulnerable) or a fatal alert (patched).
fn spawn_tls_stub(vulnerable: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let read_record = |s: &mut std::net::TcpStream| -> Option<(u8, [u8; 2])> {
                    let mut head = [0u8; 5];
                    s.read_exact(&mut head).ok()?;
                    let mut body = vec![0u8; u16::from_be_bytes([head[3], head[4]]) as usize];
                    s.read_exact(&mut body).ok()?;
                    Some((head[0], [head[1], head[2]]))
                };
                let Some((0x16, v)) = read_record(&mut s) else { return };
                let _ = s.write_all(&[0x16, v[0], v[1], 0, 4, 0x0e, 0, 0, 0]);
                let Some((0x18, _)) = read_record(&mut s) else { return };
                if vulnerable {
                    let mut resp = vec![0x18, v[0], v[1], 0x40, 0x03, 0x02, 0x40, 0x00];
                    resp.resize(5 + 0x4003, 0x41);
                    let _ = s.write_all(&resp);
                } else {
                    let _ = s.write_all(&[0x15, v[0], v[1], 0, 2, 2, 10]);
                }
            });
        }
    });
    port
}

#[test]
fn heartbleed_detects_memory_echo() {
    let port = spawn_tls_stub(true);
    let s = run_scan(port, "/", &[20015], None);
    assert_eq!(s.raised.get("20015"), Some(&3), "TLS 1.0, 1.1 and 1.2: {s:?}");
    let port = spawn_tls_stub(false);
    let s = run_scan(port, "/", &[20015], None);
    assert!(s.raised.is_empty(), "{s:?}");
    assert_eq!(s.requests, 3, "one connection per TLS version: {s:?}");
}
