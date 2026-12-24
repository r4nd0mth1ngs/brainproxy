//! End-to-end test for `endpoints`: what recorded scripts call, and what nothing has requested.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

/// A page whose bundle calls an API, with a source map that shows one call more.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let map = json!({
                "sources": ["src/admin.ts", "node_modules/lib/x.js"],
                "sourcesContent": ["api.delete(`/api/admin/users/${id}`)", "get('/lib/telemetry')"],
            });
            let (ct, body) = match text.split(' ').nth(1).unwrap_or("/") {
                "/" => ("text/html", "<script src=/app.js></script><script>fetch('/api/session')</script>".to_string()),
                "/app.js" => (
                    "application/javascript",
                    "axios.post(\"/api/login\",{email:e,password:p});fetch(`/api/items/${id}`);\
                     fetch(\"https://other.test/v1/track\")"
                        .to_string(),
                ),
                "/app.js.map" => ("application/json", map.to_string()),
                _ => ("application/json", "{}".to_string()),
            };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}", body.len());
            let _ = s.write_all(format!("{head}\r\nConnection: close\r\n\r\n{body}").as_bytes());
        }
    });
    port
}

fn run(project: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_brainproxy"))
        .args(["--format", "json", "--project"])
        .arg(project)
        .arg("--home")
        .arg(project.with_file_name("home"))
        .args(args)
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{args:?}: {v}");
    v["data"].clone()
}

#[test]
fn recorded_scripts_give_the_endpoints_nobody_requested() {
    let port = serve();
    let dir = std::env::temp_dir().join(format!("bp-endpoints-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("p.bpdb");
    let site = format!("http://127.0.0.1:{port}");
    run(&p, &["engagement", "start", "--target", "127.0.0.1"]);
    for path in ["/", "/app.js", "/app.js.map", "/api/items/42"] {
        run(&p, &["send", "--url", &format!("{site}{path}")]);
    }
    let rows = |p: &Path| run(p, &["query", "SELECT count(*) FROM history"])["rows"][0][0].clone();
    let before = rows(&p);
    let d = run(&p, &["endpoints"]);
    let listed: Vec<String> = d["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let path = e["url"].as_str().unwrap().strip_prefix(&site).unwrap();
            format!("{} {path} {} {}", e["method"].as_str().unwrap(), e["params"], e["requested"])
        })
        .collect();
    assert_eq!(
        listed,
        [
            "DELETE /api/admin/users/{x} [] false",
            "GET /api/items/{x} [] true",
            "POST /api/login [\"email\",\"password\"] false",
            "GET /api/session [] false",
        ],
        "{d}"
    );
    assert_eq!(d["endpoints"][0]["found_in"][0]["file"], "src/admin.ts", "{d}");
    assert_eq!((&d["out_of_scope_hosts"], &d["total"]), (&json!(["other.test"]), &json!(4)));
    assert_eq!(run(&p, &["endpoints", "--unrequested"])["total"], 3);
    // Reading is all it did.
    assert_eq!(rows(&p), before);
    std::fs::remove_dir_all(&dir).unwrap();
}
