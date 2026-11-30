//! What a script's requests may be. How a script runs in a scan is in
//! `crates/cli/tests/active_scripts.rs`.

use super::*;
use crate::guard::{Guard, ScopeSpec};

const BASE: &str = "POST /a?id=1&x=2 HTTP/1.1\r\nHost: a.test\r\nAuthorization: \u{ab}auth:user:token\u{bb}\r\n\
                    Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nname=me";

fn options() -> SendOptions {
    let scope = ScopeSpec { name: None, include: vec!["a.test".into()], exclude: vec![] };
    SendOptions { guard: Some(Guard::from_specs(vec![scope]).unwrap()), ..Default::default() }
}

fn build_at(base: &str, point: Option<&InsertionPoint>, v: Value) -> Result<String, String> {
    let target = Target::from_url("http://a.test/").unwrap();
    read_request(&v, base.as_bytes(), point, &target, &options()).map(|b| String::from_utf8(b.request).unwrap())
}

fn build(v: Value) -> Result<String, String> {
    build_at(BASE, None, v)
}

#[track_caller]
fn refused(v: Value, why: &str) {
    let e = build(v.clone()).expect_err(&v.to_string());
    assert!(e.contains(why), "{v}: {e}");
}

#[test]
fn a_request_is_the_base_request_with_changes() {
    assert_eq!(build(json!({})).unwrap(), BASE);
    let r = build(json!({"method": "get", "target": "/b?c=%0d"})).unwrap();
    // No body was given, so a GET has none, nor what described it; the session's header stays.
    assert_eq!(r, "GET /b?c=%0d HTTP/1.1\r\nHost: a.test\r\nAuthorization: \u{ab}auth:user:token\u{bb}\r\n\r\n");
    let r = build(json!({"body": "hello", "headers": {"X-A": "1", "Authorization": null}})).unwrap();
    assert!(r.contains("\r\nContent-Length: 5\r\n") && r.ends_with("\r\n\r\nhello"), "{r}");
    assert!(r.contains("\r\nX-A: 1\r\n") && !r.contains("Authorization"), "{r}");
    let r = build(json!({"bodyBase64": "YWI=", "headers": [["X-A", "1"], ["x-b", 2]]})).unwrap();
    assert!(r.contains("x-b: 2\r\n") && r.ends_with("\r\n\r\nab"), "{r}");
}

/// A body of the script's is framed afresh, however the base request's was.
#[test]
fn a_given_body_is_framed_afresh() {
    let chunked = "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n\
                   1\r\na\r\n0\r\n\r\n";
    let r = build_at(chunked, None, json!({"body": ""})).unwrap();
    assert_eq!(r, "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n");
    // Left alone, it goes as it was.
    assert_eq!(build_at(chunked, None, json!({})).unwrap(), chunked);
}

#[test]
fn a_request_goes_nowhere_but_the_base_requests_site() {
    for target in [
        "http://evil.test/",
        "https://a.test/",
        "//evil.test/x",
        "/\\evil.test/x",
        "evil.test:80",
        "*",
        "",
        "@evil.test/",
        "/a b",
        "/a\tb",
        "/a HTTP/1.1\r\nHost: evil.test\r\n\r\nGET /",
        "/a\nX: y",
        "/a\u{0}",
        "/\u{e9}",
        "/\u{ab}auth:user:token\u{bb}",
    ] {
        refused(json!({"target": target}), "can't be a request's target");
    }
    refused(json!({"target": format!("/{}", "a".repeat(MAX_TARGET))}), "can't be a request's target");
    for method in ["CONNECT", "connect", "GET /x", "GE\r\nT", "", "G\u{cb}T"] {
        refused(json!({"method": method}), "can't be a request's method");
    }
    for name in [
        "Host",
        "hOsT",
        "Content-Length",
        "Content_Length",
        "transfer-encoding",
        "Transfer_Encoding",
        "Content-Encoding",
        "Connection",
        "Upgrade",
        "Expect",
        "TE",
        "Proxy-Authorization",
        "proxy_connection",
        "HTTP2-Settings",
    ] {
        refused(json!({"headers": {name: "x"}}), "which brainproxy sets");
        refused(json!({"headers": [[name, null]]}), "which brainproxy sets");
    }
    for value in ["a\r\nHost: evil.test", "a\nb", "a\rb", "a\u{0}"] {
        refused(json!({"headers": {"X-A": value}}), "line break or NUL");
    }
    for name in ["X A", "X:A", "", "Host ", " Host", "X\r\nHost", ":authority"] {
        refused(json!({"headers": {name: "x"}}), "can't be a header's name");
    }
}

#[test]
fn a_request_is_read_strictly() {
    for (v, why) in [
        (json!("GET /"), "a request is an object"),
        (json!({"url": "http://a.test/"}), "has no \"url\""),
        (json!({"host": "evil.test"}), "has no \"host\""),
        (json!({"target": 5}), "target is a string"),
        (json!({"body": {}}), "body is a string"),
        (json!({"body": "a", "bodyBase64": "YQ=="}), "give one"),
        (json!({"bodyBase64": "***"}), "isn't base64"),
        (json!({"body": "a".repeat(MAX_GIVEN_BODY + 1)}), "body is over 1024 KiB"),
        (json!({"headers": "X: y"}), "[name, value] pairs"),
        (json!({"headers": [["X-A"]]}), "[name, value] pairs"),
        (json!({"headers": [[null, null]]}), "[name, value] pairs"),
        (json!({"headers": [["X-A", "1"], ["x-a", "2"]]}), "x-a twice"),
        (json!({"headers": [["X-A", "1"], ["x-a", null]]}), "x-a twice"),
        (
            json!({"headers": (0..=MAX_HEADERS).map(|n| json!([format!("X-{n}"), "1"])).collect::<Vec<_>>()}),
            "at most 50",
        ),
        (json!({"payload": "x"}), "there is no insertion point"),
    ] {
        refused(v, why);
    }
}

/// The points of `base`, all kinds on.
fn all_points(base: &str) -> Vec<InsertionPoint> {
    let headers = vec!["X-Id".into(), "Host".into(), "X-New".into()];
    let opts = PointOptions { path: true, cookies: true, headers, names: true, ..Default::default() };
    points::points(base.as_bytes(), &opts)
}

/// Whatever a payload holds and wherever it goes, the request goes to the same place, framed
/// as one request; where a point would let it do otherwise, it is refused.
#[test]
fn a_payload_changes_no_host_or_framing_wherever_it_goes() {
    let base = "POST /p/q?id=1 HTTP/1.1\r\nHost: a.test\r\nX-Id: 7\r\nCookie: c=1\r\n\
                Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nname=me";
    let payloads = [
        "x\r\nHost: evil.test",
        "x\r\n\r\nGET /admin HTTP/1.1\r\nHost: evil.test\r\n\r\n",
        "x\nHost: evil.test",
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Transfer_Encoding",
        "Connection",
        "http://evil.test/",
        "/evil.test",
        " HTTP/1.1",
        "",
    ];
    let before = RawRequest::from_bytes(base.as_bytes().to_vec()).head().unwrap();
    let hosts = |h: &crate::http::RequestHead| -> Vec<String> {
        h.headers.iter().filter(|(n, _)| read_as(n) == "host").map(|(_, v)| v.clone()).collect()
    };
    let (mut built, mut no) = (0, 0);
    for point in all_points(base) {
        for payload in payloads {
            let what = format!("{:?} {} {payload:?}", point.kind, point.name);
            let Ok(r) = build_at(base, Some(&point), json!({"payload": payload})) else {
                no += 1;
                continue;
            };
            built += 1;
            let now = RawRequest::from_bytes(r.clone().into_bytes()).head().unwrap();
            assert_eq!(hosts(&now), hosts(&before), "{what}");
            assert!(!now.headers.iter().any(|(n, _)| read_as(n) == "transfer-encoding"), "{what}");
            assert!(options().foreign_hosts(r.as_bytes(), &Target::from_url("http://a.test/").unwrap()).is_empty());
            assert!(now.headers.len() <= before.headers.len() + 1, "{what}: {r}");
            assert!(now.target.starts_with('/'), "{what}");
        }
    }
    assert!(built > 50 && no > 5, "{built} built, {no} refused");
    let point = |name: &str| all_points(base).into_iter().find(|p| p.name == name).unwrap();
    for (name, payload) in [("Host", "evil.test"), ("name:X-Id", "Host"), ("name:X-Id", "Transfer_Encoding")] {
        let e = build_at(base, Some(&point(name)), json!({"payload": payload})).unwrap_err();
        assert!(e.contains("which brainproxy sets"), "{name}: {e}");
    }
    let e = build_at(base, Some(&point("X-Id")), json!({"payload": "a\r\nX: y"})).unwrap_err();
    assert!(e.contains("line break"), "{e}");
    let id = point("id");
    let r = read_request(
        &json!({"payload": "'&\u{e9}", "headers": {"X-A": "1"}}),
        base.as_bytes(),
        Some(&id),
        &Target::from_url("http://a.test/").unwrap(),
        &options(),
    )
    .unwrap();
    assert_eq!(r.attack, "'&\u{e9}");
    let text = String::from_utf8(r.request).unwrap();
    assert!(text.starts_with("POST /p/q?id=%27%26%C3%A9 HTTP/1.1\r\n") && text.contains("X-A: 1\r\n"), "{text}");
    let e = build_at(base, Some(&id), json!({"payload": "x", "target": "/b"})).unwrap_err();
    assert!(e.contains("give one or the other"), "{e}");
}

/// A base request whose head can be misread, or whose body can hold a second request, isn't
/// one a script may build on; its own foreign Host stays, and no other comes in.
#[test]
fn an_odd_base_request_gives_a_script_no_way_round() {
    for base in [
        "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.test\nX: y\r\n\r\n",
        "GET  / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.test\r\n\r\nGET /admin HTTP/1.1\r\nHost: evil.test\r\n\r\n",
    ] {
        assert!(build_at(base, None, json!({"headers": {"X-A": "1"}})).is_err(), "{base:?}");
    }
    let vhost = "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n";
    assert!(build_at(vhost, None, json!({"target": "/x"})).unwrap().contains("Host: other.test"));
    let absolute = "GET http://other.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
    assert!(build_at(absolute, None, json!({"headers": {"X-A": "1"}})).is_ok());
    assert!(build_at(absolute, None, json!({"target": "/x"})).unwrap().starts_with("GET /x "));
}

#[test]
fn a_script_moves_and_adds_no_auth_placeholder() {
    let moved = "\u{ab}auth:user:token\u{bb}";
    for v in [
        json!({"headers": {"X-Copy": moved}}),
        json!({"headers": {"Authorization": "\u{ab}auth:admin:token\u{bb}"}}),
        json!({"headers": {"Cookie": "a=\u{ab}auth:user:cookie:sid\u{bb}"}}),
        json!({"body": format!("name={moved}")}),
        json!({"body": "\u{ab}auth:user:password"}),
    ] {
        refused(v, "auth placeholder");
    }
    assert!(build(json!({"headers": {"Authorization": moved}})).is_ok(), "where it was, it stays");
    let point = all_points(BASE).into_iter().find(|p| p.name == "name").unwrap();
    // Escaped, it is text like any other; as it is, it would be filled in.
    assert!(build_at(BASE, Some(&point), json!({"payload": moved})).is_ok());
    let json_base = "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n\
                     {\"a\":\"b\"}";
    let point = all_points(json_base).into_iter().find(|p| p.name == "a").unwrap();
    let e = build_at(json_base, Some(&point), json!({"payload": moved})).unwrap_err();
    assert!(e.contains("auth placeholder"), "{e}");
}

#[test]
fn a_method_named_in_a_header_or_parameter_needs_opting_in_to() {
    let post = |headers: &str, body: &str| {
        format!("POST / HTTP/1.1\r\nHost: a.test\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len())
    };
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let multipart = "Content-Type: multipart/form-data; boundary=b\r\n";
    let delete = [
        post("X-HTTP-Method-Override: delete\r\n", ""),
        post("X_HTTP_Method_Override: DELETE\r\n", ""),
        post("X-Method-Override:  DELETE \r\n", ""),
        post(form, "a=1&_method=DELETE"),
        post(form, "a=1&%5fmethod=delete"),
        post("Content-Type: application/json\r\n", "{\"_method\":\"DELETE\"}"),
        post(multipart, "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n"),
        "GET /?_method=DELETE HTTP/1.1\r\nHost: a.test\r\n\r\n".to_string(),
    ];
    for r in &delete {
        assert_eq!(overridden_method(r.as_bytes(), &[]).as_deref(), Some("DELETE"), "{r}");
        assert_eq!(overridden_method(r.as_bytes(), &["PUT".into()]).as_deref(), Some("DELETE"), "{r}");
        assert_eq!(overridden_method(r.as_bytes(), &["DELETE".into()]), None, "{r}");
        assert_eq!(overridden_method(r.as_bytes(), &["ALL".into()]), None, "{r}");
    }
    for r in
        [post(form, "_method=GET"), post(form, "method=DELETE"), post(form, "_method=%27"), post("X-Id: PUT\r\n", "")]
    {
        assert_eq!(overridden_method(r.as_bytes(), &[]), None, "{r}");
    }
}

#[test]
fn what_a_call_returns_is_read_strictly() {
    assert_eq!(read_step(&json!({})).unwrap(), Step { requests: vec![], findings: vec![], state: Value::Null });
    let step = read_step(&json!({"requests": {"payload": "a"}, "findings": null, "state": [1]})).unwrap();
    assert_eq!((step.requests.len(), step.findings.len(), step.state), (1, 0, json!([1])));
    for (v, why) in [
        (json!([]), "couldn't be read"),
        (json!({"request": {}}), "has no \"request\""),
        (json!({"requests": "GET /"}), "requests is a list"),
        (json!({"state": "a".repeat(MAX_STATE)}), "state is over 64 KiB"),
    ] {
        let e = read_step(&v).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}

/// A whole round's answers, each as large as a script is handed and as costly to escape, fit
/// in what one call may be handed: a target's answers can't stop a script.
#[test]
fn a_full_round_of_answers_fits_in_a_call() {
    for byte in [0u8, 1, 0xff, b'"'] {
        let body = vec![byte; MAX_BODY * 2];
        let view = body_view(json!({}), &body, MAX_BODY).to_string().len();
        let most = view * (MAX_ROUND_REQUESTS + 2);
        assert!(most < (crate::sandbox::OUTPUT_LIMIT as usize) * 95 / 100, "{byte}: {most}");
    }
}

#[test]
fn saved_scripts_are_switched_off_unless_they_say_otherwise() {
    let saved: ScriptSettings =
        serde_json::from_value(json!({"scripts": [{"name": "a", "file": "/a.js", "sha256": "00", "scope": "param"}]}))
            .unwrap();
    assert!(!saved.scripts[0].enabled);
    assert_eq!(saved.scripts[0].id(), "active-script:a");
    let loaded = Scripts::load(&saved, &["a".into(), "b".into(), "a".into()]);
    let reasons: Vec<String> = loaded.results().into_iter().filter_map(|r| r.reason).collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons[0].contains("switched off") && reasons[1].contains("no active script check"), "{reasons:?}");
    assert!(loaded.results().iter().all(|r| r.status == Status::Skipped && !r.covered));
    assert_eq!((name_in("active-script:a:x"), name_in("script:a:x")), (Some("a"), None));
    assert!(ActiveScript::valid_name("mine") && !ActiveScript::valid_name("All") && !ActiveScript::valid_name("a:b"));
}
