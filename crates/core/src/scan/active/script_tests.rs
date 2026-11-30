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

fn read_at(base: &str, point: Option<&InsertionPoint>, v: &Value, strict_hosts: bool) -> Result<Built, String> {
    let target = Target::from_url("http://a.test/").unwrap();
    read_request(v, base.as_bytes(), point, &Site { target: &target, opts: &options(), strict_hosts })
}

fn build_at(base: &str, point: Option<&InsertionPoint>, v: Value) -> Result<String, String> {
    read_at(base, point, &v, false).map(|b| String::from_utf8_lossy(&b.request).into_owned())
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
    let chunked = chunked.replace("Content-Encoding: gzip\r\n", "");
    assert_eq!(build_at(&chunked, None, json!({})).unwrap(), chunked);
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
    let v = json!({"payload": "'&\u{e9}", "headers": {"X-A": "1"}});
    let r = read_at(base, Some(&id), &v, false).unwrap();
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
        assert_eq!(needs_opt_in(r.as_bytes(), &[]).as_deref(), Some("DELETE"), "{r}");
        assert_eq!(needs_opt_in(r.as_bytes(), &["PUT".into()]).as_deref(), Some("DELETE"), "{r}");
        assert_eq!(needs_opt_in(r.as_bytes(), &["DELETE".into()]), None, "{r}");
        assert_eq!(needs_opt_in(r.as_bytes(), &["ALL".into()]), None, "{r}");
    }
    for r in
        [post(form, "_method=GET"), post(form, "method=DELETE"), post(form, "_method=%27"), post("X-Id: PUT\r\n", "")]
    {
        assert_eq!(needs_opt_in(r.as_bytes(), &[]), None, "{r}");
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
    let headers = vec![("X".to_string(), "\u{1}".repeat(MAX_HEADERS_VIEW - 1))];
    for byte in [0u8, 1, 0xff, b'"'] {
        // With a byte that isn't UTF-8, so that it is handed over as text and as base64.
        let mut body = vec![byte; MAX_BODY * 2];
        body[0] = 0xff;
        let mut view = json!({});
        headers_view(&mut view, &headers);
        let view = body_view(view, &body, MAX_BODY).to_string().len();
        let most = view * (MAX_ROUND_REQUESTS + 2);
        assert!(most < crate::sandbox::OUTPUT_LIMIT as usize, "{byte}: {most}");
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

/// A placeholder stays in the very field, cookie or parameter it was recorded in, as often as
/// it was there, and one in the body goes to no other path: a page that shows one field may
/// not show another.
#[test]
fn a_placeholder_stays_in_its_own_field() {
    let pass = "\u{ab}auth:p:password:form\u{bb}";
    let post = |content_type: &str, body: &str| {
        format!(
            "POST /login?k=\u{ab}auth:p:var:t\u{bb}&q=1 HTTP/1.1\r\nHost: a.test\r\n\
             Cookie: sid=\u{ab}auth:p:cookie:sid\u{bb}; theme=x\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let form = post("application/x-www-form-urlencoded", &format!("user=a&pass={pass}"));
    let moved = |base: &str, v: Value| {
        let e = build_at(base, None, v.clone()).expect_err(&v.to_string());
        assert!(e.contains("auth placeholder"), "{v}: {e}");
    };
    moved(&form, json!({"body": format!("comment={pass}")}));
    moved(&form, json!({"body": format!("user={pass}&pass={pass}")}));
    moved(&form, json!({"body": format!("user=a&pass=x{pass}")}));
    moved(&form, json!({"body": format!("user=a&pass={pass}&pass={pass}")}));
    moved(&form, json!({"target": "/reflect"}));
    moved(&form, json!({"target": "/reflect", "body": format!("user=a&pass={pass}")}));
    moved(&form, json!({"body": format!("{{\"pass\":\"{pass}\"}}"), "headers": {"Content-Type": "application/json"}}));
    moved(&form, json!({"headers": {"Cookie": "theme=\u{ab}auth:p:cookie:sid\u{bb}"}}));
    moved(
        &form,
        json!({"headers": {"Cookie": "sid=\u{ab}auth:p:cookie:sid\u{bb}; sid=\u{ab}auth:p:cookie:sid\u{bb}"}}),
    );
    // Where it was, beside what the script changes; or left out, to go elsewhere.
    for v in [
        json!({"body": format!("user=b&pass={pass}&more=1")}),
        json!({"headers": {"Cookie": "theme=y; sid=\u{ab}auth:p:cookie:sid\u{bb}"}}),
        json!({"target": "/reflect", "body": "comment=1"}),
        json!({"target": "/login?q=2"}),
        json!({"method": "GET", "target": "/reflect"}),
    ] {
        build_at(&form, None, v.clone()).unwrap_or_else(|e| panic!("{v}: {e}"));
    }
    // A payload that renames what holds one moves it too; one beside it doesn't.
    let at = |base: &str, label: &str| {
        let points = all_points(base);
        points.iter().find(|p| p.label() == label).cloned().unwrap_or_else(|| panic!("no {label}"))
    };
    for label in ["name:form:pass", "name:query:k", "name:cookie:sid"] {
        let e = build_at(&form, Some(&at(&form, label)), json!({"payload": "comment"})).unwrap_err();
        assert!(e.contains("auth placeholder"), "{label}: {e}");
    }
    for label in ["form:user", "query:q", "cookie:theme", "name:form:user"] {
        build_at(&form, Some(&at(&form, label)), json!({"payload": "x"})).unwrap_or_else(|e| panic!("{label}: {e}"));
    }
    let json_base = post("application/json", &format!("{{\"user\":\"a\",\"pass\":\"{pass}\"}}"));
    build_at(&json_base, Some(&at(&json_base, "json:user")), json!({"payload": "x"})).unwrap();
    assert!(build_at(&json_base, Some(&at(&json_base, "name:json:pass")), json!({"payload": "comment"})).is_err());
    moved(&json_base, json!({"body": format!("{{\"comment\":\"{pass}\"}}")}));
    // One that stands in no field is kept only with the whole body.
    let text = post("text/plain", &format!("secret {pass}"));
    build_at(&text, None, json!({"headers": {"X-A": "1"}})).unwrap();
    moved(&text, json!({"body": format!("show {pass}")}));
}

/// However a server may read a script's body, a method or a mutation in it needs opting in to.
#[test]
fn a_method_or_mutation_is_seen_however_the_body_is_written() {
    let post = |content_type: &str, body: &str| {
        format!("POST / HTTP/1.1\r\nHost: a.test\r\n{content_type}Content-Length: {}\r\n\r\n{body}", body.len())
    };
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let multipart = "Content-Type: multipart/form-data; boundary=b\r\n";
    let part = |name: &str| format!("--b\r\nContent-Disposition: form-data; {name}\r\n\r\nDELETE\r\n--b--\r\n");
    for r in [
        // No Content-Type (Rack reads it as a form), or another one.
        post("", "_method=delete"),
        post("Content-Type: text/plain\r\n", "a=1&_method=DELETE"),
        post(form, "{\"_method\":\"DELETE\"}"),
        // As PHP reads a name, and as Rack 2 splits pairs.
        post(form, ".method=DELETE"),
        post(form, "+_method=DELETE"),
        post(form, "[method=DELETE"),
        post(form, "%5fmethod%00x=DELETE"),
        post(form, "_method[]=DELETE"),
        post(form, "a=1;_method=DELETE"),
        post(form, "_method=DELETE,GET"),
        "GET /?.method=DELETE HTTP/1.1\r\nHost: a.test\r\n\r\n".to_string(),
        post(multipart, &part("name=_method")),
        post(multipart, &part("name*=utf-8''%5fmethod")),
        post(multipart, &part("NAME = \".method\"")),
    ] {
        assert_eq!(needs_opt_in(r.as_bytes(), &[]).as_deref(), Some("DELETE"), "{r}");
        assert_eq!(needs_opt_in(r.as_bytes(), &["delete".into()]), None, "{r}");
    }
    for r in [
        post("", "mutation { deleteAll }"),
        post("Content-Type: text/plain\r\n", "# a note\n mutation X { deleteAll }"),
        post("", "{\"query\":\"mutation { deleteAll }\"}"),
        post(form, "{\"query\":\"mutation { deleteAll }\"}"),
        post("", "query=mutation+%7B+deleteAll+%7D"),
        post("Content-Type: application/graphql\r\n", "mutation { deleteAll }"),
    ] {
        assert_eq!(needs_opt_in(r.as_bytes(), &["DELETE".into()]).as_deref(), Some("MUTATION"), "{r}");
        assert_eq!(needs_opt_in(r.as_bytes(), &["mutation".into()]), None, "{r}");
    }
    for r in [
        post(form, "a=mutation&method=DELETE"),
        post("", "{\"query\":\"{ me { id } }\",\"method\":\"DELETE\"}"),
        post(multipart, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nDELETE\r\n--b--\r\n"),
        post("", "hello"),
    ] {
        assert_eq!(needs_opt_in(r.as_bytes(), &[]), None, "{r}");
    }
    // In an encoding none of that reads, it isn't sent at all.
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let utf16: Vec<u8> = "_method=DELETE".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let bom: Vec<u8> = [&[0xff, 0xfe][..], &utf16].concat();
    for v in [
        json!({"bodyBase64": b64(&utf16)}),
        json!({"bodyBase64": b64(&bom), "headers": {"Content-Type": "application/octet-stream"}}),
        json!({"bodyBase64": b64(&utf16), "headers": {"Content-Type": "application/json"}}),
        json!({"body": "a", "headers": {"Content-Type": "text/plain; charset=utf-16"}}),
        json!({"body": "a", "headers": {"Content-Type": "text/plain; CHARSET = \"ibm500\""}}),
        json!({"headers": {"Content-Type": "text/plain; charset=utf-7"}}),
    ] {
        refused(v, "encoding that can't be checked");
    }
    build(json!({"body": "a", "headers": {"Content-Type": "text/plain; charset=\"UTF-8\""}})).unwrap();
    build(json!({"bodyBase64": b64(&[0, 1, 2]), "headers": {"Content-Type": "application/octet-stream"}})).unwrap();
}

/// In an agent's scan without --host-header-test, the headers rule 100010 names a made-up host
/// in name none the scope doesn't list, however they are spelled or come to be there.
#[test]
fn a_forwarding_header_names_no_foreign_host_in_an_agents_scan() {
    let base = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let strict = |v: &Value| read_at(base, None, v, true).map(drop);
    for (name, value) in [
        ("X-Forwarded-Host", "evil.test"),
        ("x_forwarded_host", "evil.test"),
        ("X-Forwarded-Host", "a.test, evil.test:80"),
        ("X-Host", "evil.test"),
        ("X-Forwarded-Server", "evil.test"),
        ("X-Original-Host", "evil.test"),
        ("X-HTTP-Host-Override", "evil.test"),
        ("Forwarded", "for=1.2.3.4;host=evil.test"),
        ("Forwarded", "host=a.test, Host = \"evil.test:8080\""),
    ] {
        let v = json!({"headers": {name: value}});
        assert!(strict(&v).unwrap_err().contains("--host-header-test"), "{name}: {value}");
        assert!(read_at(base, None, &v, false).is_ok(), "{name}: a person's scan sends it");
    }
    for (name, value) in [
        ("X-Forwarded-Host", "a.test"),
        ("X-Forwarded-Host", "A.test:80"),
        ("Forwarded", "for=evil.test;proto=https;host=a.test"),
        ("X-Forwarded-For", "evil.test"),
    ] {
        let v = json!({"headers": {name: value}});
        strict(&v).unwrap_or_else(|e| panic!("{name}: {value}: {e}"));
    }
    let opts = PointOptions { headers: vec!["X-Forwarded-Host".into()], ..Default::default() };
    let point = points::points(base.as_bytes(), &opts).remove(0);
    assert!(read_at(base, Some(&point), &json!({"payload": "evil.test"}), true).is_err());
    // One the base request names stays while none of them changes, and is checked once one does.
    let named = "GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Server: old.test\r\n\r\n";
    for (header, value, sent) in
        [("X-A", "1", true), ("X-Forwarded-Server", "old.test", true), ("X-Host", "a.test", false)]
    {
        let v = json!({"headers": {header: value}});
        assert_eq!(read_at(named, None, &v, true).is_ok(), sent, "{header}: {value}");
    }
}

#[test]
fn points_of_one_name_have_labels_of_their_own() {
    let base = "POST /?id=1 HTTP/1.1\r\nHost: a.test\r\nCookie: id=1\r\n\
                Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nid=1";
    let mut labels: Vec<String> = all_points(base).iter().map(InsertionPoint::label).collect();
    labels.retain(|l| l.ends_with(":id"));
    labels.sort();
    assert_eq!(labels, ["cookie:id", "form:id", "name:cookie:id", "name:form:id", "name:query:id", "query:id"]);
}

#[test]
fn an_answers_headers_are_cut_as_its_body_is() {
    let mut view = json!({});
    headers_view(&mut view, &[("A".into(), "1".into()), ("B".into(), "x".repeat(MAX_HEADERS_VIEW))]);
    assert_eq!(view, json!({"headers": [["A", "1"]], "headersTruncated": true}));
}

/// Adding a script is a person's to do, so an agent's scan runs none that isn't on record as
/// one's, whatever put it there; a person's scan goes by the switch and the pin alone.
#[test]
fn an_agents_scan_runs_only_what_a_person_added() {
    crate::sandbox::tests::use_test_runner();
    let (script, dir) = crate::hooks::tests::script_file("function scan(unit) {}");
    for (origin, runs) in [(Some("gui"), true), (Some("cli"), true), (Some("mcp"), false), (None, false)] {
        let check = ScriptCheck {
            name: "mine".into(),
            file: script.file.clone(),
            sha256: script.sha256.clone(),
            origin: origin.map(str::to_string),
        };
        let saved = ScriptSettings { scripts: vec![ActiveScript { check, scope: RuleScope::Page, enabled: true }] };
        let agents = Scripts::load_for(&saved, &["mine".into()], true);
        assert_eq!(agents.rules().len(), usize::from(runs), "{origin:?}");
        if !runs {
            let reason = agents.results().remove(0).reason.unwrap();
            assert!(reason.contains("a person added it"), "{origin:?}: {reason}");
        }
        let persons = Scripts::load_for(&saved, &["mine".into()], false);
        assert_eq!(persons.rules().len(), 1, "{origin:?}");
        drop(Release([agents.rules(), persons.rules()].concat()));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Of parts with one name, some applications take the first and some the last: one that holds a
/// placeholder stays as many-th of as many.
#[test]
fn a_placeholder_keeps_its_place_among_parts_of_its_name() {
    let pass = "\u{ab}auth:p:password\u{bb}";
    let post = |content_type: &str, body: &str| {
        format!(
            "POST /a?k=1&k=\u{ab}auth:p:var:t\u{bb} HTTP/1.1\r\nHost: a.test\r\nCookie: sid=1; sid={pass}\r\n\
             Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let form = post("application/x-www-form-urlencoded", &format!("f=public&f={pass}"));
    for v in [
        json!({"body": format!("f={pass}&f=public")}),
        json!({"body": format!("f={pass}")}),
        json!({"body": format!("f=public&f={pass}&f=x")}),
        json!({"body": format!("f=public&%66=x&f={pass}")}),
        json!({"headers": {"Cookie": format!("sid={pass}; sid=1")}}),
        json!({"headers": {"Cookie": format!("sid={pass}")}}),
    ] {
        let e = build_at(&form, None, v.clone()).expect_err(&v.to_string());
        assert!(e.contains("auth placeholder"), "{v}: {e}");
    }
    build_at(&form, None, json!({"body": format!("f=x&g=1&f={pass}")})).unwrap();
    let part = |value: &str| format!("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{value}\r\n");
    let multipart = post("multipart/form-data; boundary=b", &format!("{}{}--b--\r\n", part("public"), part(pass)));
    let swapped = format!("{}{}--b--\r\n", part(pass), part("public"));
    assert!(build_at(&multipart, None, json!({"body": swapped})).is_err());
    assert!(build_at(&multipart, None, json!({"headers": {"X-A": "1"}})).is_ok());
}

/// What a request takes over from the base request is checked as what it gives is.
#[test]
fn an_encoded_body_of_the_base_request_hides_no_method() {
    use std::io::Write;
    let request = |headers: &str, body: &[u8]| {
        let head = format!("POST / HTTP/1.1\r\nHost: a.test\r\n{headers}Content-Length: {}\r\n\r\n", body.len());
        [head.as_bytes(), body].concat()
    };
    let target = Target::from_url("http://a.test/").unwrap();
    let opts = options();
    let site = Site { target: &target, opts: &opts, strict_hosts: false };
    let read = |base: &[u8]| read_request(&json!({"headers": {"X-A": "1"}}), base, None, &site);
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"_method=DELETE").unwrap();
    let gz = request(&format!("{form}Content-Encoding: gzip\r\n"), &gz.finish().unwrap());
    let chunked = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n\
                    4\r\n_met\r\na\r\nhod=DELETE\r\n0\r\n\r\n";
    assert_eq!(needs_opt_in(chunked, &[]).as_deref(), Some("DELETE"));
    let utf16: Vec<u8> = "_method=DELETE".encode_utf16().flat_map(u16::to_le_bytes).collect();
    for base in [
        gz.clone(),
        // However often it is said to be compressed, and however that is spelled.
        request(&format!("{form}Content-Encoding: identity\r\nContent-Encoding: deflate\r\n"), b"abc"),
        request(&format!("{form}Content_Encoding: deflate\r\n"), b"abc"),
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n1\r\na\r\n0\r\n\r\n".to_vec(),
        request(form, &utf16),
        request("Content-Type: text/plain; charset=utf-16\r\n", b"a"),
        request(&format!("{form}Content-Encoding: compress\r\n"), b"abc"),
        request(&format!("{form}Content-Encoding: gzip\r\n"), b"not gzip"),
    ] {
        let e = read(&base).unwrap_err();
        assert!(e.contains("encoding that can't be checked"), "{e}");
    }
    let undecodable = request("Content-Encoding: compress\r\n", b"abc");
    assert_eq!(needs_opt_in(&undecodable, &["PUT".into()]).as_deref(), Some("ALL"));
    assert_eq!(needs_opt_in(&undecodable, &["all".into()]), None);
    // A body of the script's own takes its place.
    let own = read_request(&json!({"body": "a=1"}), &gz, None, &site).unwrap().request;
    let own = String::from_utf8(own).unwrap();
    assert!(!own.contains("Content-Encoding") && own.ends_with("\r\n\r\na=1"), "{own}");
    // Ordinary ones pass: an uploaded file, whatever it holds, and an encoding that keeps ASCII.
    let part = "Content-Disposition: form-data; name=\"f\"\r\n";
    let body = format!("--charset123\r\n{part}\r\nx\r\nContent-Type: text/html; charset=utf-16\r\n--charset123--\r\n");
    read(&request("Content-Type: multipart/form-data; boundary=charset123\r\n", body.as_bytes())).unwrap();
    let body = format!("--b\r\n{part}Content-Type: text/plain; charset=utf-16\r\n\r\nx\r\n--b--\r\n");
    assert!(read(&request("Content-Type: multipart/form-data; boundary=b\r\n", body.as_bytes())).is_err());
    // A part starts where a line does, with the boundary in its own case.
    let typed = "Content-Type: text/plain; charset=utf-16";
    for (data, fine) in [
        (format!("x--aa{typed}\r\n\r\n"), true),
        (format!("x--Aa{typed}\r\n\r\n"), true),
        (format!("x\r\n--aa\r\n{typed}\r\n\r\ny"), true),
        ("x\r\n--Aa\r\nCONTENT-TYPE: text/plain; Charset=UTF-16\r\n\r\ny".to_string(), false),
    ] {
        let body = format!("--Aa\r\n{part}\r\n{data}\r\n--Aa--\r\n");
        let sent = read(&request("Content-Type: multipart/form-data; Boundary=Aa\r\n", body.as_bytes()));
        assert_eq!(sent.is_ok(), fine, "{data}");
    }
    // A part's header may go on in the next line; the request's own may not.
    for fold in ["\r\n ", "\r\n\t", "\n  "] {
        let body = format!("--b\r\n{part}Content-Type: text/plain;{fold}charset=utf-16\r\n\r\nx\r\n--b--\r\n");
        let sent = read(&request("Content-Type: multipart/form-data; boundary=b\r\n", body.as_bytes()));
        assert!(sent.unwrap_err().contains("encoding that can't be checked"), "{fold:?}");
    }
    for fold in ["\r\n ", "\r\n\t"] {
        let e = read(&request(&format!("Content-Type: text/plain;{fold}charset=utf-16\r\n"), b"a")).unwrap_err();
        assert!(e.contains("goes on in another line"), "{fold:?}: {e}");
    }
    // Nor is a method in UTF-16 missed in a part that says no charset.
    let wide: Vec<u8> = "DELETE".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let named = b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\n";
    let body = [&named[..], &wide, b"\r\n--b--\r\n"].concat();
    let wide = read(&request("Content-Type: multipart/form-data; boundary=b\r\n", &body)).unwrap().request;
    assert_eq!(needs_opt_in(&wide, &[]).as_deref(), Some("DELETE"));
    assert_eq!(needs_opt_in(&wide, &["DELETE".into()]), None);
    read(&request("Content-Encoding: identity\r\n", b"a=1")).unwrap();
    let upload = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\
                   Content-Type: application/octet-stream\r\n\r\n\x00\xff<meta charset=utf-16>\r\n--b--\r\n";
    read(&request("Content-Type: multipart/form-data; boundary=b\r\n", upload)).unwrap();
    read(&request("Content-Type: text/html; charset=Shift_JIS\r\n", b"\x83\x65")).unwrap();
}

/// The opt-in every check's request passes first reads a multipart mutation; with what a
/// script's needs besides, nothing is left out of how to send it again.
#[test]
fn every_opt_in_of_a_request_is_named() {
    let operations = "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n\
                      {\"query\":\"mutation { deleteAll }\"}\r\n--b--\r\n";
    let post = |content_type: &str, body: &str| {
        format!(
            "POST /graphql HTTP/1.1\r\nHost: a.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let multipart = post("multipart/form-data; boundary=b", operations);
    assert_eq!(missing_opt_in(multipart.as_bytes(), DEFAULT_METHODS, &[]).as_deref(), Some("MUTATION"));
    assert_eq!(opt_ins(multipart.as_bytes()), ["MUTATION"]);
    let form = "application/x-www-form-urlencoded";
    assert_eq!(opt_ins(post(form, "_method=DELETE").as_bytes()), ["DELETE"]);
    let put = post(form, "_method=DELETE&query=mutation+%7B+x+%7D").replacen("POST", "PUT", 1);
    assert_eq!(opt_ins(put.as_bytes()), ["PUT", "MUTATION", "DELETE"]);
    assert_eq!(opt_ins(post(form, "a=1").as_bytes()), [""; 0]);
}

/// Of two forwarding headers, setting one takes the other out: a foreign host the base request
/// had beside its own becomes the one that counts.
#[test]
fn a_foreign_host_beside_the_sites_own_cant_be_left_alone() {
    let base = "GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Host: evil.test\r\nX-Forwarded-Host: a.test\r\n\r\n";
    let strict = |v: Value| read_at(base, None, &v, true).map(drop);
    assert!(strict(json!({"headers": {"X-Forwarded-Host": "evil.test"}})).unwrap_err().contains("--host-header-test"));
    strict(json!({"headers": {"X-A": "1"}})).unwrap();
    strict(json!({"headers": {"X-Forwarded-Host": "a.test"}})).unwrap();
    // Of two names as well: taking out the one it goes by leaves the other.
    let base = "GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Host: evil.test\r\nX_Host: a.test\r\n\r\n";
    let strict = |v: Value| read_at(base, None, &v, true).map(drop);
    for v in [json!({"headers": {"X_Host": null}}), json!({"headers": {"X_Host": "A.test"}})] {
        assert!(strict(v.clone()).unwrap_err().contains("--host-header-test"), "{v}");
    }
    strict(json!({"headers": {"X-A": "1"}})).unwrap();
    strict(json!({"headers": {"X-Forwarded-Host": null}})).unwrap();
}

/// Thousands of parts of one name, each with a placeholder, are compared in a moment.
#[test]
fn many_placeholders_of_one_name_are_compared_quickly() {
    let body = vec!["k=\u{ab}auth:p:password\u{bb}"; 20_000].join("&");
    let base = format!(
        "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let head = RawRequest::from_bytes(base.clone().into_bytes()).head().unwrap();
    let started = Instant::now();
    assert!(!moves_placeholder(base.as_bytes(), &head, base.as_bytes(), &head));
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn what_was_tested_ignores_the_query_and_nothing_else() {
    let key = |url: &str| tested_key("a", "GET", url, "query:q");
    assert_eq!(key("http://a.test/x;t=1?q=1"), key("http://a.test/x;t=1"));
    assert_eq!(key("http://a.test/x;t=1?q=1").len(), 16);
    assert_ne!(key("http://a.test/x;t=1"), key("http://a.test/x;t=2"));
    assert_ne!(key("http://a.test/x;t=1"), key("http://a.test/x"));
    assert_ne!(key("http://a.test/x#one"), key("http://a.test/x#two"));
    assert_eq!(key("http://a.test/x?q=1#one"), key("http://a.test/x?q=2#one"));
    assert_ne!(key("http://a.test/x#a?b"), key("http://a.test/x#a?c"));
    assert_ne!(key("http://a.test/x"), tested_key("b", "GET", "http://a.test/x", "query:q"));
}
