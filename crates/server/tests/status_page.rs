//! The status page: three static files under /admin/, gated like /admin/status but without the token, with a
//! strict CSP, and with nothing in them that could run inline code or reach another origin.

mod common;

use common::*;
use engine::auth::Engine;
use engine::kdf::{md5_hex, SIM_FAST};
use engine::policy::{DormantStrategy, Policy};
use server::{AdminSetting, ServeConfig};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;

const TOKEN: &str = "TOKEN-MARKER-0123456789-abcdefghijklmnop";
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const PAGES: [(&str, &str); 3] = [
    ("/admin/", "text/html; charset=utf-8"),
    ("/admin/app.js", "text/javascript; charset=utf-8"),
    ("/admin/style.css", "text/css; charset=utf-8"),
];
/// The files on disk; the tests also check that the server serves exactly these bytes.
const FILES: [(&str, &str); 3] = [
    ("index.html", include_str!("../static/index.html")),
    ("app.js", include_str!("../static/app.js")),
    ("style.css", include_str!("../static/style.css")),
];

fn config(token: Option<&str>, allow_remote: bool) -> ServeConfig {
    ServeConfig {
        admin_token: token.and_then(|t| AdminSetting::from_value(Some(t.into())).token()),
        admin_allow_remote: allow_remote,
        ..ServeConfig::default()
    }
}

fn server(token: Option<&str>, allow_remote: bool, bind: &str) -> TestServer {
    let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX));
    e.import_md5_hash("alice", &md5_hex("pw"), 0).unwrap();
    start_with(Arc::new(e), 2, config(token, allow_remote), bind)
}

fn request(addr: SocketAddr, method: &str, path: &str, authorization: Option<&str>) -> Reply {
    let auth = authorization.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
    let length = if method == "GET" { "" } else { "Content-Length: 0\r\n" };
    send(addr, format!("{method} {path} HTTP/1.1\r\nHost: t\r\n{auth}{length}\r\n").as_bytes())
}

fn non_loopback_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[test]
fn status_page_has_the_csp() {
    let s = server(Some(TOKEN), false, "127.0.0.1:0");
    for (path, _) in PAGES {
        let r = request(s.addr, "GET", path, None);
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("content-security-policy").as_deref(), Some(CSP), "{path}");
        assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"), "{path}");
    }
}

/// True if `text` contains `" on"` + one or more of a-z + `"="` (an inline event handler attribute).
fn has_inline_handler(text: &str) -> bool {
    text.match_indices(" on").any(|(i, _)| {
        let rest = &text[i + 3..];
        let letters = rest.bytes().take_while(u8::is_ascii_lowercase).count();
        letters > 0 && rest[letters..].starts_with('=')
    })
}

#[test]
fn static_files_have_no_inline_script_or_external_url() {
    let s = server(Some(TOKEN), false, "127.0.0.1:0");
    for ((path, _), (name, on_disk)) in PAGES.iter().zip(FILES) {
        let served = request(s.addr, "GET", path, None).body;
        assert_eq!(served, on_disk, "{path} must serve the compiled-in {name}");
        for needle in [
            "http://", "https://", "//cdn", "style=", "innerHTML", "eval(", "document.write", "outerHTML",
            "insertAdjacentHTML", "?token", "localStorage",
        ] {
            assert!(!served.contains(needle), "{name} contains {needle:?}");
        }
        assert!(!has_inline_handler(&served), "{name} has an inline event handler");
        // Every <script> tag loads a file; none carries code.
        for (i, _) in served.match_indices("<script") {
            let tag = &served[i..i + served[i..].find('>').unwrap()];
            assert!(tag.contains(" src=\"/admin/"), "{name}: inline script {tag:?}");
        }
        assert!(!on_disk.contains('\r'), "{name} must have LF line endings");
    }
    assert!(has_inline_handler(r#"<a onclick="x">"#) && !has_inline_handler("const onload = 1; once = 2"));
}

#[test]
fn app_js_shows_a_zero_time_as_not_recorded() {
    // Imported accounts carry ts 0 (no recorded login); the page must not show it as a 1970 date.
    let app_js = FILES[1].1;
    assert!(app_js.contains(r#"ts === 0 ? "not recorded""#), "app.js lost its zero-time handling");
}

#[test]
fn static_files_are_under_300_lines_in_total() {
    let total: usize = FILES.iter().map(|(_, text)| text.lines().count()).sum();
    assert!(total < 300, "{total} lines");
}

#[test]
fn static_routes_are_404_when_admin_is_disabled_or_remote() {
    let mut cases = vec![
        (server(None, true, "127.0.0.1:0"), None),
        (server(Some("short-token-of-31-characters-xx"), true, "127.0.0.1:0"), None),
    ];
    match non_loopback_ip() {
        Some(ip) => cases.push((server(Some(TOKEN), false, "0.0.0.0:0"), Some(ip))),
        None => {
            assert!(std::env::var_os("CI").is_none(), "CI is set but this machine has no non-loopback address");
            eprintln!("SKIPPED (remote case): this machine has no non-loopback address");
        }
    }
    for (s, via) in &cases {
        let addr = via.map_or(s.addr, |ip| SocketAddr::new(ip, s.addr.port()));
        for (path, _) in PAGES {
            for method in ["GET", "POST", "HEAD"] {
                // HEAD answers carry no body, so each method is compared with the same method on an unknown path.
                let unknown = request(addr, method, "/no-such-path", None).raw;
                let r = request(addr, method, path, Some(&format!("Bearer {TOKEN}")));
                assert_eq!(r.raw, unknown, "{method} {path} via {addr}");
            }
        }
    }
}

#[test]
fn static_routes_do_not_need_the_token_but_status_does() {
    let s = server(Some(TOKEN), false, "127.0.0.1:0");
    // Without a token, and with a wrong one many times over: the page loads, and the wrong tokens are not even
    // looked at, so they do not count against the admin throttle.
    for _ in 0..10 {
        for (path, _) in PAGES {
            assert_eq!(request(s.addr, "GET", path, None).status, 200, "{path}");
            assert_eq!(request(s.addr, "GET", path, Some("Bearer wrong")).status, 200, "{path}");
        }
    }
    assert_eq!(request(s.addr, "GET", "/admin/status", None).status, 401);
    assert_eq!(request(s.addr, "GET", "/admin/status", Some(&format!("Bearer {TOKEN}"))).status, 200);
    for (path, _) in PAGES {
        let text = String::from_utf8_lossy(&request(s.addr, "GET", path, None).raw).to_string();
        assert!(!text.contains("MARKER"), "{path} contains the token");
    }
}

#[test]
fn static_content_types_and_405() {
    let s = server(Some(TOKEN), false, "127.0.0.1:0");
    for (path, content_type) in PAGES {
        let r = request(s.addr, "GET", path, None);
        assert_eq!((r.status, r.header("content-type").as_deref()), (200, Some(content_type)), "{path}");
        for method in ["POST", "PUT", "DELETE", "HEAD"] {
            let r = request(s.addr, method, path, None);
            assert_eq!((r.status, r.header("allow").as_deref()), (405, Some("GET")), "{method} {path}");
        }
    }
    // Only the three paths exist: no redirect from /admin, no other file name.
    let unknown = request(s.addr, "GET", "/no-such-path", None).raw;
    for path in ["/admin", "/admin/index.html", "/admin/app.js/", "/admin//", "/admin/app.js?v=1x"] {
        let r = request(s.addr, "GET", path, None);
        if path.contains('?') {
            assert_eq!(r.status, 200, "a query string does not change the path");
        } else {
            assert_eq!(r.raw, unknown, "{path}");
        }
    }
}
