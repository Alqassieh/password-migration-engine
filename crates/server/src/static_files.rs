//! The status page: three files compiled into the binary. They hold no secret and need no token, so the page can
//! load before the token is typed; they are gated exactly like /admin/status otherwise: 404 when no usable token
//! is configured, 404 for a non-loopback peer without --admin-allow-remote, and 405 only after those checks.

use crate::admin::admin_peer_allowed;
use crate::http::{self, Body};
use crate::ServeConfig;
use hyper::{Method, Response};
use std::net::SocketAddr;

const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const STYLE_CSS: &str = include_str!("../static/style.css");

/// The content type and body of a static route, or `None` for any other path.
fn file(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/admin/" => Some(("text/html; charset=utf-8", INDEX_HTML)),
        "/admin/app.js" => Some(("text/javascript; charset=utf-8", APP_JS)),
        "/admin/style.css" => Some(("text/css; charset=utf-8", STYLE_CSS)),
        _ => None,
    }
}

pub(crate) fn serve(path: &str, method: &Method, peer: SocketAddr, config: &ServeConfig) -> Response<Body> {
    let Some((content_type, body)) = file(path) else {
        return http::not_found();
    };
    if config.admin_token.is_none() || !admin_peer_allowed(peer.ip(), config.admin_allow_remote) {
        return http::not_found();
    }
    if method != Method::GET {
        return http::method_not_allowed("GET");
    }
    http::static_file(content_type, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_files_are_served() {
        for path in ["/admin/", "/admin/app.js", "/admin/style.css"] {
            assert!(file(path).is_some(), "{path}");
        }
        for path in ["/admin", "/admin/index.html", "/admin/status", "/admin/app.js/", "/admin/../admin/app.js", "/admin/APP.JS"] {
            assert!(file(path).is_none(), "{path}");
        }
    }
}
