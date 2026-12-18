//! Fixed response builders. Every response the server writes comes from here, so all of them carry the same
//! security headers and none echoes anything from the request.

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use hyper::{Response, StatusCode};

pub(crate) type Body = Full<Bytes>;

/// The headers on every response.
const SECURITY_HEADERS: [(HeaderName, &str); 3] = [
    (CACHE_CONTROL, "no-store"),
    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (REFERRER_POLICY, "no-referrer"),
];

fn add_security_headers(headers: &mut HeaderMap) {
    for (name, value) in SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// A JSON response with a fixed body.
pub(crate) fn json(status: StatusCode, body: &'static [u8]) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    add_security_headers(headers);
    response
}

pub(crate) fn not_found() -> Response<Body> {
    json(StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#)
}

pub(crate) fn method_not_allowed(allow: &'static str) -> Response<Body> {
    let mut response = json(StatusCode::METHOD_NOT_ALLOWED, br#"{"error":"method_not_allowed"}"#);
    response.headers_mut().insert(ALLOW, HeaderValue::from_static(allow));
    response
}

pub(crate) fn bad_request() -> Response<Body> {
    json(StatusCode::BAD_REQUEST, br#"{"error":"bad_request"}"#)
}

pub(crate) fn payload_too_large() -> Response<Body> {
    json(StatusCode::PAYLOAD_TOO_LARGE, br#"{"error":"payload_too_large"}"#)
}

pub(crate) fn unsupported_media_type() -> Response<Body> {
    json(StatusCode::UNSUPPORTED_MEDIA_TYPE, br#"{"error":"unsupported_media_type"}"#)
}
