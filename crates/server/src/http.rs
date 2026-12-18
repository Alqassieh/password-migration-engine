//! Fixed response builders. Every response the server writes comes from here, so all of them carry the same
//! security headers and none echoes anything from the request.

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    RETRY_AFTER, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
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

/// The status page's policy: its own script, style and fetch only; nothing inline, no other origin, no framing.
const STATUS_PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; \
     base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A file of the status page: the three security headers, plus the CSP and `X-Frame-Options: DENY`.
pub(crate) fn static_file(content_type: &'static str, body: &'static str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    add_security_headers(headers);
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(STATUS_PAGE_CSP));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// A JSON response with a fixed body.
pub(crate) fn json(status: StatusCode, body: &'static [u8]) -> Response<Body> {
    with_body(status, Bytes::from_static(body))
}

/// A JSON response with a body built for this request (only /admin/status, for an authorized caller).
pub(crate) fn json_owned(status: StatusCode, body: Vec<u8>) -> Response<Body> {
    with_body(status, Bytes::from(body))
}

fn with_body(status: StatusCode, body: Bytes) -> Response<Body> {
    let mut response = Response::new(Full::new(body));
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

/// The one answer for a missing or wrong admin token.
pub(crate) fn unauthorized() -> Response<Body> {
    let mut response = json(StatusCode::UNAUTHORIZED, br#"{"error":"unauthorized"}"#);
    response.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// The admin backoff answer.
pub(crate) fn too_many_requests(retry_after: u64) -> Response<Body> {
    let mut response = json(StatusCode::TOO_MANY_REQUESTS, br#"{"error":"too_many_attempts"}"#);
    response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after.max(1)));
    response
}

pub(crate) fn unavailable() -> Response<Body> {
    json(StatusCode::SERVICE_UNAVAILABLE, br#"{"error":"unavailable"}"#)
}
