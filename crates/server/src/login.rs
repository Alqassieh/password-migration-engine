//! POST /login: every input check runs before any engine work, and the answer is only the `PublicOutcome`.

use crate::http::{self, Body};
use engine::auth::Engine;
use engine::policy::{public_result, PublicOutcome};
use engine::store::{Store, AUDIT_USERNAME_MAX_BYTES};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use hyper::{Request, Response, StatusCode};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest accepted request body.
pub const BODY_LIMIT_BYTES: usize = 4096;

/// The longest accepted username: the audit cap, so an audited name is never cut.
pub const USERNAME_MAX_BYTES: usize = AUDIT_USERNAME_MAX_BYTES;

/// The longest accepted password.
pub const PASSWORD_MAX_BYTES: usize = 256;

/// The login request body. Deliberately no `Debug`, so the password cannot be printed by accident.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    username: String,
    password: String,
}

/// Why a request was refused before any engine work.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    BadRequest,
    TooLarge,
    UnsupportedMediaType,
}

impl Refusal {
    fn response(self) -> Response<Body> {
        match self {
            Refusal::BadRequest => http::bad_request(),
            Refusal::TooLarge => http::payload_too_large(),
            Refusal::UnsupportedMediaType => http::unsupported_media_type(),
        }
    }
}

/// Checks the request, runs the login on the blocking pool and answers with the public outcome only.
pub(crate) async fn handle<S>(req: Request<Incoming>, peer: SocketAddr, engine: Arc<Engine<S>>) -> Response<Body>
where
    S: Store + Send + Sync + 'static,
{
    let credentials = match read_credentials(req).await {
        Ok(c) => c,
        Err(refusal) => return refusal.response(),
    };
    // The TCP peer, never a header. `::ffff:a.b.c.d` becomes `a.b.c.d`, so one client has one key.
    let ip = peer.ip().to_canonical().to_string();
    let Some(now) = unix_now() else {
        return respond(PublicOutcome::Unavailable);
    };
    let joined = tokio::task::spawn_blocking(move || {
        let result = engine.login(&credentials.username, &credentials.password, &ip, now);
        public_result(&result, now)
    })
    .await;
    // A panic in the blocking task is an unavailable store, not a detail for the client.
    respond(joined.unwrap_or(PublicOutcome::Unavailable))
}

/// The only constructor of /login answers after the engine ran. The bodies are constants, so one outcome always
/// gives the same bytes; the internal `retry_at`, scope, state and hash never reach this function.
fn respond(outcome: PublicOutcome) -> Response<Body> {
    match outcome {
        PublicOutcome::Success => http::json(StatusCode::OK, br#"{"result":"success"}"#),
        PublicOutcome::Denied => http::json(StatusCode::UNAUTHORIZED, br#"{"result":"denied"}"#),
        PublicOutcome::TooManyAttempts { retry_after } => {
            let mut response = http::json(StatusCode::TOO_MANY_REQUESTS, br#"{"result":"too_many_attempts"}"#);
            response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after.max(1)));
            response
        }
        PublicOutcome::Unavailable => http::json(StatusCode::SERVICE_UNAVAILABLE, br#"{"result":"unavailable"}"#),
    }
}

/// Seconds since the Unix epoch, or `None` if the clock is before it.
pub(crate) fn unix_now() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Content-Type, then the declared length, then the body (at most `BODY_LIMIT_BYTES`), then the JSON and its lengths.
async fn read_credentials(req: Request<Incoming>) -> Result<Credentials, Refusal> {
    check_content_type(req.headers())?;
    check_declared_length(req.headers())?;
    let body = Limited::new(req.into_body(), BODY_LIMIT_BYTES).collect().await.map_err(|e| {
        if e.downcast_ref::<LengthLimitError>().is_some() {
            Refusal::TooLarge
        } else {
            Refusal::BadRequest
        }
    })?;
    parse_credentials(&body.to_bytes())
}

/// Exactly one Content-Type, `application/json`, optionally with `charset=utf-8` (case-insensitive).
fn check_content_type(headers: &HeaderMap) -> Result<(), Refusal> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Refusal::UnsupportedMediaType);
    };
    let value = value.to_str().map_err(|_| Refusal::UnsupportedMediaType)?;
    let mut parts = value.split(';').map(str::trim);
    let media_type_ok = parts.next().is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
    let params_ok = parts.all(|p| p.eq_ignore_ascii_case("charset=utf-8"));
    if media_type_ok && params_ok {
        Ok(())
    } else {
        Err(Refusal::UnsupportedMediaType)
    }
}

/// Refuses a declared Content-Length over the limit before reading anything. (hyper itself refuses a malformed
/// or conflicting Content-Length.)
fn check_declared_length(headers: &HeaderMap) -> Result<(), Refusal> {
    let Some(value) = headers.get(CONTENT_LENGTH) else {
        return Ok(());
    };
    let length: u64 = value.to_str().ok().and_then(|v| v.trim().parse().ok()).ok_or(Refusal::BadRequest)?;
    if length > BODY_LIMIT_BYTES as u64 {
        Err(Refusal::TooLarge)
    } else {
        Ok(())
    }
}

/// Parses `{"username": ..., "password": ...}`: no other field, no duplicate, both strings, lengths in range.
/// The serde error is dropped on purpose: its message can quote the input, including the password.
fn parse_credentials(body: &[u8]) -> Result<Credentials, Refusal> {
    // A derived struct would also accept a JSON array (`["name","pw"]`); only an object is a valid request.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err(Refusal::BadRequest);
    }
    let credentials: Credentials = serde_json::from_slice(body).map_err(|_| Refusal::BadRequest)?;
    let username_ok = (1..=USERNAME_MAX_BYTES).contains(&credentials.username.len());
    let password_ok = (1..=PASSWORD_MAX_BYTES).contains(&credentials.password.len());
    if username_ok && password_ok {
        Ok(credentials)
    } else {
        Err(Refusal::BadRequest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(*name, HeaderValue::from_static(value));
        }
        h
    }

    #[test]
    fn content_type_must_be_exactly_one_application_json() {
        for ok in ["application/json", "Application/JSON", "application/json; charset=utf-8", "application/json;charset=UTF-8"] {
            assert_eq!(check_content_type(&headers(&[("content-type", ok)])), Ok(()), "{ok}");
        }
        for bad in ["text/plain", "application/json; charset=latin1", "application/jsonx", "application/x-www-form-urlencoded", ""] {
            assert_eq!(check_content_type(&headers(&[("content-type", bad)])), Err(Refusal::UnsupportedMediaType), "{bad}");
        }
        assert_eq!(check_content_type(&headers(&[])), Err(Refusal::UnsupportedMediaType));
        let two = headers(&[("content-type", "application/json"), ("content-type", "application/json")]);
        assert_eq!(check_content_type(&two), Err(Refusal::UnsupportedMediaType));
    }

    #[test]
    fn declared_length_over_the_limit_is_too_large() {
        assert_eq!(check_declared_length(&headers(&[])), Ok(()));
        assert_eq!(check_declared_length(&headers(&[("content-length", "4096")])), Ok(()));
        assert_eq!(check_declared_length(&headers(&[("content-length", "4097")])), Err(Refusal::TooLarge));
        assert_eq!(check_declared_length(&headers(&[("content-length", "x")])), Err(Refusal::BadRequest));
    }

    #[test]
    fn credentials_need_exactly_two_strings_within_the_limits() {
        let ok = parse_credentials(br#"{"username":"alice","password":"pw"}"#).ok().map(|c| (c.username, c.password));
        assert_eq!(ok, Some(("alice".to_string(), "pw".to_string())));
        let long_name = format!(r#"{{"username":"{}","password":"pw"}}"#, "a".repeat(USERNAME_MAX_BYTES + 1));
        let max_name = format!(r#"{{"username":"{}","password":"pw"}}"#, "a".repeat(USERNAME_MAX_BYTES));
        let long_pw = format!(r#"{{"username":"a","password":"{}"}}"#, "p".repeat(PASSWORD_MAX_BYTES + 1));
        let max_pw = format!(r#"{{"username":"a","password":"{}"}}"#, "p".repeat(PASSWORD_MAX_BYTES));
        assert!(parse_credentials(max_name.as_bytes()).is_ok() && parse_credentials(max_pw.as_bytes()).is_ok());
        for bad in [
            long_name.as_str(),
            long_pw.as_str(),
            r#"{"username":"","password":"pw"}"#,
            r#"{"username":"a","password":""}"#,
            r#"{"username":"a"}"#,
            r#"{"username":"a","password":"pw","admin":true}"#,
            r#"{"username":"a","password":"pw","password":"other"}"#,
            r#"{"username":1,"password":"pw"}"#,
            r#"["a","pw"]"#,
            "not json",
            "",
        ] {
            assert!(matches!(parse_credentials(bad.as_bytes()), Err(Refusal::BadRequest)), "{bad}");
        }
        assert!(matches!(parse_credentials(b"{\"username\":\"a\",\"password\":\"\xff\"}"), Err(Refusal::BadRequest)));
    }

    #[test]
    fn each_public_outcome_has_one_fixed_answer() {
        let cases = [
            (PublicOutcome::Success, 200, None),
            (PublicOutcome::Denied, 401, None),
            (PublicOutcome::TooManyAttempts { retry_after: 7 }, 429, Some("7")),
            (PublicOutcome::TooManyAttempts { retry_after: 0 }, 429, Some("1")),
            (PublicOutcome::Unavailable, 503, None),
        ];
        for (outcome, status, retry) in cases {
            let r = respond(outcome);
            assert_eq!(r.status().as_u16(), status);
            assert_eq!(r.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok()), retry);
        }
    }
}
