//! CORS for `/api`, the access log of the API, and the limits and headers of the whole server (the `bulwark` crate).

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, HOST,
    ORIGIN, VARY,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bulwark::{
    ClientAddress, Guard, Limit, ProxyTrust, RateLimiter, Refusal, Rule, SecurityHeaders,
};

use crate::auth::Principal;
use crate::config::Config;
use crate::error::{ApiError, MAX_BODY_BYTES};
use crate::web;

// ---------------------------------------------------------------------- CORS

/// Lets browsers on the configured origins call `/api`. The list lives in the configuration, not in handlers.
///
/// * An origin that matches a pattern gets the CORS headers, and a preflight is answered at once.
/// * A request from the same origin as the server (the bundled web board) needs no CORS and passes.
/// * Any other origin is refused with 403, as the Java version did.
pub async fn cors(
    State(patterns): State<Arc<Vec<String>>>,
    request: Request,
    next: Next,
) -> Response {
    if !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }
    let Some(origin) = request
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return next.run(request).await;
    };
    let allowed = logbook::branch!(
        "cors.origin_listed",
        patterns
            .iter()
            .any(|pattern| origin_matches(pattern, &origin)),
        origin = origin.as_str()
    );
    let same_origin = logbook::branch!(
        "cors.origin_is_this_server",
        request
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|host| {
                origin
                    .strip_prefix("http://")
                    .or(origin.strip_prefix("https://"))
                    == Some(host)
            }),
        origin = origin.as_str()
    );
    if !allowed && !same_origin {
        tracing::warn!("CORS: refused a request from the origin {origin}");
        return (StatusCode::FORBIDDEN, "Invalid CORS request").into_response();
    }

    let preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(ACCESS_CONTROL_REQUEST_METHOD);
    let asked_headers = request
        .headers()
        .get(ACCESS_CONTROL_REQUEST_HEADERS)
        .cloned();

    let mut response = if preflight {
        StatusCode::OK.into_response()
    } else {
        next.run(request).await
    };
    if allowed {
        let headers = response.headers_mut();
        if let Ok(value) = HeaderValue::from_str(&origin) {
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        headers.append(VARY, HeaderValue::from_static("Origin"));
        if preflight {
            headers.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET,POST,PUT,PATCH,DELETE,OPTIONS"),
            );
            if let Some(asked) = asked_headers {
                headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, asked);
            }
            headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("3600"));
        }
    }
    response
}

/// Does `origin` match `pattern`? `*` stands for anything. At the end of a pattern after a colon (`http://localhost:*`)
/// it stands for a port, so only digits match there.
pub fn origin_matches(pattern: &str, origin: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(":*") {
        return origin
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    }
    if !pattern.contains('*') {
        return pattern == origin;
    }
    // A general `*`: split on it and require the pieces in order, anchored at both ends.
    let pieces: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (pieces[0], pieces[pieces.len() - 1]);
    if !origin.starts_with(first)
        || !origin.ends_with(last)
        || origin.len() < first.len() + last.len()
    {
        return false;
    }
    let mut rest = &origin[first.len()..origin.len() - last.len()];
    for piece in &pieces[1..pieces.len() - 1] {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    true
}

// ---------------------------------------------------------------------- limits and headers

/// Whose word is taken for the caller's address: nginx's, when the settings say there is one.
pub fn proxy_trust(config: &Config) -> ProxyTrust {
    if config.public_facing {
        ProxyTrust::Local
    } else {
        ProxyTrust::None
    }
}

/// What every request passes first, and the headers on every answer.
pub fn guard(config: &Config) -> Guard {
    let mut guard = Guard::new()
        .body_limit(MAX_BODY_BYTES)
        .headers(
            SecurityHeaders::new()
                .page_policy(&board_policy(config))
                .hsts(config.public_facing.then_some("max-age=31536000")),
        )
        .answer(|refusal, _| ApiError::Refused(refusal.clone()).into_response());
    if config.listens_locally_only() {
        // A private server often has sign-in off. Without this, any web page its owner visits could point its own name at
        // this machine and use the API as if it were the board.
        guard = guard.only_hosts(&["localhost", "127.0.0.1", "[::1]", &config.bind_address]);
    }
    if config.rate_limits {
        // Generous on purpose: a school or a chess club is one address. What costs a lot is limited per person, below.
        guard = guard.limit(
            Rule::new("api", Limit::per_second(20).burst(100))
                .under("/api/")
                .except("/api/v1/health"),
        );
    }
    guard
}

/// The board may run its own script, talk to this server and to the IAM service, and nothing else.
fn board_policy(config: &Config) -> String {
    // Only scheme, host and port: a path in a policy would have to match exactly.
    let sign_in = config
        .iam
        .issuer
        .as_deref()
        .and_then(|issuer| {
            let (scheme, rest) = issuer.trim().split_once("://")?;
            Some(format!(" {scheme}://{}", rest.split('/').next()?))
        })
        .unwrap_or_default();
    format!(
        "default-src 'none'; script-src 'self' {}; style-src 'self'; img-src 'self' data:; connect-src 'self'{sign_in}; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        bulwark::inline_script_hashes(&web::index_html())
    )
}

/// The calls that make Stockfish or the database work hard, counted for each person (each address while sign-in is off).
pub struct CostlyCalls {
    engine: RateLimiter,
    imports: RateLimiter,
}

impl Default for CostlyCalls {
    fn default() -> CostlyCalls {
        CostlyCalls {
            engine: RateLimiter::new(Limit::per_second(2).burst(30)),
            imports: RateLimiter::new(Limit::per_minute(6).burst(10)),
        }
    }
}

impl CostlyCalls {
    fn limiter_for(&self, method: &Method, path: &str) -> Option<&RateLimiter> {
        if method != Method::POST {
            return None;
        }
        match path.rsplit('/').next()? {
            "moves" | "engine-move" | "analysis" | "review" => Some(&self.engine),
            "imports" => Some(&self.imports),
            _ => None,
        }
    }
}

/// Installed behind the sign-in check, so the person is known.
pub async fn limit_costly_calls(
    State(calls): State<Arc<CostlyCalls>>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(limiter) = calls.limiter_for(request.method(), request.uri().path()) {
        let extensions = request.extensions();
        let key = match extensions.get::<Principal>() {
            Some(person) => format!("person:{}", person.subject),
            None => format!(
                "address:{:?}",
                extensions
                    .get::<ClientAddress>()
                    .and_then(|c| c.0)
                    .map(bulwark::network)
            ),
        };
        if let Err(retry_after) = limiter.check(&key) {
            return ApiError::Refused(Refusal::TooMany { retry_after }).into_response();
        }
    }
    next.run(request).await
}

// ---------------------------------------------------------------------- the access log

/// The access log of the API: one line per `/api` call with its time, to the access log file (not the console). The
/// framework does the work; this says which calls to leave out, when to call one slow, and how to name the person.
///
/// A health check that succeeds quickly is left out, because the web board asks every few seconds and would drown the file.
pub fn access_log(slow_ms: u64) -> logbook::http::AccessLog {
    logbook::http::AccessLog::new()
        .only_under("/api/")
        .slow(Duration::from_millis(slow_ms))
        .quiet_path("/api/v1/health")
        .who(|response| {
            response
                .extensions()
                .get::<Principal>()
                .map(|p| logbook::http::User {
                    id: p.subject.clone(),
                    name: p.name.clone(),
                })
        })
}

#[cfg(test)]
mod tests {
    use super::origin_matches;

    #[test]
    fn a_port_wildcard_matches_only_digits() {
        assert!(origin_matches(
            "http://localhost:*",
            "http://localhost:5173"
        ));
        assert!(origin_matches("http://[::1]:*", "http://[::1]:8080"));
        assert!(!origin_matches("http://localhost:*", "http://localhost"));
        assert!(!origin_matches(
            "http://localhost:*",
            "http://localhost:80.evil.example"
        ));
        assert!(!origin_matches(
            "http://localhost:*",
            "http://localhostx:80"
        ));
        assert!(!origin_matches("http://localhost:*", "http://evil.example"));
    }

    #[test]
    fn exact_and_general_wildcard_patterns() {
        assert!(origin_matches(
            "https://chess.example",
            "https://chess.example"
        ));
        assert!(!origin_matches(
            "https://chess.example",
            "https://chess.example.evil"
        ));
        assert!(origin_matches(
            "https://*.example.com",
            "https://play.example.com"
        ));
        assert!(!origin_matches(
            "https://*.example.com",
            "https://example.org"
        ));
        assert!(origin_matches("*", "https://anything"));
    }
}
