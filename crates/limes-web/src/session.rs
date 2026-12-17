//! Session middleware: turns the session cookie into a [`SessionContext`] request extension, when it names a live
//! server-side session. Everything else (who the user is, what they may do) is decided later by the route's policy.

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use limes_auth::session::{self, Session, SessionId};

use crate::{AppState, error::AppError};

/// Requests under this prefix are static files: they never need a session, so they cost no database work.
const STATIC_PREFIX: &str = "/static/";

/// A live session and the id its cookie carried.
#[derive(Clone)]
pub struct SessionContext {
    pub id: SessionId,
    pub session: Session,
}

pub async fn load_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !request.uri().path().starts_with(STATIC_PREFIX)
        && let Some(id) = session_id_from_cookies(request.headers(), state.config.cookie_secure)
    {
        match session::resume(&state.pool, &id).await {
            Ok(Some(live)) => {
                request
                    .extensions_mut()
                    .insert(SessionContext { id, session: live });
            }
            Ok(None) => {}
            Err(error) => return AppError::from(error).into_response(),
        }
    }
    next.run(request).await
}

/// The first cookie with the session cookie's name, if its value has the shape of a session id.
fn session_id_from_cookies(headers: &HeaderMap, is_secure: bool) -> Option<SessionId> {
    let wanted = session::cookie_name(is_secure);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .and_then(|(_, value)| SessionId::parse(value))
}

/// Seconds since the Unix epoch, for the signed login tokens. A clock before 1970 counts as 0 (tokens then expire
/// at once, which fails closed).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A `Set-Cookie` header value for the given cookie text from `limes_auth::session`.
pub fn cookie_header(cookie: &str) -> Result<HeaderValue, AppError> {
    HeaderValue::from_str(cookie).map_err(|_| AppError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookie: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.append(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        map
    }

    #[test]
    fn only_the_named_cookie_with_a_well_formed_value_counts() {
        let id = "ab".repeat(32);
        let found =
            session_id_from_cookies(&headers(&format!("theme=dark; limes_session={id}")), false);
        assert_eq!(found.unwrap().as_str(), id);
        assert!(session_id_from_cookies(&headers(&format!("limes_session={id}")), true).is_none());
        assert!(session_id_from_cookies(&headers("limes_session=short"), false).is_none());
        assert!(session_id_from_cookies(&HeaderMap::new(), false).is_none());
    }
}
