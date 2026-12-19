//! The one error shape of the API: `{"error": {"code": ..., "message": ...}}`. Messages are the fixed sentences of
//! [`ToolFailure`]; nothing from the database, the request or an internal error is ever echoed.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use limes_query::ToolFailure;
use serde_json::json;

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
        }
    }

    pub fn not_found() -> Self {
        Self::from(ToolFailure::NotFound)
    }

    pub fn invalid(message: &'static str) -> Self {
        Self::from(ToolFailure::Invalid(message))
    }

    pub fn unauthenticated() -> Self {
        Self::from(ToolFailure::Unauthenticated)
    }
}

impl From<ToolFailure> for ApiError {
    fn from(failure: ToolFailure) -> Self {
        let status = match failure {
            ToolFailure::NotFound => StatusCode::NOT_FOUND,
            ToolFailure::Forbidden => StatusCode::FORBIDDEN,
            ToolFailure::Invalid(_) => StatusCode::BAD_REQUEST,
            ToolFailure::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            ToolFailure::Unauthenticated => StatusCode::UNAUTHORIZED,
            ToolFailure::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, failure.code(), failure.message())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({"error": {"code": self.code, "message": self.message}}));
        let mut response = (self.status, body).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}
