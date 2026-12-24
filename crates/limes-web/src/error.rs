//! The one error type of the handlers. Clients only ever see a generic page; the cause goes to the log.

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use limes_auth::session::SessionError;
use limes_db::DbError;

use crate::views::{self, Page};

#[derive(Debug)]
pub enum AppError {
    /// Something broke on our side (database, template, random source). Details are logged, not shown.
    Internal,
    /// The request was refused (CSRF token, cross-site request). Always the same page.
    Forbidden,
    /// The request could not be parsed (form, query or path). The status is axum's; the body is generic.
    BadRequest(StatusCode),
    /// Too many requests from this address.
    RateLimited,
    /// A lock was not granted in time; the client can retry.
    Busy,
    /// A handler ran for a route whose policy did not provide what it needs. A programming error; fails closed.
    MissingPolicy,
}

impl From<DbError> for AppError {
    fn from(error: DbError) -> Self {
        if matches!(error, DbError::Busy) {
            tracing::warn!(%error, "database busy while handling a request");
            return Self::Busy;
        }
        tracing::error!(%error, "database error while handling a request");
        Self::Internal
    }
}

impl From<limes_graph::GraphError> for AppError {
    fn from(error: limes_graph::GraphError) -> Self {
        tracing::error!(%error, "graph error while handling a request");
        Self::Internal
    }
}

impl From<SessionError> for AppError {
    fn from(error: SessionError) -> Self {
        tracing::error!(%error, "session error while handling a request");
        Self::Internal
    }
}

impl From<askama::Error> for AppError {
    fn from(error: askama::Error) -> Self {
        tracing::error!(%error, "template rendering failed");
        Self::Internal
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden => views::forbidden(Page::anonymous()),
            Self::MissingPolicy => {
                tracing::error!("a handler ran without the policy it depends on");
                views::message_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Page::anonymous(),
                    "Something went wrong",
                    "The request could not be completed.",
                )
            }
            Self::BadRequest(status) => views::message_page(
                status,
                Page::anonymous(),
                "Request not understood",
                "The request could not be processed.",
            ),
            Self::RateLimited => views::message_page(
                StatusCode::TOO_MANY_REQUESTS,
                Page::anonymous(),
                "Too many requests",
                "Wait a few minutes and try again.",
            ),
            Self::Busy => (
                [(header::RETRY_AFTER, "5")],
                views::message_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Page::anonymous(),
                    "Busy",
                    "Try again in a few seconds.",
                ),
            )
                .into_response(),
            Self::Internal => views::message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                Page::anonymous(),
                "Something went wrong",
                "The request could not be completed.",
            ),
        }
    }
}
