//! The one error type of the handlers. Clients only ever see a generic page; the cause goes to the log.

use axum::{
    http::StatusCode,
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
    /// A handler ran for a route whose policy did not provide what it needs. A programming error; fails closed.
    MissingPolicy,
}

impl From<DbError> for AppError {
    fn from(error: DbError) -> Self {
        tracing::error!(%error, "database error while handling a request");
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
            Self::Internal => views::message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                Page::anonymous(),
                "Something went wrong",
                "The request could not be completed.",
            ),
        }
    }
}
