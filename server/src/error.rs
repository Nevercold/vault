use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use vault_protocol::{ErrorCode, Failure};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request rejected: {0:?}")]
    Rejected(ErrorCode),
    #[error("database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Rejected(code)
    }
}

impl From<vault_state::Error> for Error {
    fn from(_: vault_state::Error) -> Self {
        Error::Rejected(ErrorCode::Invalid)
    }
}

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        Error::Rejected(match error {
            vault_crypto::Error::InvalidLogin => ErrorCode::Unauthorized,
            _ => ErrorCode::Invalid,
        })
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let code = match self {
            Error::Rejected(code) => code,
            other => {
                tracing::error!("{other}");
                ErrorCode::Internal
            }
        };
        let status = match code {
            ErrorCode::Malformed | ErrorCode::Invalid => StatusCode::BAD_REQUEST,
            ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorCode::FreshLoginRequired
            | ErrorCode::ReconcileRequired
            | ErrorCode::AccountBlocked
            | ErrorCode::Forbidden
            | ErrorCode::RegistrationClosed => StatusCode::FORBIDDEN,
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::Taken | ErrorCode::Conflict => StatusCode::CONFLICT,
            ErrorCode::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::LoginRequired | ErrorCode::UnknownProvider => StatusCode::FORBIDDEN,
            ErrorCode::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
            ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(Failure { error: code })).into_response()
    }
}
