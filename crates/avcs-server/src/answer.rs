//! What the protocol answers, before it becomes HTTP.

use avcs_store::StoreError;
use axum::body::Bytes;
use serde_json::{Value as Json, json};

use crate::errors::{Failure, Kind};

/// All that a client learns when the repository cannot be used.
pub(crate) const UNUSABLE: &str = "the repository could not be read or written";

/// A status and a JSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The body, as JSON text. Clones share it.
    pub body: Bytes,
    /// Seconds for the `Retry-After` header.
    pub retry_after: Option<u64>,
    /// The `ETag` header.
    pub etag: Option<String>,
    /// What went wrong, for the log only.
    pub(crate) fault: Option<(Kind, String)>,
}

impl Answer {
    /// Success.
    pub fn ok(body: Json) -> Self {
        Self::text(body.to_string())
    }

    /// Success, with a body that is JSON already.
    pub fn text(body: String) -> Self {
        Self {
            status: 200,
            body: body.into(),
            retry_after: None,
            etag: None,
            fault: None,
        }
    }

    /// A refusal with a reason.
    pub fn error(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": reason.into() }).to_string().into(),
            retry_after: None,
            etag: None,
            fault: None,
        }
    }

    /// Something is wrong with the server or what it stores: `why` is for the operator.
    pub(crate) fn fault(status: u16, reason: &str, why: String) -> Self {
        Self {
            fault: Some((Kind::Other, why)),
            ..Self::error(status, reason)
        }
    }

    /// The request asks for more than `limit` allows.
    pub fn too_large(limit: &str, max: usize) -> Self {
        Self {
            status: 413,
            body: json!({ "error": format!("{limit} exceeds {max}"), "limit": limit, "max": max })
                .to_string()
                .into(),
            retry_after: None,
            etag: None,
            fault: None,
        }
    }

    /// Nothing is wrong with the request, but it has to be sent again later.
    pub fn again(status: u16, reason: &str, seconds: u64) -> Self {
        Self {
            retry_after: Some(seconds),
            ..Self::error(status, reason)
        }
    }

    /// There is no such thing here. To a client this means: do without.
    pub fn not_found() -> Self {
        Self::error(404, "not found")
    }
}

impl From<StoreError> for Answer {
    fn from(e: StoreError) -> Self {
        Failure::from(e).into()
    }
}

impl From<Failure> for Answer {
    /// Paths are for the log only.
    fn from(Failure { kind, error }: Failure) -> Self {
        match error {
            StoreError::LockTimeout(_) => Self::again(503, "the repository is busy", 5),
            e => Self {
                fault: Some((kind, e.to_string())),
                ..Self::error(500, UNUSABLE)
            },
        }
    }
}
