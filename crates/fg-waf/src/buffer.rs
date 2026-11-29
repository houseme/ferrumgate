//! Request body buffering and skip strategy (WP-55 §3.3 & §6).
//!
//! Handles:
//! - Request body inspection cap (`bodyLimitMb`, default 12.5 MiB, max 1024 MiB)
//! - `reject` (HTTP 413 Payload Too Large) vs `partial` (inspect prefix up to
//!   limit, forward remainder untouched)
//! - `skipBodyPaths` prefix matching (skips body inspection only; headers,
//!   URI, and query parameters are still inspected)
//! - HTTP/2 streaming gRPC bypass (unknown length + `application/grpc`) while
//!   still inspecting fake gRPC sent over HTTP/1.1

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::model::BodyLimitAction;

/// Request body inspection policy derived from an [`crate::model::Instance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyPolicy {
    pub limit_bytes: usize,
    pub action: BodyLimitAction,
    pub skip_body_paths: Vec<String>,
}

impl BodyPolicy {
    pub fn new(limit_bytes: usize, action: BodyLimitAction, skip_body_paths: Vec<String>) -> Self {
        Self {
            limit_bytes,
            action,
            skip_body_paths,
        }
    }
}

/// Reason a request's body was excluded from WAF & SafeLine body inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodySkipReason {
    /// Request path matched a configured `skipBodyPaths` prefix.
    SkipBodyPath,
    /// HTTP/2 gRPC request with unknown body length (`Content-Length` absent).
    GrpcStreaming,
    /// Caller explicitly marked `skip_body = true`.
    ExplicitSkip,
}

impl BodySkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkipBodyPath => "skip_body_path",
            Self::GrpcStreaming => "grpc_streaming",
            Self::ExplicitSkip => "explicit_skip",
        }
    }
}

/// Outcome of applying [`BodyPolicy`] to a buffered request body slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyDecision {
    /// Inspect `inspected`; `remainder` holds uninspected trailing bytes
    /// (non-empty only when `BodyLimitAction::Partial` truncated the body)
    /// that MUST be forwarded untouched to the upstream backend.
    Inspect {
        inspected: Vec<u8>,
        remainder: Vec<u8>,
        truncated: bool,
    },
    /// Body inspection skipped; the entire body is forwarded untouched while
    /// headers, URI, and query parameters are still inspected.
    Skipped { reason: BodySkipReason },
    /// Body exceeded `limit` under `BodyLimitAction::Reject` -> return HTTP 413.
    RejectTooLarge { limit: usize, observed: usize },
}

/// Streaming variant of [`BodyDecision`] for [`AsyncRead`] request bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsyncBodyDecision {
    /// `inspected` bytes were buffered for inspection. When `truncated` is
    /// `true` (`Partial` mode), any remaining bytes are still unread in the
    /// caller's `AsyncRead` stream so the proxy can forward `inspected`
    /// followed directly by the rest of the stream untouched.
    Inspect { inspected: Vec<u8>, truncated: bool },
    /// Body inspection skipped without reading from the stream.
    Skipped { reason: BodySkipReason },
    /// Body exceeded `limit` under `BodyLimitAction::Reject` -> return HTTP 413.
    RejectTooLarge { limit: usize, observed: usize },
}

/// Extracts the path portion of `uri` (before `?`) and checks whether it starts
/// with any configured prefix in `skip_body_paths`.
pub fn should_skip_body_path(uri: &str, skip_body_paths: &[String]) -> bool {
    let path = uri.split_once('?').map_or(uri, |(p, _)| p);
    skip_body_paths
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .any(|prefix| path.starts_with(prefix))
}

/// Returns `true` for streaming gRPC over HTTP/2 with unknown content length.
///
/// Fake gRPC sent over HTTP/1.1 (or requests with a known `Content-Length`)
/// returns `false` and is still inspected normally.
pub fn is_grpc_streaming(protocol: &str, headers: &[(String, String)]) -> bool {
    let proto = protocol.trim();
    let is_h2 = proto.eq_ignore_ascii_case("HTTP/2")
        || proto.eq_ignore_ascii_case("HTTP/2.0")
        || proto.eq_ignore_ascii_case("H2")
        || proto.eq_ignore_ascii_case("H2C");
    if !is_h2 {
        return false;
    }

    let mut is_grpc = false;
    let mut has_content_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-type") {
            let media = value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if media == "application/grpc" || media.starts_with("application/grpc+") {
                is_grpc = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") && !value.trim().is_empty() {
            has_content_length = true;
        }
    }

    is_grpc && !has_content_length
}

fn declared_content_length(headers: &[(String, String)]) -> Option<usize> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
}

/// Determines whether body inspection should be skipped before reading bytes.
pub fn check_body_skip(
    policy: &BodyPolicy,
    protocol: &str,
    uri: &str,
    headers: &[(String, String)],
    explicit_skip: bool,
) -> Option<BodySkipReason> {
    if explicit_skip {
        return Some(BodySkipReason::ExplicitSkip);
    }
    if should_skip_body_path(uri, &policy.skip_body_paths) {
        return Some(BodySkipReason::SkipBodyPath);
    }
    if is_grpc_streaming(protocol, headers) {
        return Some(BodySkipReason::GrpcStreaming);
    }
    None
}

/// Applies [`BodyPolicy`] to an in-memory request body slice.
pub fn prepare_body(
    policy: &BodyPolicy,
    protocol: &str,
    uri: &str,
    headers: &[(String, String)],
    explicit_skip: bool,
    body: &[u8],
) -> BodyDecision {
    if let Some(reason) = check_body_skip(policy, protocol, uri, headers, explicit_skip) {
        return BodyDecision::Skipped { reason };
    }

    let limit = policy.limit_bytes;
    if limit > 0 {
        if policy.action == BodyLimitAction::Reject {
            if let Some(cl) = declared_content_length(headers)
                && cl > limit
            {
                return BodyDecision::RejectTooLarge {
                    limit,
                    observed: cl,
                };
            }
            if body.len() > limit {
                return BodyDecision::RejectTooLarge {
                    limit,
                    observed: body.len(),
                };
            }
        } else if body.len() > limit {
            return BodyDecision::Inspect {
                inspected: body[..limit].to_vec(),
                remainder: body[limit..].to_vec(),
                truncated: true,
            };
        }
    }

    BodyDecision::Inspect {
        inspected: body.to_vec(),
        remainder: Vec::new(),
        truncated: false,
    }
}

/// Applies [`BodyPolicy`] to an [`AsyncRead`] stream without buffering more
/// than `limit + 1` bytes (in `Reject` mode) or `limit` bytes (in `Partial`
/// mode, leaving all trailing bytes untouched in `reader`).
pub async fn buffer_async_body<R: AsyncRead + Unpin>(
    policy: &BodyPolicy,
    protocol: &str,
    uri: &str,
    headers: &[(String, String)],
    explicit_skip: bool,
    reader: &mut R,
) -> io::Result<AsyncBodyDecision> {
    if let Some(reason) = check_body_skip(policy, protocol, uri, headers, explicit_skip) {
        return Ok(AsyncBodyDecision::Skipped { reason });
    }

    let limit = policy.limit_bytes;
    if limit > 0 && policy.action == BodyLimitAction::Reject {
        if let Some(cl) = declared_content_length(headers)
            && cl > limit
        {
            return Ok(AsyncBodyDecision::RejectTooLarge {
                limit,
                observed: cl,
            });
        }
        // Read at most `limit + 1` bytes to detect overflow without unbounded allocation.
        let mut buf = Vec::with_capacity(limit.min(64 * 1024));
        let mut limited = reader.take(limit.saturating_add(1) as u64);
        limited.read_to_end(&mut buf).await?;
        if buf.len() > limit {
            return Ok(AsyncBodyDecision::RejectTooLarge {
                limit,
                observed: buf.len(),
            });
        }
        return Ok(AsyncBodyDecision::Inspect {
            inspected: buf,
            truncated: false,
        });
    }

    if limit > 0 && policy.action == BodyLimitAction::Partial {
        let mut buf = Vec::with_capacity(limit.min(64 * 1024));
        let mut limited = reader.take(limit as u64);
        limited.read_to_end(&mut buf).await?;
        let truncated = buf.len() == limit;
        return Ok(AsyncBodyDecision::Inspect {
            inspected: buf,
            truncated,
        });
    }

    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await?;
    Ok(AsyncBodyDecision::Inspect {
        inspected: buf,
        truncated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_and_partial_modes_on_slice() {
        let reject_policy = BodyPolicy::new(8, BodyLimitAction::Reject, Vec::new());
        assert_eq!(
            prepare_body(
                &reject_policy,
                "HTTP/1.1",
                "/upload",
                &[],
                false,
                b"123456789"
            ),
            BodyDecision::RejectTooLarge {
                limit: 8,
                observed: 9,
            }
        );

        let partial_policy = BodyPolicy::new(8, BodyLimitAction::Partial, Vec::new());
        assert_eq!(
            prepare_body(
                &partial_policy,
                "HTTP/1.1",
                "/upload",
                &[],
                false,
                b"123456789abc"
            ),
            BodyDecision::Inspect {
                inspected: b"12345678".to_vec(),
                remainder: b"9abc".to_vec(),
                truncated: true,
            }
        );
    }

    #[test]
    fn skip_body_paths_and_grpc_streaming() {
        let policy = BodyPolicy::new(
            8,
            BodyLimitAction::Reject,
            vec!["/api/upload".to_owned(), "/remote.php/dav/".to_owned()],
        );
        assert_eq!(
            prepare_body(
                &policy,
                "HTTP/1.1",
                "/api/upload/file?x=1",
                &[],
                false,
                b"0123456789abcdef"
            ),
            BodyDecision::Skipped {
                reason: BodySkipReason::SkipBodyPath
            }
        );

        let grpc_headers = vec![("Content-Type".to_owned(), "application/grpc".to_owned())];
        assert!(is_grpc_streaming("HTTP/2", &grpc_headers));
        assert!(!is_grpc_streaming("HTTP/1.1", &grpc_headers));

        let grpc_with_len = vec![
            ("Content-Type".to_owned(), "application/grpc".to_owned()),
            ("Content-Length".to_owned(), "128".to_owned()),
        ];
        assert!(!is_grpc_streaming("HTTP/2", &grpc_with_len));
    }

    #[tokio::test]
    async fn async_partial_leaves_remainder_in_stream() {
        let payload = b"hello-world-remaining-bytes";
        let mut cursor = std::io::Cursor::new(payload);
        let policy = BodyPolicy::new(5, BodyLimitAction::Partial, Vec::new());
        let decision = buffer_async_body(&policy, "HTTP/1.1", "/up", &[], false, &mut cursor)
            .await
            .expect("buffer");
        assert_eq!(
            decision,
            AsyncBodyDecision::Inspect {
                inspected: b"hello".to_vec(),
                truncated: true,
            }
        );
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).await.expect("read rest");
        assert_eq!(rest, b"-world-remaining-bytes");
    }
}
