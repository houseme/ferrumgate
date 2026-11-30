//! Entity-tag comparison shared by HTTP asset handlers.

/// Tests one If-None-Match field against the validator of an existing representation.
pub fn weak_etag_matches(value: &[u8], etag: &[u8]) -> bool {
    let mut remaining = value.trim_ascii();
    if remaining == b"*" {
        return true;
    }
    let etag = etag.strip_prefix(b"W/").unwrap_or(etag);
    let mut matched = false;
    while !remaining.is_empty() {
        if let Some(rest) = remaining.strip_prefix(b",") {
            remaining = rest.trim_ascii_start();
            continue;
        }
        let tag = remaining.strip_prefix(b"W/").unwrap_or(remaining);
        let Some(opaque) = tag.strip_prefix(b"\"") else {
            return false;
        };
        // Commas inside a quoted opaque tag are part of that tag.
        let Some(end) = opaque.iter().position(|&byte| byte == b'"') else {
            return false;
        };
        let suffix = opaque[end + 1..].trim_ascii_start();
        if !suffix.is_empty() && !suffix.starts_with(b",") {
            return false;
        }
        matched |= &tag[..end + 2] == etag;
        remaining = suffix;
    }
    matched
}
