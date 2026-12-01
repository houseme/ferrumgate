//! Entity-tag comparison shared by HTTP asset handlers.

/// Tests one If-None-Match field against the validator of an existing representation.
pub fn weak_etag_matches(value: &[u8], etag: &[u8]) -> bool {
    value.trim_ascii() == b"*" || weak_etag_list_matches(value, etag).unwrap_or(false)
}

/// Checks a list of entity tags, returning `None` for malformed lists.
pub fn weak_etag_list_matches(value: &[u8], etag: &[u8]) -> Option<bool> {
    let mut remaining = value.trim_ascii();
    let etag = etag.strip_prefix(b"W/").unwrap_or(etag);
    let mut matched = false;
    while !remaining.is_empty() {
        if let Some(rest) = remaining.strip_prefix(b",") {
            remaining = rest.trim_ascii_start();
            continue;
        }
        let tag = remaining.strip_prefix(b"W/").unwrap_or(remaining);
        let opaque = tag.strip_prefix(b"\"")?;
        // Commas inside a quoted opaque tag are part of that tag.
        let end = opaque.iter().position(|&byte| byte == b'"')?;
        if opaque[..end]
            .iter()
            .any(|&byte| byte <= b' ' || byte == 0x7f)
        {
            return None;
        }
        let suffix = opaque[end + 1..].trim_ascii_start();
        if !suffix.is_empty() && !suffix.starts_with(b",") {
            return None;
        }
        matched |= &tag[..end + 2] == etag;
        remaining = suffix;
    }
    Some(matched)
}
