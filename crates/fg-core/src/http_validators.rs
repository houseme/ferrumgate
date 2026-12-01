//! Entity-tag comparison shared by HTTP asset handlers.

/// Tests one If-None-Match field against the validator of an existing representation.
pub fn weak_etag_matches(value: &[u8], etag: &[u8]) -> bool {
    value.trim_ascii() == b"*" || weak_etag_list_matches(value, etag).unwrap_or(false)
}

/// Checks a list of entity tags, returning `None` for malformed lists.
pub fn weak_etag_list_matches(value: &[u8], etag: &[u8]) -> Option<bool> {
    let etag = etag.strip_prefix(b"W/").unwrap_or(etag);
    etag_list_matches(value, |tag| tag.strip_prefix(b"W/").unwrap_or(tag) == etag)
}

/// Applies strong comparison to an entity tag list, even when a strong tag is unavailable.
pub fn strong_etag_list_matches(value: &[u8], etag: Option<&[u8]>) -> Option<bool> {
    let etag = etag.filter(|tag| !tag.starts_with(b"W/"));
    etag_list_matches(value, |tag| Some(tag) == etag)
}

fn etag_list_matches(value: &[u8], compare: impl Fn(&[u8]) -> bool) -> Option<bool> {
    let mut remaining = value.trim_ascii();
    let mut matched = false;
    let mut found = false;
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
        let length = remaining.len() - tag.len() + end + 2;
        matched |= compare(&remaining[..length]);
        found = true;
        remaining = suffix;
    }
    found.then_some(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_comparison_requires_two_strong_tags() {
        assert_eq!(
            strong_etag_list_matches(b"W/\"same\", \"same\"", Some(b"\"same\"")),
            Some(true)
        );
        assert_eq!(
            strong_etag_list_matches(b"W/\"same\"", Some(b"\"same\"")),
            Some(false)
        );
        assert_eq!(
            strong_etag_list_matches(b"\"same\"", Some(b"W/\"same\"")),
            Some(false)
        );
        assert_eq!(strong_etag_list_matches(b"\"same\"", None), Some(false));
        assert_eq!(strong_etag_list_matches(b" , ", None), None);
    }
}
