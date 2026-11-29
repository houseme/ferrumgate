use crate::config::canonical_host;

pub(crate) fn normalize(raw: &str) -> Option<String> {
    if !raw.contains('*') {
        return canonical_host(raw).map(|host| host.into_owned());
    }
    if raw.bytes().filter(|&byte| byte == b'*').count() != 1 {
        return None;
    }
    let pattern = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if pattern.ends_with('.') {
        return None;
    }
    let check = pattern.replace('*', "x");
    canonical_host(&check)?;
    Some(pattern)
}

pub(crate) fn wildcard_capture<'a>(pattern: &str, host: &'a str) -> Option<&'a str> {
    let (prefix, suffix) = pattern.split_once('*')?;
    let middle = host.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if (prefix.is_empty() && suffix.starts_with('.'))
        || (suffix.is_empty() && prefix.ends_with('.'))
    {
        return (!middle.is_empty()).then_some(middle);
    }
    if prefix.ends_with('.') && suffix.starts_with('.') && middle.is_empty() {
        return None;
    }
    (pattern == "*" || !middle.contains('.')).then_some(middle)
}
