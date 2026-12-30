use alloc::{format, string::String};

pub fn expand_home(path: &str, home: &str) -> String {
    match path.strip_prefix("~/") {
        Some(path) => format!("{home}/{path}"),
        None => path.into(),
    }
}

pub fn matches_host(pattern: &str, host: &str) -> bool {
    let pattern = pattern.as_bytes();
    let host = host.as_bytes();
    let (mut p, mut h) = (0, 0);
    let mut star = None;
    while h < host.len() {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            star = Some((p, h));
        } else if pattern.get(p).is_some_and(|ch| *ch == b'?' || ch.eq_ignore_ascii_case(&host[h])) {
            p += 1;
            h += 1;
        } else if let Some((next, fallback)) = star {
            p = next;
            h = fallback + 1;
            star = Some((p, h));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&ch| ch == b'*')
}

pub fn matches_list<'a>(patterns: impl Iterator<Item = &'a str>, host: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if let Some(negative) = pattern.strip_prefix('!') {
            if matches_host(negative, host) {
                return false;
            }
        } else if matches_host(pattern, host) {
            matched = true;
        }
    }
    matched
}
