//! The words of a statement outside its string literals, for the keyword gate.
//!
//! WHY: only text DuckDB certainly reads as a literal is dropped. Comments, quoted identifiers
//! and anything left unclosed are kept, so a misreading can only refuse more.

/// `sql` with each complete `'…'`, `E'…'` and `$tag$…$tag$` literal replaced by a space.
pub(super) fn without_literals(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut kept = 0;
    let mut i = 0;
    while i < bytes.len() {
        let next = bytes.get(i + 1);
        match bytes[i] {
            b'\'' => {
                let escapes = i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && !follows_identifier(bytes, i - 1);
                let Some(end) = string_end(bytes, i, escapes) else {
                    break;
                };
                out.push_str(&sql[kept..i]);
                out.push(' ');
                kept = end;
                i = end;
            }
            b'$' if !follows_identifier(bytes, i) => {
                let Some(tag) = dollar_tag(sql, i) else {
                    i += 1;
                    continue;
                };
                let Some(close) = sql[i + tag.len()..].find(tag) else {
                    break;
                };
                out.push_str(&sql[kept..i]);
                out.push(' ');
                i += 2 * tag.len() + close;
                kept = i;
            }
            b'"' => {
                i = bytes[i + 1..]
                    .iter()
                    .position(|&b| b == b'"')
                    .map_or(bytes.len(), |at| i + at + 2);
            }
            b'-' if next == Some(&b'-') => {
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'/' if next == Some(&b'*') => i = comment_end(bytes, i),
            _ => i += 1,
        }
    }
    out.push_str(&sql[kept..]);
    out
}

fn follows_identifier(bytes: &[u8], at: usize) -> bool {
    at > 0 && {
        let before = bytes[at - 1];
        before.is_ascii_alphanumeric() || before == b'_' || before == b'$' || !before.is_ascii()
    }
}

/// The index after the quote closing the string opened at `start`; `''` stays inside it.
fn string_end(bytes: &[u8], start: usize, escapes: bool) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if escapes => i += 2,
            b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// The `$$` or `$tag$` that starts at `start`, if one does.
fn dollar_tag(sql: &str, start: usize) -> Option<&str> {
    let body = &sql[start + 1..];
    let length = body.find('$')?;
    let tag = &body[..length];
    let named = tag
        .chars()
        .enumerate()
        .all(|(at, c)| c == '_' || c.is_alphabetic() || (at > 0 && c.is_numeric()));
    named.then(|| &sql[start..start + length + 2])
}

/// The index after the block comment opened at `start`; comments nest.
fn comment_end(bytes: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut i = start + 2;
    while i < bytes.len() && depth > 0 {
        match (bytes[i], bytes.get(i + 1)) {
            (b'/', Some(b'*')) => {
                depth += 1;
                i += 2;
            }
            (b'*', Some(b'/')) => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    i
}
