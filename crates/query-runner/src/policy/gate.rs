//! Statement-class gate rejecting anything other than a single `SELECT` or `WITH`.
//!
//! Comments, quoted strings/identifiers, and dollar-quoted literals are stripped so a
//! banned keyword inside them does not trigger a false rejection. Warehouses split text
//! into literals and comments differently, so the text is read twice, once the PostgreSQL
//! way and once the MySQL way, and must pass both readings: what one dialect reads as a
//! literal another may run as code. A block comment ends at its first `*/` in both
//! readings, nested or not.

use super::Deny;

const BANNED_KEYWORDS: &[&str] = &[
    "INSERT", "UPDATE", "DELETE", "MERGE", "COPY", "ALTER", "DROP", "CREATE", "GRANT", "REVOKE",
    "TRUNCATE", "VACUUM", "CALL", "DO", "EXECUTE",
];

/// How one dialect splits text into code, literals and comments.
struct Lexer {
    /// `$tag$ … $tag$` is a literal.
    dollar_quotes: bool,
    /// A backslash escapes the next character inside `'…'` and `"…"`.
    backslash_escapes: bool,
    /// `#` starts a comment to the end of the line.
    hash_comments: bool,
    /// `/*! … */` and `/*M! … */` hold code the server runs (MySQL, MariaDB).
    bang_comments_are_code: bool,
}

const READINGS: [Lexer; 2] = [
    Lexer {
        dollar_quotes: true,
        backslash_escapes: false,
        hash_comments: false,
        bang_comments_are_code: false,
    },
    Lexer {
        dollar_quotes: false,
        backslash_escapes: true,
        hash_comments: true,
        bang_comments_are_code: true,
    },
];

/// Rejects any SQL that is not a single `SELECT` or `WITH` statement without
/// write, DDL, or session-mutating keywords.
pub fn gate(sql: &str) -> Result<(), Deny> {
    // WHY: dialects disagree on where a literal ends, so a `;` is refused wherever it is,
    // literal or not, unless it closes the text.
    if let Some(semi) = sql.find(';')
        && !sql[semi + 1..].trim().is_empty()
    {
        return Err(Deny::forbidden());
    }
    for lexer in &READINGS {
        gate_reading(&scan_code(sql, lexer))?;
    }
    Ok(())
}

fn gate_reading(stripped: &str) -> Result<(), Deny> {
    let body = stripped.trim();
    let body = body.strip_suffix(';').unwrap_or(body).trim();
    if body.is_empty() {
        return Err(Deny::forbidden());
    }
    let (first, rest) = first_word(body);
    if !first.eq_ignore_ascii_case("SELECT") && !first.eq_ignore_ascii_case("WITH") {
        return Err(Deny::forbidden());
    }
    let combined = format!("{first} {rest}");
    if contains_banned(&combined) {
        return Err(Deny::forbidden());
    }
    Ok(())
}

fn contains_banned(text: &str) -> bool {
    let upper = text.to_uppercase();
    BANNED_KEYWORDS
        .iter()
        .any(|keyword| contains_word(&upper, keyword))
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(word) {
        let pos = start + offset;
        let before = haystack[..pos]
            .chars()
            .next_back()
            .is_none_or(|ch| !is_word_char(ch));
        let end = pos + word.len();
        let after = haystack[end..]
            .chars()
            .next()
            .is_none_or(|ch| !is_word_char(ch));
        if before && after {
            return true;
        }
        start = end;
    }
    false
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphabetic() || ch.is_numeric() || ch == '_'
}

fn first_word(text: &str) -> (&str, &str) {
    let trimmed = text.trim();
    let split = trimmed
        .char_indices()
        .find(|(_, ch)| !is_word_char(*ch))
        .map_or(trimmed.len(), |(idx, _)| idx);
    (&trimmed[..split], trimmed[split..].trim())
}

fn scan_code(sql: &str, lexer: &Lexer) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;

    while i < bytes.len() {
        if lexer.dollar_quotes
            && let Some(tag) = dollar_tag(sql, i)
        {
            let body_start = i + tag.len();
            match sql[body_start..].find(tag) {
                None => {
                    out.push(' ');
                    break;
                }
                Some(end) => {
                    out.push(' ');
                    i = body_start + end + tag.len();
                    continue;
                }
            }
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let backslash = lexer.backslash_escapes && bytes[i] != b'`';
            i = skip_quoted(bytes, i, bytes[i], backslash);
            out.push(' ');
            continue;
        }
        let hash = lexer.hash_comments && bytes[i] == b'#';
        if hash || (bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            if lexer.bang_comments_are_code
                && (bytes.get(i) == Some(&b'!') || bytes[i..].starts_with(b"M!"))
            {
                // WHY: the server runs what such a comment holds, so it is read as code.
                out.push(' ');
                continue;
            }
            // WHY: the comment ends at the first */ even where comments nest (PostgreSQL),
            // so what follows is checked as code; that can only refuse more.
            match sql[i..].find("*/") {
                Some(end) => i += end + 2,
                None => break,
            }
            out.push(' ');
            continue;
        }
        let Some(ch) = sql[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn dollar_tag(sql: &str, start: usize) -> Option<&str> {
    let bytes = sql.as_bytes();
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    while j < bytes.len() {
        let ch = sql[j..].chars().next()?;
        if is_word_char(ch) {
            j += ch.len_utf8();
        } else {
            break;
        }
    }
    if bytes.get(j) == Some(&b'$') {
        Some(&sql[start..=j])
    } else {
        None
    }
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8, backslash: bool) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if backslash && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}
