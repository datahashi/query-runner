//! The server log's messages are fixed sentences, and its fields never carry a secret.

use std::path::{Path, PathBuf};

/// Field names with a shared name to use instead.
const RENAMED: [(&str, &str); 3] = [
    ("err", "error"),
    ("tenant", "tenant_id"),
    ("actor", "actor_id"),
];

/// Fields that carry a secret or tenant data.
const SENSITIVE: [&str; 9] = [
    "args",
    "authorization",
    "body",
    "dsn",
    "key",
    "password",
    "raw",
    "sql",
    "token",
];

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The text inside the parentheses that open just before `rest`, and what follows them.
fn parenthesised(rest: &str) -> Option<(&str, &str)> {
    let (mut depth, mut quoted, mut escaped) = (0_usize, false, false);
    for (at, c) in rest.char_indices() {
        if quoted {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => return Some((&rest[..at], &rest[at + 1..])),
            _ => {}
        }
    }
    None
}

/// The breaches in one event: `after` is what follows `Event::new(`.
fn breaches(after: &str) -> Vec<String> {
    let mut found = Vec::new();
    let Some((message, mut rest)) = parenthesised(after) else {
        return found;
    };
    if message.contains('{') {
        found.push("a value formatted into the message".to_owned());
    }
    while let Some(call) = rest.trim_start().strip_prefix(".field(") {
        let Some((arguments, next)) = parenthesised(call) else {
            break;
        };
        let field = arguments.split(',').next().unwrap_or_default().trim();
        let field = field.trim_matches('"');
        if let Some((_, instead)) = RENAMED.iter().find(|(old, _)| *old == field) {
            found.push(format!("field `{field}`: use `{instead}`"));
        }
        if SENSITIVE.contains(&field) {
            found.push(format!("field `{field}` must not be logged"));
        }
        rest = next;
    }
    found
}

#[test]
fn the_server_log_follows_the_convention() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut problems = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (at, opening) in text.match_indices("Event::new(") {
            let line = 1 + text[..at].matches('\n').count();
            for what in breaches(&text[at + opening.len()..]) {
                problems.push(format!("{}:{line}: {what}", file.display()));
            }
        }
    }
    assert!(problems.is_empty(), "log:\n{}", problems.join("\n"));
}

#[test]
fn each_kind_of_breach_is_found() {
    let found = breaches(r#""open {name}").field("err", e).field("dsn", d());"#);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(breaches(r#""opened (again)").field("name", f(a, b));"#).is_empty());
}
