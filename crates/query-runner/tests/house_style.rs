//! Every Rust source file and manifest in the workspace reads as this project's own code
//! (docs/STYLE.md).

use std::path::{Path, PathBuf};

const BANNED_WORDS: &[&str] = &[
    "Go",
    "Golang",
    "golang",
    "gopkg",
    "goroutine",
    "goroutines",
    "parity",
    "Parity",
    "ported",
    "porting",
];

#[test]
fn source_files_use_the_house_voice() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = crate_dir.parent().unwrap();
    let this_file = crate_dir.join("tests").join("house_style.rs");
    let mut problems = Vec::new();
    let mut files = rust_files(crates);
    files.push(crates.parent().unwrap().join("Cargo.toml"));
    for file in files {
        if file == this_file {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for (n, line) in text.lines().enumerate() {
            if let Some(why) = violation(line) {
                problems.push(format!("{}:{}: {why}", file.display(), n + 1));
            }
        }
    }
    assert!(problems.is_empty(), "house style:\n{}", problems.join("\n"));
}

fn violation(line: &str) -> Option<String> {
    if line.to_lowercase().contains("port of") {
        return Some("says \"port of\"".into());
    }
    let words = line.split(|c: char| !(c.is_alphanumeric() || c == '_'));
    for word in words.filter(|w| !w.is_empty()) {
        if BANNED_WORDS.contains(&word) {
            return Some(format!("uses the word {word:?}"));
        }
        if word.contains('_') && word.split('_').any(|part| part.eq_ignore_ascii_case("go")) {
            return Some(format!("identifier {word:?} has a \"go\" segment"));
        }
    }
    None
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") || path.ends_with("Cargo.toml") {
            out.push(path);
        }
    }
    out
}

/// The most lines a source file may have, not counting its `#[cfg(test)]` module.
const SOURCE_LIMIT: usize = 800;

/// The most lines a file under `tests/` may have.
const TEST_LIMIT: usize = 1000;

/// Files over their limit today, with the length each may not grow past. Split a file by
/// concept to bring it under its limit, then remove it from this list; the list only shrinks.
const LONG_FILES: &[(&str, usize)] = &[];

#[test]
fn files_stay_short() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let root = crates.parent().unwrap();
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for file in rust_files(crates) {
        let relative = file.strip_prefix(root).unwrap();
        let name = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let text = std::fs::read_to_string(&file).unwrap();
        let is_test = relative
            .components()
            .any(|part| part.as_os_str() == "tests");
        let (length, limit) = if is_test {
            (text.lines().count(), TEST_LIMIT)
        } else {
            let length = text
                .lines()
                .position(|line| line == "#[cfg(test)]")
                .unwrap_or_else(|| text.lines().count());
            (length, SOURCE_LIMIT)
        };
        match LONG_FILES.iter().find(|(listed, _)| *listed == name) {
            Some((_, ceiling)) => {
                seen.push(name.clone());
                if length <= limit {
                    problems.push(format!(
                        "{name}: {length} lines is within the limit of {limit}; remove it from LONG_FILES"
                    ));
                } else if length > *ceiling {
                    problems.push(format!(
                        "{name}: grew from {ceiling} to {length} lines; split it instead (limit {limit})"
                    ));
                }
            }
            None if length > limit => problems.push(format!(
                "{name}: {length} lines, over the limit of {limit}; split it by concept"
            )),
            None => {}
        }
    }
    for (listed, _) in LONG_FILES {
        if !seen.iter().any(|name| name == listed) {
            problems.push(format!(
                "{listed}: no longer exists; remove it from LONG_FILES"
            ));
        }
    }
    assert!(problems.is_empty(), "file length:\n{}", problems.join("\n"));
}
