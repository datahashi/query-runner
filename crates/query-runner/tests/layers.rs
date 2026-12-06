//! Each top-level module belongs to one layer, and names only what is below it.

use std::path::{Path, PathBuf};

/// Every module of the crate with the modules it may name. `boot` wires them all.
const LAYERS: [(&str, &[&str]); 16] = [
    ("timestamp", &[]),
    ("resume", &[]),
    ("pause", &[]),
    ("tls", &[]),
    ("policy", &[]),
    ("log", &["timestamp"]),
    ("audit", &["log", "timestamp"]),
    ("egress", &["log", "tls"]),
    ("config", &["egress", "policy"]),
    ("run", &["egress", "log", "tls"]),
    ("schema", &["run"]),
    ("hostedsync", &["config", "egress", "log", "policy", "tls"]),
    (
        "http",
        &[
            "audit",
            "config",
            "egress",
            "log",
            "pause",
            "policy",
            "resume",
            "run",
            "schema",
            "timestamp",
        ],
    ),
    (
        "boot",
        &[
            "audit",
            "config",
            "egress",
            "hostedsync",
            "http",
            "log",
            "pause",
            "policy",
            "resume",
            "run",
            "schema",
            "tls",
        ],
    ),
    (
        "cli",
        &["config", "egress", "policy", "run", "schema", "tls"],
    ),
    ("lib", &[]),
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

/// The code of a file, without comments and without its unit tests.
fn code(text: &str) -> String {
    text.lines()
        .take_while(|line| *line != "#[cfg(test)]")
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The modules named after `crate::`, whether alone or in a `{...}` group.
fn named(code: &str) -> Vec<String> {
    let word = |text: &str| {
        text.trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
    };
    let mut found = Vec::new();
    for (at, prefix) in code.match_indices("crate::") {
        let rest = &code[at + prefix.len()..];
        let Some(group) = rest.strip_prefix('{') else {
            found.push(word(rest));
            continue;
        };
        let (mut depth, mut start) = (0_usize, 0);
        for (i, c) in group.char_indices() {
            match c {
                '{' => depth += 1,
                '}' if depth > 0 => depth -= 1,
                ',' | '}' if depth == 0 => {
                    found.push(word(&group[start..i]));
                    start = i + 1;
                    if c == '}' {
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    found.retain(|name| !name.is_empty());
    found
}

#[test]
fn a_module_names_only_the_layers_below_it() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    let mut problems = Vec::new();
    for file in files {
        let relative = file.strip_prefix(&src).unwrap();
        let module = relative
            .iter()
            .next()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches(".rs")
            .to_owned();
        if module == "main" {
            continue;
        }
        let Some((_, below)) = LAYERS.iter().find(|(name, _)| *name == module) else {
            problems.push(format!("{}: give `{module}` a layer", relative.display()));
            continue;
        };
        for name in named(&code(&std::fs::read_to_string(&file).unwrap())) {
            // `BoxFuture` is a type alias in lib.rs that every layer may use.
            if name != module && name != "BoxFuture" && !below.contains(&name.as_str()) {
                problems.push(format!("{}: may not name `{name}`", relative.display()));
            }
        }
    }
    problems.sort();
    problems.dedup();
    assert!(problems.is_empty(), "layers:\n{}", problems.join("\n"));
}

#[test]
fn a_grouped_import_names_every_module() {
    assert_eq!(
        named("use crate::{audit, config::{a, b}, policy};\ncrate::log::emit();"),
        ["audit", "config", "policy", "log"]
    );
}
