//! Writing and deleting the files of the configuration, several at once. A change that would
//! stop the runner from loading is put back.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_yaml_ng::Value;
use sha2::{Digest as _, Sha256};

use crate::config::{self, Outline};

use super::manifest::Object;
use super::{CliError, Env, admin, fail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Source,
    Key,
    Policy,
}

impl Kind {
    fn folder(self) -> &'static str {
        match self {
            Self::Source => "warehouses",
            Self::Key => "keys",
            Self::Policy => "policies",
        }
    }

    pub(super) fn noun(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Key => "key",
            Self::Policy => "policy",
        }
    }
}

/// The outline of the configuration that may be changed here.
fn editable(path: &Path, env: Env<'_>) -> Result<Outline, CliError> {
    // WHY: hosted sync owns these folders and deletes what it did not write.
    let synced = [
        "HOSTED_RUNNER_AWS_SECRET_ID",
        "HOSTED_RUNNER_AWS_SECRET_PREFIX",
    ];
    if synced
        .iter()
        .any(|name| env(name).is_some_and(|value| !value.is_empty()))
    {
        return Err(fail(
            "this runner takes its sources and keys from hosted sync; a change made here would \
             be deleted",
        ));
    }
    config::outline(path).map_err(fail)
}

/// A name that is safe as a file name and reads back as written.
pub(super) fn check_name(name: &str) -> Result<(), CliError> {
    let plain = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if plain {
        Ok(())
    } else {
        Err(fail(format!("{name:?}: use letters, digits, _ and -")))
    }
}

/// Why the configuration at `path` would not load, reading the warehouse variables that are not
/// set here as set. The second value lists those.
pub(super) fn loads(path: &Path, env: Env<'_>) -> Result<(config::Snapshot, Vec<String>), String> {
    let variables: Vec<String> = config::outline(path)
        .map_err(|err| err.to_string())?
        .sources
        .into_iter()
        .filter_map(|source| source.dsn_env)
        .collect();
    let unset = variables
        .iter()
        .filter(|name| env(name).is_none_or(|value| value.is_empty()))
        .cloned()
        .collect();
    let stand_in = |name: &str| {
        env(name).filter(|value| !value.is_empty()).or_else(|| {
            variables
                .iter()
                .any(|variable| variable == name)
                .then(|| "unset".to_owned())
        })
    };
    config::load(path, stand_in)
        .map(|snapshot| (snapshot, unset))
        .map_err(|err| err.to_string())
}

/// Puts `body` in the file in one step.
pub(super) fn write_file(file: &Path, body: &str) -> io::Result<()> {
    if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let staged = file.with_extension("new");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(&staged)?.write_all(body.as_bytes())?;
    fs::rename(&staged, file)
}

fn put(file: &Path, body: Option<&str>) -> io::Result<()> {
    match body {
        Some(body) => write_file(file, body),
        None => fs::remove_file(file),
    }
}

/// One file as it is and as it will be.
struct Change {
    kind: Kind,
    name: String,
    file: PathBuf,
    before: Option<String>,
    after: Option<String>,
}

impl Change {
    /// Whether the file has to be touched.
    fn differs(&self) -> bool {
        self.before.as_deref().map(canonical) != self.after.as_deref().map(canonical)
    }

    fn verb(&self) -> &'static str {
        match (&self.before, &self.after) {
            (None, _) => "created",
            (_, None) => "deleted",
            _ if !self.differs() => "unchanged",
            _ => "configured",
        }
    }
}

/// Where the thing is defined: `Some(None)` for a shared file.
fn defined<'a>(outline: &'a Outline, kind: Kind, name: &str) -> Option<Option<&'a Path>> {
    let file = match kind {
        Kind::Source => &outline.sources.iter().find(|s| s.name == name)?.file,
        Kind::Key => &outline.keys.iter().find(|k| k.id == name)?.file,
        Kind::Policy => &outline.policies.iter().find(|p| p.name == name)?.file,
    };
    Some(file.as_deref())
}

fn change_of(
    outline: &Outline,
    kind: Kind,
    name: &str,
    after: Option<String>,
) -> Result<Change, CliError> {
    check_name(name)?;
    let file = match defined(outline, kind, name) {
        None if after.is_none() => {
            return Err(fail(format!("there is no {} {name}", kind.noun())));
        }
        None => outline.dir.join(kind.folder()).join(format!("{name}.yaml")),
        Some(None) => {
            return Err(fail(format!(
                "{} {name} is written in a shared file; edit it there",
                kind.noun()
            )));
        }
        Some(Some(file)) => file.to_path_buf(),
    };
    Ok(Change {
        kind,
        name: name.to_owned(),
        before: fs::read_to_string(&file).ok(),
        file,
        after,
    })
}

/// What to do with the changes once they are known to load.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Keep,
    /// Say what would happen and put everything back.
    DryRun,
    /// As `DryRun`, showing the lines.
    Diff,
}

fn restore(changes: &[Change]) -> Result<(), CliError> {
    for change in changes {
        if change.before.is_some() || change.file.exists() {
            put(&change.file, change.before.as_deref())
                .map_err(|err| fail(format!("{}: {err}", change.file.display())))?;
        }
    }
    Ok(())
}

/// The value with every mapping in key order.
fn sorted(value: Value) -> Value {
    match value {
        Value::Mapping(fields) => {
            let mut fields: Vec<_> = fields.into_iter().collect();
            fields.sort_by_key(|(key, _)| key.as_str().map(str::to_owned));
            Value::Mapping(fields.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Sequence(items) => Value::Sequence(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// What a file says, written one way, so that layout and comments are not differences.
fn canonical(text: &str) -> String {
    serde_yaml_ng::from_str::<Value>(text)
        .and_then(|value| serde_yaml_ng::to_string(&sorted(value)))
        .unwrap_or_else(|_| text.to_owned())
}

/// The lines of `before` and `after`, marking those only one of them has.
fn diff(before: &str, after: &str) -> Vec<String> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut common = vec![vec![0_usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            common[i][j] = if old[i] == new[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut lines) = (0, 0, Vec::new());
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            lines.push(format!("  {}", old[i]));
            (i, j) = (i + 1, j + 1);
        } else if i < old.len() && (j == new.len() || common[i + 1][j] >= common[i][j + 1]) {
            lines.push(format!("- {}", old[i]));
            i += 1;
        } else {
            lines.push(format!("+ {}", new[j]));
            j += 1;
        }
    }
    lines
}

/// Makes every change or none: a configuration that loads before must load after.
fn commit(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    changes: &[Change],
    mode: Mode,
) -> Result<(), CliError> {
    // WHY: a configuration that does not load yet cannot be used to judge the change.
    let was_loading = loads(path, env).is_ok();
    let written = changes
        .iter()
        .filter(|change| change.differs())
        .try_for_each(|change| {
            put(&change.file, change.after.as_deref())
                .map_err(|err| fail(format!("{}: {err}", change.file.display())))
        });
    let loaded = written.and_then(|()| match loads(path, env) {
        Ok((_, unset)) => Ok(unset
            .iter()
            .map(|v| format!("note: {v} is not set here; the runner needs it"))
            .collect()),
        Err(why) if was_loading => Err(fail(format!(
            "nothing changed, the configuration would not load: {why}"
        ))),
        Err(why) => Ok(vec![format!(
            "note: the configuration does not load yet: {why}"
        )]),
    });
    let notes: Vec<String> = match loaded {
        Ok(notes) => notes,
        Err(err) => {
            restore(changes)?;
            return Err(err);
        }
    };
    if mode != Mode::Keep {
        restore(changes)?;
    }
    for change in changes {
        let tried = if mode == Mode::Keep {
            ""
        } else {
            " (not written)"
        };
        writeln!(
            out,
            "{}/{} {}{tried}",
            change.kind.noun(),
            change.name,
            change.verb()
        )
        .map_err(fail)?;
        if mode == Mode::Diff && change.differs() {
            let text = |side: &Option<String>| side.as_deref().map(canonical).unwrap_or_default();
            let lines = diff(&text(&change.before), &text(&change.after));
            for line in lines {
                writeln!(out, "  {line}").map_err(fail)?;
            }
        }
    }
    for note in notes {
        writeln!(out, "{note}").map_err(fail)?;
    }
    Ok(())
}

/// Commits the changes and has a running runner read them.
async fn commit_and_reload(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    changes: &[Change],
    mode: Mode,
) -> Result<(), CliError> {
    commit(out, path, env, changes, mode)?;
    if mode != Mode::Keep || !changes.iter().any(Change::differs) {
        return Ok(());
    }
    if !admin::listening(path).await {
        return writeln!(out, "no runner is running; it reads this when it starts").map_err(fail);
    }
    admin::post(out, path, env, "reload").await.map_err(|err| {
        fail(format!(
            "the files are written but the runner did not reload them: {err}"
        ))
    })
}

pub(super) async fn apply(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    objects: Vec<Object>,
    mode: Mode,
) -> Result<(), CliError> {
    let outline = editable(path, env)?;
    let changes = objects
        .into_iter()
        .map(|object| change_of(&outline, object.kind, &object.name, Some(object.body)))
        .collect::<Result<Vec<_>, _>>()?;
    commit_and_reload(out, path, env, &changes, mode).await
}

pub(super) async fn delete(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    things: &[(Kind, String)],
) -> Result<(), CliError> {
    let outline = editable(path, env)?;
    let changes = things
        .iter()
        .map(|(kind, name)| change_of(&outline, *kind, name, None))
        .collect::<Result<Vec<_>, _>>()?;
    commit_and_reload(out, path, env, &changes, Mode::Keep).await
}

/// A new key and its hash.
pub(super) fn new_key() -> Result<(String, String), CliError> {
    let mut bytes = [0u8; 32];
    crate::tls::crypto_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| fail("the system random source failed"))?;
    let key = hex::encode(bytes);
    let hash = hex::encode(Sha256::digest(key.as_bytes()));
    Ok((key, hash))
}

/// A double-quoted YAML string.
pub(super) fn quoted(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}
