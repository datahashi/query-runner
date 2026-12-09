//! Environment variable overlays applied during configuration compilation.

use std::fs;
use std::path::Path;

use super::ConfigError;

/// Environment variable that replaces `listen`.
pub const LISTEN_ENV: &str = "QUERY_RUNNER_LISTEN";

/// Environment variable (`true`/`false`) that replaces `policy.enabled`.
pub const ENABLED_ENV: &str = "QUERY_RUNNER_ENABLED";
/// Sources to turn off, by name, separated by commas. It holds whatever a synced file says.
pub const DISABLED_SOURCES_ENV: &str = "QUERY_RUNNER_DISABLED_SOURCES";

/// Environment variable that replaces `admin_token_sha256`, so a deployment can keep the
/// digest beside its other secrets instead of in the config file.
pub const ADMIN_TOKEN_SHA256_ENV: &str = "QUERY_RUNNER_ADMIN_TOKEN_SHA256";

/// Environment variable that substitutes `{instance}` in `log.path`.
pub const ID_ENV: &str = "QUERY_RUNNER_ID";

/// Environment variable providing the root directory for relative DuckDB DSNs.
pub const FILES_ROOT_ENV: &str = "QUERY_RUNNER_FILES_ROOT";

/// Environment variable naming the folder where the operator's pause is kept.
pub const STATE_DIR_ENV: &str = "QUERY_RUNNER_STATE_DIR";

/// Reads an environment variable from the current process environment.
pub fn system_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

pub(crate) fn non_empty(getenv: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    getenv(name).filter(|value| !value.is_empty())
}

pub(crate) fn overlay_listen(listen: &mut String, getenv: &dyn Fn(&str) -> Option<String>) {
    if let Some(value) = non_empty(getenv, LISTEN_ENV) {
        *listen = value;
    }
}

pub(crate) fn overlay_enabled(
    enabled: &mut bool,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    if let Some(value) = non_empty(getenv, ENABLED_ENV) {
        let parsed = parse_env_bool(&value).ok_or_else(|| {
            ConfigError::Validation(format!("{ENABLED_ENV}: invalid boolean {value:?}"))
        })?;
        *enabled = parsed;
    }
    Ok(())
}

pub(crate) fn source_disabled(name: &str, getenv: &dyn Fn(&str) -> Option<String>) -> bool {
    non_empty(getenv, DISABLED_SOURCES_ENV)
        .is_some_and(|list| list.split(',').any(|entry| entry.trim() == name))
}

pub(crate) fn resolve_duckdb_dsn(dsn: String, getenv: &dyn Fn(&str) -> Option<String>) -> String {
    if Path::new(&dsn).is_absolute() {
        return dsn;
    }
    if let Some(root) = non_empty(getenv, FILES_ROOT_ENV) {
        return Path::new(&root).join(dsn).to_string_lossy().into_owned();
    }
    dsn
}

pub(crate) fn expand_log_instance(path: &str, getenv: &dyn Fn(&str) -> Option<String>) -> String {
    if !path.contains("{instance}") {
        return path.to_owned();
    }
    let id = non_empty(getenv, ID_ENV).unwrap_or_else(local_hostname);
    path.replace("{instance}", &id)
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn local_hostname() -> String {
    for candidate in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(text) = fs::read_to_string(candidate) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    String::new()
}
