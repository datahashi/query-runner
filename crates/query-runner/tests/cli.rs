//! The operator commands, run against a configuration folder.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use query_runner::cli;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "query-runner-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn config_dir() -> TempDir {
    let dir = TempDir::new();
    fs::write(
        dir.path().join("config.yaml"),
        format!(
            "listen: \":8443\"\n\
             warehouses:\n  main:\n    engine: postgresql\n    dsn_env: MAIN_DSN\n\
             keys:\n  - id: first\n    sha256: {HASH}\n    policy: analytics\n\
             policies:\n  analytics:\n    default: deny\n    tables:\n      public.orders:\n        effect: allow\n"
        ),
    )
    .unwrap();
    dir
}

/// The answer of a command, or why it failed.
async fn run(dir: &Path, vars: &[(&str, &str)], args: &[&str]) -> Result<String, String> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let mut args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    args.extend(["--config".to_owned(), dir.display().to_string()]);
    assert!(cli::is_command(&args));
    let env = |name: &str| vars.get(name).cloned();
    let mut out = Vec::new();
    match cli::execute(&args, &env, &mut out).await {
        Ok(()) => Ok(String::from_utf8(out).unwrap()),
        Err(err) => Err(err.to_string()),
    }
}

const DSN: (&str, &str) = ("MAIN_DSN", "postgres://reader:hunter2@db.internal:5432/app");

#[tokio::test]
async fn listing_never_shows_a_secret() {
    let dir = config_dir();
    for args in [
        &["get", "sources"][..],
        &["get", "all"],
        &["describe", "source", "main"],
        &["describe", "key", "first"],
        &["describe", "policy", "analytics"],
        &["check"],
    ] {
        let text = run(dir.path(), &[DSN], args).await.unwrap();
        assert!(!text.contains("hunter2"), "{args:?}: {text}");
        assert!(!text.contains(HASH), "{args:?}: {text}");
    }
    let sources = run(dir.path(), &[], &["get", "source"]).await.unwrap();
    assert!(sources.contains("$MAIN_DSN"), "{sources}");
    assert!(sources.contains("first"), "{sources}");
}

fn manifest(dir: &Path, text: &str) -> String {
    let file = dir.join("manifest.txt");
    fs::write(&file, text).unwrap();
    file.display().to_string()
}

fn sales() -> String {
    format!(
        "kind: Source\nname: sales\ndsn_env: SALES_DSN\n---\n\
         kind: Policy\nname: completed\ntables:\n  public.orders:\n    effect: allow\n    \
         fields: {{allow: [id, amount, status]}}\n    values:\n      allow: [{{field: status, op: eq, value: completed}}]\n---\n\
         kind: Key\nname: console\nsha256: \"{HASH}\"\npolicy: completed\nsources: [sales]\n"
    )
}

const SALES: (&str, &str) = ("SALES_DSN", "postgres://x@db/y");

#[tokio::test]
async fn a_manifest_is_applied_shown_changed_and_deleted() {
    let dir = config_dir();
    let base = fs::read_to_string(dir.path().join("config.yaml")).unwrap();
    let file = manifest(dir.path(), &sales());
    let vars = [DSN, SALES];

    let dry = run(dir.path(), &vars, &["apply", "-f", &file, "--dry-run"])
        .await
        .unwrap();
    assert!(dry.contains("source/sales created (not written)"), "{dry}");
    assert!(!dir.path().join("warehouses/sales.yaml").exists());

    let made = run(dir.path(), &vars, &["apply", "-f", &file])
        .await
        .unwrap();
    assert!(made.contains("key/console created"), "{made}");
    assert!(made.contains("no runner is running"), "{made}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(dir.path().join("keys/console.yaml")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let again = run(dir.path(), &vars, &["apply", "-f", &file])
        .await
        .unwrap();
    assert!(again.contains("source/sales unchanged"), "{again}");
    // Layout and comments are not differences, and a file that says the same is left alone.
    let by_hand = "# mine\nschemas: []\ndsn_env: SALES_DSN\nengine: postgresql\n";
    fs::write(dir.path().join("warehouses/sales.yaml"), by_hand).unwrap();
    let same = manifest(
        dir.path(),
        "kind: Source\nname: sales\ndsn_env: SALES_DSN\nschemas: []\n",
    );
    let kept = run(dir.path(), &vars, &["apply", "-f", &same])
        .await
        .unwrap();
    assert!(kept.contains("source/sales unchanged"), "{kept}");
    assert_eq!(
        fs::read_to_string(dir.path().join("warehouses/sales.yaml")).unwrap(),
        by_hand
    );

    let wider = manifest(
        dir.path(),
        "kind: Policy\nname: completed\ntables:\n  public.orders:\n    effect: deny\n",
    );
    let diff = run(dir.path(), &vars, &["diff", "-f", &wider])
        .await
        .unwrap();
    assert!(diff.contains("+     effect: deny"), "{diff}");
    assert!(diff.contains("-     effect: allow"), "{diff}");
    let kept = run(dir.path(), &vars, &["describe", "policy", "completed"])
        .await
        .unwrap();
    assert!(kept.contains("only rows status eq"), "{kept}");

    // The source a key names cannot be taken away from under it.
    let refused = run(dir.path(), &vars, &["delete", "source", "sales"])
        .await
        .unwrap_err();
    assert!(refused.contains("nothing changed"), "{refused}");
    assert!(dir.path().join("warehouses/sales.yaml").exists());

    let file = manifest(dir.path(), &sales());
    let gone = run(dir.path(), &vars, &["delete", "-f", &file])
        .await
        .unwrap();
    assert!(gone.contains("policy/completed deleted"), "{gone}");
    assert!(!dir.path().join("warehouses/sales.yaml").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join("config.yaml")).unwrap(),
        base
    );
}

#[tokio::test]
async fn can_answers_as_the_runner_would() {
    let dir = config_dir();
    let vars = [DSN, SALES];
    let file = manifest(dir.path(), &sales());
    run(dir.path(), &vars, &["apply", "-f", &file])
        .await
        .unwrap();
    let ask = |sql: &'static str, source: &'static str| {
        let dir = dir.path().to_path_buf();
        async move {
            run(
                &dir,
                &vars,
                &["can", "--key", "console", "--source", source, sql],
            )
            .await
        }
    };

    let yes = ask("SELECT amount FROM orders", "sales").await.unwrap();
    assert!(yes.starts_with("yes (policy completed)"), "{yes}");
    assert!(yes.contains("runs as: ") && yes.contains("status"), "{yes}");
    let column = ask("SELECT customer_id FROM orders", "sales")
        .await
        .unwrap_err();
    assert!(column.contains("customer_id is denied"), "{column}");
    let elsewhere = ask("SELECT amount FROM orders", "main").await.unwrap_err();
    assert!(elsewhere.contains("does not reach"), "{elsewhere}");
}

#[tokio::test]
async fn a_new_key_is_printed_once_and_only_its_hash_kept() {
    let dir = config_dir();
    let args = [
        "create",
        "key",
        "laptop",
        "--policy",
        "analytics",
        "--source",
        "*",
    ];
    let made = run(dir.path(), &[DSN], &args).await.unwrap();
    let key = made
        .lines()
        .find_map(|line| line.strip_prefix("key (shown once, give it to the caller): "))
        .unwrap();
    let file = fs::read_to_string(dir.path().join("keys/laptop.yaml")).unwrap();
    assert!(!file.contains(key), "{file}");
    assert!(!file.contains("sources"), "{file}");
    let twice = run(dir.path(), &[DSN], &args).await.unwrap_err();
    assert!(twice.contains("already there"), "{twice}");
}

#[tokio::test]
async fn a_change_that_would_not_load_changes_nothing() {
    let dir = config_dir();
    let file = manifest(
        dir.path(),
        &format!(
            "kind: Source\nname: sales\ndsn_env: SALES_DSN\n---\n\
             kind: Key\nname: bad\nsha256: \"{HASH}\"\npolicy: no_such_policy\nsources: [sales]\n"
        ),
    );
    let refused = run(dir.path(), &[DSN], &["apply", "-f", &file])
        .await
        .unwrap_err();
    assert!(refused.contains("nothing changed"), "{refused}");
    assert!(!dir.path().join("warehouses/sales.yaml").exists());
    assert!(!dir.path().join("keys/bad.yaml").exists());
}

#[tokio::test]
async fn a_manifest_says_what_it_means() {
    let dir = config_dir();
    for (text, why) in [
        ("name: x\n", "no `kind`"),
        ("kind: Source\nname: ../x\ndsn_env: X\n", "use letters"),
        (
            "kind: Source\nname: x\ndsn: postgres://u:p@h/d\n",
            "unknown field `dsn`",
        ),
        (
            "kind: Key\nname: x\nsha256: ab\npolicy: analytics\n",
            "missing field `sources`",
        ),
        (
            "kind: Source\nname: main\ndsn_env: MAIN_DSN\n",
            "shared file",
        ),
    ] {
        let file = manifest(dir.path(), text);
        let refused = run(dir.path(), &[DSN], &["apply", "-f", &file])
            .await
            .unwrap_err();
        assert!(refused.contains(why), "{text:?}: {refused}");
    }
}

#[tokio::test]
async fn a_runner_under_hosted_sync_is_not_edited_by_hand() {
    let dir = config_dir();
    let vars = [DSN, ("HOSTED_RUNNER_AWS_SECRET_ID", "runner/config")];
    let file = manifest(dir.path(), "kind: Source\nname: sales\ndsn_env: S\n");
    let refused = run(dir.path(), &vars, &["apply", "-f", &file])
        .await
        .unwrap_err();
    assert!(refused.contains("hosted sync"), "{refused}");
}

#[tokio::test]
async fn help_is_the_same_however_it_is_asked_for_and_names_the_admin_token() {
    let dir = config_dir();
    let help = run(dir.path(), &[], &["--help"]).await.unwrap();
    assert!(help.contains("QUERY_RUNNER_ADMIN_TOKEN"), "{help}");
    for flag in ["-help", "-h"] {
        let other = run(dir.path(), &[], &[flag]).await.unwrap();
        assert_eq!(other.lines().count(), help.lines().count(), "{flag}");
    }
}
