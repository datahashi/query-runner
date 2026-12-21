//! The operator commands. With no command the binary serves; see [`is_command`].

mod admin;
mod can;
mod database;
mod edit;
mod generate;
mod manifest;
mod view;

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config;

/// Looks an environment variable up.
pub type Env<'a> = &'a (dyn Fn(&str) -> Option<String> + Send + Sync);

/// Why a command failed, in one sentence for the operator.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CliError(String);

fn fail(message: impl std::fmt::Display) -> CliError {
    CliError(message.to_string())
}

#[derive(Parser)]
#[command(
    name = "query-runner",
    version,
    about = "Runs SQL against your warehouse behind a key and a policy.",
    after_help = "With no command, serves: query-runner -config <path>.

Examples:
  query-runner init --tables public.orders --generate --out config.yaml
  query-runner check --dsn
  query-runner can --key hashi --source warehouse_main \"SELECT id FROM orders\"

Environment:
  QUERY_RUNNER_CONFIG       the configuration file or folder
  QUERY_RUNNER_ADMIN_TOKEN  the admin token, when the runner has one

`query-runner help <command>` lists a command's options. More: docs/terms.md, docs/faq.md."
)]
struct Cli {
    /// The configuration file or folder [env: QUERY_RUNNER_CONFIG] [default: config.yaml]
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Load the configuration and say what would stop the runner from starting.
    Check {
        /// Also connect to each warehouse and compare its tables with the policies.
        #[arg(long)]
        dsn: bool,
    },
    /// List sources, keys or policies.
    Get {
        /// What to list.
        what: What,
    },
    /// Show one thing and what it lets through.
    Describe {
        /// What kind of thing.
        kind: One,
        /// Its name; for a key, the id.
        name: String,
    },
    /// Create or change what a manifest file describes, then reload.
    Apply {
        /// A file of Source, Key and Policy documents, or - for standard input.
        #[arg(short, long, value_name = "FILE")]
        file: PathBuf,
        /// Check it and say what would change, without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show what `apply` would change.
    Diff {
        /// A file of Source, Key and Policy documents, or - for standard input.
        #[arg(short, long, value_name = "FILE")]
        file: PathBuf,
    },
    /// Delete one thing, or everything a manifest file names, then reload.
    Delete {
        /// What kind of thing to delete.
        #[arg(requires = "name", required_unless_present = "file")]
        kind: Option<One>,
        /// Its name; for a key, the id.
        name: Option<String>,
        /// Delete everything this manifest file names.
        #[arg(short, long, value_name = "FILE", conflicts_with = "kind")]
        file: Option<PathBuf>,
    },
    /// Make something new.
    #[command(subcommand)]
    Create(CreateCommand),
    /// Print a manifest to start from.
    #[command(subcommand)]
    Draft(DraftCommand),
    /// Say whether a key may run a statement, and what would really run.
    Can {
        /// The id of the key, not the secret key itself.
        #[arg(long)]
        key: String,
        /// The warehouse the statement would run on.
        #[arg(long)]
        source: String,
        /// One statement, in quotes.
        sql: String,
    },
    /// Connect to a warehouse and say whether it answers.
    Test {
        /// The warehouse's name.
        name: String,
    },
    /// Write a first configuration from what a warehouse holds.
    Init(InitArgs),
    /// Ask the running runner what it is serving.
    Status,
    /// Stop serving queries until `resume`.
    Pause,
    /// Serve queries again.
    Resume,
    /// Have the running runner read its files again.
    Reload,
}

#[derive(Clone, Copy, ValueEnum)]
enum What {
    #[value(alias = "source")]
    Sources,
    #[value(alias = "key")]
    Keys,
    #[value(alias = "policy")]
    Policies,
    All,
}

#[derive(Clone, Copy, ValueEnum)]
enum One {
    #[value(alias = "sources")]
    Source,
    #[value(alias = "keys")]
    Key,
    #[value(alias = "policies")]
    Policy,
}

impl From<One> for edit::Kind {
    fn from(one: One) -> Self {
        match one {
            One::Source => Self::Source,
            One::Key => Self::Key,
            One::Policy => Self::Policy,
        }
    }
}

#[derive(Subcommand)]
enum CreateCommand {
    /// A new key, printed once; only its hash is kept.
    Key {
        /// The id of the new key.
        name: String,
        /// The policy the key reads under; it must already be there.
        #[arg(long)]
        policy: String,
        /// A source the key reaches; repeat for more, or * for every source.
        #[arg(long = "source", value_name = "NAME", required = true)]
        sources: Vec<String>,
    },
}

#[derive(Subcommand)]
enum DraftCommand {
    /// A Policy over a warehouse's tables, each switched off.
    Policy {
        /// The name of the new policy.
        name: String,
        /// The warehouse to read the tables from.
        #[arg(long)]
        source: String,
        /// Tables to switch on, as schema.table.
        #[arg(long, value_delimiter = ',', value_name = "TABLES")]
        tables: Vec<String>,
    },
}

#[derive(Args)]
struct InitArgs {
    /// The kind of warehouse: postgresql, mysql, clickhouse, redshift, sqlserver, databricks,
    /// snowflake, bigquery or duckdb.
    #[arg(long, default_value = "postgresql")]
    engine: String,
    /// The environment variable that holds the connection string.
    #[arg(
        long,
        value_name = "VARIABLE",
        default_value = "QUERY_RUNNER_WAREHOUSE_DSN"
    )]
    dsn_env: String,
    /// The warehouse's name; a client asks for it by this name.
    #[arg(long, default_value = "warehouse_main")]
    source: String,
    /// A schema to read tables from; repeat for more.
    #[arg(long = "schema", value_name = "SCHEMA")]
    schemas: Vec<String>,
    /// The SHA-256 of a key made elsewhere.
    #[arg(long, value_name = "HEX", required_unless_present = "generate")]
    key_sha256: Option<String>,
    /// Make a new key here and print it once.
    #[arg(long, conflicts_with = "key_sha256")]
    generate: bool,
    /// The id the key gets in the file.
    #[arg(long, default_value = "hashi")]
    key_id: String,
    /// The name of the policy to write.
    #[arg(long, default_value = "analytics")]
    policy: String,
    /// Tables to switch on, as schema.table.
    #[arg(long, value_delimiter = ',', value_name = "TABLES")]
    tables: Vec<String>,
    /// Write here instead of to the terminal.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Replace the file when it is already there.
    #[arg(long)]
    force: bool,
}

/// The text of a manifest; `-` reads standard input.
fn read(file: &Path) -> Result<String, CliError> {
    if file == Path::new("-") {
        return std::io::read_to_string(std::io::stdin()).map_err(fail);
    }
    std::fs::read_to_string(file).map_err(|err| fail(format!("{}: {err}", file.display())))
}

/// Whether `args` (without the program's name) asks for a command rather than to serve.
pub fn is_command(args: &[String]) -> bool {
    const COMMANDS: [&str; 22] = [
        "check",
        "get",
        "describe",
        "apply",
        "diff",
        "delete",
        "create",
        "draft",
        "can",
        "test",
        "init",
        "status",
        "pause",
        "resume",
        "reload",
        "help",
        "--help",
        "-h",
        "-help",
        "--version",
        "-V",
        "version",
    ];
    args.iter().any(|arg| COMMANDS.contains(&arg.as_str()))
}

/// Runs the command in `args`, writing its answer to `out`.
pub async fn execute(
    args: &[String],
    env: Env<'_>,
    out: &mut (dyn Write + Send),
) -> Result<(), CliError> {
    // WHY: the server has always taken `-config`; the commands take it too.
    let args =
        std::iter::once("query-runner".to_owned()).chain(args.iter().map(
            |arg| match arg.as_str() {
                "-config" => "--config".to_owned(),
                "-help" => "--help".to_owned(),
                "version" => "--version".to_owned(),
                _ => arg.clone(),
            },
        ));
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) if !err.use_stderr() => return write!(out, "{err}").map_err(fail),
        Err(err) => return Err(fail(err.to_string().trim_end())),
    };
    let path = cli
        .config
        .or_else(|| {
            env("QUERY_RUNNER_CONFIG")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("config.yaml"));

    match cli.command {
        Command::Check { dsn } => {
            let snapshot = config::load(&path, env).map_err(fail)?;
            view::loaded(out, &snapshot)?;
            if dsn {
                database::compare(out, &snapshot, &config::outline(&path).map_err(fail)?).await?;
            }
            Ok(())
        }
        Command::Get { what } => match what {
            What::Sources => view::sources(out, &path, env).await,
            What::Keys => view::keys(out, &path, env).await,
            What::Policies => view::policies(out, &path, env).await,
            What::All => {
                view::sources(out, &path, env).await?;
                writeln!(out).map_err(fail)?;
                view::keys(out, &path, env).await?;
                writeln!(out).map_err(fail)?;
                view::policies(out, &path, env).await
            }
        },
        Command::Describe { kind, name } => view::describe(out, &path, kind.into(), &name),
        Command::Apply { file, dry_run } => {
            let objects = manifest::parse(&read(&file)?)?;
            let mode = if dry_run {
                edit::Mode::DryRun
            } else {
                edit::Mode::Keep
            };
            edit::apply(out, &path, env, objects, mode).await
        }
        Command::Diff { file } => {
            let objects = manifest::parse(&read(&file)?)?;
            edit::apply(out, &path, env, objects, edit::Mode::Diff).await
        }
        Command::Delete { kind, name, file } => {
            let things: Vec<(edit::Kind, String)> = match (file, kind, name) {
                (Some(file), _, _) => manifest::parse(&read(&file)?)?
                    .into_iter()
                    .map(|o| (o.kind, o.name))
                    .collect(),
                (None, Some(kind), Some(name)) => vec![(kind.into(), name)],
                _ => return Err(fail("say what to delete: a kind and a name, or -f FILE")),
            };
            edit::delete(out, &path, env, &things).await
        }
        Command::Create(CreateCommand::Key {
            name,
            policy,
            sources,
        }) => {
            let (key, hash) = edit::new_key()?;
            let text = serde_json::json!({
                "kind": "Key", "name": name, "sha256": hash, "policy": policy, "sources": sources,
            })
            .to_string();
            if config::outline(&path)
                .map_err(fail)?
                .keys
                .iter()
                .any(|k| k.id == name)
            {
                return Err(fail(format!("key {name} is already there")));
            }
            edit::apply(out, &path, env, manifest::parse(&text)?, edit::Mode::Keep).await?;
            writeln!(out, "key (shown once, give it to the caller): {key}").map_err(fail)
        }
        Command::Draft(DraftCommand::Policy {
            name,
            source,
            tables,
        }) => database::draft_policy(out, &path, env, &name, &source, &tables).await,
        Command::Can { key, source, sql } => can::can(out, &path, env, &key, &source, &sql),
        Command::Test { name } => database::test(out, &path, env, &name).await,
        Command::Init(args) => database::init(out, env, args).await,
        Command::Status => admin::status(out, &path, env).await,
        Command::Pause => admin::post(out, &path, env, "pause").await,
        Command::Resume => admin::post(out, &path, env, "resume").await,
        Command::Reload => admin::post(out, &path, env, "reload").await,
    }
}
