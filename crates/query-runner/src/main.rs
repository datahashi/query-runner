//! Entrypoint for the `query-runner` binary.

use std::process::ExitCode;

use query_runner::{boot, cli, config};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if cli::is_command(&args) {
        let mut out = std::io::stdout();
        return match cli::execute(&args, &config::system_env, &mut out).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(err) = boot::run(&args).await {
        boot::log_error(&query_runner::log::Event::new("query-runner exited").field("error", err));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
