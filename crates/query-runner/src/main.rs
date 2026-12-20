//! Entrypoint for the `query-runner` binary.

use std::process::ExitCode;

use query_runner::boot;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = boot::run(&args).await {
        boot::log_error(&query_runner::log::Event::new("query-runner exited").field("error", err));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
