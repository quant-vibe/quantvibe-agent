use clap::Parser;
use quant_agent::cli::{dispatch, Cli};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // Always log to stderr so `quant-agent mcp-serve` keeps stdout pure JSON-RPC 2.0.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let analysis_worker = quant_agent::deep_analysis_worker::maybe_spawn_for_cli(&cli);
    let dispatch_res = dispatch(cli).await;
    if let Some(worker) = analysis_worker {
        worker.shutdown().await;
    }
    if let Err(err) = dispatch_res {
        let scrubbed = quant_agent::dlp::redact_secrets(&format!("{err:#}"), &[]);
        eprintln!("error: {scrubbed}");
        std::process::exit(1);
    }
}
