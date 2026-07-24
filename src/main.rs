use std::{path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use alloy_network::AnyNetwork;
use alloy_primitives::Address;
use alloy_provider::{Provider, ProviderBuilder};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::time::sleep;
use tracing::{info, warn};

use base_forensic::{fetcher, reporter, service, types::AnalysisMode};

const BASE_WETH: &str = "0x4200000000000000000000000000000000000006";

#[derive(Debug, Parser)]
#[command(
    name = "base-forensic",
    version,
    about = "Read-only Base forensic analyzer"
)]
struct Cli {
    #[arg(long, env = "BASE_RPC_URL", global = true)]
    rpc_url: Option<String>,
    #[arg(long, default_value = BASE_WETH, global = true)]
    weth: String,
    #[arg(long, default_value = "reports", global = true)]
    reports_dir: PathBuf,
    #[arg(long, default_value = "logs-only", value_parser = ["logs-only", "trace-verified"], global = true)]
    analysis_mode: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Analyze {
        #[arg(long)]
        block: u64,
        #[arg(long)]
        to: Option<u64>,
        #[arg(long, default_value_t = 8)]
        workers: usize,
    },
    Stream {
        #[arg(long)]
        from: Option<u64>,
        #[arg(long, default_value_t = 8)]
        workers: usize,
        #[arg(long, default_value_t = 2)]
        poll_seconds: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();
    let cli = Cli::parse();
    let rpc_url = cli
        .rpc_url
        .as_deref()
        .context("يلزم --rpc-url أو BASE_RPC_URL")?;
    let weth = Address::from_str(&cli.weth).context("عنوان --weth غير صالح")?;
    let mode = parse_mode(&cli.analysis_mode);
    let provider = Arc::new(
        ProviderBuilder::new_with_network::<AnyNetwork>()
            .connect(rpc_url)
            .await
            .context("تعذر الاتصال بـ Base RPC")?
            .erased(),
    );

    match cli.command {
        Command::Analyze { block, to, workers } => {
            process_range(
                provider,
                block,
                to.unwrap_or(block),
                workers,
                weth,
                mode,
                cli.reports_dir,
            )
            .await?;
        }
        Command::Stream {
            from,
            workers,
            poll_seconds,
        } => {
            let mut next = from.unwrap_or(provider.get_block_number().await?);
            loop {
                let head = provider.get_block_number().await?;
                if next <= head {
                    process_range(
                        Arc::clone(&provider),
                        next,
                        head,
                        workers,
                        weth,
                        mode,
                        cli.reports_dir.clone(),
                    )
                    .await?;
                    next = head.saturating_add(1);
                }
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = sleep(Duration::from_secs(poll_seconds)) => {}
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_range(
    provider: Arc<fetcher::BaseProvider>,
    from: u64,
    to: u64,
    workers: usize,
    weth: Address,
    mode: AnalysisMode,
    reports_dir: PathBuf,
) -> Result<()> {
    anyhow::ensure!(from <= to, "بداية النطاق أكبر من نهايته");
    anyhow::ensure!(workers > 0, "يجب أن تكون --workers أكبر من صفر");
    info!(from, to, workers, ?mode, "بدء تحليل نطاق الكتل");
    let analysis = service::analyze_range_with_options(
        provider,
        from,
        to,
        service::AnalysisOptions {
            workers,
            weth,
            mode,
        },
    )
    .await?;
    if analysis.transactions.is_empty() {
        warn!(from, to, "لم توجد معاملات مرشحة؛ لم يُختلق أي تقرير ربح");
    }
    reporter::display(&analysis.transactions);
    let report = reporter::create_report(
        from,
        to,
        analysis.total_transactions_scanned,
        analysis.chain_id,
        mode,
        analysis.trace_provider_capability,
        analysis.transactions,
        analysis.errors,
    );
    let path = reporter::export(&report, &reports_dir).await?;
    info!(path = %path.display(), "تم حفظ تقرير JSON versioned");
    Ok(())
}

fn parse_mode(value: &str) -> AnalysisMode {
    if value == "trace-verified" {
        AnalysisMode::TraceVerified
    } else {
        AnalysisMode::LogsOnly
    }
}
