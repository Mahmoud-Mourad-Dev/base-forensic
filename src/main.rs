mod analyzer;
mod calculator;
mod fetcher;
mod reporter;
mod types;

use std::{path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use alloy_network::{AnyNetwork, TransactionResponse};
use alloy_primitives::Address;
use alloy_provider::{Provider, ProviderBuilder};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::time::sleep;
use tracing::{info, warn};

const BASE_WETH: &str = "0x4200000000000000000000000000000000000006";

#[derive(Debug, Parser)]
#[command(
    name = "base-forensic",
    version,
    about = "Base V2 atomic arbitrage forensics"
)]
struct Cli {
    #[arg(long, env = "BASE_RPC_URL", global = true)]
    rpc_url: Option<String>,
    #[arg(long, default_value = BASE_WETH, global = true)]
    weth: String,
    #[arg(long, default_value = "reports", global = true)]
    reports_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// تحليل كتلة واحدة أو نطاق شامل.
    Analyze {
        #[arg(long)]
        block: u64,
        #[arg(long)]
        to: Option<u64>,
        #[arg(long, default_value_t = 8)]
        workers: usize,
    },
    /// متابعة رأس Base عبر polling متين يعمل مع HTTP RPC.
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
        .context("يلزم تمرير --rpc-url أو ضبط BASE_RPC_URL")?;
    let weth = Address::from_str(&cli.weth).context("عنوان --weth غير صالح")?;
    let provider = Arc::new(
        ProviderBuilder::new_with_network::<AnyNetwork>()
            .connect(rpc_url)
            .await
            .context("تعذر الاتصال بـ Base RPC")?
            .erased(),
    );

    match cli.command {
        Command::Analyze { block, to, workers } => {
            anyhow::ensure!(workers > 0, "يجب أن تكون --workers أكبر من صفر");
            process_range(
                provider,
                block,
                to.unwrap_or(block),
                workers,
                weth,
                cli.reports_dir,
            )
            .await?;
        }
        Command::Stream {
            from,
            workers,
            poll_seconds,
        } => {
            anyhow::ensure!(workers > 0, "يجب أن تكون --workers أكبر من صفر");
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

async fn process_range(
    provider: Arc<fetcher::BaseProvider>,
    from: u64,
    to: u64,
    workers: usize,
    weth: Address,
    reports_dir: PathBuf,
) -> Result<()> {
    anyhow::ensure!(from <= to, "بداية النطاق أكبر من نهايته");
    info!(from, to, workers, "بدء جلب نطاق الكتل");
    let mut results = Vec::new();
    // دفعات صغيرة تمنع الاحتفاظ بكل إيصالات نطاق تاريخي ضخم في الذاكرة.
    let batch_size = (workers as u64).saturating_mul(2).max(1);
    let mut batch_from = from;
    while batch_from <= to {
        let batch_to = batch_from.saturating_add(batch_size - 1).min(to);
        let blocks =
            fetcher::fetch_range(Arc::clone(&provider), batch_from, batch_to, workers).await?;
        for block in blocks {
            for transaction in &block.transactions {
                let Some(receipt) = block.receipts.get(&transaction.tx_hash()) else {
                    continue;
                };
                if let Some(candidate) =
                    analyzer::detect_route(transaction, receipt, block.number, weth)
                {
                    results.push(calculator::calculate(candidate, receipt));
                }
            }
        }
        if batch_to == to {
            break;
        }
        batch_from = batch_to.saturating_add(1);
    }
    if results.is_empty() {
        warn!(from, to, "لم توجد مسارات مراجحة دورية مثبتة");
    }
    reporter::display(&results);
    let report = reporter::create_report(from, to, results);
    let path = reporter::export(&report, &reports_dir).await?;
    info!(path = %path.display(), "تم حفظ تقرير JSON");
    Ok(())
}
