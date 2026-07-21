use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use comfy_table::{presets::UTF8_FULL, Table};
use tokio::fs;

use crate::types::{ArbitrageTx, BlockReport};

pub fn display(transactions: &[ArbitrageTx]) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header([
        "Block",
        "Transaction",
        "Bot",
        "Hops",
        "Gross (wei)",
        "Gas (wei)",
        "Net (wei)",
    ]);
    for tx in transactions {
        table.add_row([
            tx.block_number.to_string(),
            format!("{:#x}", tx.tx_hash),
            format!("{:#x}", tx.bot_contract),
            tx.path.pairs.len().to_string(),
            tx.gross_profit_wei.clone(),
            tx.total_gas_cost_wei.clone(),
            tx.net_profit_wei.clone(),
        ]);
    }
    println!("{table}");
}

pub fn create_report(
    from: u64,
    to: u64,
    total_transactions_scanned: u64,
    transactions: Vec<ArbitrageTx>,
) -> BlockReport {
    BlockReport {
        from_block: from,
        to_block: to,
        total_blocks_analyzed: to.saturating_sub(from).saturating_add(1),
        total_transactions_scanned,
        generated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        transactions,
    }
}

pub async fn export(report: &BlockReport, directory: &Path) -> Result<PathBuf> {
    fs::create_dir_all(directory)
        .await
        .with_context(|| format!("تعذر إنشاء {}", directory.display()))?;
    let path = directory.join(format!(
        "base-{}-{}.json",
        report.from_block, report.to_block
    ));
    fs::write(&path, serde_json::to_vec_pretty(report)?)
        .await
        .with_context(|| format!("تعذر كتابة {}", path.display()))?;
    Ok(path)
}
