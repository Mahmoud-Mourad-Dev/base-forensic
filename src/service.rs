use std::sync::Arc;

use alloy_network::TransactionResponse;
use alloy_primitives::Address;
use anyhow::Result;

use crate::{
    analyzer, calculator,
    fetcher::{self, BaseProvider},
    types::ArbitrageTx,
};

#[derive(Debug)]
pub struct AnalysisResult {
    pub transactions: Vec<ArbitrageTx>,
    pub total_transactions_scanned: u64,
}

/// واجهة مشتركة يستخدمها CLI وخادم Axum كي تبقى heuristics في مسار تنفيذي واحد.
pub async fn analyze_range(
    provider: Arc<BaseProvider>,
    from: u64,
    to: u64,
    workers: usize,
    weth: Address,
) -> Result<AnalysisResult> {
    anyhow::ensure!(from <= to, "بداية النطاق أكبر من نهايته");
    anyhow::ensure!(workers > 0, "يجب أن تكون workers أكبر من صفر");

    let mut results = Vec::new();
    let mut total_transactions_scanned = 0u64;
    let batch_size = (workers as u64).saturating_mul(2).max(1);
    let mut batch_from = from;
    while batch_from <= to {
        let batch_to = batch_from.saturating_add(batch_size - 1).min(to);
        for block in
            fetcher::fetch_range(Arc::clone(&provider), batch_from, batch_to, workers).await?
        {
            total_transactions_scanned =
                total_transactions_scanned.saturating_add(block.transactions.len() as u64);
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
    Ok(AnalysisResult {
        transactions: results,
        total_transactions_scanned,
    })
}
