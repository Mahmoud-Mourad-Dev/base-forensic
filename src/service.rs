use std::{collections::HashMap, sync::Arc};

use alloy_consensus::BlockHeader;
use alloy_network::{BlockResponse, ReceiptResponse, TransactionResponse};
use alloy_primitives::{Address, U256};
use alloy_provider::Provider;
use alloy_rpc_types::{BlockId, BlockNumberOrTag, TransactionTrait};
use anyhow::Result;

use crate::{
    analyzer::{self, TransactionContext},
    calculator,
    fetcher::{self, BaseProvider},
    pool, trace,
    types::{
        AnalysisErrorRecord, AnalysisMode, ArbitrageTx, EvidenceStatus, MevClassification,
        PoolIdentity, ReverseEngineeringReport, ReverseEngineeringTransaction,
        TraceProviderCapability,
    },
};

#[derive(Debug, Clone, Copy)]
pub struct AnalysisOptions {
    pub workers: usize,
    pub weth: Address,
    pub mode: AnalysisMode,
}

#[allow(clippy::too_many_arguments)]
pub async fn analyze_bot_range(
    provider: Arc<BaseProvider>,
    executor: Address,
    from: u64,
    to: u64,
    transaction_limit: usize,
    workers: usize,
    weth: Address,
    mode: AnalysisMode,
) -> Result<ReverseEngineeringReport> {
    let analysis = analyze_range_with_options(
        Arc::clone(&provider),
        from,
        to,
        AnalysisOptions {
            workers,
            weth,
            mode,
        },
    )
    .await?;

    let mut observations = Vec::new();
    let mut contract_creation_transaction = None;
    for block_number in from..=to {
        let Some(block) = provider
            .get_block(BlockId::Number(BlockNumberOrTag::Number(block_number)))
            .full()
            .await?
        else {
            continue;
        };
        let timestamp = block.header().timestamp();
        let block_transactions = block
            .into_inner()
            .try_into_transactions()
            .map_err(|_| anyhow::anyhow!("الكتلة {block_number} لا تتضمن معاملات كاملة"))?;
        for transaction in block_transactions {
            let tx_from = transaction.from();
            let tx_to = transaction.to();
            if tx_to.is_none() && tx_from.create(transaction.nonce()) == executor {
                contract_creation_transaction = Some(transaction.tx_hash());
            }
            if tx_from != executor && tx_to != Some(executor) {
                continue;
            }
            let receipt = provider
                .get_transaction_receipt(transaction.tx_hash())
                .await?;
            let input = transaction.input();
            let selector = (input.len() >= 4)
                .then(|| format!("0x{}", alloy_primitives::hex::encode(&input[..4])));
            let mut matched_as = Vec::new();
            if tx_from == executor {
                matched_as.push("tx.from".into());
            }
            if tx_to == Some(executor) {
                matched_as.push("tx.to".into());
            }
            observations.push(ReverseEngineeringTransaction {
                tx_hash: transaction.tx_hash(),
                block_number,
                block_timestamp: timestamp,
                tx_index: transaction.transaction_index().unwrap_or_default(),
                tx_from,
                tx_to,
                matched_as,
                success: receipt.as_ref().is_some_and(ReceiptResponse::status),
                selector: selector.clone(),
                known_signature: selector
                    .as_deref()
                    .and_then(crate::reverse_engineering::known_selector)
                    .map(str::to_owned),
                calldata_hex: format!("0x{}", alloy_primitives::hex::encode(input)),
                calldata_size: input.len() as u64,
                gas_used: receipt
                    .as_ref()
                    .map(ReceiptResponse::gas_used)
                    .unwrap_or_default(),
                arbitrage_score: None,
                discovery_classification: None,
                token_route: Vec::new(),
                pool_route: Vec::new(),
                dex_sequence: Vec::new(),
                funding_type: crate::types::FundingType::Unknown,
                direct_pool_to_pool_transfers: 0,
            });
        }
    }

    let runtime = provider
        .get_code_at(executor)
        .block_id(BlockId::number(to))
        .await
        .unwrap_or_default();
    let minimal_implementation =
        crate::reverse_engineering::minimal_proxy_implementation(runtime.as_ref());
    let storage_implementation = if minimal_implementation.is_none() {
        let slot = U256::from_be_bytes(crate::reverse_engineering::eip1967_implementation_slot().0);
        provider
            .get_storage_at(executor, slot)
            .block_id(BlockId::number(to))
            .await
            .ok()
            .filter(|value| !value.is_zero())
            .map(|value| {
                let bytes = value.to_be_bytes::<32>();
                Address::from_slice(&bytes[12..])
            })
    } else {
        None
    };
    let implementation_address = minimal_implementation.or(storage_implementation);
    let implementation = match implementation_address {
        Some(address) => provider
            .get_code_at(address)
            .block_id(BlockId::number(to))
            .await
            .ok(),
        None => None,
    };
    let mut bytecode_analysis = crate::reverse_engineering::analyze_bytecode(
        executor,
        &runtime,
        implementation_address,
        implementation.as_ref(),
    );
    bytecode_analysis.contract_creation_transaction = contract_creation_transaction;
    Ok(crate::reverse_engineering::build_report_with_observations(
        executor,
        from,
        to,
        transaction_limit,
        mode,
        analysis.trace_provider_capability,
        &analysis.transactions,
        observations,
        bytecode_analysis,
    ))
}

#[derive(Debug)]
pub struct AnalysisResult {
    pub transactions: Vec<ArbitrageTx>,
    pub total_transactions_scanned: u64,
    pub chain_id: u64,
    pub trace_provider_capability: TraceProviderCapability,
    pub errors: Vec<AnalysisErrorRecord>,
}

pub async fn analyze_range(
    provider: Arc<BaseProvider>,
    from: u64,
    to: u64,
    workers: usize,
    weth: Address,
) -> Result<AnalysisResult> {
    analyze_range_with_options(
        provider,
        from,
        to,
        AnalysisOptions {
            workers,
            weth,
            mode: AnalysisMode::LogsOnly,
        },
    )
    .await
}

pub async fn analyze_range_with_options(
    provider: Arc<BaseProvider>,
    from: u64,
    to: u64,
    options: AnalysisOptions,
) -> Result<AnalysisResult> {
    anyhow::ensure!(from <= to, "بداية النطاق أكبر من نهايته");
    anyhow::ensure!(options.workers > 0, "يجب أن تكون workers أكبر من صفر");

    let chain_id = provider.get_chain_id().await?;
    anyhow::ensure!(
        chain_id == 8453,
        "RPC ليس Base mainnet: chain_id={chain_id}"
    );
    let detected_capability = trace::detect_capabilities(&provider, options.mode).await;
    let mut report_capability = detected_capability.clone();
    let mut results = Vec::new();
    let mut errors = Vec::new();
    let mut total_transactions_scanned = 0u64;
    let batch_size = (options.workers as u64).saturating_mul(2).max(1);
    let mut batch_from = from;
    let mut pool_cache = HashMap::<(u64, Address), PoolIdentity>::new();

    while batch_from <= to {
        let batch_to = batch_from.saturating_add(batch_size - 1).min(to);
        for block in
            fetcher::fetch_range(Arc::clone(&provider), batch_from, batch_to, options.workers)
                .await?
        {
            total_transactions_scanned =
                total_transactions_scanned.saturating_add(block.transactions.len() as u64);
            for transaction in &block.transactions {
                let Some(receipt) = block.receipts.get(&transaction.tx_hash()) else {
                    errors.push(AnalysisErrorRecord {
                        block_number: Some(block.number),
                        tx_hash: Some(transaction.tx_hash()),
                        stage: "receipt".into(),
                        message: "الإيصال مفقود من نتيجة الجلب".into(),
                    });
                    continue;
                };
                if !receipt.is_success() {
                    continue;
                }
                let observed = analyzer::observed_swap_pools(receipt);
                if observed.len() < 2 {
                    continue;
                }
                let missing = observed
                    .iter()
                    .filter(|address| !pool_cache.contains_key(&(block.number, **address)))
                    .copied()
                    .collect::<Vec<_>>();
                if !missing.is_empty() {
                    for (address, identity) in
                        pool::verify_pools(Arc::clone(&provider), missing, block.number).await
                    {
                        pool_cache.insert((block.number, address), identity);
                    }
                }
                let identities = observed
                    .iter()
                    .filter_map(|address| {
                        pool_cache
                            .get(&(block.number, *address))
                            .cloned()
                            .map(|identity| (*address, identity))
                    })
                    .collect::<HashMap<_, _>>();
                let context = TransactionContext {
                    chain_id,
                    block_number: block.number,
                    block_hash: block.hash,
                    block_timestamp: block.timestamp,
                };
                let Some(mut candidate) = analyzer::detect_route(
                    transaction,
                    receipt,
                    context,
                    &identities,
                    options.weth,
                    detected_capability.clone(),
                ) else {
                    continue;
                };

                if options.mode == AnalysisMode::TraceVerified {
                    let capability =
                        trace::verify_candidate(&provider, &mut candidate, block.beneficiary).await;
                    if report_capability.active_mode != AnalysisMode::TraceVerified
                        || capability.active_mode == AnalysisMode::TraceVerified
                    {
                        report_capability = capability;
                    }
                    reconcile_trace_evidence(&mut candidate);
                }
                results.push(calculator::calculate(candidate, receipt));
            }
        }
        if batch_to == to {
            break;
        }
        batch_from = batch_to.saturating_add(1);
    }
    flag_dominant_transaction(&mut results);
    crate::scoring::score_transactions(&mut results);
    Ok(AnalysisResult {
        transactions: results,
        total_transactions_scanned,
        chain_id,
        trace_provider_capability: report_capability,
        errors,
    })
}

fn reconcile_trace_evidence(candidate: &mut crate::types::RouteCandidate) {
    if candidate
        .hops
        .iter()
        .any(|hop| hop.evidence_status == EvidenceStatus::Ambiguous)
    {
        candidate.evidence_status = EvidenceStatus::Ambiguous;
        candidate.classification = MevClassification::AmbiguousActivity;
        if !candidate
            .anomaly_flags
            .iter()
            .any(|flag| flag == "trace_and_log_interpretations_disagree")
        {
            candidate
                .anomaly_flags
                .push("trace_and_log_interpretations_disagree".into());
        }
    }
}

fn flag_dominant_transaction(transactions: &mut [ArbitrageTx]) {
    let positive = transactions
        .iter()
        .filter_map(|tx| tx.gross_trade_profit.amount_raw.as_deref())
        .filter(|raw| !raw.starts_with('-'))
        .filter_map(|raw| alloy_primitives::U256::from_str_radix(raw, 10).ok())
        .collect::<Vec<_>>();
    let total = positive.iter().copied().fold(
        alloy_primitives::U256::ZERO,
        alloy_primitives::U256::saturating_add,
    );
    if total.is_zero() {
        return;
    }
    for tx in transactions {
        let Some(value) = tx
            .gross_trade_profit
            .amount_raw
            .as_deref()
            .filter(|raw| !raw.starts_with('-'))
            .and_then(|raw| alloy_primitives::U256::from_str_radix(raw, 10).ok())
        else {
            continue;
        };
        if value.saturating_mul(alloy_primitives::U256::from(2)) > total {
            tx.anomaly_flags
                .push("transaction_dominates_total_report".into());
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicate_hash_type_is_full_256_bit() {
        let hash = alloy_primitives::B256::with_last_byte(1);
        assert_eq!(hash.as_slice().len(), 32);
    }
}
