use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use sha2::{Digest, Sha256};

use crate::{
    scoring, summaries,
    types::{
        AnalysisMode, ArbitrageTx, BytecodeAnalysis, CalldataStructure, DiscoveryClassification,
        FundingAnalysis, FundingType, NumberFrequency, RepeatedRoute, ReverseEngineeringConclusion,
        ReverseEngineeringReport, ReverseEngineeringTransaction, SelectorAnalysis, TimingAnalysis,
        TraceProviderCapability, METHODOLOGY_VERSION, REPORT_SCHEMA_VERSION,
    },
};

#[allow(clippy::too_many_arguments)]
pub fn build_report(
    executor: Address,
    from_block: u64,
    to_block: u64,
    transaction_limit: usize,
    mode: AnalysisMode,
    capability: TraceProviderCapability,
    transactions: &[ArbitrageTx],
    bytecode_analysis: BytecodeAnalysis,
) -> ReverseEngineeringReport {
    build_report_with_observations(
        executor,
        from_block,
        to_block,
        transaction_limit,
        mode,
        capability,
        transactions,
        Vec::new(),
        bytecode_analysis,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_report_with_observations(
    executor: Address,
    from_block: u64,
    to_block: u64,
    transaction_limit: usize,
    mode: AnalysisMode,
    capability: TraceProviderCapability,
    transactions: &[ArbitrageTx],
    observations: Vec<ReverseEngineeringTransaction>,
    bytecode_analysis: BytecodeAnalysis,
) -> ReverseEngineeringReport {
    let mut selected = transactions
        .iter()
        .filter(|tx| {
            tx.actual_executor == Some(executor)
                || tx.tx_to == Some(executor)
                || tx.tx_from == executor
                || tx.profit_recipient == Some(executor)
        })
        .cloned()
        .collect::<Vec<_>>();
    selected.sort_by_key(|tx| (tx.block_number, tx.tx_index, tx.tx_hash));
    let mut by_hash = observations
        .into_iter()
        .map(|tx| (tx.tx_hash, tx))
        .collect::<BTreeMap<_, _>>();
    for tx in &selected {
        by_hash.insert(tx.tx_hash, reverse_transaction(executor, tx));
    }
    let mut reverse_transactions = by_hash.into_values().collect::<Vec<_>>();
    reverse_transactions.sort_by_key(|tx| (tx.block_number, tx.tx_index, tx.tx_hash));
    if transaction_limit > 0 && reverse_transactions.len() > transaction_limit {
        reverse_transactions =
            reverse_transactions.split_off(reverse_transactions.len() - transaction_limit);
    }
    let retained_hashes = reverse_transactions
        .iter()
        .map(|tx| tx.tx_hash)
        .collect::<BTreeSet<_>>();
    selected.retain(|tx| retained_hashes.contains(&tx.tx_hash));
    let selectors = selector_analysis(&reverse_transactions);
    let calldata_analysis = calldata_analysis(&reverse_transactions);
    let routes = summaries::route_summaries(&selected);
    let pools = summaries::pool_summaries(&selected);
    let funding_analysis = funding_analysis(&selected);
    let timing_analysis = timing_analysis(&reverse_transactions);
    let conclusion = conclusion(
        &selected,
        &selectors,
        &routes,
        &pools,
        &funding_analysis,
        &calldata_analysis,
        &bytecode_analysis,
    );
    let mut warnings = Vec::new();
    if selected.is_empty() {
        warnings.push("No matching transactions were available in the selected block range".into());
    }
    if capability.active_mode != AnalysisMode::TraceVerified {
        warnings.push(
            "Internal execution, flash funding, and native-value flows may be incomplete without trace data"
                .into(),
        );
    }
    if bytecode_analysis.runtime_bytecode_hex.is_empty() {
        warnings.push("Runtime bytecode was unavailable at the requested block".into());
    }

    ReverseEngineeringReport {
        report_schema_version: REPORT_SCHEMA_VERSION.into(),
        methodology_version: METHODOLOGY_VERSION.into(),
        executor,
        from_block,
        to_block,
        requested_transaction_limit: transaction_limit as u64,
        analysis_mode: mode,
        trace_provider_capability: capability,
        transactions: reverse_transactions,
        calldata_analysis,
        selectors,
        routes,
        pools,
        bytecode_analysis,
        funding_analysis,
        timing_analysis,
        conclusion,
        warnings,
    }
}

pub fn analyze_bytecode(
    address: Address,
    runtime: &Bytes,
    implementation_address: Option<Address>,
    implementation: Option<&Bytes>,
) -> BytecodeAnalysis {
    let proxy_pattern = detect_proxy(runtime);
    let source_metadata = compiler_metadata_reference(runtime);
    BytecodeAnalysis {
        address: Some(address),
        runtime_bytecode_hex: format!("0x{}", alloy_primitives::hex::encode(runtime)),
        runtime_bytecode_hash: (!runtime.is_empty()).then(|| keccak256(runtime)),
        runtime_bytecode_size: runtime.len() as u64,
        proxy_pattern,
        implementation_address,
        implementation_bytecode_hash: implementation
            .filter(|code| !code.is_empty())
            .map(keccak256),
        extracted_selectors: extract_push4_selectors(
            implementation
                .filter(|code| !code.is_empty())
                .unwrap_or(runtime),
        ),
        contract_creation_transaction: None,
        verified_source_status: if source_metadata.is_some() {
            "compiler_metadata_present_verification_not_confirmed"
        } else {
            "metadata_unavailable"
        }
        .into(),
        verified_source_reference: source_metadata,
    }
}

fn compiler_metadata_reference(runtime: &[u8]) -> Option<String> {
    const IPFS_PREFIX: &[u8] = &[0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22, 0x12, 0x20];
    runtime
        .windows(IPFS_PREFIX.len() + 32)
        .find(|window| window.starts_with(IPFS_PREFIX))
        .map(|window| {
            format!(
                "ipfs_multihash=0x{}",
                alloy_primitives::hex::encode(
                    &window[IPFS_PREFIX.len() - 2..IPFS_PREFIX.len() + 32]
                )
            )
        })
}

pub fn minimal_proxy_implementation(runtime: &[u8]) -> Option<Address> {
    const PREFIX: &[u8] = &[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    if runtime.len() >= 45 && runtime.starts_with(PREFIX) {
        Some(Address::from_slice(&runtime[10..30]))
    } else {
        None
    }
}

fn detect_proxy(runtime: &[u8]) -> Option<String> {
    if minimal_proxy_implementation(runtime).is_some() {
        Some("eip_1167_minimal_proxy".into())
    } else if runtime
        .windows(32)
        .any(|window| window == eip1967_implementation_slot().as_slice())
    {
        Some("eip_1967_proxy_slot_reference".into())
    } else if runtime
        .windows(4)
        .any(|window| window == [0x5c, 0x60, 0xda, 0x1b])
    {
        Some("proxy_admin_interface_detected".into())
    } else {
        None
    }
}

pub fn eip1967_implementation_slot() -> B256 {
    B256::from([
        0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9,
        0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
        0x2b, 0xbc,
    ])
}

fn reverse_transaction(executor: Address, tx: &ArbitrageTx) -> ReverseEngineeringTransaction {
    let mut matched_as = Vec::new();
    if tx.actual_executor == Some(executor) {
        matched_as.push("actual_executor".into());
    }
    if tx.tx_to == Some(executor) {
        matched_as.push("tx.to".into());
    }
    if tx.tx_from == executor {
        matched_as.push("tx.from".into());
    }
    if tx.profit_recipient == Some(executor) {
        matched_as.push("profit_recipient".into());
    }
    ReverseEngineeringTransaction {
        tx_hash: tx.tx_hash,
        block_number: tx.block_number,
        block_timestamp: tx.block_timestamp,
        tx_index: tx.tx_index,
        tx_from: tx.tx_from,
        tx_to: tx.tx_to,
        matched_as,
        success: tx.transaction_status == crate::types::TransactionStatus::Success,
        selector: tx.input_method_selector.clone(),
        known_signature: tx
            .input_method_selector
            .as_deref()
            .and_then(known_selector)
            .map(str::to_owned),
        calldata_hex: tx.calldata_hex.clone(),
        calldata_size: tx.calldata_size,
        gas_used: tx.gas_used,
        arbitrage_score: Some(tx.arbitrage_score),
        discovery_classification: Some(tx.discovery_classification),
        token_route: tx.token_path.clone(),
        pool_route: tx.pool_path.clone(),
        dex_sequence: tx
            .hops
            .iter()
            .map(|hop| hop.dex.clone().unwrap_or_else(|| "Unknown".into()))
            .collect(),
        funding_type: tx.funding_type,
        direct_pool_to_pool_transfers: scoring::direct_pool_to_pool_count(tx),
    }
}

fn selector_analysis(transactions: &[ReverseEngineeringTransaction]) -> Vec<SelectorAnalysis> {
    let mut grouped = BTreeMap::<String, Vec<&ReverseEngineeringTransaction>>::new();
    for tx in transactions {
        grouped
            .entry(tx.selector.clone().unwrap_or_else(|| "none".into()))
            .or_default()
            .push(tx);
    }
    let mut result = grouped
        .into_iter()
        .map(|(selector, txs)| SelectorAnalysis {
            known_signature: known_selector(&selector).map(str::to_owned),
            selector,
            transaction_count: txs.len() as u64,
            calldata_sizes: number_frequencies(txs.iter().map(|tx| tx.calldata_size)),
            encoding: encoding_assessment(&txs),
        })
        .collect::<Vec<_>>();
    result.sort_by(|a, b| {
        b.transaction_count
            .cmp(&a.transaction_count)
            .then_with(|| a.selector.cmp(&b.selector))
    });
    result
}

fn calldata_analysis(transactions: &[ReverseEngineeringTransaction]) -> Vec<CalldataStructure> {
    let mut grouped = BTreeMap::<(Option<String>, u64), Vec<&ReverseEngineeringTransaction>>::new();
    for tx in transactions {
        grouped
            .entry((tx.selector.clone(), tx.calldata_size))
            .or_default()
            .push(tx);
    }
    let mut structures = grouped
        .into_iter()
        .map(|((selector, size), txs)| {
            let decoded = txs
                .iter()
                .map(|tx| decode_hex(&tx.calldata_hex))
                .collect::<Vec<_>>();
            let common_prefix = common_prefix(&decoded);
            let varying_byte_positions = varying_positions(&decoded);
            let key = format!("{}:{size}", selector.as_deref().unwrap_or("none"));
            CalldataStructure {
                fingerprint: format!("{:x}", Sha256::digest(key.as_bytes())),
                selector,
                calldata_size: size,
                transaction_count: txs.len() as u64,
                common_prefix_hex: format!("0x{}", alloy_primitives::hex::encode(common_prefix)),
                varying_byte_positions,
                encoding: encoding_assessment(&txs),
                transaction_hashes: txs.iter().map(|tx| tx.tx_hash).collect(),
            }
        })
        .collect::<Vec<_>>();
    structures.sort_by(|a, b| {
        b.transaction_count
            .cmp(&a.transaction_count)
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    structures
}

fn funding_analysis(transactions: &[ArbitrageTx]) -> FundingAnalysis {
    let observed_types = transactions
        .iter()
        .map(|tx| tx.funding_type)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let count = |kind| {
        transactions
            .iter()
            .filter(|tx| tx.funding_type == kind)
            .count() as u64
    };
    let inventory = count(FundingType::Inventory);
    let flash_loan = count(FundingType::FlashLoan);
    let flash_swap = count(FundingType::FlashSwap);
    let external = count(FundingType::ExternallyFunded);
    let unknown = count(FundingType::Unknown);
    let conclusion =
        if flash_loan + flash_swap > inventory + external && flash_loan + flash_swap > 0 {
            "Predominantly flash-funded based on observable evidence"
        } else if inventory + external > 0 {
            "Inventory or externally funded behavior is more frequently observed"
        } else {
            "Funding remains unknown; missing trace evidence is not treated as negative evidence"
        };
    FundingAnalysis {
        observed_types,
        inventory_funded_count: inventory,
        flash_loan_count: flash_loan,
        flash_swap_count: flash_swap,
        external_funding_count: external,
        unknown_count: unknown,
        conclusion: conclusion.into(),
    }
}

fn timing_analysis(transactions: &[ReverseEngineeringTransaction]) -> TimingAnalysis {
    let mut blocks = transactions
        .iter()
        .map(|tx| tx.block_number)
        .collect::<Vec<_>>();
    blocks.sort_unstable();
    blocks.dedup();
    let gaps = blocks
        .windows(2)
        .map(|window| window[1].saturating_sub(window[0]))
        .collect::<Vec<_>>();
    TimingAnalysis {
        first_seen: blocks.first().copied().unwrap_or_default(),
        last_seen: blocks.last().copied().unwrap_or_default(),
        repeated_block_gap_frequencies: number_frequencies(gaps.iter().copied()),
        repeated_input_size_frequencies: number_frequencies(
            transactions.iter().map(|tx| tx.calldata_size),
        ),
        block_positions: transactions.iter().map(|tx| tx.tx_index).collect(),
        block_gaps: gaps,
    }
}

fn conclusion(
    transactions: &[ArbitrageTx],
    selectors: &[SelectorAnalysis],
    routes: &[crate::types::RouteSummary],
    pools: &[crate::types::PoolSummary],
    funding: &FundingAnalysis,
    calldata: &[CalldataStructure],
    bytecode: &BytecodeAnalysis,
) -> ReverseEngineeringConclusion {
    let likely = transactions
        .iter()
        .filter(|tx| tx.discovery_classification == DiscoveryClassification::LikelyArbitrage)
        .count();
    let possible = transactions
        .iter()
        .filter(|tx| tx.discovery_classification == DiscoveryClassification::PossibleArbitrage)
        .count();
    let average = transactions
        .iter()
        .map(|tx| u64::from(tx.arbitrage_score))
        .sum::<u64>()
        / transactions.len().max(1) as u64;
    let likely_bot = likely > 0 || (possible >= 2 && average >= 45);
    let token_routes = repeated_route_counts(transactions.iter().map(|tx| tx.token_path.clone()));
    let pool_routes = repeated_route_counts(transactions.iter().map(|tx| tx.pool_path.clone()));
    let identified_dexes = transactions
        .iter()
        .flat_map(|tx| tx.hops.iter().filter_map(|hop| hop.dex.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let pool_interfaces = pools
        .iter()
        .map(|pool| format!("{:?}", pool.identity.pool_type))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let supporting_evidence = vec![
        format!("{likely} likely-arbitrage and {possible} possible-arbitrage transactions"),
        format!("Average explainable arbitrage score: {average}"),
        format!("{} distinct token/pool route groups", routes.len()),
        format!("{} calldata structure groups", calldata.len()),
    ];
    let calldata_assessment = if selectors
        .iter()
        .all(|selector| selector.encoding == "abi_like")
    {
        "Observed calldata is consistently 32-byte aligned and appears ABI-encoded"
    } else if selectors
        .iter()
        .any(|selector| selector.encoding == "custom_packed")
    {
        "At least one calldata group is not ABI-word aligned and appears custom packed"
    } else {
        "Calldata encoding remains mixed or unknown"
    };
    let mut inferred_execution_logic = Vec::new();
    if transactions
        .iter()
        .any(|tx| tx.token_path.len() >= 3 && tx.token_path.first() == tx.token_path.last())
    {
        inferred_execution_logic
            .push("Executes atomic cyclic token routes and returns to the starting asset".into());
    }
    if transactions
        .iter()
        .any(|tx| scoring::direct_pool_to_pool_count(tx) > 0)
    {
        inferred_execution_logic.push("Forwards some swap outputs directly between pools".into());
    }
    if !selectors.is_empty() {
        inferred_execution_logic.push(
            "Dispatches execution through repeatable selector/calldata structure groups".into(),
        );
    }
    let mut unknowns = vec![
        "Unknown DEX labels and unregistered factories remain unattributed".into(),
        "Profit is unknown where a complete same-asset delta cannot be verified".into(),
        "Internal calls are incomplete when trace APIs are unavailable".into(),
    ];
    if bytecode.proxy_pattern.is_some() && bytecode.implementation_bytecode_hash.is_none() {
        unknowns
            .push("A proxy pattern is visible but implementation bytecode is unavailable".into());
    }
    ReverseEngineeringConclusion {
        likely_arbitrage_bot: likely_bot,
        confidence: if likely > 1 && average >= 70 {
            "high"
        } else if likely_bot {
            "medium"
        } else {
            "low"
        }
        .into(),
        supporting_evidence,
        token_routes,
        pool_routes,
        identified_dexes,
        pool_interfaces,
        funding_assessment: funding.conclusion.clone(),
        selectors: selectors.to_vec(),
        calldata_assessment: calldata_assessment.into(),
        inferred_execution_logic,
        unknowns,
        useful_for_base_bot: vec![
            "Repeated token and pool routes can inform opportunity-search coverage".into(),
            "Selector, calldata-length, and byte-pattern groups can guide decoder research".into(),
            "Gas usage, block position, and timing distributions can guide realistic simulation".into(),
            "Direct pool-to-pool forwarding observations can guide execution-path experiments".into(),
        ],
        requires_further_verification: vec![
            "Do not copy opaque calldata bytes as executable logic without ABI or bytecode validation"
                .into(),
            "Do not treat estimated deltas as net profit or strategy returns".into(),
            "Do not copy addresses, private infrastructure assumptions, or funding relationships without independent verification".into(),
            "Unknown or inferred pool interfaces require on-chain interface and bytecode checks".into(),
        ],
    }
}

fn repeated_route_counts(values: impl Iterator<Item = Vec<Address>>) -> Vec<RepeatedRoute> {
    let mut counts = BTreeMap::<Vec<Address>, u64>::new();
    for route in values.filter(|route| !route.is_empty()) {
        *counts.entry(route).or_default() += 1;
    }
    let mut result = counts
        .into_iter()
        .map(|(route, count)| RepeatedRoute { route, count })
        .collect::<Vec<_>>();
    result.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.route.cmp(&b.route)));
    result
}

fn number_frequencies(values: impl Iterator<Item = u64>) -> Vec<NumberFrequency> {
    let mut counts = BTreeMap::<u64, u64>::new();
    for value in values {
        *counts.entry(value).or_default() += 1;
    }
    let mut result = counts
        .into_iter()
        .map(|(value, count)| NumberFrequency { value, count })
        .collect::<Vec<_>>();
    result.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    result
}

fn encoding_assessment<T>(transactions: &[T]) -> String
where
    T: TransactionCalldata,
{
    if transactions.is_empty() {
        "unknown".into()
    } else if transactions
        .iter()
        .all(|tx| tx.calldata_size() >= 4 && (tx.calldata_size() - 4) % 32 == 0)
    {
        "abi_like".into()
    } else {
        "custom_packed".into()
    }
}

trait TransactionCalldata {
    fn calldata_size(&self) -> u64;
}

impl TransactionCalldata for &ReverseEngineeringTransaction {
    fn calldata_size(&self) -> u64 {
        self.calldata_size
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(value.trim_start_matches("0x")).unwrap_or_default()
}

fn common_prefix(values: &[Vec<u8>]) -> &[u8] {
    let Some(first) = values.first() else {
        return &[];
    };
    let length = (0..first.len())
        .take_while(|index| {
            values
                .iter()
                .all(|value| value.get(*index) == first.get(*index))
        })
        .count();
    &first[..length]
}

fn varying_positions(values: &[Vec<u8>]) -> Vec<u64> {
    let max = values.iter().map(Vec::len).max().unwrap_or_default();
    (0..max)
        .filter(|index| {
            let bytes = values
                .iter()
                .map(|value| value.get(*index).copied())
                .collect::<BTreeSet<_>>();
            bytes.len() > 1
        })
        .map(|index| index as u64)
        .collect()
}

fn extract_push4_selectors(bytecode: &[u8]) -> Vec<String> {
    let mut selectors = BTreeSet::new();
    let mut index = 0;
    while index + 4 < bytecode.len() {
        if bytecode[index] == 0x63 {
            selectors.insert(format!(
                "0x{}",
                alloy_primitives::hex::encode(&bytecode[index + 1..index + 5])
            ));
            index += 5;
        } else {
            index += 1;
        }
    }
    selectors.into_iter().collect()
}

pub fn known_selector(selector: &str) -> Option<&'static str> {
    match selector {
        "0x022c0d9f" => Some("swap(uint256,uint256,address,bytes)"),
        "0x38ed1739" => Some("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"),
        "0x18cbafe5" => Some("swapExactTokensForETH(uint256,uint256,address[],address,uint256)"),
        "0x7ff36ab5" => Some("swapExactETHForTokens(uint256,address[],address,uint256)"),
        "0x04e45aaf" => {
            Some("exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))")
        }
        "0xb858183f" => Some("exactInput((bytes,address,uint256,uint256))"),
        "0x3593564c" => Some("execute(bytes,bytes[],uint256)"),
        "0xa9059cbb" => Some("transfer(address,uint256)"),
        "0x23b872dd" => Some("transferFrom(address,address,uint256)"),
        "0x095ea7b3" => Some("approve(address,uint256)"),
        "0xd0e30db0" => Some("deposit()"),
        "0x2e1a7d4d" => Some("withdraw(uint256)"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_dispatch_selectors_from_runtime_bytecode() {
        let bytecode = [0x60, 0x00, 0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14];
        assert_eq!(extract_push4_selectors(&bytecode), vec!["0xaabbccdd"]);
    }

    #[test]
    fn detects_minimal_proxy_implementation() {
        let implementation = Address::with_last_byte(7);
        let mut bytecode = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
        bytecode.extend_from_slice(implementation.as_slice());
        bytecode.extend_from_slice(&[0x5a; 15]);
        assert_eq!(
            minimal_proxy_implementation(&bytecode),
            Some(implementation)
        );
    }

    #[test]
    fn calldata_pattern_finds_varying_positions() {
        assert_eq!(varying_positions(&[vec![1, 2, 3], vec![1, 9, 3]]), vec![1]);
    }

    #[test]
    fn compiler_ipfs_metadata_is_reported_without_claiming_source_verification() {
        let mut bytecode = vec![
            0x60, 0x00, 0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22, 0x12, 0x20,
        ];
        bytecode.extend([0x11; 32]);
        assert!(compiler_metadata_reference(&bytecode)
            .is_some_and(|reference| reference.starts_with("ipfs_multihash=0x1220")));
    }
}
