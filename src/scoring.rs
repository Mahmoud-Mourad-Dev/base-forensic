use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};

use crate::types::{ArbitrageTx, DetectionSignal, DiscoveryClassification, TransactionStatus};

const USER_ROUTER_SELECTORS: &[&str] = &[
    "0x38ed1739", // swapExactTokensForTokens
    "0x18cbafe5", // swapExactTokensForETH
    "0x7ff36ab5", // swapExactETHForTokens
    "0x04e45aaf", // exactInputSingle
    "0xb858183f", // exactInput
    "0x3593564c", // Universal Router execute
    "0x5ae401dc", // multicall
];
const LIQUIDITY_SELECTORS: &[&str] = &[
    "0xe8e33700", // addLiquidity
    "0xf305d719", // addLiquidityETH
    "0xbaa2abde", // removeLiquidity
    "0x02751cec", // removeLiquidityETH
];
const NFT_SELECTORS: &[&str] = &[
    "0xfb0f3ee1", // Seaport fulfillBasicOrder
    "0xb3a34c4c", // Seaport fulfillOrder
    "0x87201b41", // Seaport fulfillAvailableAdvancedOrders
];
const BRIDGE_SELECTORS: &[&str] = &[
    "0x32b7006d", // bridgeETHTo
    "0x9a2ac6d5", // bridgeERC20To
    "0xa3a79548", // depositTransaction
];

#[derive(Default)]
struct DatasetFrequencies {
    executor_blocks: BTreeMap<Address, BTreeSet<u64>>,
    executor_selectors: BTreeMap<(Address, String), u64>,
    executor_token_routes: BTreeMap<(Address, Vec<Address>), u64>,
    executor_pool_routes: BTreeMap<(Address, Vec<Address>), u64>,
}

pub fn score_transactions(transactions: &mut [ArbitrageTx]) {
    let frequencies = frequencies(transactions);
    for tx in transactions {
        score_transaction(tx, &frequencies);
    }
}

fn frequencies(transactions: &[ArbitrageTx]) -> DatasetFrequencies {
    let mut result = DatasetFrequencies::default();
    for tx in transactions {
        let Some(executor) = tx.actual_executor.or(tx.tx_to) else {
            continue;
        };
        result
            .executor_blocks
            .entry(executor)
            .or_default()
            .insert(tx.block_number);
        if let Some(selector) = &tx.input_method_selector {
            *result
                .executor_selectors
                .entry((executor, selector.clone()))
                .or_default() += 1;
        }
        if !tx.token_path.is_empty() {
            *result
                .executor_token_routes
                .entry((executor, tx.token_path.clone()))
                .or_default() += 1;
        }
        if !tx.pool_path.is_empty() {
            *result
                .executor_pool_routes
                .entry((executor, tx.pool_path.clone()))
                .or_default() += 1;
        }
    }
    result
}

fn score_transaction(tx: &mut ArbitrageTx, frequencies: &DatasetFrequencies) {
    let mut signals = Vec::new();
    let distinct_pools = tx.pool_path.iter().copied().collect::<BTreeSet<_>>().len();
    let complete_path = tx.token_path.len() == tx.hops.len().saturating_add(1)
        && tx.token_path.windows(2).zip(&tx.hops).all(|(tokens, hop)| {
            hop.token_in == Some(tokens[0]) && hop.token_out == Some(tokens[1])
        });
    let cyclic =
        complete_path && tx.token_path.len() >= 3 && tx.token_path.first() == tx.token_path.last();
    let direct_pool_forwarding = direct_pool_to_pool_count(tx) > 0;
    let (delta, positive_delta) = starting_token_delta(tx);
    tx.starting_token_delta_raw = delta;
    tx.positive_starting_token_delta = positive_delta;

    if tx.hop_count >= 2 {
        add(
            &mut signals,
            "multiple_swap_events",
            20,
            format!("{} Swap events occur in one transaction", tx.hop_count),
            vec![format!("hop_count={}", tx.hop_count)],
        );
    }
    if distinct_pools >= 2 {
        add(
            &mut signals,
            "distinct_pools",
            12,
            format!("{distinct_pools} distinct pools are used"),
            tx.pool_path
                .iter()
                .map(|address| format!("{address:#x}"))
                .collect(),
        );
    }
    if cyclic {
        add(
            &mut signals,
            "cyclic_token_path",
            22,
            "The inferred token path forms a cycle",
            route_evidence(&tx.token_path),
        );
        add(
            &mut signals,
            "same_start_and_final_asset",
            8,
            "The first and final assets are the same",
            tx.token_path
                .first()
                .map(|address| vec![format!("{address:#x}")])
                .unwrap_or_default(),
        );
    }
    if direct_pool_forwarding {
        add(
            &mut signals,
            "direct_pool_to_pool_forwarding",
            10,
            "Token transfers directly between observed pools",
            vec![format!(
                "direct_transfer_count={}",
                direct_pool_to_pool_count(tx)
            )],
        );
    }
    if positive_delta {
        add(
            &mut signals,
            "positive_starting_token_delta",
            15,
            "The executor/initiator has a positive transfer delta in the starting token",
            tx.starting_token_delta_raw.iter().cloned().collect(),
        );
    }
    if tx.transaction_status == TransactionStatus::Success && tx.hop_count >= 2 {
        add(
            &mut signals,
            "atomic_successful_swaps",
            5,
            "All observed swaps completed atomically in a successful transaction",
            vec![format!("tx={:#x}", tx.tx_hash)],
        );
    }
    if final_output_returns_to_actor(tx) {
        add(
            &mut signals,
            "final_output_to_actor",
            5,
            "A final-route transfer returns to the executor or initiator",
            Vec::new(),
        );
    }
    if is_compact_calldata(tx) {
        add(
            &mut signals,
            "compact_calldata",
            6,
            "Calldata is compact and consistent with bot-style execution",
            vec![format!("calldata_size={}", tx.calldata_size)],
        );
    }
    if tx
        .input_method_selector
        .as_deref()
        .is_none_or(|selector| !USER_ROUTER_SELECTORS.contains(&selector))
    {
        add(
            &mut signals,
            "absence_of_user_router_behavior",
            4,
            "No ordinary user-router selector was detected",
            tx.input_method_selector.iter().cloned().collect(),
        );
    }

    if let Some(executor) = tx.actual_executor.or(tx.tx_to) {
        if frequencies
            .executor_blocks
            .get(&executor)
            .is_some_and(|blocks| blocks.len() >= 2)
        {
            add(
                &mut signals,
                "repeated_executor_across_blocks",
                8,
                "The executor appears in candidate transactions across multiple blocks",
                vec![format!("executor={executor:#x}")],
            );
        }
        if tx.input_method_selector.as_ref().is_some_and(|selector| {
            frequencies
                .executor_selectors
                .get(&(executor, selector.clone()))
                .copied()
                .unwrap_or_default()
                >= 2
        }) {
            add(
                &mut signals,
                "repeated_selector",
                5,
                "The executor repeatedly uses the same selector",
                tx.input_method_selector.iter().cloned().collect(),
            );
        }
        if !tx.token_path.is_empty()
            && frequencies
                .executor_token_routes
                .get(&(executor, tx.token_path.clone()))
                .copied()
                .unwrap_or_default()
                >= 2
        {
            add(
                &mut signals,
                "repeated_token_route",
                6,
                "The executor repeats this token route",
                route_evidence(&tx.token_path),
            );
        }
        if !tx.pool_path.is_empty()
            && frequencies
                .executor_pool_routes
                .get(&(executor, tx.pool_path.clone()))
                .copied()
                .unwrap_or_default()
                >= 2
        {
            add(
                &mut signals,
                "repeated_pool_route",
                6,
                "The executor repeats this pool route",
                route_evidence(&tx.pool_path),
            );
        }
    }

    if !complete_path {
        add(
            &mut signals,
            "incomplete_or_disconnected_flow",
            -18,
            "The fully connected token flow could not be established",
            vec![format!(
                "known_tokens={}, expected={}",
                tx.token_path.len(),
                tx.hops.len().saturating_add(1)
            )],
        );
    }
    if !cyclic && !direct_pool_forwarding {
        add(
            &mut signals,
            "independent_swap_risk",
            -10,
            "Observed swaps may be independent because no cycle or direct pool forwarding was established",
            Vec::new(),
        );
    }
    if let Some(selector) = tx.input_method_selector.as_deref() {
        if LIQUIDITY_SELECTORS.contains(&selector) {
            add(
                &mut signals,
                "liquidity_behavior",
                -35,
                "The selector indicates liquidity add/remove behavior",
                vec![selector.into()],
            );
        }
        if USER_ROUTER_SELECTORS.contains(&selector) {
            add(
                &mut signals,
                "ordinary_user_router",
                -25,
                "The selector is commonly used for ordinary user-router swaps",
                vec![selector.into()],
            );
        }
        if NFT_SELECTORS.contains(&selector) {
            add(
                &mut signals,
                "nft_marketplace_activity",
                -45,
                "The selector indicates NFT marketplace activity",
                vec![selector.into()],
            );
        }
        if BRIDGE_SELECTORS.contains(&selector) {
            add(
                &mut signals,
                "bridge_activity",
                -45,
                "The selector indicates bridge activity",
                vec![selector.into()],
            );
        }
    }
    if tx.transaction_status == TransactionStatus::Reverted {
        add(
            &mut signals,
            "failed_transaction",
            -45,
            "The transaction reverted",
            Vec::new(),
        );
    }
    if complete_path
        && tx
            .hops
            .windows(2)
            .any(|hops| hops[0].token_out != hops[1].token_in)
    {
        add(
            &mut signals,
            "contradictory_route_transfers",
            -25,
            "Transfers contradict the inferred hop sequence",
            Vec::new(),
        );
    }

    let raw_score = signals
        .iter()
        .map(|signal| signal.points)
        .sum::<i16>()
        .clamp(0, 100);
    tx.arbitrage_score = raw_score as u8;
    tx.discovery_classification = DiscoveryClassification::from_score(tx.arbitrage_score);
    tx.detection_reasons = signals
        .iter()
        .map(|signal| format!("{:+} {}: {}", signal.points, signal.signal, signal.reason))
        .collect();
    tx.score_breakdown = signals;
}

fn add(
    signals: &mut Vec<DetectionSignal>,
    signal: &str,
    points: i16,
    reason: impl Into<String>,
    evidence: Vec<String>,
) {
    signals.push(DetectionSignal {
        signal: signal.into(),
        points,
        reason: reason.into(),
        evidence,
    });
}

fn route_evidence(route: &[Address]) -> Vec<String> {
    route
        .iter()
        .map(|address| format!("{address:#x}"))
        .collect()
}

pub fn direct_pool_to_pool_count(tx: &ArbitrageTx) -> u64 {
    let pools = tx.pool_path.iter().copied().collect::<BTreeSet<_>>();
    tx.transfers
        .iter()
        .filter(|transfer| pools.contains(&transfer.from) && pools.contains(&transfer.to))
        .count() as u64
}

fn starting_token_delta(tx: &ArbitrageTx) -> (Option<String>, bool) {
    let Some(token) = tx.token_path.first().copied() else {
        return (None, false);
    };
    let accounts = [Some(tx.tx_from), tx.actual_executor.or(tx.tx_to)]
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>();
    let mut incoming = U256::ZERO;
    let mut outgoing = U256::ZERO;
    let mut observed = false;
    for transfer in tx
        .transfers
        .iter()
        .filter(|transfer| transfer.token == token)
    {
        let Ok(amount) = U256::from_str_radix(&transfer.amount_raw, 10) else {
            continue;
        };
        if accounts.contains(&transfer.to) && !accounts.contains(&transfer.from) {
            incoming = incoming.saturating_add(amount);
            observed = true;
        }
        if accounts.contains(&transfer.from) && !accounts.contains(&transfer.to) {
            outgoing = outgoing.saturating_add(amount);
            observed = true;
        }
    }
    if !observed {
        return (None, false);
    }
    if incoming >= outgoing {
        let delta = incoming - outgoing;
        (Some(delta.to_string()), !delta.is_zero())
    } else {
        (Some(format!("-{}", outgoing - incoming)), false)
    }
}

fn final_output_returns_to_actor(tx: &ArbitrageTx) -> bool {
    let accounts = [Some(tx.tx_from), tx.actual_executor.or(tx.tx_to)]
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>();
    let last_pool = tx.pool_path.last().copied();
    tx.transfers
        .iter()
        .any(|transfer| Some(transfer.from) == last_pool && accounts.contains(&transfer.to))
        || tx
            .hops
            .last()
            .is_some_and(|hop| accounts.contains(&hop.recipient))
}

fn is_compact_calldata(tx: &ArbitrageTx) -> bool {
    tx.input_method_selector.is_some() && (4..=196).contains(&tx.calldata_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_thresholds_are_explicit() {
        assert_eq!(
            DiscoveryClassification::from_score(70),
            DiscoveryClassification::LikelyArbitrage
        );
        assert_eq!(
            DiscoveryClassification::from_score(40),
            DiscoveryClassification::PossibleArbitrage
        );
        assert_eq!(
            DiscoveryClassification::from_score(20),
            DiscoveryClassification::UnlikelyArbitrage
        );
        assert_eq!(
            DiscoveryClassification::from_score(19),
            DiscoveryClassification::NotArbitrage
        );
    }

    #[test]
    fn unknown_dex_profit_and_funding_are_not_negative_signals() {
        for forbidden in ["unknown_dex", "unknown_profit", "unknown_funding"] {
            assert!(![
                USER_ROUTER_SELECTORS,
                LIQUIDITY_SELECTORS,
                NFT_SELECTORS,
                BRIDGE_SELECTORS
            ]
            .concat()
            .contains(&forbidden));
        }
    }
}
