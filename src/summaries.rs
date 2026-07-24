use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};

use crate::types::{
    ArbitrageTx, AssetAmountSummary, BotSummary, DiscoveryClassification, EvidenceItem,
    EvidenceStatus, NumberFrequency, PoolSummary, ProfitConfidence, RepeatedRoute, RouteSummary,
    ValueFrequency, VerificationStatus,
};

pub fn bot_summaries(transactions: &[ArbitrageTx]) -> Vec<BotSummary> {
    let mut grouped = BTreeMap::<Option<Address>, Vec<&ArbitrageTx>>::new();
    for tx in transactions {
        grouped
            .entry(tx.actual_executor.or(tx.tx_to))
            .or_default()
            .push(tx);
    }
    let mut summaries = grouped
        .into_iter()
        .map(|(executor, txs)| {
            let profits = verified_profits(&txs);
            let mut selectors =
                frequencies(txs.iter().filter_map(|tx| tx.input_method_selector.clone()));
            let mut sizes = frequencies(txs.iter().map(|tx| tx.calldata_size));
            let mut hops = frequencies(txs.iter().map(|tx| tx.hop_count));
            selectors.truncate(10);
            sizes.truncate(10);
            hops.truncate(10);
            let candidate_transaction_count = txs.len() as u64;
            let likely_arbitrage_count = txs
                .iter()
                .filter(|tx| {
                    tx.discovery_classification == DiscoveryClassification::LikelyArbitrage
                })
                .count() as u64;
            let possible_arbitrage_count = txs
                .iter()
                .filter(|tx| {
                    tx.discovery_classification == DiscoveryClassification::PossibleArbitrage
                })
                .count() as u64;
            let average_arbitrage_score = txs
                .iter()
                .map(|tx| u64::from(tx.arbitrage_score))
                .sum::<u64>()
                .checked_div(candidate_transaction_count.max(1))
                .unwrap_or_default() as u8;
            let maximum_arbitrage_score = txs
                .iter()
                .map(|tx| tx.arbitrage_score)
                .max()
                .unwrap_or_default();
            let positive_starting_token_delta_count = txs
                .iter()
                .filter(|tx| tx.positive_starting_token_delta)
                .count() as u64;
            let trace_available_count = txs
                .iter()
                .filter(|tx| {
                    tx.trace_provider_capability.active_mode
                        == crate::types::AnalysisMode::TraceVerified
                })
                .count() as u64;
            let repeated_token_routes = repeated_routes(txs.iter().map(|tx| tx.token_path.clone()));
            let repeated_pool_routes = repeated_routes(txs.iter().map(|tx| tx.pool_path.clone()));
            let selector_frequencies =
                value_frequencies(txs.iter().filter_map(|tx| tx.input_method_selector.clone()));
            let calldata_size_frequencies =
                number_frequencies(txs.iter().map(|tx| tx.calldata_size));
            let (reverse_engineering_priority_score, priority_reasons) = priority(
                &txs,
                average_arbitrage_score,
                likely_arbitrage_count,
                &selector_frequencies,
                &calldata_size_frequencies,
                &repeated_token_routes,
                &repeated_pool_routes,
            );
            BotSummary {
                executor,
                initiators: unique(txs.iter().map(|tx| tx.tx_from)),
                profit_recipients: unique(txs.iter().filter_map(|tx| tx.profit_recipient)),
                related_addresses: txs
                    .iter()
                    .flat_map(|tx| tx.related_bot_addresses.iter().copied())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|address| EvidenceItem {
                        kind: "related_address".into(),
                        value: format!("{address:#x}"),
                        source: "transaction evidence".into(),
                        status: EvidenceStatus::Inferred,
                    })
                    .collect(),
                first_seen: txs
                    .iter()
                    .map(|tx| tx.block_number)
                    .min()
                    .unwrap_or_default(),
                last_seen: txs
                    .iter()
                    .map(|tx| tx.block_number)
                    .max()
                    .unwrap_or_default(),
                verified_transaction_count: count_status(&txs, EvidenceStatus::Verified),
                inferred_transaction_count: count_status(&txs, EvidenceStatus::Inferred),
                ambiguous_transaction_count: txs
                    .iter()
                    .filter(|tx| {
                        matches!(
                            tx.evidence_status,
                            EvidenceStatus::Ambiguous | EvidenceStatus::Unsupported
                        )
                    })
                    .count() as u64,
                profitable_transaction_count: txs
                    .iter()
                    .filter(|tx| tx.profitable == Some(true))
                    .count() as u64,
                verified_total_profit_raw: sum_values(&profits).map(|value| value.to_string()),
                median_profit_raw: percentile(&profits, 50).map(|value| value.to_string()),
                p95_profit_raw: percentile(&profits, 95).map(|value| value.to_string()),
                gas_used_total: txs.iter().map(|tx| tx.gas_used).sum(),
                common_selectors: selectors.into_iter().map(|(value, _)| value).collect(),
                common_calldata_sizes: sizes.into_iter().map(|(value, _)| value).collect(),
                common_hop_counts: hops.into_iter().map(|(value, _)| value).collect(),
                funding_methods: unique(txs.iter().map(|tx| tx.funding_type)),
                common_token_routes: top_routes(txs.iter().map(|tx| tx.token_path.clone())),
                common_pool_routes: top_routes(txs.iter().map(|tx| tx.pool_path.clone())),
                common_dex_combinations: top_routes(txs.iter().map(|tx| {
                    tx.hops
                        .iter()
                        .map(|hop| hop.dex.clone().unwrap_or_else(|| "Unknown".into()))
                        .collect()
                })),
                block_positions: txs.iter().map(|tx| tx.tx_index).collect(),
                candidate_transaction_count,
                likely_arbitrage_count,
                possible_arbitrage_count,
                average_arbitrage_score,
                maximum_arbitrage_score,
                average_hop_count: format!(
                    "{:.2}",
                    txs.iter().map(|tx| u64::from(tx.hop_count)).sum::<u64>() as f64
                        / candidate_transaction_count.max(1) as f64
                ),
                positive_starting_token_delta_count,
                estimated_gross_profit_by_asset: gross_profit_by_asset(&txs),
                trace_available_count,
                reverse_engineering_priority_score,
                priority_reasons,
                repeated_token_routes,
                repeated_pool_routes,
                selector_frequencies,
                calldata_size_frequencies,
            }
        })
        .collect::<Vec<_>>();
    summaries.sort_by(|a, b| {
        b.reverse_engineering_priority_score
            .cmp(&a.reverse_engineering_priority_score)
            .then_with(|| b.average_arbitrage_score.cmp(&a.average_arbitrage_score))
            .then_with(|| b.maximum_arbitrage_score.cmp(&a.maximum_arbitrage_score))
            .then_with(|| {
                b.candidate_transaction_count
                    .cmp(&a.candidate_transaction_count)
            })
            .then_with(|| a.executor.cmp(&b.executor))
    });
    summaries
}

fn priority(
    txs: &[&ArbitrageTx],
    average_score: u8,
    likely_count: u64,
    selectors: &[ValueFrequency],
    sizes: &[NumberFrequency],
    token_routes: &[RepeatedRoute],
    pool_routes: &[RepeatedRoute],
) -> (u8, Vec<String>) {
    let count = txs.len() as u64;
    let mut score = 0u64;
    let mut reasons = Vec::new();

    let repeated_points = count.saturating_mul(4).min(20);
    score += repeated_points;
    reasons.push(format!(
        "+{repeated_points} repeated behavior across {count} candidate transactions"
    ));
    let evidence_points = u64::from(average_score) * 35 / 100;
    score += evidence_points;
    reasons.push(format!(
        "+{evidence_points} average discovery evidence (average score {average_score})"
    ));
    let likely_points = likely_count.saturating_mul(5).min(20);
    score += likely_points;
    if likely_points > 0 {
        reasons.push(format!(
            "+{likely_points} from {likely_count} likely-arbitrage transactions"
        ));
    }
    let cyclic_count = txs
        .iter()
        .filter(|tx| tx.token_path.len() >= 3 && tx.token_path.first() == tx.token_path.last())
        .count() as u64;
    let cyclic_points = cyclic_count.saturating_mul(3).min(10);
    score += cyclic_points;
    if cyclic_points > 0 {
        reasons.push(format!(
            "+{cyclic_points} repeated cyclic routes ({cyclic_count})"
        ));
    }
    let selector_points = consistency_points(
        selectors.first().map(|item| item.count).unwrap_or_default(),
        count,
    );
    score += selector_points;
    if selector_points > 0 {
        reasons.push(format!("+{selector_points} consistent selector usage"));
    }
    let size_points = consistency_points(
        sizes.first().map(|item| item.count).unwrap_or_default(),
        count,
    );
    score += size_points;
    if size_points > 0 {
        reasons.push(format!("+{size_points} consistent calldata format"));
    }
    let repeated_route_points = ((token_routes.len() + pool_routes.len()) as u64)
        .saturating_mul(2)
        .min(5);
    score += repeated_route_points;
    if repeated_route_points > 0 {
        reasons.push(format!(
            "+{repeated_route_points} repeated token/pool routes"
        ));
    }
    if count >= 2
        && txs
            .iter()
            .all(|tx| tx.actual_executor.or(tx.tx_to).is_some())
    {
        score += 5;
        reasons.push("+5 contract-like repeated executor activity".into());
    }
    (score.min(100) as u8, reasons)
}

fn consistency_points(dominant: u64, total: u64) -> u64 {
    if total < 2 || dominant < 2 {
        0
    } else {
        (dominant.saturating_mul(5) / total).max(1)
    }
}

fn gross_profit_by_asset(transactions: &[&ArbitrageTx]) -> Vec<AssetAmountSummary> {
    let mut grouped = BTreeMap::<Option<Address>, (U256, u64, bool)>::new();
    for tx in transactions {
        let Some(raw) = tx
            .gross_trade_profit
            .amount_raw
            .as_deref()
            .filter(|raw| !raw.starts_with('-'))
        else {
            continue;
        };
        let Ok(amount) = U256::from_str_radix(raw, 10) else {
            continue;
        };
        let entry = grouped
            .entry(tx.gross_trade_profit.asset)
            .or_insert((U256::ZERO, 0, true));
        entry.0 = entry.0.saturating_add(amount);
        entry.1 += 1;
        entry.2 &= tx.gross_trade_profit.status == VerificationStatus::Verified;
    }
    grouped
        .into_iter()
        .map(
            |(asset, (amount, transaction_count, all_verified))| AssetAmountSummary {
                asset,
                amount_raw: amount.to_string(),
                transaction_count,
                verification_status: if all_verified {
                    VerificationStatus::Verified
                } else {
                    VerificationStatus::Estimated
                },
            },
        )
        .collect()
}

fn repeated_routes(values: impl Iterator<Item = Vec<Address>>) -> Vec<RepeatedRoute> {
    frequencies(values)
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .take(10)
        .map(|(route, count)| RepeatedRoute {
            route,
            count: count as u64,
        })
        .collect()
}

fn value_frequencies(values: impl Iterator<Item = String>) -> Vec<ValueFrequency> {
    frequencies(values)
        .into_iter()
        .take(10)
        .map(|(value, count)| ValueFrequency {
            value,
            count: count as u64,
        })
        .collect()
}

fn number_frequencies(values: impl Iterator<Item = u64>) -> Vec<NumberFrequency> {
    frequencies(values)
        .into_iter()
        .take(10)
        .map(|(value, count)| NumberFrequency {
            value,
            count: count as u64,
        })
        .collect()
}

pub fn route_summaries(transactions: &[ArbitrageTx]) -> Vec<RouteSummary> {
    let mut grouped = BTreeMap::<(Vec<Address>, Vec<Address>), Vec<&ArbitrageTx>>::new();
    for tx in transactions {
        grouped
            .entry((tx.token_path.clone(), tx.pool_path.clone()))
            .or_default()
            .push(tx);
    }
    grouped
        .into_iter()
        .map(|((token_route, pool_route), txs)| {
            let profits = verified_profits(&txs);
            let distribution = [
                ProfitConfidence::High,
                ProfitConfidence::Medium,
                ProfitConfidence::Low,
                ProfitConfidence::Unverified,
            ]
            .into_iter()
            .map(|confidence| {
                (
                    confidence,
                    txs.iter()
                        .filter(|tx| tx.profit_confidence == confidence)
                        .count() as u64,
                )
            })
            .collect();
            RouteSummary {
                token_route,
                pool_route,
                dex_sequence: txs
                    .first()
                    .map(|tx| {
                        tx.hops
                            .iter()
                            .map(|hop| hop.dex.clone().unwrap_or_else(|| "Unknown".into()))
                            .collect()
                    })
                    .unwrap_or_default(),
                occurrence_count: txs.len() as u64,
                verified_occurrence_count: count_status(&txs, EvidenceStatus::Verified),
                profitable_occurrence_count: txs
                    .iter()
                    .filter(|tx| tx.profitable == Some(true))
                    .count() as u64,
                verified_total_profit_raw: sum_values(&profits).map(|value| value.to_string()),
                median_profit_raw: percentile(&profits, 50).map(|value| value.to_string()),
                average_gas_used: txs.iter().map(|tx| tx.gas_used).sum::<u64>()
                    / txs.len().max(1) as u64,
                first_seen: txs
                    .iter()
                    .map(|tx| tx.block_number)
                    .min()
                    .unwrap_or_default(),
                last_seen: txs
                    .iter()
                    .map(|tx| tx.block_number)
                    .max()
                    .unwrap_or_default(),
                bots: unique(txs.iter().filter_map(|tx| tx.actual_executor)),
                confidence_distribution: distribution,
            }
        })
        .collect()
}

pub fn pool_summaries(transactions: &[ArbitrageTx]) -> Vec<PoolSummary> {
    let mut identities = BTreeMap::new();
    let mut observations = BTreeMap::<Address, Vec<&ArbitrageTx>>::new();
    for tx in transactions {
        for pool in &tx.pools {
            identities
                .entry(pool.pool_address)
                .or_insert_with(|| pool.clone());
            observations.entry(pool.pool_address).or_default().push(tx);
        }
    }
    identities
        .into_iter()
        .map(|(address, identity)| {
            let txs = observations.remove(&address).unwrap_or_default();
            let profits = verified_profits(&txs);
            PoolSummary {
                identity,
                observed_swaps: txs
                    .iter()
                    .flat_map(|tx| &tx.hops)
                    .filter(|hop| hop.pool_address == address)
                    .count() as u64,
                verified_arbitrages: count_status(&txs, EvidenceStatus::Verified),
                bots: unique(txs.iter().filter_map(|tx| tx.actual_executor)),
                routes: unique(txs.iter().map(|tx| tx.pool_path.clone())),
                verified_profit_raw: sum_values(&profits).map(|value| value.to_string()),
            }
        })
        .collect()
}

fn verified_profits(transactions: &[&ArbitrageTx]) -> Vec<U256> {
    let mut values = transactions
        .iter()
        .filter(|tx| tx.verified_net_profit.status == VerificationStatus::Verified)
        .filter_map(|tx| tx.verified_net_profit.amount_raw.as_deref())
        .filter(|value| !value.starts_with('-'))
        .filter_map(|value| U256::from_str_radix(value, 10).ok())
        .collect::<Vec<_>>();
    values.sort_unstable();
    values
}

fn count_status(transactions: &[&ArbitrageTx], status: EvidenceStatus) -> u64 {
    transactions
        .iter()
        .filter(|tx| tx.evidence_status == status)
        .count() as u64
}

fn sum_values(values: &[U256]) -> Option<U256> {
    (!values.is_empty()).then(|| {
        values
            .iter()
            .copied()
            .fold(U256::ZERO, U256::saturating_add)
    })
}

fn percentile(values: &[U256], percentile: usize) -> Option<U256> {
    if values.is_empty() {
        return None;
    }
    let index = ((values.len() - 1) * percentile).div_ceil(100);
    values.get(index).copied()
}

fn unique<T: Ord>(values: impl Iterator<Item = T>) -> Vec<T> {
    values.collect::<BTreeSet<_>>().into_iter().collect()
}

fn frequencies<T: Ord>(values: impl Iterator<Item = T>) -> Vec<(T, usize)> {
    let mut counts = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_insert(0usize) += 1;
    }
    let mut counts = counts.into_iter().collect::<Vec<_>>();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    counts
}

fn top_routes<T: Ord + Clone>(values: impl Iterator<Item = Vec<T>>) -> Vec<Vec<T>> {
    frequencies(values)
        .into_iter()
        .take(10)
        .map(|(route, _)| route)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FundingType;

    #[test]
    fn percentile_is_deterministic_and_integer_only() {
        let values = [1u64, 2, 3, 4, 5].map(U256::from);
        assert_eq!(percentile(&values, 50), Some(U256::from(3)));
        assert_eq!(percentile(&values, 95), Some(U256::from(5)));
    }

    #[test]
    fn funding_enum_can_be_sorted_for_summaries() {
        let methods = unique(
            [
                FundingType::Unknown,
                FundingType::Inventory,
                FundingType::Unknown,
            ]
            .into_iter(),
        );
        assert_eq!(methods.len(), 2);
    }
}
