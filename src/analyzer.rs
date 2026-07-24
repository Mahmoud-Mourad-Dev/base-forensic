use std::collections::{BTreeSet, HashMap, HashSet};

use alloy_network::{AnyRpcTransaction, AnyTransactionReceipt, TransactionResponse};
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_rpc_types::{Log, TransactionTrait};
use alloy_sol_types::{sol, SolEvent};

use crate::types::{
    AnalysisMode, DecodedTransfer, DiscoveryClassification, EvidenceStatus, ExecutorEvidence,
    FinancialValue, FundingType, HopEvidence, MevClassification, PoolIdentity, PoolType,
    RouteCandidate, SwapEvent, TraceProviderCapability,
};

sol! {
    event Swap(
        address indexed sender,
        uint256 amount0In,
        uint256 amount1In,
        uint256 amount0Out,
        uint256 amount1Out,
        address indexed to
    );
    event Transfer(address indexed from, address indexed to, uint256 value);
}

#[derive(Debug, Clone, Copy)]
pub struct TransactionContext {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256,
    pub block_timestamp: u64,
}

/// يحلل سجلات معاملة واحدة دون ادعاء رؤية الحركات الأصلية أو الاستدعاءات الداخلية.
/// لا تصبح القفزة Verified إلا بعد التحقق من هوية المسبح ورمزيه ومطابقة المبالغ فريداً.
pub fn detect_route(
    transaction: &AnyRpcTransaction,
    receipt: &AnyTransactionReceipt,
    context: TransactionContext,
    pools: &HashMap<Address, PoolIdentity>,
    weth: Address,
    trace_capability: TraceProviderCapability,
) -> Option<RouteCandidate> {
    if !receipt.is_success() {
        return None;
    }

    let mut swaps = receipt
        .logs()
        .iter()
        .filter_map(decode_swap)
        .collect::<Vec<_>>();
    if swaps.len() < 2 {
        return None;
    }
    let unsupported_swap_logs = receipt
        .logs()
        .iter()
        .filter(|log| is_known_unsupported_swap(log))
        .collect::<Vec<_>>();
    let has_unsupported_swap = !unsupported_swap_logs.is_empty();
    swaps.sort_unstable_by_key(|event| event.log_index);
    let mut transfers = receipt
        .logs()
        .iter()
        .filter_map(decode_transfer)
        .collect::<Vec<_>>();
    transfers.sort_unstable_by_key(|event| event.log_index);

    let mut previous_swap_for_pool = HashMap::<Address, u64>::new();
    let mut hops = Vec::with_capacity(swaps.len());
    for (sequence, swap) in swaps.iter().enumerate() {
        let interval_start = previous_swap_for_pool
            .insert(swap.pair, swap.log_index)
            .map_or(0, |index| index.saturating_add(1));
        let identity = pools
            .get(&swap.pair)
            .cloned()
            .unwrap_or_else(|| PoolIdentity::unsupported(swap.pair, "لم تُتحقق هوية المسبح"));
        hops.push(attribute_hop(
            sequence as u32 + 1,
            swap,
            interval_start,
            &transfers,
            &identity,
        ));
    }

    let token_path = token_path(&hops);
    let cyclic = token_path
        .as_ref()
        .is_some_and(|tokens| tokens.len() > 2 && tokens.first() == tokens.last());
    let connected = hops
        .windows(2)
        .all(|window| window[0].token_out.is_some() && window[0].token_out == window[1].token_in);
    let all_verified = hops
        .iter()
        .all(|hop| hop.evidence_status == EvidenceStatus::Verified);
    let any_ambiguous = hops
        .iter()
        .any(|hop| hop.evidence_status == EvidenceStatus::Ambiguous);
    let any_unsupported = has_unsupported_swap
        || hops
            .iter()
            .any(|hop| hop.evidence_status == EvidenceStatus::Unsupported);

    let evidence_status = if has_unsupported_swap {
        EvidenceStatus::Unsupported
    } else if any_ambiguous || !connected || !cyclic {
        EvidenceStatus::Ambiguous
    } else if any_unsupported {
        EvidenceStatus::Unsupported
    } else if all_verified {
        EvidenceStatus::Verified
    } else {
        EvidenceStatus::Inferred
    };
    let classification = match evidence_status {
        EvidenceStatus::Verified => MevClassification::VerifiedArbitrage,
        EvidenceStatus::Inferred => MevClassification::InferredArbitrage,
        EvidenceStatus::Ambiguous => MevClassification::AmbiguousActivity,
        EvidenceStatus::Unsupported => MevClassification::Unsupported,
    };

    let gross_trade_profit =
        calculate_cycle_gain(&hops, cyclic, all_verified && !has_unsupported_swap);
    let tx_from = transaction.from();
    let tx_to = transaction.to();
    let funding_type = detect_funding_type(receipt, tx_from, tx_to, &transfers, &hops);
    let profit_asset = token_path
        .as_ref()
        .and_then(|tokens| tokens.first().copied());
    let financing_cost = detect_financing_cost(funding_type, tx_to, profit_asset, &transfers);
    let mut anomaly_flags = Vec::new();
    if any_unsupported {
        anomaly_flags.push("pool_identity_unverified".into());
    }
    if has_unsupported_swap {
        anomaly_flags.push("unsupported_swap_event_signature".into());
    }
    if any_ambiguous {
        anomaly_flags.push("ambiguous_hop_attribution".into());
    }
    if !connected || !cyclic {
        anomaly_flags.push("incomplete_token_cycle".into());
    }
    if funding_type == FundingType::ExternallyFunded {
        anomaly_flags.push("external_funding_enters_executor".into());
    }
    if gross_trade_profit.amount_raw.as_deref() == Some("0") {
        anomaly_flags.push("profit_reported_despite_zero_verified_output_gain".into());
    }
    let repeated_pool = {
        let unique = swaps.iter().map(|swap| swap.pair).collect::<BTreeSet<_>>();
        unique.len() != swaps.len()
    };
    if repeated_pool {
        anomaly_flags.push("repeated_pool".into());
    }
    add_profit_anomalies(&mut anomaly_flags, &gross_trade_profit, &hops, weth);

    let input = transaction.input();
    let selector =
        (input.len() >= 4).then(|| format!("0x{}", alloy_primitives::hex::encode(&input[..4])));
    let mut warnings = limitations(trace_capability.active_mode);
    if has_unsupported_swap {
        warnings.push("رُصد Swap بتوقيع V3/Slipstream؛ لم يُعامل مسار V2 الجزئي كمسار كامل".into());
    }
    let profit_recipient = hops
        .last()
        .and_then(|hop| hop.supporting_transfer_log_indexes.last())
        .and_then(|index| {
            transfers
                .iter()
                .find(|transfer| transfer.log_index == *index)
        })
        .map(|transfer| transfer.to);

    Some(RouteCandidate {
        chain_id: context.chain_id,
        block_number: context.block_number,
        block_hash: context.block_hash,
        block_timestamp: context.block_timestamp,
        tx_hash: transaction.tx_hash(),
        tx_index: transaction.transaction_index().unwrap_or_default(),
        tx_from,
        tx_to,
        input_method_selector: selector,
        calldata_size: input.len() as u64,
        classification,
        discovery_classification: DiscoveryClassification::NotArbitrage,
        arbitrage_score: 0,
        detection_reasons: Vec::new(),
        score_breakdown: Vec::new(),
        starting_token_delta_raw: None,
        positive_starting_token_delta: false,
        evidence_status,
        hops,
        transfers: transfers.iter().map(Into::into).collect(),
        pools: swaps
            .iter()
            .map(|swap| {
                pools
                    .get(&swap.pair)
                    .cloned()
                    .unwrap_or_else(|| PoolIdentity::unsupported(swap.pair, "لم تُتحقق هوية المسبح"))
            })
            .chain(unsupported_swap_logs.iter().map(|log| {
                let mut identity = PoolIdentity::unsupported(
                    log.address(),
                    "توقيع V3/Slipstream مرصود لكن فك قفزات V3 غير مدعوم في هذا الإصدار",
                );
                identity.pool_type = PoolType::SlipstreamV3;
                identity.swap_event_signature =
                    "Swap(address,address,int256,int256,uint160,uint128,int24)".into();
                identity
            }))
            .collect(),
        actual_executor: tx_to,
        executor_evidence: ExecutorEvidence {
            actual_executor: tx_to,
            status: EvidenceStatus::Inferred,
            rationale: "logs-only: استُخدم الهدف الأعلى كمرشح، وليس كمنفذ مثبت".into(),
            trace_frame_id: None,
        },
        profit_recipient,
        funding_source: match funding_type {
            FundingType::ExternallyFunded | FundingType::Mixed => Some(tx_from),
            FundingType::FlashLoan | FundingType::FlashSwap => {
                financing_counterparty(tx_to, profit_asset, &transfers)
            }
            FundingType::Inventory | FundingType::Unknown => None,
        },
        repayment_recipient: None,
        fee_recipients: Vec::new(),
        builder_payment_recipient: None,
        builder_payment: FinancialValue::unknown(None, "يتطلب تحديد مدفوعات builder أثراً داخلياً"),
        financing_cost,
        protocol_fees: FinancialValue::unknown(
            token_path
                .as_ref()
                .and_then(|tokens| tokens.first().copied()),
            "رسوم المسبح مضمنة اقتصادياً في مخرجات Swap ولم تُفصل كتحويل مستقل",
        ),
        funding_type,
        gross_trade_profit,
        profit_token: token_path
            .as_ref()
            .and_then(|tokens| tokens.first().copied()),
        anomaly_flags,
        warnings,
        trace_provider_capability: trace_capability,
        calldata_hex: format!("0x{}", alloy_primitives::hex::encode(input)),
    })
}

fn attribute_hop(
    sequence: u32,
    swap: &SwapEvent,
    interval_start: u64,
    transfers: &[DecodedTransfer],
    pool: &PoolIdentity,
) -> HopEvidence {
    let interval_end = swap.log_index;
    let mut warnings = Vec::new();
    let Some(token0) = pool.token0 else {
        return unsupported_hop(sequence, swap, interval_start, pool, "token0 غير متحقق");
    };
    let Some(token1) = pool.token1 else {
        return unsupported_hop(sequence, swap, interval_start, pool, "token1 غير متحقق");
    };

    let (token_in, amount_in, token_out, amount_out) = match swap_amounts(swap, token0, token1) {
        Ok(values) => values,
        Err(warning) => {
            return ambiguous_hop(sequence, swap, interval_start, pool, warning);
        }
    };

    // في V2 يقع Transfer المخرج قبل حدث Swap، لا بعده. نطابق الاتجاه والرمز والمبلغ
    // داخل المجال منذ آخر Swap للمسبح نفسه، مع السماح بتحويل واحد أن يكون خرج قفزة ومدخل التالية.
    let input_matches = transfers
        .iter()
        .filter(|transfer| {
            transfer.log_index >= interval_start
                && transfer.log_index < interval_end
                && transfer.to == swap.pair
                && transfer.token == token_in
                && transfer.amount == amount_in
        })
        .collect::<Vec<_>>();
    let output_matches = transfers
        .iter()
        .filter(|transfer| {
            transfer.log_index >= interval_start
                && transfer.log_index < interval_end
                && transfer.from == swap.pair
                && transfer.token == token_out
                && transfer.amount == amount_out
        })
        .collect::<Vec<_>>();

    let attribution = match (input_matches.len(), output_matches.len()) {
        (1, 1) if pool.evidence_status == EvidenceStatus::Verified => EvidenceStatus::Verified,
        (1, 1) => {
            warnings.push("المبالغ متطابقة لكن هوية المسبح غير مثبتة".into());
            EvidenceStatus::Unsupported
        }
        (0, _) | (_, 0) => {
            warnings.push("لا يوجد تحويل وحيد يطابق مقدار Swap داخل المجال المنطقي".into());
            EvidenceStatus::Ambiguous
        }
        _ => {
            warnings.push("عدة تحويلات تطابق مقدار Swap؛ الإسناد غير فريد".into());
            EvidenceStatus::Ambiguous
        }
    };
    let indexes = input_matches
        .iter()
        .chain(output_matches.iter())
        .map(|transfer| transfer.log_index)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    HopEvidence {
        sequence,
        swap_log_index: swap.log_index,
        logical_interval_start: interval_start,
        logical_interval_end: interval_end,
        pool_address: swap.pair,
        dex: pool.dex_name.clone(),
        pool_type: pool.pool_type,
        factory: pool.factory_address,
        token_in: Some(token_in),
        token_out: Some(token_out),
        amount_in_raw: Some(amount_in.to_string()),
        amount_out_raw: Some(amount_out.to_string()),
        sender: swap.sender,
        recipient: swap.recipient,
        fee_amount_raw: None,
        fee_model: pool.fee_model.clone(),
        evidence_status: attribution,
        supporting_transfer_log_indexes: indexes,
        trace_frame_id: None,
        warnings,
    }
}

fn swap_amounts(
    swap: &SwapEvent,
    token0: Address,
    token1: Address,
) -> Result<(Address, U256, Address, U256), String> {
    let inputs = [(token0, swap.amount0_in), (token1, swap.amount1_in)]
        .into_iter()
        .filter(|(_, amount)| !amount.is_zero())
        .collect::<Vec<_>>();
    let outputs = [(token0, swap.amount0_out), (token1, swap.amount1_out)]
        .into_iter()
        .filter(|(_, amount)| !amount.is_zero())
        .collect::<Vec<_>>();
    if inputs.len() != 1 || outputs.len() != 1 || inputs[0].0 == outputs[0].0 {
        return Err("قيم amount0/amount1 لا تصف مبادلة V2 أحادية المدخل والمخرج".into());
    }
    Ok((inputs[0].0, inputs[0].1, outputs[0].0, outputs[0].1))
}

fn unsupported_hop(
    sequence: u32,
    swap: &SwapEvent,
    interval_start: u64,
    pool: &PoolIdentity,
    warning: &str,
) -> HopEvidence {
    hop_without_amounts(
        sequence,
        swap,
        interval_start,
        pool,
        EvidenceStatus::Unsupported,
        warning,
    )
}

fn ambiguous_hop(
    sequence: u32,
    swap: &SwapEvent,
    interval_start: u64,
    pool: &PoolIdentity,
    warning: String,
) -> HopEvidence {
    hop_without_amounts(
        sequence,
        swap,
        interval_start,
        pool,
        EvidenceStatus::Ambiguous,
        &warning,
    )
}

fn hop_without_amounts(
    sequence: u32,
    swap: &SwapEvent,
    interval_start: u64,
    pool: &PoolIdentity,
    status: EvidenceStatus,
    warning: &str,
) -> HopEvidence {
    HopEvidence {
        sequence,
        swap_log_index: swap.log_index,
        logical_interval_start: interval_start,
        logical_interval_end: swap.log_index,
        pool_address: swap.pair,
        dex: pool.dex_name.clone(),
        pool_type: pool.pool_type,
        factory: pool.factory_address,
        token_in: None,
        token_out: None,
        amount_in_raw: None,
        amount_out_raw: None,
        sender: swap.sender,
        recipient: swap.recipient,
        fee_amount_raw: None,
        fee_model: pool.fee_model.clone(),
        evidence_status: status,
        supporting_transfer_log_indexes: Vec::new(),
        trace_frame_id: None,
        warnings: vec![warning.into()],
    }
}

fn token_path(hops: &[HopEvidence]) -> Option<Vec<Address>> {
    let first = hops.first()?.token_in?;
    let mut tokens = vec![first];
    for hop in hops {
        tokens.push(hop.token_out?);
    }
    Some(tokens)
}

fn calculate_cycle_gain(hops: &[HopEvidence], cyclic: bool, all_verified: bool) -> FinancialValue {
    let asset = hops.first().and_then(|hop| hop.token_in);
    if !cyclic || !all_verified {
        return FinancialValue::unknown(asset, "لا يمكن حساب ربح دورة قبل تحقق كل القفزات واتصالها");
    }
    let Some(first) = hops
        .first()
        .and_then(|hop| hop.amount_in_raw.as_deref())
        .and_then(|value| U256::from_str_radix(value, 10).ok())
    else {
        return FinancialValue::unknown(asset, "مدخل الدورة غير متاح");
    };
    let Some(last) = hops
        .last()
        .and_then(|hop| hop.amount_out_raw.as_deref())
        .and_then(|value| U256::from_str_radix(value, 10).ok())
    else {
        return FinancialValue::unknown(asset, "مخرج الدورة غير متاح");
    };
    if last < first {
        return FinancialValue {
            asset,
            amount_raw: Some(format!("-{}", first - last)),
            status: crate::types::VerificationStatus::Verified,
            rationale: "فرق مخرج آخر Swap ومدخل أول Swap للأصل نفسه".into(),
        };
    }
    FinancialValue::verified(
        asset,
        last - first,
        "فرق مخرج آخر Swap ومدخل أول Swap للأصل نفسه",
    )
}

fn detect_funding_type(
    receipt: &AnyTransactionReceipt,
    tx_from: Address,
    tx_to: Option<Address>,
    transfers: &[DecodedTransfer],
    hops: &[HopEvidence],
) -> FundingType {
    let flash_loan = receipt.logs().iter().any(is_flashloan_log);
    let flash_swap = detect_flash_swap(transfers, hops);
    let external = has_external_funding(tx_from, tx_to, transfers, hops);
    let kinds = usize::from(flash_loan) + usize::from(flash_swap) + usize::from(external);
    if kinds > 1 {
        FundingType::Mixed
    } else if flash_loan {
        FundingType::FlashLoan
    } else if flash_swap {
        FundingType::FlashSwap
    } else if external {
        FundingType::ExternallyFunded
    } else {
        FundingType::Unknown
    }
}

fn has_external_funding(
    tx_from: Address,
    tx_to: Option<Address>,
    transfers: &[DecodedTransfer],
    hops: &[HopEvidence],
) -> bool {
    let Some(executor) = tx_to else {
        return false;
    };
    let first_swap = hops
        .first()
        .map(|hop| hop.swap_log_index)
        .unwrap_or_default();
    transfers.iter().any(|transfer| {
        transfer.from == tx_from
            && transfer.to == executor
            && transfer.log_index < first_swap
            && !transfer.amount.is_zero()
    })
}

fn detect_flash_swap(transfers: &[DecodedTransfer], hops: &[HopEvidence]) -> bool {
    hops.iter().any(|hop| {
        let input_index = hop
            .supporting_transfer_log_indexes
            .iter()
            .filter_map(|index| {
                transfers
                    .iter()
                    .find(|transfer| {
                        transfer.log_index == *index && transfer.to == hop.pool_address
                    })
                    .map(|transfer| transfer.log_index)
            })
            .min();
        let output_index = hop
            .supporting_transfer_log_indexes
            .iter()
            .filter_map(|index| {
                transfers
                    .iter()
                    .find(|transfer| {
                        transfer.log_index == *index && transfer.from == hop.pool_address
                    })
                    .map(|transfer| transfer.log_index)
            })
            .min();
        matches!((input_index, output_index), (Some(input), Some(output)) if output < input)
    })
}

fn is_flashloan_log(log: &Log) -> bool {
    log.topic0().is_some_and(|topic| {
        *topic
            == keccak256(
                "FlashLoan(address,address,address,uint256,uint8,uint256,uint16)".as_bytes(),
            )
            || *topic == keccak256("FlashLoan(address,address,uint256,uint256)".as_bytes())
            || *topic
                == keccak256("Flash(address,address,uint256,uint256,uint256,uint256)".as_bytes())
    })
}

fn is_known_unsupported_swap(log: &Log) -> bool {
    log.topic0()
        .is_some_and(|topic| is_known_unsupported_swap_topic(*topic))
}

fn is_known_unsupported_swap_topic(topic: B256) -> bool {
    topic == keccak256("Swap(address,address,int256,int256,uint160,uint128,int24)".as_bytes())
}

fn financing_counterparty(
    executor: Option<Address>,
    asset: Option<Address>,
    transfers: &[DecodedTransfer],
) -> Option<Address> {
    let (executor, asset) = (executor?, asset?);
    transfers
        .iter()
        .filter(|incoming| incoming.token == asset && incoming.to == executor)
        .find_map(|incoming| {
            transfers
                .iter()
                .any(|outgoing| {
                    outgoing.token == asset
                        && outgoing.from == executor
                        && outgoing.to == incoming.from
                        && outgoing.log_index > incoming.log_index
                        && outgoing.amount >= incoming.amount
                })
                .then_some(incoming.from)
        })
}

fn detect_financing_cost(
    funding_type: FundingType,
    executor: Option<Address>,
    asset: Option<Address>,
    transfers: &[DecodedTransfer],
) -> FinancialValue {
    if !matches!(
        funding_type,
        FundingType::FlashLoan | FundingType::FlashSwap | FundingType::Mixed
    ) {
        return FinancialValue::unknown(asset, "لم يُثبت نوع تمويل يسمح بفصل التكلفة");
    }
    let Some(counterparty) = financing_counterparty(executor, asset, transfers) else {
        return FinancialValue::unknown(asset, "لم يُحدد طرف تمويل وسداد متطابقان");
    };
    let Some(executor) = executor else {
        return FinancialValue::unknown(asset, "المنفذ مجهول");
    };
    let Some(asset) = asset else {
        return FinancialValue::unknown(None, "أصل التمويل مجهول");
    };
    let principal = transfers
        .iter()
        .filter(|transfer| {
            transfer.token == asset && transfer.from == counterparty && transfer.to == executor
        })
        .fold(U256::ZERO, |sum, transfer| {
            sum.saturating_add(transfer.amount)
        });
    let repayment = transfers
        .iter()
        .filter(|transfer| {
            transfer.token == asset && transfer.from == executor && transfer.to == counterparty
        })
        .fold(U256::ZERO, |sum, transfer| {
            sum.saturating_add(transfer.amount)
        });
    if repayment < principal {
        return FinancialValue::unknown(Some(asset), "السداد أقل من الأصل؛ التدفق غير مكتمل");
    }
    FinancialValue::verified(
        Some(asset),
        repayment - principal,
        "فرق تحويلات السداد والأصل للطرف نفسه مع دليل flash",
    )
}

fn add_profit_anomalies(
    flags: &mut Vec<String>,
    gross: &FinancialValue,
    hops: &[HopEvidence],
    weth: Address,
) {
    let Some(raw) = gross.amount_raw.as_deref() else {
        return;
    };
    let Ok(profit) = U256::from_str_radix(raw.trim_start_matches('-'), 10) else {
        return;
    };
    let threshold = U256::from(10u64) * U256::from(10u64).pow(U256::from(18u64));
    if gross.asset == Some(weth) && profit > threshold {
        flags.push("profit_exceeds_configured_threshold".into());
    }
    if let Some(volume) = hops
        .first()
        .and_then(|hop| hop.amount_in_raw.as_deref())
        .and_then(|value| U256::from_str_radix(value, 10).ok())
    {
        if !volume.is_zero() && profit > volume / U256::from(2) {
            flags.push("profit_disproportionate_to_swap_volume".into());
        }
    }
}

fn limitations(mode: AnalysisMode) -> Vec<String> {
    match mode {
        AnalysisMode::LogsOnly => vec![
            "logs-only لا يرى كل الاستدعاءات الداخلية أو حركات ETH الأصلية".into(),
            "المنفذ والتمويل والسداد لا يمكن إثباتها من الإيصال وحده".into(),
        ],
        AnalysisMode::TraceVerified => Vec::new(),
    }
}

pub fn observed_swap_pools(receipt: &AnyTransactionReceipt) -> HashSet<Address> {
    receipt
        .logs()
        .iter()
        .filter_map(decode_swap)
        .map(|swap| swap.pair)
        .collect()
}

pub fn decode_swap(log: &Log) -> Option<SwapEvent> {
    if log.topic0()? != &Swap::SIGNATURE_HASH {
        return None;
    }
    let decoded = log.log_decode_validate::<Swap>().ok()?;
    let event = decoded.inner.data;
    Some(SwapEvent {
        pair: log.address(),
        sender: event.sender,
        recipient: event.to,
        amount0_in: event.amount0In,
        amount1_in: event.amount1In,
        amount0_out: event.amount0Out,
        amount1_out: event.amount1Out,
        log_index: log.log_index?,
    })
}

pub fn decode_transfer(log: &Log) -> Option<DecodedTransfer> {
    if log.topic0()? != &Transfer::SIGNATURE_HASH {
        return None;
    }
    let decoded = log.log_decode_validate::<Transfer>().ok()?;
    let event = decoded.inner.data;
    Some(DecodedTransfer {
        token: log.address(),
        from: event.from,
        to: event.to,
        amount: event.value,
        log_index: log.log_index?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EvidenceItem, PoolType};

    fn pool(address: Address, token0: Address, token1: Address) -> PoolIdentity {
        PoolIdentity {
            pool_address: address,
            factory_address: Some(Address::with_last_byte(9)),
            token0: Some(token0),
            token1: Some(token1),
            pool_type: PoolType::UniswapV2Compatible,
            dex_name: Some("Verified fixture DEX".into()),
            fee_model: Some("30 bps".into()),
            stable: Some(false),
            runtime_bytecode_hash: Some(B256::ZERO),
            implementation_address: None,
            swap_method_selector: Some("0x022c0d9f".into()),
            swap_event_signature: Swap::SIGNATURE_HASH.to_string(),
            evidence_status: EvidenceStatus::Verified,
            evidence: vec![EvidenceItem {
                kind: "fixture".into(),
                value: "verified".into(),
                source: "deterministic test".into(),
                status: EvidenceStatus::Verified,
            }],
            warnings: Vec::new(),
        }
    }

    fn swap(pair: Address, amount_in: u64, amount_out: u64, index: u64) -> SwapEvent {
        SwapEvent {
            pair,
            sender: Address::ZERO,
            recipient: Address::ZERO,
            amount0_in: U256::from(amount_in),
            amount1_in: U256::ZERO,
            amount0_out: U256::ZERO,
            amount1_out: U256::from(amount_out),
            log_index: index,
        }
    }

    fn verified_hop(
        sequence: u32,
        pair: Address,
        token_in: Address,
        token_out: Address,
        amount_in: u64,
        amount_out: u64,
    ) -> HopEvidence {
        HopEvidence {
            sequence,
            swap_log_index: u64::from(sequence) * 10,
            logical_interval_start: 0,
            logical_interval_end: u64::from(sequence) * 10,
            pool_address: pair,
            dex: Some("fixture".into()),
            pool_type: PoolType::UniswapV2Compatible,
            factory: Some(Address::with_last_byte(99)),
            token_in: Some(token_in),
            token_out: Some(token_out),
            amount_in_raw: Some(amount_in.to_string()),
            amount_out_raw: Some(amount_out.to_string()),
            sender: Address::ZERO,
            recipient: Address::ZERO,
            fee_amount_raw: None,
            fee_model: Some("fixture".into()),
            evidence_status: EvidenceStatus::Verified,
            supporting_transfer_log_indexes: Vec::new(),
            trace_frame_id: None,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn exact_amounts_ignore_unrelated_surrounding_transfers() {
        let pair = Address::with_last_byte(1);
        let token0 = Address::with_last_byte(2);
        let token1 = Address::with_last_byte(3);
        let identity = pool(pair, token0, token1);
        let transfers = vec![
            DecodedTransfer {
                token: token0,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(777),
                log_index: 1,
            },
            DecodedTransfer {
                token: token0,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(100),
                log_index: 2,
            },
            DecodedTransfer {
                token: token1,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(110),
                log_index: 3,
            },
            DecodedTransfer {
                token: token1,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(888),
                log_index: 4,
            },
        ];
        let hop = attribute_hop(1, &swap(pair, 100, 110, 5), 0, &transfers, &identity);
        assert_eq!(hop.evidence_status, EvidenceStatus::Verified);
        assert_eq!(hop.supporting_transfer_log_indexes, vec![2, 3]);
    }

    #[test]
    fn duplicate_exact_transfers_are_ambiguous() {
        let pair = Address::with_last_byte(1);
        let token0 = Address::with_last_byte(2);
        let token1 = Address::with_last_byte(3);
        let identity = pool(pair, token0, token1);
        let transfers = vec![
            DecodedTransfer {
                token: token0,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(100),
                log_index: 1,
            },
            DecodedTransfer {
                token: token0,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(100),
                log_index: 2,
            },
            DecodedTransfer {
                token: token1,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(110),
                log_index: 3,
            },
        ];
        let hop = attribute_hop(1, &swap(pair, 100, 110, 5), 0, &transfers, &identity);
        assert_eq!(hop.evidence_status, EvidenceStatus::Ambiguous);
    }

    #[test]
    fn unverified_pool_cannot_produce_verified_hop() {
        let pair = Address::with_last_byte(1);
        let hop = attribute_hop(
            1,
            &swap(pair, 100, 110, 5),
            0,
            &[],
            &PoolIdentity::unsupported(pair, "fake event emitter"),
        );
        assert_eq!(hop.evidence_status, EvidenceStatus::Unsupported);
    }

    #[test]
    fn v3_swap_signature_blocks_partial_v2_verification() {
        assert!(is_known_unsupported_swap_topic(keccak256(
            "Swap(address,address,int256,int256,uint160,uint128,int24)".as_bytes()
        )));
        assert!(!is_known_unsupported_swap_topic(Swap::SIGNATURE_HASH));
    }

    #[test]
    fn zero_cycle_gain_is_explicit_but_not_positive_profit() {
        let pair = Address::with_last_byte(1);
        let token0 = Address::with_last_byte(2);
        let token1 = Address::with_last_byte(3);
        let identity = pool(pair, token0, token1);
        let transfers = vec![
            DecodedTransfer {
                token: token0,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(100),
                log_index: 1,
            },
            DecodedTransfer {
                token: token1,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(100),
                log_index: 2,
            },
        ];
        let hop = attribute_hop(1, &swap(pair, 100, 100, 3), 0, &transfers, &identity);
        let gross = calculate_cycle_gain(
            &[
                hop.clone(),
                HopEvidence {
                    token_in: hop.token_out,
                    token_out: hop.token_in,
                    ..hop
                },
            ],
            true,
            true,
        );
        assert_eq!(gross.amount_raw.as_deref(), Some("0"));
    }

    #[test]
    fn valid_two_hop_v2_cycle_has_exact_gain() {
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        let hops = vec![
            verified_hop(1, Address::with_last_byte(10), a, b, 100, 210),
            verified_hop(2, Address::with_last_byte(11), b, a, 210, 115),
        ];
        assert_eq!(token_path(&hops), Some(vec![a, b, a]));
        assert_eq!(
            calculate_cycle_gain(&hops, true, true)
                .amount_raw
                .as_deref(),
            Some("15")
        );
    }

    #[test]
    fn valid_three_hop_route_preserves_sequence() {
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        let c = Address::with_last_byte(3);
        let hops = vec![
            verified_hop(1, Address::with_last_byte(10), a, b, 100, 200),
            verified_hop(2, Address::with_last_byte(11), b, c, 200, 300),
            verified_hop(3, Address::with_last_byte(12), c, a, 300, 109),
        ];
        assert_eq!(token_path(&hops), Some(vec![a, b, c, a]));
        assert_eq!(
            calculate_cycle_gain(&hops, true, true)
                .amount_raw
                .as_deref(),
            Some("9")
        );
    }

    #[test]
    fn incomplete_cycle_never_has_verified_gain() {
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        let c = Address::with_last_byte(3);
        let hops = vec![
            verified_hop(1, Address::with_last_byte(10), a, b, 100, 200),
            verified_hop(2, Address::with_last_byte(11), b, c, 200, 300),
        ];
        let gain = calculate_cycle_gain(&hops, false, true);
        assert_eq!(gain.amount_raw, None);
    }

    #[test]
    fn repeated_pool_uses_last_same_pool_swap_as_interval_boundary() {
        let pair = Address::with_last_byte(10);
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        let identity = pool(pair, a, b);
        let transfers = vec![
            DecodedTransfer {
                token: a,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(100),
                log_index: 1,
            },
            DecodedTransfer {
                token: b,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(200),
                log_index: 2,
            },
            DecodedTransfer {
                token: a,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(150),
                log_index: 11,
            },
            DecodedTransfer {
                token: b,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(250),
                log_index: 12,
            },
        ];
        let second = attribute_hop(2, &swap(pair, 150, 250, 13), 11, &transfers, &identity);
        assert_eq!(second.supporting_transfer_log_indexes, vec![11, 12]);
        assert_eq!(second.evidence_status, EvidenceStatus::Verified);
    }

    #[test]
    fn eoa_funding_is_detected_but_never_added_to_cycle_gain() {
        let initiator = Address::with_last_byte(1);
        let executor = Address::with_last_byte(2);
        let asset = Address::with_last_byte(3);
        let funding = DecodedTransfer {
            token: asset,
            from: initiator,
            to: executor,
            amount: U256::from(1_000_000),
            log_index: 1,
        };
        let hops = vec![
            verified_hop(
                1,
                Address::with_last_byte(10),
                asset,
                Address::with_last_byte(4),
                100,
                200,
            ),
            verified_hop(
                2,
                Address::with_last_byte(11),
                Address::with_last_byte(4),
                asset,
                200,
                110,
            ),
        ];
        assert!(has_external_funding(
            initiator,
            Some(executor),
            &[funding],
            &hops
        ));
        assert_eq!(
            calculate_cycle_gain(&hops, true, true)
                .amount_raw
                .as_deref(),
            Some("10")
        );
    }

    #[test]
    fn flash_swap_is_identified_by_output_before_repayment_input() {
        let pair = Address::with_last_byte(10);
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        let transfers = vec![
            DecodedTransfer {
                token: b,
                from: pair,
                to: Address::ZERO,
                amount: U256::from(100),
                log_index: 1,
            },
            DecodedTransfer {
                token: a,
                from: Address::ZERO,
                to: pair,
                amount: U256::from(101),
                log_index: 2,
            },
        ];
        let mut hop = verified_hop(1, pair, a, b, 101, 100);
        hop.supporting_transfer_log_indexes = vec![1, 2];
        assert!(detect_flash_swap(&transfers, &[hop]));
    }

    #[test]
    fn flash_financing_principal_and_repayment_are_separated() {
        let lender = Address::with_last_byte(1);
        let executor = Address::with_last_byte(2);
        let asset = Address::with_last_byte(3);
        let transfers = vec![
            DecodedTransfer {
                token: asset,
                from: lender,
                to: executor,
                amount: U256::from(1_000),
                log_index: 1,
            },
            DecodedTransfer {
                token: asset,
                from: executor,
                to: lender,
                amount: U256::from(1_009),
                log_index: 10,
            },
        ];
        let cost = detect_financing_cost(
            FundingType::FlashLoan,
            Some(executor),
            Some(asset),
            &transfers,
        );
        assert_eq!(cost.amount_raw.as_deref(), Some("9"));
        assert_eq!(
            financing_counterparty(Some(executor), Some(asset), &transfers),
            Some(lender)
        );
    }

    #[test]
    fn anomalously_large_weth_gain_is_flagged() {
        let weth = Address::with_last_byte(6);
        let gross = FinancialValue::verified(
            Some(weth),
            U256::from(11) * U256::from(10).pow(U256::from(18)),
            "fixture",
        );
        let hops = vec![verified_hop(
            1,
            Address::with_last_byte(10),
            weth,
            weth,
            1,
            2,
        )];
        let mut flags = Vec::new();
        add_profit_anomalies(&mut flags, &gross, &hops, weth);
        assert!(flags
            .iter()
            .any(|flag| flag == "profit_exceeds_configured_threshold"));
    }
}
