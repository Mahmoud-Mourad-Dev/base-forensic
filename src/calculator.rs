use alloy_network::AnyTransactionReceipt;
use alloy_primitives::U256;

use crate::types::{
    AnalysisMode, ArbitrageTx, EvidenceStatus, FinancialValue, ProfitConfidence, RouteCandidate,
    TransactionStatus, VerificationStatus, REPORT_SCHEMA_VERSION,
};

/// يبني السجل المالي دون طرح أصول مختلفة ودون تحويل المجهول إلى صفر.
pub fn calculate(candidate: RouteCandidate, receipt: &AnyTransactionReceipt) -> ArbitrageTx {
    let l2_fee = U256::from(receipt.gas_used()) * U256::from(receipt.effective_gas_price());
    let l2_execution_fee = FinancialValue::verified(
        None,
        l2_fee,
        "gasUsed × effectiveGasPrice، بوحدة wei الأصلية",
    );
    let l1_data_fee = extract_l1_fee(receipt).map_or_else(
        || FinancialValue::unknown(None, "حقل Base l1Fee غير موجود في استجابة RPC"),
        |fee| FinancialValue::verified(None, fee, "حقل l1Fee في إيصال Base"),
    );

    let verified_net_profit = verified_net(
        &candidate.gross_trade_profit,
        &candidate.financing_cost,
        &candidate.builder_payment,
        &l2_execution_fee,
        &l1_data_fee,
    );
    let profitable = verified_net_profit.amount_raw.as_deref().map(|raw| {
        !raw.starts_with('-')
            && raw != "0"
            && verified_net_profit.status == VerificationStatus::Verified
    });
    let confidence = profit_confidence(&candidate, &verified_net_profit);
    let token_path = candidate
        .hops
        .first()
        .and_then(|hop| hop.token_in)
        .into_iter()
        .chain(candidate.hops.iter().filter_map(|hop| hop.token_out))
        .collect::<Vec<_>>();
    let pool_path = candidate
        .hops
        .iter()
        .map(|hop| hop.pool_address)
        .collect::<Vec<_>>();
    let repeated_pool = {
        let mut unique = pool_path.clone();
        unique.sort_unstable();
        unique.dedup();
        unique.len() != pool_path.len()
    };

    ArbitrageTx {
        report_schema_version: REPORT_SCHEMA_VERSION.into(),
        chain_id: candidate.chain_id,
        block_number: candidate.block_number,
        block_hash: candidate.block_hash,
        block_timestamp: candidate.block_timestamp,
        tx_hash: candidate.tx_hash,
        tx_index: candidate.tx_index,
        tx_from: candidate.tx_from,
        tx_to: candidate.tx_to,
        actual_executor: candidate.actual_executor,
        executor_evidence: candidate.executor_evidence,
        router_or_entry_point: candidate.tx_to,
        profit_recipient: candidate.profit_recipient,
        funding_source: candidate.funding_source,
        repayment_recipient: candidate.repayment_recipient,
        fee_recipients: candidate.fee_recipients,
        builder_payment_recipient: candidate.builder_payment_recipient,
        related_bot_addresses: Vec::new(),
        transaction_status: TransactionStatus::Success,
        input_method_selector: candidate.input_method_selector,
        calldata_size: candidate.calldata_size,
        gas_used: receipt.gas_used(),
        effective_gas_price_wei: receipt.effective_gas_price().to_string(),
        l2_execution_fee_wei: l2_execution_fee,
        l1_data_fee_wei: l1_data_fee,
        builder_payment_wei: candidate.builder_payment,
        financing_cost: candidate.financing_cost,
        protocol_fees: candidate.protocol_fees,
        gross_trade_profit: candidate.gross_trade_profit,
        verified_net_profit,
        profit_token: candidate.profit_token,
        profitable,
        profit_confidence: confidence,
        evidence_status: candidate.evidence_status,
        classification: candidate.classification,
        discovery_classification: candidate.discovery_classification,
        arbitrage_score: candidate.arbitrage_score,
        detection_reasons: candidate.detection_reasons,
        score_breakdown: candidate.score_breakdown,
        starting_token_delta_raw: candidate.starting_token_delta_raw,
        positive_starting_token_delta: candidate.positive_starting_token_delta,
        anomaly_flags: candidate.anomaly_flags,
        token_path,
        pool_path,
        hop_count: candidate.hops.len() as u32,
        repeated_pool,
        analysis_mode: candidate.trace_provider_capability.active_mode,
        trace_provider_capability: candidate.trace_provider_capability,
        funding_type: candidate.funding_type,
        hops: candidate.hops,
        transfers: candidate.transfers,
        pools: candidate.pools,
        raw_asset_deltas: Vec::new(),
        warnings: candidate.warnings,
        calldata_hex: candidate.calldata_hex,
    }
}

fn verified_net(
    gross: &FinancialValue,
    financing: &FinancialValue,
    builder: &FinancialValue,
    l2: &FinancialValue,
    l1: &FinancialValue,
) -> FinancialValue {
    let same_native_asset = gross.asset.is_none();
    if !same_native_asset {
        return FinancialValue::unknown(
            gross.asset,
            "ربح الرمز لا يُطرح منه غاز ETH من دون تقييم موثق بالسعر والكتلة",
        );
    }
    let values = [gross, financing, builder, l2, l1];
    if values
        .iter()
        .any(|value| value.status != VerificationStatus::Verified || value.amount_raw.is_none())
    {
        return FinancialValue::unknown(
            gross.asset,
            "واحد أو أكثر من الربح/التمويل/الغاز/مدفوعات builder مجهول أو مقدر",
        );
    }
    let Some(gross_raw) = parse_signed(gross.amount_raw.as_deref().unwrap_or_default()) else {
        return FinancialValue::unknown(gross.asset, "صيغة الربح الإجمالي غير صالحة");
    };
    let costs = [financing, builder, l2, l1]
        .into_iter()
        .filter_map(|value| parse_unsigned(value.amount_raw.as_deref().unwrap_or_default()))
        .fold(U256::ZERO, U256::saturating_add);
    let net = match gross_raw {
        SignedAmount::Positive(value) if value >= costs => (false, value - costs),
        SignedAmount::Positive(value) => (true, costs - value),
        SignedAmount::Negative(value) => (true, value.saturating_add(costs)),
    };
    FinancialValue {
        asset: gross.asset,
        amount_raw: Some(if net.0 {
            format!("-{}", net.1)
        } else {
            net.1.to_string()
        }),
        status: VerificationStatus::Verified,
        rationale: "gross_trade_profit - financing - builder - L2 execution - L1 data".into(),
    }
}

fn profit_confidence(candidate: &RouteCandidate, net: &FinancialValue) -> ProfitConfidence {
    if net.status == VerificationStatus::Verified
        && candidate.evidence_status == EvidenceStatus::Verified
        && candidate.trace_provider_capability.active_mode == AnalysisMode::TraceVerified
    {
        ProfitConfidence::High
    } else if candidate.gross_trade_profit.status == VerificationStatus::Verified
        && candidate.evidence_status == EvidenceStatus::Verified
    {
        ProfitConfidence::Medium
    } else if candidate.evidence_status == EvidenceStatus::Inferred {
        ProfitConfidence::Low
    } else {
        ProfitConfidence::Unverified
    }
}

pub fn extract_l1_fee(receipt: &AnyTransactionReceipt) -> Option<U256> {
    ["l1Fee", "l1_fee"]
        .into_iter()
        .find_map(|key| receipt.other_fields().get(key))
        .and_then(parse_quantity)
}

fn parse_quantity(value: &serde_json::Value) -> Option<U256> {
    match value {
        serde_json::Value::String(value) if value.starts_with("0x") => {
            U256::from_str_radix(&value[2..], 16).ok()
        }
        serde_json::Value::String(value) => U256::from_str_radix(value, 10).ok(),
        serde_json::Value::Number(value) => value.as_u64().map(U256::from),
        _ => None,
    }
}

enum SignedAmount {
    Positive(U256),
    Negative(U256),
}

fn parse_signed(value: &str) -> Option<SignedAmount> {
    if let Some(value) = value.strip_prefix('-') {
        parse_unsigned(value).map(SignedAmount::Negative)
    } else {
        parse_unsigned(value).map(SignedAmount::Positive)
    }
}

fn parse_unsigned(value: &str) -> Option<U256> {
    U256::from_str_radix(value, 10).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rpc_quantities_without_float_conversion() {
        assert_eq!(
            parse_quantity(&serde_json::json!("0x2a")),
            Some(U256::from(42))
        );
        assert_eq!(
            parse_quantity(&serde_json::json!("42")),
            Some(U256::from(42))
        );
    }

    #[test]
    fn refuses_to_subtract_token_profit_from_native_gas() {
        let gross = FinancialValue::verified(
            Some(alloy_primitives::Address::with_last_byte(1)),
            U256::from(100),
            "fixture",
        );
        let zero = FinancialValue::verified(None, U256::ZERO, "fixture");
        let net = verified_net(&gross, &zero, &zero, &zero, &zero);
        assert_eq!(net.status, VerificationStatus::Unknown);
        assert_eq!(net.amount_raw, None);
    }

    #[test]
    fn negative_net_is_preserved_as_a_signed_decimal_string() {
        let gross = FinancialValue::verified(None, U256::from(5), "fixture");
        let cost = FinancialValue::verified(None, U256::from(7), "fixture");
        let zero = FinancialValue::verified(None, U256::ZERO, "fixture");
        let net = verified_net(&gross, &zero, &zero, &cost, &zero);
        assert_eq!(net.amount_raw.as_deref(), Some("-2"));
    }
}
