use alloy_network::AnyTransactionReceipt;
use alloy_primitives::U256;

use crate::types::{ArbitrageTx, RouteCandidate};

/// يحول مرشح المسار إلى نتيجة مالية. رسوم L2 وL1 منفصلة لتسهيل التدقيق.
pub fn calculate(candidate: RouteCandidate, receipt: &AnyTransactionReceipt) -> ArbitrageTx {
    let l2_fee = U256::from(receipt.gas_used()) * U256::from(receipt.effective_gas_price());
    let l1_fee = extract_l1_fee(receipt);
    let total_fee = l2_fee.saturating_add(l1_fee);
    let profitable = candidate.gross_profit >= total_fee;
    let magnitude = candidate.gross_profit.abs_diff(total_fee);
    let net_profit = if profitable {
        magnitude.to_string()
    } else {
        format!("-{magnitude}")
    };

    ArbitrageTx {
        tx_hash: candidate.tx_hash,
        bot_contract: candidate.bot_contract,
        block_number: candidate.block_number,
        path: candidate.path,
        gross_profit_wei: candidate.gross_profit.to_string(),
        l2_execution_fee_wei: l2_fee.to_string(),
        l1_data_fee_wei: l1_fee.to_string(),
        total_gas_cost_wei: total_fee.to_string(),
        net_profit_wei: net_profit,
        profitable,
    }
}

/// OP Stack يضيف l1Fee إلى receipt خارج حقول Ethereum القياسية. AnyNetwork يحتفظ به.
fn extract_l1_fee(receipt: &AnyTransactionReceipt) -> U256 {
    ["l1Fee", "l1_fee"]
        .into_iter()
        .find_map(|key| receipt.other_fields().get(key))
        .and_then(parse_quantity)
        .unwrap_or(U256::ZERO)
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
}
