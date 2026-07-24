use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/tx_507df996.json");

#[test]
fn claimed_32_78_eth_is_rejected_by_exact_raw_amounts() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture JSON must remain valid");
    let financial = &fixture["financial_reconciliation"];
    let output = decimal(financial, "route_output_raw");
    let repayment =
        decimal(financial, "flash_principal_raw") + decimal(financial, "financing_cost_raw");
    let payout = decimal(financial, "payout_before_transaction_fees_raw");
    assert_eq!(output - repayment, payout);
    assert_eq!(payout, 32_789_650_680_734_272u128);
    assert!(
        payout < 10u128.pow(17),
        "payout is below 0.1 ETH, not 32.78 ETH"
    );
    assert_eq!(financial["verified_net_profit_raw"], Value::Null);
}

#[test]
fn published_fee_reconciliation_preserves_integer_precision() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let financial = &fixture["financial_reconciliation"];
    let payout = decimal(financial, "payout_before_transaction_fees_raw");
    let fees = decimal(financial, "published_l1_l2_fees_raw");
    assert_eq!(
        payout - fees,
        decimal(financial, "logs_visible_net_after_published_fees_raw")
    );
}

#[test]
fn full_route_is_not_v2_verified_when_v3_hops_are_unsupported() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let unsupported = fixture["pool_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pool| pool["support_status"] == "unsupported by current V2 analyzer")
        .count();
    assert_eq!(unsupported, 2);
}

fn decimal(value: &Value, key: &str) -> u128 {
    value[key].as_str().unwrap().parse().unwrap()
}
