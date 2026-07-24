use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA_VERSION: &str = "2.0.0";
pub const METHODOLOGY_VERSION: &str = "2.0.0";

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryClassification {
    LikelyArbitrage,
    PossibleArbitrage,
    UnlikelyArbitrage,
    #[default]
    NotArbitrage,
}

impl DiscoveryClassification {
    pub const fn from_score(score: u8) -> Self {
        match score {
            70..=100 => Self::LikelyArbitrage,
            40..=69 => Self::PossibleArbitrage,
            20..=39 => Self::UnlikelyArbitrage,
            _ => Self::NotArbitrage,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LikelyArbitrage => "likely_arbitrage",
            Self::PossibleArbitrage => "possible_arbitrage",
            Self::UnlikelyArbitrage => "unlikely_arbitrage",
            Self::NotArbitrage => "not_arbitrage",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectionSignal {
    pub signal: String,
    pub points: i16,
    pub reason: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MevClassification {
    VerifiedArbitrage,
    InferredArbitrage,
    AmbiguousActivity,
    Sandwich,
    FlashloanUser,
    Unsupported,
}

impl MevClassification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedArbitrage => "Verified Arbitrage",
            Self::InferredArbitrage => "Inferred Arbitrage",
            Self::AmbiguousActivity => "Ambiguous Activity",
            Self::Sandwich => "Sandwich",
            Self::FlashloanUser => "Flashloan User",
            Self::Unsupported => "Unsupported",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Verified,
    Inferred,
    Ambiguous,
    Unsupported,
}

impl EvidenceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Inferred => "inferred",
            Self::Ambiguous => "ambiguous",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Estimated,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfitConfidence {
    High,
    Medium,
    Low,
    Unverified,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AnalysisMode {
    #[default]
    LogsOnly,
    TraceVerified,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FundingType {
    Inventory,
    FlashLoan,
    FlashSwap,
    ExternallyFunded,
    Mixed,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStatus {
    Success,
    Reverted,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PoolType {
    UniswapV2Compatible,
    AerodromeClassicStable,
    AerodromeClassicVolatile,
    SlipstreamV3,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TraceProviderCapability {
    pub requested_mode: AnalysisMode,
    pub active_mode: AnalysisMode,
    pub debug_trace_transaction: bool,
    pub trace_transaction: bool,
    pub method_used: Option<String>,
    pub tracer_used: Option<String>,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceItem {
    pub kind: String,
    pub value: String,
    pub source: String,
    pub status: EvidenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinancialValue {
    pub asset: Option<Address>,
    /// كمية خام عشرية بوحدة الأصل. `None` تعني مجهولاً، ولا يجوز تحويلها إلى صفر.
    pub amount_raw: Option<String>,
    pub status: VerificationStatus,
    pub rationale: String,
}

impl FinancialValue {
    pub fn unknown(asset: Option<Address>, rationale: impl Into<String>) -> Self {
        Self {
            asset,
            amount_raw: None,
            status: VerificationStatus::Unknown,
            rationale: rationale.into(),
        }
    }

    pub fn verified(asset: Option<Address>, amount: U256, rationale: impl Into<String>) -> Self {
        Self {
            asset,
            amount_raw: Some(amount.to_string()),
            status: VerificationStatus::Verified,
            rationale: rationale.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenTransfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount_raw: String,
    pub log_index: u64,
    pub trace_frame_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTransfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
    pub log_index: u64,
}

impl From<&DecodedTransfer> for TokenTransfer {
    fn from(value: &DecodedTransfer) -> Self {
        Self {
            token: value.token,
            from: value.from,
            to: value.to,
            amount_raw: value.amount.to_string(),
            log_index: value.log_index,
            trace_frame_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEvent {
    pub pair: Address,
    pub sender: Address,
    pub recipient: Address,
    pub amount0_in: U256,
    pub amount1_in: U256,
    pub amount0_out: U256,
    pub amount1_out: U256,
    pub log_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolIdentity {
    pub pool_address: Address,
    pub factory_address: Option<Address>,
    pub token0: Option<Address>,
    pub token1: Option<Address>,
    pub pool_type: PoolType,
    pub dex_name: Option<String>,
    pub fee_model: Option<String>,
    pub stable: Option<bool>,
    pub runtime_bytecode_hash: Option<B256>,
    pub implementation_address: Option<Address>,
    pub swap_method_selector: Option<String>,
    pub swap_event_signature: String,
    pub evidence_status: EvidenceStatus,
    pub evidence: Vec<EvidenceItem>,
    pub warnings: Vec<String>,
}

impl PoolIdentity {
    pub fn unsupported(address: Address, warning: impl Into<String>) -> Self {
        Self {
            pool_address: address,
            factory_address: None,
            token0: None,
            token1: None,
            pool_type: PoolType::Unknown,
            dex_name: None,
            fee_model: None,
            stable: None,
            runtime_bytecode_hash: None,
            implementation_address: None,
            swap_method_selector: None,
            swap_event_signature: "Swap(address,uint256,uint256,uint256,uint256,address)".into(),
            evidence_status: EvidenceStatus::Unsupported,
            evidence: Vec::new(),
            warnings: vec![warning.into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HopEvidence {
    pub sequence: u32,
    pub swap_log_index: u64,
    pub logical_interval_start: u64,
    pub logical_interval_end: u64,
    pub pool_address: Address,
    pub dex: Option<String>,
    pub pool_type: PoolType,
    pub factory: Option<Address>,
    pub token_in: Option<Address>,
    pub token_out: Option<Address>,
    pub amount_in_raw: Option<String>,
    pub amount_out_raw: Option<String>,
    pub sender: Address,
    pub recipient: Address,
    pub fee_amount_raw: Option<String>,
    pub fee_model: Option<String>,
    pub evidence_status: EvidenceStatus,
    pub supporting_transfer_log_indexes: Vec<u64>,
    pub trace_frame_id: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutorEvidence {
    pub actual_executor: Option<Address>,
    pub status: EvidenceStatus,
    pub rationale: String,
    pub trace_frame_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArbitrageTx {
    pub report_schema_version: String,
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256,
    pub block_timestamp: u64,
    pub tx_hash: B256,
    pub tx_index: u64,
    pub tx_from: Address,
    pub tx_to: Option<Address>,
    pub actual_executor: Option<Address>,
    pub executor_evidence: ExecutorEvidence,
    pub router_or_entry_point: Option<Address>,
    pub profit_recipient: Option<Address>,
    pub funding_source: Option<Address>,
    pub repayment_recipient: Option<Address>,
    pub fee_recipients: Vec<Address>,
    pub builder_payment_recipient: Option<Address>,
    pub related_bot_addresses: Vec<Address>,
    pub transaction_status: TransactionStatus,
    pub input_method_selector: Option<String>,
    pub calldata_size: u64,
    pub gas_used: u64,
    pub effective_gas_price_wei: String,
    pub l2_execution_fee_wei: FinancialValue,
    pub l1_data_fee_wei: FinancialValue,
    pub builder_payment_wei: FinancialValue,
    pub financing_cost: FinancialValue,
    pub protocol_fees: FinancialValue,
    pub gross_trade_profit: FinancialValue,
    pub verified_net_profit: FinancialValue,
    pub profit_token: Option<Address>,
    pub profitable: Option<bool>,
    pub profit_confidence: ProfitConfidence,
    pub evidence_status: EvidenceStatus,
    pub classification: MevClassification,
    #[serde(default)]
    pub discovery_classification: DiscoveryClassification,
    #[serde(default)]
    pub arbitrage_score: u8,
    #[serde(default)]
    pub detection_reasons: Vec<String>,
    #[serde(default)]
    pub score_breakdown: Vec<DetectionSignal>,
    #[serde(default)]
    pub starting_token_delta_raw: Option<String>,
    #[serde(default)]
    pub positive_starting_token_delta: bool,
    pub anomaly_flags: Vec<String>,
    pub token_path: Vec<Address>,
    pub pool_path: Vec<Address>,
    pub hop_count: u32,
    pub repeated_pool: bool,
    pub analysis_mode: AnalysisMode,
    pub trace_provider_capability: TraceProviderCapability,
    pub funding_type: FundingType,
    pub hops: Vec<HopEvidence>,
    pub transfers: Vec<TokenTransfer>,
    pub pools: Vec<PoolIdentity>,
    pub raw_asset_deltas: Vec<FinancialValue>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub calldata_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnalysisErrorRecord {
    pub block_number: Option<u64>,
    pub tx_hash: Option<B256>,
    pub stage: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockReport {
    pub report_schema_version: String,
    pub methodology_version: String,
    pub tool_version: String,
    pub chain_id: u64,
    pub from_block: u64,
    pub to_block: u64,
    pub total_blocks_analyzed: u64,
    pub total_transactions_scanned: u64,
    pub generated_at_unix: u64,
    pub analysis_mode: AnalysisMode,
    pub trace_provider_capability: TraceProviderCapability,
    pub transactions: Vec<ArbitrageTx>,
    pub errors: Vec<AnalysisErrorRecord>,
}

impl BlockReport {
    pub fn validate_schema(&self) -> Result<(), String> {
        if self.report_schema_version != REPORT_SCHEMA_VERSION {
            return Err(format!(
                "إصدار مخطط غير متوافق: {} (المتوقع {})",
                self.report_schema_version, REPORT_SCHEMA_VERSION
            ));
        }
        if self
            .transactions
            .iter()
            .any(|tx| tx.report_schema_version != REPORT_SCHEMA_VERSION)
        {
            return Err("إصدار سجل معاملة لا يطابق إصدار التقرير".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256,
    pub block_timestamp: u64,
    pub tx_hash: B256,
    pub tx_index: u64,
    pub tx_from: Address,
    pub tx_to: Option<Address>,
    pub input_method_selector: Option<String>,
    pub calldata_size: u64,
    pub classification: MevClassification,
    pub discovery_classification: DiscoveryClassification,
    pub arbitrage_score: u8,
    pub detection_reasons: Vec<String>,
    pub score_breakdown: Vec<DetectionSignal>,
    pub starting_token_delta_raw: Option<String>,
    pub positive_starting_token_delta: bool,
    pub evidence_status: EvidenceStatus,
    pub hops: Vec<HopEvidence>,
    pub transfers: Vec<TokenTransfer>,
    pub pools: Vec<PoolIdentity>,
    pub actual_executor: Option<Address>,
    pub executor_evidence: ExecutorEvidence,
    pub profit_recipient: Option<Address>,
    pub funding_source: Option<Address>,
    pub repayment_recipient: Option<Address>,
    pub fee_recipients: Vec<Address>,
    pub builder_payment_recipient: Option<Address>,
    pub builder_payment: FinancialValue,
    pub financing_cost: FinancialValue,
    pub protocol_fees: FinancialValue,
    pub funding_type: FundingType,
    pub gross_trade_profit: FinancialValue,
    pub profit_token: Option<Address>,
    pub anomaly_flags: Vec<String>,
    pub warnings: Vec<String>,
    pub trace_provider_capability: TraceProviderCapability,
    pub calldata_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotSummary {
    pub executor: Option<Address>,
    pub initiators: Vec<Address>,
    pub profit_recipients: Vec<Address>,
    pub related_addresses: Vec<EvidenceItem>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub verified_transaction_count: u64,
    pub inferred_transaction_count: u64,
    pub ambiguous_transaction_count: u64,
    pub profitable_transaction_count: u64,
    pub verified_total_profit_raw: Option<String>,
    pub median_profit_raw: Option<String>,
    pub p95_profit_raw: Option<String>,
    pub gas_used_total: u64,
    pub common_selectors: Vec<String>,
    pub common_calldata_sizes: Vec<u64>,
    pub common_hop_counts: Vec<u32>,
    pub funding_methods: Vec<FundingType>,
    pub common_token_routes: Vec<Vec<Address>>,
    pub common_pool_routes: Vec<Vec<Address>>,
    pub common_dex_combinations: Vec<Vec<String>>,
    pub block_positions: Vec<u64>,
    #[serde(default)]
    pub candidate_transaction_count: u64,
    #[serde(default)]
    pub likely_arbitrage_count: u64,
    #[serde(default)]
    pub possible_arbitrage_count: u64,
    #[serde(default)]
    pub average_arbitrage_score: u8,
    #[serde(default)]
    pub maximum_arbitrage_score: u8,
    #[serde(default)]
    pub average_hop_count: String,
    #[serde(default)]
    pub positive_starting_token_delta_count: u64,
    #[serde(default)]
    pub estimated_gross_profit_by_asset: Vec<AssetAmountSummary>,
    #[serde(default)]
    pub trace_available_count: u64,
    #[serde(default)]
    pub reverse_engineering_priority_score: u8,
    #[serde(default)]
    pub priority_reasons: Vec<String>,
    #[serde(default)]
    pub repeated_token_routes: Vec<RepeatedRoute>,
    #[serde(default)]
    pub repeated_pool_routes: Vec<RepeatedRoute>,
    #[serde(default)]
    pub selector_frequencies: Vec<ValueFrequency>,
    #[serde(default)]
    pub calldata_size_frequencies: Vec<NumberFrequency>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetAmountSummary {
    pub asset: Option<Address>,
    pub amount_raw: String,
    pub transaction_count: u64,
    pub verification_status: VerificationStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepeatedRoute {
    pub route: Vec<Address>,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValueFrequency {
    pub value: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NumberFrequency {
    pub value: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelectorAnalysis {
    pub selector: String,
    pub known_signature: Option<String>,
    pub transaction_count: u64,
    pub calldata_sizes: Vec<NumberFrequency>,
    pub encoding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CalldataStructure {
    pub fingerprint: String,
    pub selector: Option<String>,
    pub calldata_size: u64,
    pub transaction_count: u64,
    pub common_prefix_hex: String,
    pub varying_byte_positions: Vec<u64>,
    pub encoding: String,
    pub transaction_hashes: Vec<B256>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseEngineeringTransaction {
    pub tx_hash: B256,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub tx_index: u64,
    pub tx_from: Address,
    pub tx_to: Option<Address>,
    pub matched_as: Vec<String>,
    pub success: bool,
    pub selector: Option<String>,
    pub known_signature: Option<String>,
    pub calldata_hex: String,
    pub calldata_size: u64,
    pub gas_used: u64,
    pub arbitrage_score: Option<u8>,
    pub discovery_classification: Option<DiscoveryClassification>,
    pub token_route: Vec<Address>,
    pub pool_route: Vec<Address>,
    pub dex_sequence: Vec<String>,
    pub funding_type: FundingType,
    pub direct_pool_to_pool_transfers: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BytecodeAnalysis {
    pub address: Option<Address>,
    pub runtime_bytecode_hex: String,
    pub runtime_bytecode_hash: Option<B256>,
    pub runtime_bytecode_size: u64,
    pub proxy_pattern: Option<String>,
    pub implementation_address: Option<Address>,
    pub implementation_bytecode_hash: Option<B256>,
    pub extracted_selectors: Vec<String>,
    pub contract_creation_transaction: Option<B256>,
    pub verified_source_status: String,
    pub verified_source_reference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FundingAnalysis {
    pub observed_types: Vec<FundingType>,
    pub inventory_funded_count: u64,
    pub flash_loan_count: u64,
    pub flash_swap_count: u64,
    pub external_funding_count: u64,
    pub unknown_count: u64,
    pub conclusion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TimingAnalysis {
    pub first_seen: u64,
    pub last_seen: u64,
    pub block_gaps: Vec<u64>,
    pub repeated_block_gap_frequencies: Vec<NumberFrequency>,
    pub repeated_input_size_frequencies: Vec<NumberFrequency>,
    pub block_positions: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseEngineeringConclusion {
    pub likely_arbitrage_bot: bool,
    pub confidence: String,
    pub supporting_evidence: Vec<String>,
    pub token_routes: Vec<RepeatedRoute>,
    pub pool_routes: Vec<RepeatedRoute>,
    pub identified_dexes: Vec<String>,
    pub pool_interfaces: Vec<String>,
    pub funding_assessment: String,
    pub selectors: Vec<SelectorAnalysis>,
    pub calldata_assessment: String,
    pub inferred_execution_logic: Vec<String>,
    pub unknowns: Vec<String>,
    pub useful_for_base_bot: Vec<String>,
    pub requires_further_verification: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseEngineeringReport {
    pub report_schema_version: String,
    pub methodology_version: String,
    pub executor: Address,
    pub from_block: u64,
    pub to_block: u64,
    pub requested_transaction_limit: u64,
    pub analysis_mode: AnalysisMode,
    pub trace_provider_capability: TraceProviderCapability,
    pub transactions: Vec<ReverseEngineeringTransaction>,
    pub calldata_analysis: Vec<CalldataStructure>,
    pub selectors: Vec<SelectorAnalysis>,
    pub routes: Vec<RouteSummary>,
    pub pools: Vec<PoolSummary>,
    pub bytecode_analysis: BytecodeAnalysis,
    pub funding_analysis: FundingAnalysis,
    pub timing_analysis: TimingAnalysis,
    pub conclusion: ReverseEngineeringConclusion,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteSummary {
    pub token_route: Vec<Address>,
    pub pool_route: Vec<Address>,
    pub dex_sequence: Vec<String>,
    pub occurrence_count: u64,
    pub verified_occurrence_count: u64,
    pub profitable_occurrence_count: u64,
    pub verified_total_profit_raw: Option<String>,
    pub median_profit_raw: Option<String>,
    pub average_gas_used: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub bots: Vec<Address>,
    pub confidence_distribution: Vec<(ProfitConfidence, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolSummary {
    pub identity: PoolIdentity,
    pub observed_swaps: u64,
    pub verified_arbitrages: u64,
    pub bots: Vec<Address>,
    pub routes: Vec<Vec<Address>>,
    pub verified_profit_raw: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_financial_value_is_not_zero() {
        let value = FinancialValue::unknown(None, "غير مرئي في السجلات");
        assert_eq!(value.amount_raw, None);
        assert_eq!(value.status, VerificationStatus::Unknown);
    }

    #[test]
    fn schema_version_is_explicit() {
        assert_eq!(REPORT_SCHEMA_VERSION, "2.0.0");
    }
}
