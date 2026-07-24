export const REPORT_SCHEMA_VERSION = "2.0.0" as const;
export type EvidenceStatus = "verified" | "inferred" | "ambiguous" | "unsupported";
export type VerificationStatus = "verified" | "estimated" | "unknown";
export type AnalysisMode = "logs-only" | "trace-verified";
export type ProfitConfidence = "high" | "medium" | "low" | "unverified";
export type FundingType = "inventory" | "flash_loan" | "flash_swap" | "externally_funded" | "mixed" | "unknown";
export type MevClassification = "verified_arbitrage" | "inferred_arbitrage" | "ambiguous_activity" | "sandwich" | "flashloan_user" | "unsupported";
export type DiscoveryClassification = "likely_arbitrage" | "possible_arbitrage" | "unlikely_arbitrage" | "not_arbitrage";

export type DetectionSignal = {
  signal: string;
  points: number;
  reason: string;
  evidence: string[];
};

export type FinancialValue = {
  asset: string | null;
  amount_raw: string | null;
  status: VerificationStatus;
  rationale: string;
};

export type TraceProviderCapability = {
  requested_mode: AnalysisMode;
  active_mode: AnalysisMode;
  debug_trace_transaction: boolean;
  trace_transaction: boolean;
  method_used: string | null;
  tracer_used: string | null;
  fallback_reason: string | null;
};

export type HopEvidence = {
  sequence: number;
  swap_log_index: number;
  logical_interval_start: number;
  logical_interval_end: number;
  pool_address: string;
  dex: string | null;
  pool_type: string;
  factory: string | null;
  token_in: string | null;
  token_out: string | null;
  amount_in_raw: string | null;
  amount_out_raw: string | null;
  sender: string;
  recipient: string;
  evidence_status: EvidenceStatus;
  supporting_transfer_log_indexes: number[];
  trace_frame_id: string | null;
  warnings: string[];
};

export type ArbitrageTx = {
  report_schema_version: string;
  chain_id: number;
  block_number: number;
  block_hash: string;
  block_timestamp: number;
  tx_hash: string;
  tx_index: number;
  tx_from: string;
  tx_to: string | null;
  actual_executor: string | null;
  profit_recipient: string | null;
  transaction_status: "success" | "reverted" | "unknown";
  input_method_selector: string | null;
  calldata_size: number;
  gas_used: number;
  effective_gas_price_wei: string;
  l2_execution_fee_wei: FinancialValue;
  l1_data_fee_wei: FinancialValue;
  builder_payment_wei: FinancialValue;
  financing_cost: FinancialValue;
  protocol_fees: FinancialValue;
  gross_trade_profit: FinancialValue;
  verified_net_profit: FinancialValue;
  profit_token: string | null;
  profitable: boolean | null;
  profit_confidence: ProfitConfidence;
  evidence_status: EvidenceStatus;
  classification: MevClassification;
  discovery_classification: DiscoveryClassification;
  arbitrage_score: number;
  detection_reasons: string[];
  score_breakdown: DetectionSignal[];
  starting_token_delta_raw: string | null;
  positive_starting_token_delta: boolean;
  anomaly_flags: string[];
  token_path: string[];
  pool_path: string[];
  hop_count: number;
  repeated_pool: boolean;
  analysis_mode: AnalysisMode;
  trace_provider_capability: TraceProviderCapability;
  funding_type: FundingType;
  hops: HopEvidence[];
  warnings: string[];
  calldata_hex: string;
};

export type BlockReport = {
  report_schema_version: string;
  methodology_version: string;
  tool_version: string;
  chain_id: number;
  from_block: number;
  to_block: number;
  total_blocks_analyzed: number;
  total_transactions_scanned: number;
  generated_at_unix: number;
  analysis_mode: AnalysisMode;
  trace_provider_capability: TraceProviderCapability;
  transactions: ArbitrageTx[];
  errors: { block_number: number | null; tx_hash: string | null; stage: string; message: string }[];
};

export type Bot = {
  executor: string | null;
  initiators: string[];
  profit_recipients: string[];
  first_seen: number;
  last_seen: number;
  verified_transaction_count: number;
  inferred_transaction_count: number;
  ambiguous_transaction_count: number;
  profitable_transaction_count: number;
  verified_total_profit_raw: string | null;
  median_profit_raw: string | null;
  p95_profit_raw: string | null;
  gas_used_total: number;
  common_selectors: string[];
  common_calldata_sizes: number[];
  common_hop_counts: number[];
  funding_methods: FundingType[];
  common_token_routes: string[][];
  common_pool_routes: string[][];
  candidate_transaction_count: number;
  likely_arbitrage_count: number;
  possible_arbitrage_count: number;
  average_arbitrage_score: number;
  maximum_arbitrage_score: number;
  average_hop_count: string;
  positive_starting_token_delta_count: number;
  estimated_gross_profit_by_asset: { asset: string | null; amount_raw: string; transaction_count: number; verification_status: VerificationStatus }[];
  trace_available_count: number;
  reverse_engineering_priority_score: number;
  priority_reasons: string[];
  repeated_token_routes: { route: string[]; count: number }[];
  repeated_pool_routes: { route: string[]; count: number }[];
  selector_frequencies: { value: string; count: number }[];
  calldata_size_frequencies: { value: number; count: number }[];
};

export type ReverseEngineeringTransaction = {
  tx_hash: string;
  block_number: number;
  block_timestamp: number;
  tx_index: number;
  tx_from: string;
  tx_to: string | null;
  matched_as: string[];
  success: boolean;
  selector: string | null;
  known_signature: string | null;
  calldata_hex: string;
  calldata_size: number;
  gas_used: number;
  arbitrage_score: number | null;
  discovery_classification: DiscoveryClassification | null;
  token_route: string[];
  pool_route: string[];
  dex_sequence: string[];
  funding_type: FundingType;
  direct_pool_to_pool_transfers: number;
};

export type ReverseEngineeringReport = {
  report_schema_version: string;
  methodology_version: string;
  executor: string;
  from_block: number;
  to_block: number;
  requested_transaction_limit: number;
  analysis_mode: AnalysisMode;
  trace_provider_capability: TraceProviderCapability;
  transactions: ReverseEngineeringTransaction[];
  calldata_analysis: {
    fingerprint: string;
    selector: string | null;
    calldata_size: number;
    transaction_count: number;
    common_prefix_hex: string;
    varying_byte_positions: number[];
    encoding: string;
    transaction_hashes: string[];
  }[];
  selectors: {
    selector: string;
    known_signature: string | null;
    transaction_count: number;
    calldata_sizes: { value: number; count: number }[];
    encoding: string;
  }[];
  routes: unknown[];
  pools: unknown[];
  bytecode_analysis: {
    runtime_bytecode_hash: string | null;
    runtime_bytecode_size: number;
    proxy_pattern: string | null;
    implementation_address: string | null;
    implementation_bytecode_hash: string | null;
    extracted_selectors: string[];
    verified_source_status: string;
  };
  funding_analysis: { conclusion: string; observed_types: FundingType[] };
  timing_analysis: { first_seen: number; last_seen: number; block_gaps: number[]; block_positions: number[] };
  conclusion: {
    likely_arbitrage_bot: boolean;
    confidence: string;
    supporting_evidence: string[];
    funding_assessment: string;
    calldata_assessment: string;
    inferred_execution_logic: string[];
    unknowns: string[];
    useful_for_base_bot: string[];
    requires_further_verification: string[];
    identified_dexes: string[];
    pool_interfaces: string[];
  };
  warnings: string[];
};

export type LiveEvent =
  | { type: "stream_status"; report_schema_version: string; running: boolean; analysis_mode: AnalysisMode }
  | { type: "block_analyzed"; report_schema_version: string; report: BlockReport }
  | { type: "error"; report_schema_version: string; message: string };
