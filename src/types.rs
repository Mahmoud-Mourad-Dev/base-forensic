use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};

/// حدث Swap مفكوك من زوج متوافق مع Uniswap V2.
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

/// تحويل ERC-20 داخلي نستخدمه لإسناد رمز الإدخال والإخراج لكل زوج.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenTransfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
    pub log_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenPath {
    pub tokens: Vec<Address>,
    pub pairs: Vec<Address>,
}

/// القيم المالية سلاسل عشرية بوحدة wei حتى لا تفقد JSON دقة U256.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArbitrageTx {
    pub tx_hash: B256,
    pub bot_contract: Address,
    pub block_number: u64,
    pub path: TokenPath,
    pub gross_profit_wei: String,
    pub l2_execution_fee_wei: String,
    pub l1_data_fee_wei: String,
    pub total_gas_cost_wei: String,
    pub net_profit_wei: String,
    pub profitable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockReport {
    pub from_block: u64,
    pub to_block: u64,
    pub total_blocks_analyzed: u64,
    pub total_transactions_scanned: u64,
    pub generated_at_unix: u64,
    pub transactions: Vec<ArbitrageTx>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub tx_hash: B256,
    pub bot_contract: Address,
    pub block_number: u64,
    pub path: TokenPath,
    pub gross_profit: U256,
}
