use std::{collections::HashMap, sync::Arc};

use alloy_consensus::BlockHeader;
use alloy_network::{
    AnyNetwork, AnyRpcTransaction, AnyTransactionReceipt, BlockResponse, TransactionResponse,
};
use alloy_primitives::{Address, B256};
use alloy_provider::{DynProvider, Provider};
use alloy_rpc_types::{BlockId, BlockNumberOrTag};
use anyhow::{Context, Result};
use futures::{stream, StreamExt, TryStreamExt};
use thiserror::Error;
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::{interval, Duration, Interval, MissedTickBehavior},
};

// حد QuickNode لهذه النقطة هو 15 طلبًا/ثانية. نترك هامشًا لطلبات فحص الشبكة
// ورأس السلسلة التي قد يرسلها خادم API بالتزامن مع التحليل.
const RPC_REQUESTS_PER_SECOND: u64 = 10;

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("الكتلة {0} غير موجودة")]
    BlockNotFound(u64),
    #[error("استجابة الكتلة {0} لم تتضمن المعاملات الكاملة")]
    MissingFullTransactions(u64),
}

#[derive(Debug)]
pub struct FetchedBlock {
    pub number: u64,
    pub hash: B256,
    pub timestamp: u64,
    pub beneficiary: Address,
    pub transactions: Vec<AnyRpcTransaction>,
    pub receipts: HashMap<alloy_primitives::B256, AnyTransactionReceipt>,
}

pub type BaseProvider = DynProvider<AnyNetwork>;

/// يجلب كتلة كاملة، ثم يجلب إيصالاتها بالتوازي مع حد يمنع إغراق RPC.
pub async fn fetch_block(provider: Arc<BaseProvider>, number: u64) -> Result<FetchedBlock> {
    let limiter = new_rpc_limiter();
    fetch_block_limited(provider, number, limiter).await
}

fn new_rpc_limiter() -> Arc<Mutex<Interval>> {
    let mut timer = interval(Duration::from_millis(1_000 / RPC_REQUESTS_PER_SECOND));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    Arc::new(Mutex::new(timer))
}

async fn wait_for_rpc_slot(limiter: &Mutex<Interval>) {
    limiter.lock().await.tick().await;
}

async fn fetch_block_limited(
    provider: Arc<BaseProvider>,
    number: u64,
    limiter: Arc<Mutex<Interval>>,
) -> Result<FetchedBlock> {
    wait_for_rpc_slot(&limiter).await;
    let block = provider
        .get_block(BlockId::Number(BlockNumberOrTag::Number(number)))
        .full()
        .await?
        .ok_or(FetchError::BlockNotFound(number))?;
    let hash = block.header().hash;
    let timestamp = block.header().timestamp();
    let beneficiary = block.header().beneficiary();
    let transactions = block
        .into_inner()
        .try_into_transactions()
        .map_err(|_| FetchError::MissingFullTransactions(number))?;

    let receipts = stream::iter(transactions.iter().map(TransactionResponse::tx_hash))
        .map(|hash| {
            let provider = Arc::clone(&provider);
            let limiter = Arc::clone(&limiter);
            async move {
                wait_for_rpc_slot(&limiter).await;
                let receipt = provider
                    .get_transaction_receipt(hash)
                    .await?
                    .with_context(|| format!("الإيصال {hash} غير موجود"))?;
                Ok::<_, anyhow::Error>((hash, receipt))
            }
        })
        .buffer_unordered(32)
        .try_collect::<HashMap<_, _>>()
        .await?;
    Ok(FetchedBlock {
        number,
        hash,
        timestamp,
        beneficiary,
        transactions,
        receipts,
    })
}

/// worker pool على مستوى الكتل. Semaphore يحد الذاكرة والطلبات، وJoinSet يعيد النتائج فور اكتمالها.
pub async fn fetch_range(
    provider: Arc<BaseProvider>,
    from: u64,
    to: u64,
    workers: usize,
) -> Result<Vec<FetchedBlock>> {
    let permits = Arc::new(Semaphore::new(workers));
    let limiter = new_rpc_limiter();
    let mut tasks = JoinSet::new();
    for number in from..=to {
        let permit = Arc::clone(&permits).acquire_owned().await?;
        let provider = Arc::clone(&provider);
        let limiter = Arc::clone(&limiter);
        tasks.spawn(async move {
            let _permit = permit;
            fetch_block_limited(provider, number, limiter).await
        });
    }
    let mut blocks = Vec::with_capacity((to - from + 1) as usize);
    while let Some(result) = tasks.join_next().await {
        blocks.push(result??);
    }
    blocks.sort_unstable_by_key(|block| block.number);
    Ok(blocks)
}
