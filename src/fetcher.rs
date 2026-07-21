use std::{collections::HashMap, sync::Arc};

use alloy_network::{AnyNetwork, AnyRpcTransaction, AnyTransactionReceipt, TransactionResponse};
use alloy_provider::{DynProvider, Provider};
use alloy_rpc_types::{BlockId, BlockNumberOrTag};
use anyhow::{Context, Result};
use futures::{stream, StreamExt, TryStreamExt};
use thiserror::Error;
use tokio::{sync::Semaphore, task::JoinSet};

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
    pub transactions: Vec<AnyRpcTransaction>,
    pub receipts: HashMap<alloy_primitives::B256, AnyTransactionReceipt>,
}

pub type BaseProvider = DynProvider<AnyNetwork>;

/// يجلب كتلة كاملة، ثم يجلب إيصالاتها بالتوازي مع حد يمنع إغراق RPC.
pub async fn fetch_block(provider: Arc<BaseProvider>, number: u64) -> Result<FetchedBlock> {
    let block = provider
        .get_block(BlockId::Number(BlockNumberOrTag::Number(number)))
        .full()
        .await?
        .ok_or(FetchError::BlockNotFound(number))?;
    let transactions = block
        .into_inner()
        .try_into_transactions()
        .map_err(|_| FetchError::MissingFullTransactions(number))?;

    let receipts = stream::iter(transactions.iter().map(TransactionResponse::tx_hash))
        .map(|hash| {
            let provider = Arc::clone(&provider);
            async move {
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
    let mut tasks = JoinSet::new();
    for number in from..=to {
        let permit = Arc::clone(&permits).acquire_owned().await?;
        let provider = Arc::clone(&provider);
        tasks.spawn(async move {
            let _permit = permit;
            fetch_block(provider, number).await
        });
    }
    let mut blocks = Vec::with_capacity((to - from + 1) as usize);
    while let Some(result) = tasks.join_next().await {
        blocks.push(result??);
    }
    blocks.sort_unstable_by_key(|block| block.number);
    Ok(blocks)
}
