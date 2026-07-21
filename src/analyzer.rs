use alloy_network::{AnyRpcTransaction, AnyTransactionReceipt, TransactionResponse};
use alloy_primitives::{Address, U256};
use alloy_rpc_types::Log;
use alloy_sol_types::{sol, SolEvent};

use crate::types::{RouteCandidate, SwapEvent, TokenPath, TokenTransfer};

sol! {
    /// ABI مطابق لـ UniswapV2Pair. ترتيب indexed جزء من بنية topics على EVM.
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

/// يبني مسارًا دوريًا مثبتًا من سجلات معاملة واحدة.
///
/// حدث Swap لا يحتوي عنواني token0/token1؛ لذلك نربط آخر Transfer داخل إلى الزوج
/// قبل Swap بأول Transfer خارج منه بعد Swap. قيم amount0/amount1 هي تغير احتياطي الزوج،
/// بينما عنوان عقد Transfer هو هوية الرمز الدقيقة.
pub fn detect_route(
    transaction: &AnyRpcTransaction,
    receipt: &AnyTransactionReceipt,
    block_number: u64,
    weth: Address,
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
    let mut transfers = receipt
        .logs()
        .iter()
        .filter_map(decode_transfer)
        .collect::<Vec<_>>();
    swaps.sort_unstable_by_key(|event| event.log_index);
    transfers.sort_unstable_by_key(|event| event.log_index);

    let hops = swaps
        .iter()
        .map(|swap| infer_tokens(swap, &transfers))
        .collect::<Option<Vec<_>>>()?;
    if !hops.windows(2).all(|h| h[0].1 == h[1].0) || hops.first()?.0 != hops.last()?.1 {
        return None;
    }

    let bot = receipt.0.inner.to?;
    let gross_profit = positive_weth_delta(bot, weth, &transfers)?;
    let mut tokens = hops.iter().map(|hop| hop.0).collect::<Vec<_>>();
    tokens.push(hops.last()?.1);

    Some(RouteCandidate {
        tx_hash: transaction.tx_hash(),
        bot_contract: bot,
        block_number,
        path: TokenPath {
            tokens,
            pairs: swaps.iter().map(|swap| swap.pair).collect(),
        },
        gross_profit,
    })
}

fn decode_swap(log: &Log) -> Option<SwapEvent> {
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

fn decode_transfer(log: &Log) -> Option<TokenTransfer> {
    if log.topic0()? != &Transfer::SIGNATURE_HASH {
        return None;
    }
    let decoded = log.log_decode_validate::<Transfer>().ok()?;
    let event = decoded.inner.data;
    Some(TokenTransfer {
        token: log.address(),
        from: event.from,
        to: event.to,
        amount: event.value,
        log_index: log.log_index?,
    })
}

fn infer_tokens(swap: &SwapEvent, transfers: &[TokenTransfer]) -> Option<(Address, Address)> {
    let input = transfers
        .iter()
        .filter(|t| t.to == swap.pair && t.log_index < swap.log_index)
        .max_by_key(|t| t.log_index)?;
    let output = transfers
        .iter()
        .filter(|t| t.from == swap.pair && t.log_index > swap.log_index)
        .min_by_key(|t| t.log_index)?;
    (input.token != output.token).then_some((input.token, output.token))
}

fn positive_weth_delta(bot: Address, weth: Address, transfers: &[TokenTransfer]) -> Option<U256> {
    let (mut incoming, mut outgoing) = (U256::ZERO, U256::ZERO);
    for transfer in transfers.iter().filter(|transfer| transfer.token == weth) {
        if transfer.to == bot {
            incoming = incoming.checked_add(transfer.amount)?;
        }
        if transfer.from == bot {
            outgoing = outgoing.checked_add(transfer.amount)?;
        }
    }
    incoming
        .checked_sub(outgoing)
        .filter(|delta| !delta.is_zero())
}
