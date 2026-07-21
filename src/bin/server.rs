use std::{
    collections::BTreeMap,
    net::SocketAddr,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_network::AnyNetwork;
use alloy_primitives::{Address, U256};
use alloy_provider::{Provider, ProviderBuilder};
use anyhow::Context;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base_forensic::{
    fetcher::BaseProvider,
    reporter, service,
    types::{ArbitrageTx, BlockReport},
};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, Mutex, RwLock},
    task::JoinHandle,
    time::sleep,
};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{error, info};

const DEFAULT_BASE_RPC: &str = "https://mainnet.base.org";
const BASE_WETH: &str = "0x4200000000000000000000000000000000000006";

#[derive(Clone)]
struct AppState {
    rpc_url: Arc<RwLock<String>>,
    rpc_presets: Arc<BTreeMap<String, String>>,
    reports: Arc<RwLock<Vec<BlockReport>>>,
    stream_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    events: broadcast::Sender<LiveEvent>,
    weth: Address,
}

#[derive(Debug)]
struct ApiError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self(error.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        error!(error = %self.0, "API request failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize, Deserialize)]
struct RpcConfig {
    url: String,
}

#[derive(Debug, Serialize)]
struct RpcProviderView {
    id: String,
    name: String,
    configured: bool,
    active: bool,
}

#[derive(Debug, Deserialize)]
struct SelectProvider {
    provider: String,
}

#[derive(Debug, Serialize)]
struct RpcTest {
    connected: bool,
    latency_ms: u128,
    chain_id: u64,
    latest_block: u64,
}

#[derive(Debug, Deserialize)]
struct AnalyzeRequest {
    from_block: u64,
    to_block: Option<u64>,
    workers: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct StreamRequest {
    from_block: Option<u64>,
    workers: Option<usize>,
    poll_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LiveEvent {
    StreamStatus {
        running: bool,
    },
    BlockAnalyzed {
        block_number: u64,
        transaction_count: u64,
        bots_found: usize,
        transactions: Vec<ArbitrageTx>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Serialize)]
struct BotRecord {
    address: Address,
    classification: &'static str,
    first_seen: u64,
    last_seen: u64,
    total_tx_count: u64,
    contract_type: &'static str,
    total_gas_wei: String,
    estimated_profit_wei: String,
    success_rate: f64,
    transactions: Vec<alloy_primitives::B256>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();
    let (events, _) = broadcast::channel(256);
    let state = AppState {
        rpc_url: Arc::new(RwLock::new(
            std::env::var("BASE_RPC_URL").unwrap_or_else(|_| DEFAULT_BASE_RPC.into()),
        )),
        rpc_presets: Arc::new(load_rpc_presets()),
        reports: Arc::new(RwLock::new(Vec::new())),
        stream_task: Arc::new(Mutex::new(None)),
        events,
        weth: Address::from_str(BASE_WETH)?,
    };
    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/config/rpc", get(get_rpc).put(set_rpc))
        .route("/api/config/rpc/providers", get(rpc_providers))
        .route("/api/config/rpc/select", post(select_rpc))
        .route("/api/config/rpc/test", post(test_rpc))
        .route("/api/analyze", post(analyze))
        .route("/api/reports", get(reports))
        .route("/api/bots", get(bots))
        .route("/api/bots/{address}", get(bot_detail))
        .route("/api/leaderboard", get(leaderboard))
        .route("/api/stream/start", post(start_stream))
        .route("/api/stream/stop", post(stop_stream))
        .route("/ws/blocks", get(websocket))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let address: SocketAddr = std::env::var("API_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:4000".into())
        .parse()
        .context("API_ADDR غير صالح")?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    info!(%address, "base-forensic API listening");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "base-forensic-api",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn get_rpc(State(state): State<AppState>) -> Json<RpcConfig> {
    Json(RpcConfig {
        url: mask_rpc_url(&state.rpc_url.read().await),
    })
}

async fn rpc_providers(State(state): State<AppState>) -> Json<Vec<RpcProviderView>> {
    let active = state.rpc_url.read().await;
    Json(
        [
            ("alchemy", "Alchemy"),
            ("infura", "Infura"),
            ("quicknode", "QuickNode"),
            ("chainstack", "Chainstack"),
        ]
        .into_iter()
        .map(|(id, name)| RpcProviderView {
            id: id.into(),
            name: name.into(),
            configured: state.rpc_presets.contains_key(id),
            active: state.rpc_presets.get(id).is_some_and(|url| url == &*active),
        })
        .collect(),
    )
}

async fn select_rpc(
    State(state): State<AppState>,
    Json(selection): Json<SelectProvider>,
) -> Result<Json<RpcConfig>, (StatusCode, String)> {
    let Some(url) = state.rpc_presets.get(&selection.provider) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "RPC provider غير مهيأ في .env".into(),
        ));
    };
    *state.rpc_url.write().await = url.clone();
    Ok(Json(RpcConfig {
        url: mask_rpc_url(url),
    }))
}

async fn set_rpc(
    State(state): State<AppState>,
    Json(config): Json<RpcConfig>,
) -> Result<Json<RpcConfig>, ApiError> {
    if !(config.url.starts_with("http://")
        || config.url.starts_with("https://")
        || config.url.starts_with("ws://")
        || config.url.starts_with("wss://"))
    {
        return Err(ApiError(anyhow::anyhow!(
            "RPC URL يجب أن يبدأ بـ http:// أو https:// أو ws:// أو wss://"
        )));
    }
    *state.rpc_url.write().await = config.url.clone();
    Ok(Json(config))
}

async fn test_rpc(
    State(state): State<AppState>,
    body: Option<Json<RpcConfig>>,
) -> Result<Json<RpcTest>, ApiError> {
    let url = match body {
        Some(Json(value)) => value.url,
        None => state.rpc_url.read().await.clone(),
    };
    let started = Instant::now();
    let provider = make_provider(&url).await?;
    let (chain_id, latest_block) =
        tokio::try_join!(provider.get_chain_id(), provider.get_block_number())?;
    Ok(Json(RpcTest {
        connected: true,
        latency_ms: started.elapsed().as_millis(),
        chain_id,
        latest_block,
    }))
}

async fn analyze(
    State(state): State<AppState>,
    Json(request): Json<AnalyzeRequest>,
) -> Result<Json<BlockReport>, ApiError> {
    let to = request.to_block.unwrap_or(request.from_block);
    let provider = Arc::new(make_provider(&state.rpc_url.read().await).await?);
    let result = service::analyze_range(
        provider,
        request.from_block,
        to,
        request.workers.unwrap_or(8),
        state.weth,
    )
    .await?;
    let report = reporter::create_report(
        request.from_block,
        to,
        result.total_transactions_scanned,
        result.transactions,
    );
    state.reports.write().await.push(report.clone());
    Ok(Json(report))
}

async fn reports(State(state): State<AppState>) -> Json<Vec<BlockReport>> {
    Json(state.reports.read().await.clone())
}

async fn bots(State(state): State<AppState>) -> Json<Vec<BotRecord>> {
    Json(aggregate_bots(&state.reports.read().await))
}

async fn leaderboard(State(state): State<AppState>) -> Json<Vec<BotRecord>> {
    let mut records = aggregate_bots(&state.reports.read().await);
    records.sort_by(|a, b| {
        parse_u256(&b.estimated_profit_wei).cmp(&parse_u256(&a.estimated_profit_wei))
    });
    Json(records)
}

async fn bot_detail(
    Path(address): Path<String>,
    State(state): State<AppState>,
) -> Result<Json<BotRecord>, (StatusCode, String)> {
    aggregate_bots(&state.reports.read().await)
        .into_iter()
        .find(|bot| format!("{:#x}", bot.address).eq_ignore_ascii_case(&address))
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "bot not found".into()))
}

async fn start_stream(
    State(state): State<AppState>,
    Json(request): Json<StreamRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut guard = state.stream_task.lock().await;
    if guard.as_ref().is_some_and(|task| !task.is_finished()) {
        return Ok(Json(
            serde_json::json!({ "running": true, "already_running": true }),
        ));
    }
    let stream_state = state.clone();
    *guard = Some(tokio::spawn(async move {
        let provider = match make_provider(&stream_state.rpc_url.read().await).await {
            Ok(provider) => Arc::new(provider),
            Err(error) => {
                let _ = stream_state.events.send(LiveEvent::Error {
                    message: error.to_string(),
                });
                return;
            }
        };
        let mut next = match request.from_block {
            Some(block) => block,
            None => match provider.get_block_number().await {
                Ok(block) => block,
                Err(error) => {
                    let _ = stream_state.events.send(LiveEvent::Error {
                        message: error.to_string(),
                    });
                    return;
                }
            },
        };
        let _ = stream_state
            .events
            .send(LiveEvent::StreamStatus { running: true });
        loop {
            match provider.get_block_number().await {
                Ok(head) if next <= head => {
                    for block in next..=head {
                        match service::analyze_range(
                            Arc::clone(&provider),
                            block,
                            block,
                            request.workers.unwrap_or(8),
                            stream_state.weth,
                        )
                        .await
                        {
                            Ok(result) => {
                                let event = LiveEvent::BlockAnalyzed {
                                    block_number: block,
                                    transaction_count: result.total_transactions_scanned,
                                    bots_found: result.transactions.len(),
                                    transactions: result.transactions.clone(),
                                };
                                let report = reporter::create_report(
                                    block,
                                    block,
                                    result.total_transactions_scanned,
                                    result.transactions,
                                );
                                stream_state.reports.write().await.push(report);
                                let _ = stream_state.events.send(event);
                            }
                            Err(error) => {
                                let _ = stream_state.events.send(LiveEvent::Error {
                                    message: error.to_string(),
                                });
                            }
                        }
                    }
                    next = head.saturating_add(1);
                }
                Err(error) => {
                    let _ = stream_state.events.send(LiveEvent::Error {
                        message: error.to_string(),
                    });
                }
                _ => {}
            }
            sleep(Duration::from_secs(request.poll_seconds.unwrap_or(2))).await;
        }
    }));
    Ok(Json(serde_json::json!({ "running": true })))
}

async fn stop_stream(State(state): State<AppState>) -> Json<serde_json::Value> {
    if let Some(task) = state.stream_task.lock().await.take() {
        task.abort();
    }
    let _ = state
        .events
        .send(LiveEvent::StreamStatus { running: false });
    Json(serde_json::json!({ "running": false }))
}

async fn websocket(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| websocket_loop(socket, state.events.subscribe()))
}

async fn websocket_loop(mut socket: WebSocket, mut receiver: broadcast::Receiver<LiveEvent>) {
    while let Ok(event) = receiver.recv().await {
        let Ok(payload) = serde_json::to_string(&event) else {
            continue;
        };
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

async fn make_provider(url: &str) -> anyhow::Result<BaseProvider> {
    Ok(ProviderBuilder::new_with_network::<AnyNetwork>()
        .connect(url)
        .await?
        .erased())
}

fn aggregate_bots(reports: &[BlockReport]) -> Vec<BotRecord> {
    let mut grouped: BTreeMap<Address, Vec<&ArbitrageTx>> = BTreeMap::new();
    for tx in reports.iter().flat_map(|report| &report.transactions) {
        grouped.entry(tx.bot_contract).or_default().push(tx);
    }
    grouped
        .into_iter()
        .map(|(address, txs)| {
            let first_seen = txs
                .iter()
                .map(|tx| tx.block_number)
                .min()
                .unwrap_or_default();
            let last_seen = txs
                .iter()
                .map(|tx| tx.block_number)
                .max()
                .unwrap_or_default();
            let total_gas = txs.iter().fold(U256::ZERO, |sum, tx| {
                sum.saturating_add(parse_u256(&tx.total_gas_cost_wei))
            });
            let total_profit = txs
                .iter()
                .filter(|tx| tx.profitable)
                .fold(U256::ZERO, |sum, tx| {
                    sum.saturating_add(parse_u256(&tx.net_profit_wei))
                });
            let successful = txs.iter().filter(|tx| tx.profitable).count();
            BotRecord {
                address,
                classification: "Arbitrage",
                first_seen,
                last_seen,
                total_tx_count: txs.len() as u64,
                contract_type: "Contract",
                total_gas_wei: total_gas.to_string(),
                estimated_profit_wei: total_profit.to_string(),
                success_rate: successful as f64 / txs.len() as f64 * 100.0,
                transactions: txs.iter().map(|tx| tx.tx_hash).collect(),
            }
        })
        .collect()
}

fn parse_u256(value: &str) -> U256 {
    U256::from_str_radix(value.trim_start_matches('-'), 10).unwrap_or(U256::ZERO)
}

fn load_rpc_presets() -> BTreeMap<String, String> {
    [
        ("alchemy", "ALCHEMY_BASE_WSS"),
        ("infura", "INFURA_BASE_WSS"),
        ("quicknode", "QUICKNODE_BASE_WSS"),
        ("chainstack", "CHAINSTACK_BASE_WSS"),
    ]
    .into_iter()
    .filter_map(|(id, variable)| std::env::var(variable).ok().map(|url| (id.into(), url)))
    .collect()
}

fn mask_rpc_url(url: &str) -> String {
    let Some((prefix, secret)) = url.trim_end_matches('/').rsplit_once('/') else {
        return url.into();
    };
    if secret.len() < 8 {
        return url.into();
    }
    format!("{prefix}/{}…{}", &secret[..4], &secret[secret.len() - 4..])
}
