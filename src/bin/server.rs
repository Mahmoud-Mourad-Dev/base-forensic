use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_network::AnyNetwork;
use alloy_primitives::{Address, B256};
use alloy_provider::{Provider, ProviderBuilder};
use anyhow::Context;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base_forensic::{
    fetcher::BaseProvider,
    persistence::ReportStore,
    reporter, service, summaries,
    types::{
        AnalysisMode, ArbitrageTx, BlockReport, BotSummary, ReverseEngineeringReport,
        REPORT_SCHEMA_VERSION,
    },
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
const MAX_REPORTS_IN_MEMORY: usize = 200;

#[derive(Clone)]
struct AppState {
    rpc_url: Arc<RwLock<String>>,
    rpc_presets: Arc<BTreeMap<String, String>>,
    reports: Arc<RwLock<Vec<BlockReport>>>,
    store: ReportStore,
    stream_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    reverse_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    reverse_reports: Arc<RwLock<BTreeMap<Address, ReverseEngineeringReport>>>,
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
            Json(serde_json::json!({ "error": self.0.to_string(), "report_schema_version": REPORT_SCHEMA_VERSION })),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    report_schema_version: &'static str,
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
    #[serde(default)]
    analysis_mode: AnalysisMode,
    address_filter: Option<String>,
    program_filter: Option<String>,
    transaction_limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct StreamRequest {
    from_block: Option<u64>,
    workers: Option<usize>,
    poll_seconds: Option<u64>,
    #[serde(default)]
    analysis_mode: AnalysisMode,
}

#[derive(Debug, Deserialize)]
struct ReverseEngineeringRequest {
    executor: String,
    from_block: u64,
    to_block: u64,
    transaction_limit: Option<usize>,
    workers: Option<usize>,
    #[serde(default)]
    analysis_mode: AnalysisMode,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LiveEvent {
    StreamStatus {
        report_schema_version: &'static str,
        running: bool,
        analysis_mode: AnalysisMode,
    },
    BlockAnalyzed {
        report_schema_version: &'static str,
        report: Box<BlockReport>,
    },
    Error {
        report_schema_version: &'static str,
        message: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();
    let database = std::env::var("BASE_FORENSIC_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/base-forensic.sqlite3"));
    let store = ReportStore::open(database)?;
    let mut persisted = store.load_recent(MAX_REPORTS_IN_MEMORY)?;
    for report in &mut persisted {
        base_forensic::scoring::score_transactions(&mut report.transactions);
    }
    let (events, _) = broadcast::channel(256);
    let state = AppState {
        rpc_url: Arc::new(RwLock::new(
            std::env::var("BASE_RPC_URL").unwrap_or_else(|_| DEFAULT_BASE_RPC.into()),
        )),
        rpc_presets: Arc::new(load_rpc_presets()),
        reports: Arc::new(RwLock::new(persisted)),
        store,
        stream_task: Arc::new(Mutex::new(None)),
        reverse_task: Arc::new(Mutex::new(None)),
        reverse_reports: Arc::new(RwLock::new(BTreeMap::new())),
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
        .route("/api/reports/export.json", get(export_reports_json))
        .route("/api/reports/export.xlsx", get(export_reports_xlsx))
        .route("/api/reports/export.zip", get(export_reports_zip))
        .route("/api/bots", get(bots))
        .route("/api/bots/{address}", get(bot_detail))
        .route("/api/leaderboard", get(leaderboard))
        .route(
            "/api/reverse-engineering/start",
            post(start_reverse_engineering),
        )
        .route(
            "/api/reverse-engineering/stop",
            post(stop_reverse_engineering),
        )
        .route(
            "/api/reverse-engineering/{address}",
            get(reverse_engineering_report),
        )
        .route(
            "/api/reverse-engineering/{address}/export.zip",
            get(export_reverse_engineering),
        )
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
    info!(%address, "base-forensic read-only API listening");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "base-forensic-api",
        version: env!("CARGO_PKG_VERSION"),
        report_schema_version: REPORT_SCHEMA_VERSION,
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
        return Err((StatusCode::BAD_REQUEST, "RPC provider غير مهيأ".into()));
    };
    replace_rpc_url(&state, url.clone()).await;
    Ok(Json(RpcConfig {
        url: mask_rpc_url(url),
    }))
}

async fn set_rpc(
    State(state): State<AppState>,
    Json(config): Json<RpcConfig>,
) -> Result<Json<RpcConfig>, ApiError> {
    if !["http://", "https://", "ws://", "wss://"]
        .iter()
        .any(|prefix| config.url.starts_with(prefix))
    {
        return Err(ApiError(anyhow::anyhow!("RPC URL غير صالح")));
    }
    replace_rpc_url(&state, config.url.clone()).await;
    Ok(Json(RpcConfig {
        url: mask_rpc_url(&config.url),
    }))
}

async fn replace_rpc_url(state: &AppState, url: String) {
    *state.rpc_url.write().await = url;
    if let Some(task) = state.stream_task.lock().await.take() {
        task.abort();
    }
    let _ = state.events.send(LiveEvent::StreamStatus {
        report_schema_version: REPORT_SCHEMA_VERSION,
        running: false,
        analysis_mode: AnalysisMode::LogsOnly,
    });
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
    let result = service::analyze_range_with_options(
        provider,
        request.from_block,
        to,
        service::AnalysisOptions {
            workers: request.workers.unwrap_or(8),
            weth: state.weth,
            mode: request.analysis_mode,
        },
    )
    .await?;
    let mut transactions = filter_transactions(
        result.transactions,
        request.address_filter.as_deref(),
        request.program_filter.as_deref(),
    )?;
    if let Some(limit) = request.transaction_limit {
        transactions.truncate(limit);
    }
    let report = reporter::create_report(
        request.from_block,
        to,
        result.total_transactions_scanned,
        result.chain_id,
        request.analysis_mode,
        result.trace_provider_capability,
        transactions,
        result.errors,
    );
    persist_and_cache(&state, report.clone()).await?;
    Ok(Json(report))
}

async fn reports(State(state): State<AppState>) -> Json<Vec<BlockReport>> {
    Json(state.reports.read().await.clone())
}

async fn export_reports_xlsx(State(state): State<AppState>) -> Result<Response, ApiError> {
    let bytes = reporter::export_xlsx(&state.reports.read().await)?;
    Ok(download(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "base-forensic-report.xlsx",
        bytes,
    ))
}

async fn export_reports_json(State(state): State<AppState>) -> Result<Response, ApiError> {
    let bytes = serde_json::to_vec_pretty(&*state.reports.read().await)?;
    Ok(download(
        "application/json; charset=utf-8",
        "base-forensic-report.json",
        bytes,
    ))
}

async fn export_reports_zip(State(state): State<AppState>) -> Result<Response, ApiError> {
    let report = merge_reports(&state.reports.read().await)?;
    let bytes = reporter::export_package(&report)?;
    Ok(download(
        "application/zip",
        "base-forensic-package.zip",
        bytes,
    ))
}

async fn bots(State(state): State<AppState>) -> Json<Vec<BotSummary>> {
    let mut transactions = all_transactions(&state.reports.read().await);
    base_forensic::scoring::score_transactions(&mut transactions);
    Json(summaries::bot_summaries(&transactions))
}

async fn leaderboard(State(state): State<AppState>) -> Json<Vec<BotSummary>> {
    let mut transactions = all_transactions(&state.reports.read().await);
    base_forensic::scoring::score_transactions(&mut transactions);
    Json(summaries::bot_summaries(&transactions))
}

async fn bot_detail(
    Path(address): Path<String>,
    State(state): State<AppState>,
) -> Result<Json<BotSummary>, (StatusCode, String)> {
    let address = Address::from_str(&address)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid address".into()))?;
    let mut transactions = all_transactions(&state.reports.read().await);
    base_forensic::scoring::score_transactions(&mut transactions);
    summaries::bot_summaries(&transactions)
        .into_iter()
        .find(|bot| bot.executor == Some(address))
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "bot not found".into()))
}

async fn start_reverse_engineering(
    State(state): State<AppState>,
    Json(request): Json<ReverseEngineeringRequest>,
) -> Result<Response, ApiError> {
    if request.from_block > request.to_block {
        return Err(ApiError(anyhow::anyhow!(
            "بداية نطاق الهندسة العكسية أكبر من نهايته"
        )));
    }
    let executor =
        Address::from_str(&request.executor).context("عنوان executor للهندسة العكسية غير صالح")?;
    let mut task = state.reverse_task.lock().await;
    if task.as_ref().is_some_and(|handle| !handle.is_finished()) {
        return Ok((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "running": true,
                "error": "A reverse-engineering analysis is already running"
            })),
        )
            .into_response());
    }
    state.reverse_reports.write().await.remove(&executor);
    let reverse_state = state.clone();
    *task = Some(tokio::spawn(async move {
        let result = async {
            let provider = Arc::new(make_provider(&reverse_state.rpc_url.read().await).await?);
            service::analyze_bot_range(
                provider,
                executor,
                request.from_block,
                request.to_block,
                request.transaction_limit.unwrap_or(500),
                request.workers.unwrap_or(8),
                reverse_state.weth,
                request.analysis_mode,
            )
            .await
        }
        .await;
        match result {
            Ok(report) => {
                reverse_state
                    .reverse_reports
                    .write()
                    .await
                    .insert(executor, report);
            }
            Err(error) => {
                let _ = reverse_state.events.send(LiveEvent::Error {
                    report_schema_version: REPORT_SCHEMA_VERSION,
                    message: format!("Reverse-engineering analysis failed: {error}"),
                });
            }
        }
        reverse_state.reverse_task.lock().await.take();
    }));
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "running": true,
            "executor": format!("{executor:#x}"),
            "report_schema_version": REPORT_SCHEMA_VERSION
        })),
    )
        .into_response())
}

async fn stop_reverse_engineering(State(state): State<AppState>) -> Json<serde_json::Value> {
    if let Some(task) = state.reverse_task.lock().await.take() {
        task.abort();
    }
    Json(serde_json::json!({
        "running": false,
        "report_schema_version": REPORT_SCHEMA_VERSION
    }))
}

async fn reverse_engineering_report(
    Path(address): Path<String>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    let address = Address::from_str(&address)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid address".into()))?;
    if let Some(report) = state.reverse_reports.read().await.get(&address).cloned() {
        return Ok(Json(report).into_response());
    }
    let running = state
        .reverse_task
        .lock()
        .await
        .as_ref()
        .is_some_and(|task| !task.is_finished());
    if running {
        Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "running": true })),
        )
            .into_response())
    } else {
        Err((
            StatusCode::NOT_FOUND,
            "reverse-engineering report not found".into(),
        ))
    }
}

async fn export_reverse_engineering(
    Path(address): Path<String>,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    let address = Address::from_str(&address).context("عنوان تقرير الهندسة العكسية غير صالح")?;
    let report = state
        .reverse_reports
        .read()
        .await
        .get(&address)
        .cloned()
        .context("تقرير الهندسة العكسية غير متاح")?;
    let bytes = reporter::export_reverse_engineering_package(&report)?;
    Ok(download(
        "application/zip",
        "base-forensic-reverse-engineering.zip",
        bytes,
    ))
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
        if let Err(error) = stream_loop(stream_state.clone(), request).await {
            let _ = stream_state.events.send(LiveEvent::Error {
                report_schema_version: REPORT_SCHEMA_VERSION,
                message: error.to_string(),
            });
        }
    }));
    Ok(Json(
        serde_json::json!({ "running": true, "report_schema_version": REPORT_SCHEMA_VERSION }),
    ))
}

async fn stream_loop(state: AppState, request: StreamRequest) -> anyhow::Result<()> {
    let provider = Arc::new(make_provider(&state.rpc_url.read().await).await?);
    let resume = state.store.resume_block()?;
    let mut next = match request.from_block.or(resume) {
        Some(block) => block,
        None => provider.get_block_number().await?,
    };
    let _ = state.events.send(LiveEvent::StreamStatus {
        report_schema_version: REPORT_SCHEMA_VERSION,
        running: true,
        analysis_mode: request.analysis_mode,
    });
    loop {
        let head = provider.get_block_number().await?;
        while next <= head {
            let result = service::analyze_range_with_options(
                Arc::clone(&provider),
                next,
                next,
                service::AnalysisOptions {
                    workers: request.workers.unwrap_or(8),
                    weth: state.weth,
                    mode: request.analysis_mode,
                },
            )
            .await?;
            let report = reporter::create_report(
                next,
                next,
                result.total_transactions_scanned,
                result.chain_id,
                request.analysis_mode,
                result.trace_provider_capability,
                result.transactions,
                result.errors,
            );
            persist_and_cache(&state, report.clone()).await?;
            let _ = state.events.send(LiveEvent::BlockAnalyzed {
                report_schema_version: REPORT_SCHEMA_VERSION,
                report: Box::new(report),
            });
            next = next.saturating_add(1);
        }
        sleep(Duration::from_secs(request.poll_seconds.unwrap_or(2))).await;
    }
}

async fn stop_stream(State(state): State<AppState>) -> Json<serde_json::Value> {
    if let Some(task) = state.stream_task.lock().await.take() {
        task.abort();
    }
    let _ = state.events.send(LiveEvent::StreamStatus {
        report_schema_version: REPORT_SCHEMA_VERSION,
        running: false,
        analysis_mode: AnalysisMode::LogsOnly,
    });
    Json(serde_json::json!({ "running": false, "report_schema_version": REPORT_SCHEMA_VERSION }))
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

async fn persist_and_cache(state: &AppState, report: BlockReport) -> anyhow::Result<()> {
    let store = state.store.clone();
    let persisted = report.clone();
    tokio::task::spawn_blocking(move || store.save(&persisted)).await??;
    let mut reports = state.reports.write().await;
    reports.retain(|existing| {
        !(existing.chain_id == report.chain_id
            && existing.from_block == report.from_block
            && existing.to_block == report.to_block)
    });
    reports.push(report);
    reports.sort_by_key(|item| (item.from_block, item.to_block));
    if reports.len() > MAX_REPORTS_IN_MEMORY {
        let excess = reports.len() - MAX_REPORTS_IN_MEMORY;
        reports.drain(..excess);
    }
    Ok(())
}

fn filter_transactions(
    transactions: Vec<ArbitrageTx>,
    address_filter: Option<&str>,
    program_filter: Option<&str>,
) -> anyhow::Result<Vec<ArbitrageTx>> {
    let address = address_filter
        .filter(|value| !value.is_empty())
        .map(Address::from_str)
        .transpose()
        .context("address_filter غير صالح")?;
    let program = program_filter
        .filter(|value| !value.is_empty())
        .map(Address::from_str)
        .transpose()
        .context("program_filter غير صالح")?;
    Ok(transactions
        .into_iter()
        .filter(|tx| {
            address.is_none_or(|value| {
                tx.tx_from == value || tx.tx_to == Some(value) || tx.actual_executor == Some(value)
            }) && program
                .is_none_or(|value| tx.tx_to == Some(value) || tx.pool_path.contains(&value))
        })
        .collect())
}

fn all_transactions(reports: &[BlockReport]) -> Vec<ArbitrageTx> {
    let mut seen = BTreeSet::<B256>::new();
    reports
        .iter()
        .flat_map(|report| &report.transactions)
        .filter(|tx| seen.insert(tx.tx_hash))
        .cloned()
        .collect()
}

fn merge_reports(reports: &[BlockReport]) -> anyhow::Result<BlockReport> {
    let first = reports.first().context("لا توجد تقارير للتصدير")?;
    let last = reports.last().unwrap_or(first);
    let mut report = first.clone();
    report.from_block = reports
        .iter()
        .map(|item| item.from_block)
        .min()
        .unwrap_or(first.from_block);
    report.to_block = reports
        .iter()
        .map(|item| item.to_block)
        .max()
        .unwrap_or(last.to_block);
    report.total_blocks_analyzed = report
        .to_block
        .saturating_sub(report.from_block)
        .saturating_add(1);
    report.total_transactions_scanned = reports
        .iter()
        .map(|item| item.total_transactions_scanned)
        .sum();
    report.generated_at_unix = reports
        .iter()
        .map(|item| item.generated_at_unix)
        .max()
        .unwrap_or_default();
    report.transactions = all_transactions(reports);
    base_forensic::scoring::score_transactions(&mut report.transactions);
    report.errors = reports
        .iter()
        .flat_map(|item| item.errors.clone())
        .collect();
    report.validate_schema().map_err(anyhow::Error::msg)?;
    Ok(report)
}

fn download(content_type: &'static str, filename: &'static str, bytes: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename={filename}"),
            ),
        ],
        bytes,
    )
        .into_response()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_event_and_rest_report_share_schema_version() {
        let event = LiveEvent::StreamStatus {
            report_schema_version: REPORT_SCHEMA_VERSION,
            running: false,
            analysis_mode: AnalysisMode::LogsOnly,
        };
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["report_schema_version"], REPORT_SCHEMA_VERSION);
    }
}
