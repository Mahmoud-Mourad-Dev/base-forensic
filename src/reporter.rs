use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use comfy_table::{presets::UTF8_FULL, Table};
use rust_xlsxwriter::{Color, Format, FormatAlign, Workbook, Worksheet};
use serde::Serialize;
use tokio::fs;
use zip::{write::FileOptions, CompressionMethod, DateTime, ZipWriter};

use crate::{
    summaries,
    types::{
        AnalysisErrorRecord, AnalysisMode, ArbitrageTx, BlockReport, EvidenceStatus,
        ReverseEngineeringReport, TraceProviderCapability, METHODOLOGY_VERSION,
        REPORT_SCHEMA_VERSION,
    },
};

const METHODOLOGY: &str = include_str!("../docs/methodology.md");

pub fn display(transactions: &[ArbitrageTx]) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header([
        "Block",
        "Transaction",
        "Executor",
        "Score",
        "Discovery",
        "Strict Evidence",
        "Hops",
        "Gross raw",
        "Verified net raw",
    ]);
    for tx in transactions {
        table.add_row([
            tx.block_number.to_string(),
            format!("{:#x}", tx.tx_hash),
            tx.actual_executor
                .map(|address| format!("{address:#x}"))
                .unwrap_or_else(|| "unknown".into()),
            tx.arbitrage_score.to_string(),
            tx.discovery_classification.as_str().into(),
            tx.evidence_status.as_str().into(),
            tx.hop_count.to_string(),
            tx.gross_trade_profit
                .amount_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            tx.verified_net_profit
                .amount_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
        ]);
    }
    println!("{table}");
}

#[allow(clippy::too_many_arguments)]
pub fn create_report(
    from: u64,
    to: u64,
    total_transactions_scanned: u64,
    chain_id: u64,
    mode: AnalysisMode,
    capability: TraceProviderCapability,
    transactions: Vec<ArbitrageTx>,
    errors: Vec<AnalysisErrorRecord>,
) -> BlockReport {
    BlockReport {
        report_schema_version: REPORT_SCHEMA_VERSION.into(),
        methodology_version: METHODOLOGY_VERSION.into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        chain_id,
        from_block: from,
        to_block: to,
        total_blocks_analyzed: to.saturating_sub(from).saturating_add(1),
        total_transactions_scanned,
        generated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        analysis_mode: mode,
        trace_provider_capability: capability,
        transactions,
        errors,
    }
}

pub async fn export(report: &BlockReport, directory: &Path) -> Result<PathBuf> {
    report.validate_schema().map_err(anyhow::Error::msg)?;
    fs::create_dir_all(directory)
        .await
        .with_context(|| format!("تعذر إنشاء {}", directory.display()))?;
    let path = directory.join(format!(
        "base-{}-{}.json",
        report.from_block, report.to_block
    ));
    fs::write(&path, canonical_json(report)?)
        .await
        .with_context(|| format!("تعذر كتابة {}", path.display()))?;
    Ok(path)
}

pub fn parse_report_bytes(bytes: &[u8]) -> Result<BlockReport> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    let version = value
        .get("report_schema_version")
        .and_then(|value| value.as_str());
    match version {
        None => anyhow::bail!("legacy report: لا يوجد report_schema_version؛ لم يُفسر الملف صامتاً"),
        Some(version) if version != REPORT_SCHEMA_VERSION => {
            anyhow::bail!("incompatible report schema {version}; supported {REPORT_SCHEMA_VERSION}")
        }
        Some(_) => {}
    }
    let report: BlockReport = serde_json::from_value(value)?;
    report.validate_schema().map_err(anyhow::Error::msg)?;
    Ok(report)
}

pub fn export_xlsx(reports: &[BlockReport]) -> Result<Vec<u8>> {
    for report in reports {
        report.validate_schema().map_err(anyhow::Error::msg)?;
    }
    let transactions = reports
        .iter()
        .flat_map(|report| report.transactions.clone())
        .collect::<Vec<_>>();
    build_workbook(reports, &transactions)
}

fn build_workbook(reports: &[BlockReport], transactions: &[ArbitrageTx]) -> Result<Vec<u8>> {
    let bots = summaries::bot_summaries(transactions);
    let routes = summaries::route_summaries(transactions);
    let pools = summaries::pool_summaries(transactions);
    let errors = reports
        .iter()
        .flat_map(|report| &report.errors)
        .collect::<Vec<_>>();
    let mut workbook = Workbook::new();
    write_overview(
        workbook.add_worksheet().set_name("Overview")?,
        reports,
        transactions,
    )?;
    write_transactions(
        workbook.add_worksheet().set_name("Transactions")?,
        transactions,
    )?;
    write_hops(workbook.add_worksheet().set_name("Hops")?, transactions)?;
    write_bots(workbook.add_worksheet().set_name("Bots")?, &bots)?;
    write_routes(workbook.add_worksheet().set_name("Routes")?, &routes)?;
    write_pools(workbook.add_worksheet().set_name("Pools")?, &pools)?;
    write_anomalies(
        workbook.add_worksheet().set_name("Anomalies")?,
        transactions,
    )?;
    write_errors(workbook.add_worksheet().set_name("Errors")?, &errors)?;
    write_methodology(workbook.add_worksheet().set_name("Methodology")?)?;
    Ok(workbook.save_to_buffer()?)
}

pub fn export_package(report: &BlockReport) -> Result<Vec<u8>> {
    report.validate_schema().map_err(anyhow::Error::msg)?;
    let transactions = &report.transactions;
    let bots = summaries::bot_summaries(transactions);
    let routes = summaries::route_summaries(transactions);
    let pools = summaries::pool_summaries(transactions);
    let mut files = BTreeMap::<String, Vec<u8>>::new();
    files.insert("bot_candidates.json".into(), canonical_json(&bots)?);
    files.insert("candidates.json".into(), canonical_json(transactions)?);
    files.insert(
        "discovery.xlsx".into(),
        build_workbook(std::slice::from_ref(report), transactions)?,
    );
    files.insert("pools.json".into(), canonical_json(&pools)?);
    files.insert("routes.json".into(), canonical_json(&routes)?);
    deterministic_zip(&files)
}

pub fn export_reverse_engineering_package(report: &ReverseEngineeringReport) -> Result<Vec<u8>> {
    let bot_summary = serde_json::json!({
        "report_schema_version": report.report_schema_version,
        "methodology_version": report.methodology_version,
        "executor": report.executor,
        "block_range": { "from": report.from_block, "to": report.to_block },
        "transaction_count": report.transactions.len(),
        "analysis_mode": report.analysis_mode,
        "trace_provider_capability": report.trace_provider_capability,
        "conclusion": report.conclusion,
        "warnings": report.warnings,
    });
    let mut files = BTreeMap::<String, Vec<u8>>::new();
    files.insert("bot-summary.json".into(), canonical_json(&bot_summary)?);
    files.insert(
        "bytecode-analysis.json".into(),
        canonical_json(&report.bytecode_analysis)?,
    );
    files.insert(
        "calldata-analysis.json".into(),
        canonical_json(&report.calldata_analysis)?,
    );
    files.insert(
        "funding-analysis.json".into(),
        canonical_json(&report.funding_analysis)?,
    );
    files.insert(
        "methodology.md".into(),
        reverse_methodology(report).into_bytes(),
    );
    files.insert("pools.json".into(), canonical_json(&report.pools)?);
    files.insert(
        "reverse-engineering.xlsx".into(),
        build_reverse_workbook(report)?,
    );
    files.insert("routes.json".into(), canonical_json(&report.routes)?);
    files.insert("selectors.json".into(), canonical_json(&report.selectors)?);
    files.insert(
        "timing-analysis.json".into(),
        canonical_json(&report.timing_analysis)?,
    );
    files.insert(
        "transactions.json".into(),
        canonical_json(&report.transactions)?,
    );
    deterministic_zip(&files)
}

fn canonical_json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn deterministic_zip(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>> {
    let mut output = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut output);
        let options = FileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(DateTime::default())
            .unix_permissions(0o644);
        for (name, bytes) in files {
            zip.start_file(name, options)?;
            zip.write_all(bytes)?;
        }
        zip.finish()?;
    }
    Ok(output.into_inner())
}

fn build_reverse_workbook(report: &ReverseEngineeringReport) -> Result<Vec<u8>> {
    let mut workbook = Workbook::new();
    let summary = workbook.add_worksheet().set_name("Bot Summary")?;
    headers(summary, &["Field", "Value"])?;
    let summary_rows = [
        ("Executor", format!("{:#x}", report.executor)),
        ("From Block", report.from_block.to_string()),
        ("To Block", report.to_block.to_string()),
        ("Transactions", report.transactions.len().to_string()),
        (
            "Likely Arbitrage Bot",
            report.conclusion.likely_arbitrage_bot.to_string(),
        ),
        ("Confidence", report.conclusion.confidence.clone()),
        (
            "Funding Assessment",
            report.conclusion.funding_assessment.clone(),
        ),
        (
            "Calldata Assessment",
            report.conclusion.calldata_assessment.clone(),
        ),
    ];
    for (index, (field, value)) in summary_rows.into_iter().enumerate() {
        summary.write_string(index as u32 + 1, 0, field)?;
        summary.write_string(index as u32 + 1, 1, value)?;
    }

    let transactions = workbook.add_worksheet().set_name("Transactions")?;
    headers(
        transactions,
        &[
            "Transaction Hash",
            "Block",
            "Tx Index",
            "From",
            "To",
            "Matched As",
            "Success",
            "Selector",
            "Known Signature",
            "Calldata Size",
            "Gas Used",
            "Arbitrage Score",
            "Classification",
            "Token Route",
            "Pool Route",
            "DEX Sequence",
            "Funding",
            "Direct Pool Transfers",
            "Raw Calldata",
        ],
    )?;
    for (index, tx) in report.transactions.iter().enumerate() {
        let values = vec![
            format!("{:#x}", tx.tx_hash),
            tx.block_number.to_string(),
            tx.tx_index.to_string(),
            format!("{:#x}", tx.tx_from),
            opt_address(tx.tx_to),
            tx.matched_as.join(", "),
            tx.success.to_string(),
            tx.selector.clone().unwrap_or_default(),
            tx.known_signature.clone().unwrap_or_default(),
            tx.calldata_size.to_string(),
            tx.gas_used.to_string(),
            tx.arbitrage_score
                .map(|score| score.to_string())
                .unwrap_or_default(),
            tx.discovery_classification
                .map(|classification| classification.as_str().to_owned())
                .unwrap_or_default(),
            join_addresses(&tx.token_route),
            join_addresses(&tx.pool_route),
            tx.dex_sequence.join(" -> "),
            format!("{:?}", tx.funding_type),
            tx.direct_pool_to_pool_transfers.to_string(),
            tx.calldata_hex.clone(),
        ];
        for (column, value) in values.into_iter().enumerate() {
            transactions.write_string(index as u32 + 1, column as u16, value)?;
        }
    }

    let selectors = workbook.add_worksheet().set_name("Selectors")?;
    headers(
        selectors,
        &[
            "Selector",
            "Known Signature",
            "Transactions",
            "Calldata Sizes",
            "Encoding",
        ],
    )?;
    for (index, selector) in report.selectors.iter().enumerate() {
        let values = [
            selector.selector.clone(),
            selector.known_signature.clone().unwrap_or_default(),
            selector.transaction_count.to_string(),
            selector
                .calldata_sizes
                .iter()
                .map(|item| format!("{}×{}", item.value, item.count))
                .collect::<Vec<_>>()
                .join(", "),
            selector.encoding.clone(),
        ];
        for (column, value) in values.into_iter().enumerate() {
            selectors.write_string(index as u32 + 1, column as u16, value)?;
        }
    }

    let calldata = workbook.add_worksheet().set_name("Calldata")?;
    headers(
        calldata,
        &[
            "Fingerprint",
            "Selector",
            "Size",
            "Transactions",
            "Common Prefix",
            "Varying Positions",
            "Encoding",
            "Transaction Hashes",
        ],
    )?;
    for (index, structure) in report.calldata_analysis.iter().enumerate() {
        let values = [
            structure.fingerprint.clone(),
            structure.selector.clone().unwrap_or_default(),
            structure.calldata_size.to_string(),
            structure.transaction_count.to_string(),
            structure.common_prefix_hex.clone(),
            structure
                .varying_byte_positions
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(","),
            structure.encoding.clone(),
            structure
                .transaction_hashes
                .iter()
                .map(|hash| format!("{hash:#x}"))
                .collect::<Vec<_>>()
                .join(","),
        ];
        for (column, value) in values.into_iter().enumerate() {
            calldata.write_string(index as u32 + 1, column as u16, value)?;
        }
    }

    write_routes(workbook.add_worksheet().set_name("Routes")?, &report.routes)?;
    write_pools(workbook.add_worksheet().set_name("Pools")?, &report.pools)?;

    let bytecode = workbook.add_worksheet().set_name("Bytecode")?;
    headers(bytecode, &["Field", "Value"])?;
    let bytecode_rows = [
        (
            "Runtime Bytecode Hash",
            report
                .bytecode_analysis
                .runtime_bytecode_hash
                .map(|hash| format!("{hash:#x}"))
                .unwrap_or_default(),
        ),
        (
            "Runtime Bytecode Size",
            report.bytecode_analysis.runtime_bytecode_size.to_string(),
        ),
        (
            "Proxy Pattern",
            report
                .bytecode_analysis
                .proxy_pattern
                .clone()
                .unwrap_or_default(),
        ),
        (
            "Implementation",
            opt_address(report.bytecode_analysis.implementation_address),
        ),
        (
            "Implementation Bytecode Hash",
            report
                .bytecode_analysis
                .implementation_bytecode_hash
                .map(|hash| format!("{hash:#x}"))
                .unwrap_or_default(),
        ),
        (
            "Extracted Selectors",
            report.bytecode_analysis.extracted_selectors.join(","),
        ),
        (
            "Verified Source",
            report.bytecode_analysis.verified_source_status.clone(),
        ),
        (
            "Runtime Bytecode",
            report.bytecode_analysis.runtime_bytecode_hex.clone(),
        ),
    ];
    for (index, (field, value)) in bytecode_rows.into_iter().enumerate() {
        bytecode.write_string(index as u32 + 1, 0, field)?;
        bytecode.write_string(index as u32 + 1, 1, value)?;
    }

    let methodology = workbook.add_worksheet().set_name("Methodology")?;
    headers(methodology, &["Reverse Engineering Methodology"])?;
    methodology.write_string(1, 0, reverse_methodology(report))?;
    methodology.set_row_height(1, 240.0)?;
    methodology.set_column_width(0, 120.0)?;
    Ok(workbook.save_to_buffer()?)
}

fn reverse_methodology(report: &ReverseEngineeringReport) -> String {
    format!(
        "# Base Forensic Reverse-Engineering Methodology\n\n\
The report separates discovery scoring from strict accounting verification. Unknown DEX names, \
unregistered factories, missing traces, unknown funding, and unknown exact profit do not reject a \
candidate. Every discovery score is the bounded sum of its stored positive and negative signals.\n\n\
## Scope\n\nExecutor: `{:#x}`\n\nBlock range: {}–{}\n\nMode: `{:?}`\n\n\
## Interpretation\n\n- Classification is a discovery hypothesis, not proof of profitability.\n\
- Strict hop, trace, anomaly, funding, fee, and profit fields remain attached as confidence evidence.\n\
- Calldata marked `abi_like` is only structurally 32-byte aligned; it is not an ABI proof.\n\
- Bytecode selectors are extracted from PUSH4 instructions and may include non-dispatch constants.\n\
- Base Bot observations are research inputs only. Opaque calldata, addresses, funding assumptions, \
and inferred interfaces require independent verification before implementation.\n",
        report.executor, report.from_block, report.to_block, report.analysis_mode
    )
}

fn header_format() -> Format {
    Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(0x153E35))
        .set_align(FormatAlign::Center)
}

fn headers(sheet: &mut Worksheet, names: &[&str]) -> Result<()> {
    let format = header_format();
    sheet.set_freeze_panes(1, 0)?;
    for (column, name) in names.iter().enumerate() {
        sheet.write_with_format(0, column as u16, *name, &format)?;
        sheet.set_column_width(column as u16, if column == 0 { 24.0 } else { 32.0 })?;
    }
    Ok(())
}

fn write_overview(
    sheet: &mut Worksheet,
    reports: &[BlockReport],
    transactions: &[ArbitrageTx],
) -> Result<()> {
    headers(sheet, &["Field", "Value"])?;
    let first = reports.first();
    let rows = [
        ("Report Schema Version", REPORT_SCHEMA_VERSION.to_string()),
        ("Methodology Version", METHODOLOGY_VERSION.to_string()),
        (
            "Chain ID",
            first
                .map(|report| report.chain_id.to_string())
                .unwrap_or_default(),
        ),
        ("Reports", reports.len().to_string()),
        ("Transactions", transactions.len().to_string()),
        (
            "Verified Arbitrages",
            transactions
                .iter()
                .filter(|tx| tx.evidence_status == EvidenceStatus::Verified)
                .count()
                .to_string(),
        ),
        (
            "Analysis Mode",
            first
                .map(|report| format!("{:?}", report.analysis_mode))
                .unwrap_or_default(),
        ),
    ];
    for (index, (name, value)) in rows.into_iter().enumerate() {
        sheet.write((index + 1) as u32, 0, name)?;
        sheet.write((index + 1) as u32, 1, value)?;
    }
    Ok(())
}

fn write_transactions(sheet: &mut Worksheet, transactions: &[ArbitrageTx]) -> Result<()> {
    let names = [
        "Schema Version",
        "Chain ID",
        "Block",
        "Block Hash",
        "Timestamp",
        "Transaction Hash",
        "Tx Index",
        "Initiator",
        "Top-level Target",
        "Actual Executor",
        "Executor Evidence",
        "Strict Classification",
        "Evidence Status",
        "Discovery Classification",
        "Arbitrage Score",
        "Detection Reasons",
        "Score Breakdown",
        "Starting Token Delta Raw",
        "Positive Starting Token Delta",
        "Analysis Mode",
        "Profit Recipient",
        "Funding Type",
        "Gross Trade Profit Raw",
        "Profit Token",
        "Financing Cost Raw",
        "Protocol Fees Raw",
        "Builder Payment Wei",
        "L2 Execution Fee Wei",
        "L1 Data Fee Wei",
        "Verified Net Profit Raw",
        "Verified Net Profit ETH",
        "Profit Confidence",
        "Profitable",
        "Gas Used",
        "Effective Gas Price Wei",
        "Selector",
        "Calldata Size",
        "Hop Count",
        "Repeated Pool",
        "Token Path",
        "Pool Path",
        "Anomaly Flags",
    ];
    headers(sheet, &names)?;
    for (index, tx) in transactions.iter().enumerate() {
        let row = index as u32 + 1;
        let values = vec![
            tx.report_schema_version.clone(),
            tx.chain_id.to_string(),
            tx.block_number.to_string(),
            format!("{:#x}", tx.block_hash),
            tx.block_timestamp.to_string(),
            format!("{:#x}", tx.tx_hash),
            tx.tx_index.to_string(),
            format!("{:#x}", tx.tx_from),
            opt_address(tx.tx_to),
            opt_address(tx.actual_executor),
            tx.executor_evidence.rationale.clone(),
            tx.classification.as_str().into(),
            tx.evidence_status.as_str().into(),
            tx.discovery_classification.as_str().into(),
            tx.arbitrage_score.to_string(),
            tx.detection_reasons.join(" | "),
            tx.score_breakdown
                .iter()
                .map(|signal| format!("{}={:+}", signal.signal, signal.points))
                .collect::<Vec<_>>()
                .join(" | "),
            tx.starting_token_delta_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            tx.positive_starting_token_delta.to_string(),
            format!("{:?}", tx.analysis_mode),
            opt_address(tx.profit_recipient),
            format!("{:?}", tx.funding_type),
            amount(&tx.gross_trade_profit),
            opt_address(tx.profit_token),
            amount(&tx.financing_cost),
            amount(&tx.protocol_fees),
            amount(&tx.builder_payment_wei),
            amount(&tx.l2_execution_fee_wei),
            amount(&tx.l1_data_fee_wei),
            amount(&tx.verified_net_profit),
            tx.verified_net_profit
                .amount_raw
                .as_deref()
                .map(wei_to_eth)
                .unwrap_or_default(),
            format!("{:?}", tx.profit_confidence),
            tx.profitable
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".into()),
            tx.gas_used.to_string(),
            tx.effective_gas_price_wei.clone(),
            tx.input_method_selector.clone().unwrap_or_default(),
            tx.calldata_size.to_string(),
            tx.hop_count.to_string(),
            tx.repeated_pool.to_string(),
            join_addresses(&tx.token_path),
            join_addresses(&tx.pool_path),
            tx.anomaly_flags.join(" | "),
        ];
        for (column, value) in values.into_iter().enumerate() {
            sheet.write_string(row, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_hops(sheet: &mut Worksheet, transactions: &[ArbitrageTx]) -> Result<()> {
    let names = [
        "Transaction Hash",
        "Sequence",
        "Swap Log Index",
        "Interval Start",
        "Interval End",
        "Pool",
        "DEX",
        "Pool Type",
        "Factory",
        "Token In",
        "Token Out",
        "Amount In Raw",
        "Amount Out Raw",
        "Sender",
        "Recipient",
        "Fee Model",
        "Evidence Status",
        "Transfer Log Indexes",
        "Trace Frame",
        "Warnings",
    ];
    headers(sheet, &names)?;
    let mut row = 1;
    for tx in transactions {
        for hop in &tx.hops {
            let values = vec![
                format!("{:#x}", tx.tx_hash),
                hop.sequence.to_string(),
                hop.swap_log_index.to_string(),
                hop.logical_interval_start.to_string(),
                hop.logical_interval_end.to_string(),
                format!("{:#x}", hop.pool_address),
                hop.dex.clone().unwrap_or_default(),
                format!("{:?}", hop.pool_type),
                opt_address(hop.factory),
                opt_address(hop.token_in),
                opt_address(hop.token_out),
                hop.amount_in_raw
                    .clone()
                    .unwrap_or_else(|| "unknown".into()),
                hop.amount_out_raw
                    .clone()
                    .unwrap_or_else(|| "unknown".into()),
                format!("{:#x}", hop.sender),
                format!("{:#x}", hop.recipient),
                hop.fee_model.clone().unwrap_or_default(),
                hop.evidence_status.as_str().into(),
                hop.supporting_transfer_log_indexes
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                hop.trace_frame_id.clone().unwrap_or_default(),
                hop.warnings.join(" | "),
            ];
            for (column, value) in values.into_iter().enumerate() {
                sheet.write_string(row, column as u16, value)?;
            }
            row += 1;
        }
    }
    Ok(())
}

fn write_bots(sheet: &mut Worksheet, bots: &[crate::types::BotSummary]) -> Result<()> {
    headers(
        sheet,
        &[
            "Executor",
            "Initiators",
            "Profit Recipients",
            "First Seen",
            "Last Seen",
            "Candidate Tx",
            "Likely",
            "Possible",
            "Average Score",
            "Maximum Score",
            "Average Hops",
            "Positive Start Delta",
            "Trace Available",
            "Reverse Engineering Priority",
            "Priority Reasons",
            "Repeated Token Routes",
            "Repeated Pool Routes",
            "Selector Frequencies",
            "Calldata Size Frequencies",
            "Verified Tx",
            "Inferred Tx",
            "Ambiguous Tx",
            "Profitable Tx",
            "Verified Total Profit Raw",
            "Median Raw",
            "P95 Raw",
            "Gas Used Total",
            "Common Selectors",
            "Funding Methods",
        ],
    )?;
    for (index, bot) in bots.iter().enumerate() {
        let values = vec![
            opt_address(bot.executor),
            join_addresses(&bot.initiators),
            join_addresses(&bot.profit_recipients),
            bot.first_seen.to_string(),
            bot.last_seen.to_string(),
            bot.candidate_transaction_count.to_string(),
            bot.likely_arbitrage_count.to_string(),
            bot.possible_arbitrage_count.to_string(),
            bot.average_arbitrage_score.to_string(),
            bot.maximum_arbitrage_score.to_string(),
            bot.average_hop_count.clone(),
            bot.positive_starting_token_delta_count.to_string(),
            bot.trace_available_count.to_string(),
            bot.reverse_engineering_priority_score.to_string(),
            bot.priority_reasons.join(" | "),
            bot.repeated_token_routes
                .iter()
                .map(|route| format!("{}×{}", join_addresses(&route.route), route.count))
                .collect::<Vec<_>>()
                .join(" | "),
            bot.repeated_pool_routes
                .iter()
                .map(|route| format!("{}×{}", join_addresses(&route.route), route.count))
                .collect::<Vec<_>>()
                .join(" | "),
            bot.selector_frequencies
                .iter()
                .map(|item| format!("{}×{}", item.value, item.count))
                .collect::<Vec<_>>()
                .join(","),
            bot.calldata_size_frequencies
                .iter()
                .map(|item| format!("{}×{}", item.value, item.count))
                .collect::<Vec<_>>()
                .join(","),
            bot.verified_transaction_count.to_string(),
            bot.inferred_transaction_count.to_string(),
            bot.ambiguous_transaction_count.to_string(),
            bot.profitable_transaction_count.to_string(),
            bot.verified_total_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            bot.median_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            bot.p95_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            bot.gas_used_total.to_string(),
            bot.common_selectors.join(","),
            bot.funding_methods
                .iter()
                .map(|value| format!("{value:?}"))
                .collect::<Vec<_>>()
                .join(","),
        ];
        for (column, value) in values.into_iter().enumerate() {
            sheet.write_string(index as u32 + 1, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_routes(sheet: &mut Worksheet, routes: &[crate::types::RouteSummary]) -> Result<()> {
    headers(
        sheet,
        &[
            "Token Route",
            "Pool Route",
            "DEX Sequence",
            "Occurrences",
            "Verified",
            "Profitable",
            "Verified Total Profit Raw",
            "Median Raw",
            "Average Gas",
            "First Seen",
            "Last Seen",
            "Bots",
        ],
    )?;
    for (index, route) in routes.iter().enumerate() {
        let values = vec![
            join_addresses(&route.token_route),
            join_addresses(&route.pool_route),
            route.dex_sequence.join(" -> "),
            route.occurrence_count.to_string(),
            route.verified_occurrence_count.to_string(),
            route.profitable_occurrence_count.to_string(),
            route
                .verified_total_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            route
                .median_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            route.average_gas_used.to_string(),
            route.first_seen.to_string(),
            route.last_seen.to_string(),
            join_addresses(&route.bots),
        ];
        for (column, value) in values.into_iter().enumerate() {
            sheet.write_string(index as u32 + 1, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_pools(sheet: &mut Worksheet, pools: &[crate::types::PoolSummary]) -> Result<()> {
    headers(
        sheet,
        &[
            "Pool",
            "Factory",
            "DEX",
            "Pool Type",
            "Token0",
            "Token1",
            "Fee Model",
            "Runtime Code Hash",
            "Implementation",
            "Evidence Status",
            "Observed Swaps",
            "Verified Arbitrages",
            "Bots",
            "Verified Profit Raw",
            "Identification Evidence",
        ],
    )?;
    for (index, pool) in pools.iter().enumerate() {
        let identity = &pool.identity;
        let values = vec![
            format!("{:#x}", identity.pool_address),
            opt_address(identity.factory_address),
            identity
                .dex_name
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            format!("{:?}", identity.pool_type),
            opt_address(identity.token0),
            opt_address(identity.token1),
            identity
                .fee_model
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            identity
                .runtime_bytecode_hash
                .map(|value| format!("{value:#x}"))
                .unwrap_or_default(),
            opt_address(identity.implementation_address),
            identity.evidence_status.as_str().into(),
            pool.observed_swaps.to_string(),
            pool.verified_arbitrages.to_string(),
            join_addresses(&pool.bots),
            pool.verified_profit_raw
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            identity
                .evidence
                .iter()
                .map(|item| format!("{}:{}@{}", item.kind, item.value, item.source))
                .collect::<Vec<_>>()
                .join(" | "),
        ];
        for (column, value) in values.into_iter().enumerate() {
            sheet.write_string(index as u32 + 1, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_anomalies(sheet: &mut Worksheet, transactions: &[ArbitrageTx]) -> Result<()> {
    headers(
        sheet,
        &["Transaction Hash", "Block", "Evidence Status", "Flags"],
    )?;
    for (index, tx) in transactions
        .iter()
        .filter(|tx| !tx.anomaly_flags.is_empty())
        .enumerate()
    {
        for (column, value) in [
            format!("{:#x}", tx.tx_hash),
            tx.block_number.to_string(),
            tx.evidence_status.as_str().into(),
            tx.anomaly_flags.join(" | "),
        ]
        .into_iter()
        .enumerate()
        {
            sheet.write_string(index as u32 + 1, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_errors(sheet: &mut Worksheet, errors: &[&AnalysisErrorRecord]) -> Result<()> {
    headers(sheet, &["Block", "Transaction Hash", "Stage", "Message"])?;
    for (index, error) in errors.iter().enumerate() {
        let values = [
            error
                .block_number
                .map(|value| value.to_string())
                .unwrap_or_default(),
            error
                .tx_hash
                .map(|value| format!("{value:#x}"))
                .unwrap_or_default(),
            error.stage.clone(),
            error.message.clone(),
        ];
        for (column, value) in values.into_iter().enumerate() {
            sheet.write_string(index as u32 + 1, column as u16, value)?;
        }
    }
    Ok(())
}

fn write_methodology(sheet: &mut Worksheet) -> Result<()> {
    headers(sheet, &["Methodology"])?;
    sheet.set_column_width(0, 120.0)?;
    for (index, line) in METHODOLOGY.lines().enumerate() {
        sheet.write_string(index as u32 + 1, 0, line)?;
    }
    Ok(())
}

fn amount(value: &crate::types::FinancialValue) -> String {
    value.amount_raw.clone().unwrap_or_else(|| "unknown".into())
}

fn opt_address(value: Option<alloy_primitives::Address>) -> String {
    value
        .map(|address| format!("{address:#x}"))
        .unwrap_or_else(|| "unknown".into())
}

fn join_addresses(values: &[alloy_primitives::Address]) -> String {
    values
        .iter()
        .map(|address| format!("{address:#x}"))
        .collect::<Vec<_>>()
        .join(" -> ")
}

pub fn wei_to_eth(raw: &str) -> String {
    let (negative, digits) = raw
        .strip_prefix('-')
        .map_or((false, raw), |value| (true, value));
    let padded = format!("{:0>19}", digits);
    let split = padded.len() - 18;
    let integer = &padded[..split];
    let fraction = padded[split..].trim_end_matches('0');
    let sign = if negative { "-" } else { "" };
    if fraction.is_empty() {
        format!("{sign}{integer}")
    } else {
        format!("{sign}{integer}.{fraction}")
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn old_report_schema_is_detected_not_silently_loaded() {
        let error = parse_report_bytes(br#"{"from_block":1,"transactions":[]}"#).unwrap_err();
        assert!(error.to_string().contains("legacy report"));
    }

    #[test]
    fn wei_format_uses_no_floating_point() {
        assert_eq!(wei_to_eth("1000000000000000001"), "1.000000000000000001");
        assert_eq!(wei_to_eth("-42"), "-0.000000000000000042");
    }

    #[test]
    fn xlsx_has_all_canonical_sheets() {
        let bytes = build_workbook(&[], &[]).unwrap();
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut workbook_xml = String::new();
        archive
            .by_name("xl/workbook.xml")
            .unwrap()
            .read_to_string(&mut workbook_xml)
            .unwrap();
        for name in [
            "Overview",
            "Transactions",
            "Hops",
            "Bots",
            "Routes",
            "Pools",
            "Anomalies",
            "Errors",
            "Methodology",
        ] {
            assert!(workbook_xml.contains(name), "missing sheet {name}");
        }
    }

    #[test]
    fn forensic_package_is_byte_for_byte_deterministic() {
        let mut report = create_report(
            10,
            12,
            7,
            8453,
            AnalysisMode::LogsOnly,
            TraceProviderCapability::default(),
            Vec::new(),
            Vec::new(),
        );
        report.generated_at_unix = 1_700_000_000;
        let first = export_package(&report).unwrap();
        let second = export_package(&report).unwrap();
        assert_eq!(first, second);

        let mut archive = zip::ZipArchive::new(Cursor::new(first)).unwrap();
        for name in [
            "candidates.json",
            "bot_candidates.json",
            "routes.json",
            "pools.json",
            "discovery.xlsx",
        ] {
            assert!(
                archive.by_name(name).is_ok(),
                "missing package member {name}"
            );
        }
    }
}
