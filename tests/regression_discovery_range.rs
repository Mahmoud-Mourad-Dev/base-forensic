use std::{collections::BTreeSet, io::Read, path::PathBuf, str::FromStr};

use alloy_primitives::{Address, B256};
use base_forensic::{
    reporter, reverse_engineering, scoring, summaries,
    types::{
        AnalysisMode, ArbitrageTx, BytecodeAnalysis, DiscoveryClassification,
        TraceProviderCapability,
    },
};
use rusqlite::{Connection, OpenFlags};

const FROM_BLOCK: u64 = 48_982_560;
const TO_BLOCK: u64 = 48_982_759;
const WETH_CYCLE: &str = "0x954e71a09cb8ca21b3f424e322707d8ec50949633d98f7d5ffa7927aabbfab8f";
const REQUIRED_EXECUTORS: [&str; 5] = [
    "0xe196da943ef391b0bfa1ae4c125583cbaef9217d",
    "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24",
    "0x7a3217478ef39a61d6de56d02df57cfabd0b1bc3",
    "0x8407699e359ae158bd7ec0668600cc19a79f17c3",
    "0xc0269fc72c0138a3a551ccf07f0819adabaa8973",
];

fn fixture_transactions() -> Vec<ArbitrageTx> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("base-forensic-regression.sqlite3");
    let fixture_uri = format!("file:{}?immutable=1", path.display());
    let connection = Connection::open_with_flags(
        fixture_uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .expect("immutable read-only regression SQLite fixture");
    let mut statement = connection
        .prepare(
            "SELECT record_json FROM transactions
             WHERE block_number BETWEEN ?1 AND ?2
             ORDER BY block_number, tx_hash",
        )
        .unwrap();
    statement
        .query_map([FROM_BLOCK, TO_BLOCK], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|row| serde_json::from_slice(&row.unwrap()).unwrap())
        .collect()
}

#[test]
fn all_33_previous_candidates_remain_visible_and_explainable() {
    let mut transactions = fixture_transactions();
    assert_eq!(
        transactions.len(),
        33,
        "fixture must preserve the previous run"
    );
    assert_eq!(
        transactions
            .iter()
            .filter_map(|tx| tx.actual_executor.or(tx.tx_to))
            .collect::<BTreeSet<_>>()
            .len(),
        17,
        "fixture must preserve the previous executor count"
    );

    scoring::score_transactions(&mut transactions);
    assert!(transactions.iter().all(|tx| {
        tx.arbitrage_score <= 100
            && !tx.detection_reasons.is_empty()
            && tx
                .score_breakdown
                .iter()
                .map(|signal| signal.points)
                .sum::<i16>()
                .clamp(0, 100) as u8
                == tx.arbitrage_score
    }));

    // Discovery never removes a prior candidate merely because strict evidence is
    // ambiguous/unsupported. A low classification stays visible with negative reasons.
    assert_eq!(transactions.len(), 33);
    for tx in &transactions {
        if matches!(
            tx.discovery_classification,
            DiscoveryClassification::UnlikelyArbitrage | DiscoveryClassification::NotArbitrage
        ) {
            assert!(tx.score_breakdown.iter().any(|signal| signal.points < 0));
        }
    }
}

#[test]
fn weth_three_swap_cycle_is_a_strong_reverse_engineering_candidate() {
    let mut transactions = fixture_transactions();
    scoring::score_transactions(&mut transactions);
    let hash = B256::from_str(WETH_CYCLE).unwrap();
    let transaction = transactions
        .iter()
        .find(|tx| tx.tx_hash == hash)
        .expect("WETH cycle fixture");
    assert_eq!(transaction.hop_count, 3);
    assert_eq!(
        transaction.token_path.first(),
        transaction.token_path.last()
    );
    assert_eq!(
        transaction.discovery_classification,
        DiscoveryClassification::LikelyArbitrage
    );
    assert!(transaction.arbitrage_score >= 70);
    assert!(transaction
        .score_breakdown
        .iter()
        .any(|signal| signal.signal == "cyclic_token_path"));
}

#[test]
fn grouping_and_priority_ranking_include_repeated_executors() {
    let mut transactions = fixture_transactions();
    scoring::score_transactions(&mut transactions);
    let leaderboard = summaries::bot_summaries(&transactions);
    assert_eq!(leaderboard.len(), 17);
    assert!(leaderboard.windows(2).all(|window| {
        window[0].reverse_engineering_priority_score >= window[1].reverse_engineering_priority_score
    }));
    for expected in REQUIRED_EXECUTORS {
        let address = Address::from_str(expected).unwrap();
        let candidate = leaderboard
            .iter()
            .find(|candidate| candidate.executor == Some(address))
            .unwrap_or_else(|| panic!("missing ranked executor {expected}"));
        assert!(candidate.candidate_transaction_count >= 1);
        assert!(!candidate.priority_reasons.is_empty());
    }
}

#[test]
fn discovery_and_reverse_engineering_exports_have_separate_contracts() {
    let mut transactions = fixture_transactions();
    scoring::score_transactions(&mut transactions);
    let report = reporter::create_report(
        FROM_BLOCK,
        TO_BLOCK,
        0,
        8453,
        AnalysisMode::LogsOnly,
        TraceProviderCapability::default(),
        transactions.clone(),
        Vec::new(),
    );
    let discovery = reporter::export_package(&report).unwrap();
    assert_zip_members(
        discovery,
        &[
            "candidates.json",
            "bot_candidates.json",
            "routes.json",
            "pools.json",
            "discovery.xlsx",
        ],
    );

    let executor = Address::from_str("0xd58b241b335d3b57bd6a68f334aa7d5ded67559c").unwrap();
    let reverse = reverse_engineering::build_report(
        executor,
        FROM_BLOCK,
        TO_BLOCK,
        500,
        AnalysisMode::LogsOnly,
        TraceProviderCapability::default(),
        &transactions,
        BytecodeAnalysis::default(),
    );
    assert!(reverse.conclusion.likely_arbitrage_bot);
    let package = reporter::export_reverse_engineering_package(&reverse).unwrap();
    assert_zip_members(
        package,
        &[
            "bot-summary.json",
            "transactions.json",
            "calldata-analysis.json",
            "selectors.json",
            "routes.json",
            "pools.json",
            "bytecode-analysis.json",
            "funding-analysis.json",
            "timing-analysis.json",
            "methodology.md",
            "reverse-engineering.xlsx",
        ],
    );
}

fn assert_zip_members(bytes: Vec<u8>, names: &[&str]) {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    for name in names {
        let mut file = archive
            .by_name(name)
            .unwrap_or_else(|_| panic!("missing ZIP member {name}"));
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();
        assert!(!contents.is_empty(), "empty ZIP member {name}");
    }
}
