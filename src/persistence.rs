use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    reporter,
    types::{BlockReport, REPORT_SCHEMA_VERSION},
};

#[derive(Debug, Clone)]
pub struct ReportStore {
    path: PathBuf,
}

impl ReportStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("تعذر إنشاء {}", parent.display()))?;
        }
        let store = Self { path };
        store.initialize()?;
        store.quarantine_invalid()?;
        Ok(store)
    }

    pub fn save(&self, report: &BlockReport) -> Result<()> {
        report.validate_schema().map_err(anyhow::Error::msg)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let key = report_key(report);
        let mut metadata = report.clone();
        metadata.transactions.clear();
        let metadata_json = serde_json::to_vec(&metadata)?;
        transaction.execute(
            "INSERT INTO reports(report_key, schema_version, from_block, to_block, generated_at, metadata_json) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(report_key) DO UPDATE SET schema_version=excluded.schema_version, generated_at=excluded.generated_at, metadata_json=excluded.metadata_json",
            params![key, REPORT_SCHEMA_VERSION, report.from_block, report.to_block, report.generated_at_unix, metadata_json],
        )?;
        for tx in &report.transactions {
            transaction.execute(
                "INSERT INTO transactions(tx_hash, report_key, block_number, record_json) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(tx_hash) DO UPDATE SET report_key=excluded.report_key, block_number=excluded.block_number, record_json=excluded.record_json",
                params![format!("{:#x}", tx.tx_hash), key, tx.block_number, serde_json::to_vec(tx)?],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn load_recent(&self, limit: usize) -> Result<Vec<BlockReport>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT report_key, metadata_json FROM reports WHERE schema_version=?1 ORDER BY to_block DESC, generated_at DESC LIMIT ?2",
        )?;
        let rows = statement
            .query_map(params![REPORT_SCHEMA_VERSION, limit as u64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut reports = Vec::new();
        for (key, bytes) in rows {
            let mut report = reporter::parse_report_bytes(&bytes)?;
            let mut tx_statement = connection.prepare(
                "SELECT record_json FROM transactions WHERE report_key=?1 ORDER BY block_number, tx_hash",
            )?;
            report.transactions = tx_statement
                .query_map([key], |row| row.get::<_, Vec<u8>>(0))?
                .map(|row| {
                    let bytes = row?;
                    Ok(serde_json::from_slice(&bytes)?)
                })
                .collect::<Result<Vec<_>>>()?;
            reports.push(report);
        }
        reports
            .sort_by_key(|report| (report.from_block, report.to_block, report.generated_at_unix));
        Ok(reports)
    }

    pub fn resume_block(&self) -> Result<Option<u64>> {
        let connection = self.connection()?;
        let value = connection
            .query_row("SELECT MAX(to_block) FROM reports", [], |row| {
                row.get::<_, Option<u64>>(0)
            })
            .optional()?
            .flatten();
        Ok(value.map(|block| block.saturating_add(1)))
    }

    pub fn quarantine_count(&self) -> Result<u64> {
        let connection = self.connection()?;
        Ok(connection.query_row("SELECT COUNT(*) FROM quarantine", [], |row| row.get(0))?)
    }

    fn initialize(&self) -> Result<()> {
        let connection = self.connection()?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS reports(
                report_key TEXT PRIMARY KEY,
                schema_version TEXT NOT NULL,
                from_block INTEGER NOT NULL,
                to_block INTEGER NOT NULL,
                generated_at INTEGER NOT NULL,
                metadata_json BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS transactions(
                tx_hash TEXT PRIMARY KEY,
                report_key TEXT NOT NULL REFERENCES reports(report_key) ON DELETE CASCADE,
                block_number INTEGER NOT NULL,
                record_json BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS transactions_report_key ON transactions(report_key);
             CREATE TABLE IF NOT EXISTS quarantine(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_kind TEXT NOT NULL,
                source_key TEXT NOT NULL,
                reason TEXT NOT NULL,
                raw_bytes BLOB NOT NULL,
                quarantined_at INTEGER NOT NULL DEFAULT (unixepoch())
             );",
        )?;
        Ok(())
    }

    fn quarantine_invalid(&self) -> Result<()> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let invalid = {
            let mut statement = transaction.prepare(
                "SELECT report_key, schema_version, metadata_json FROM reports WHERE schema_version != ?1",
            )?;
            let rows = statement
                .query_map([REPORT_SCHEMA_VERSION], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (key, version, raw) in invalid {
            transaction.execute(
                "INSERT INTO quarantine(source_kind, source_key, reason, raw_bytes) VALUES('report', ?1, ?2, ?3)",
                params![key, format!("incompatible schema {version}"), raw],
            )?;
            transaction.execute("DELETE FROM reports WHERE report_key=?1", [key])?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn connection(&self) -> Result<Connection> {
        Ok(Connection::open(&self.path)?)
    }
}

fn report_key(report: &BlockReport) -> String {
    format!(
        "{}:{}:{}:{}",
        report.report_schema_version, report.chain_id, report.from_block, report.to_block
    )
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::types::{AnalysisMode, TraceProviderCapability};

    fn empty_report() -> BlockReport {
        crate::reporter::create_report(
            1,
            1,
            0,
            8453,
            AnalysisMode::LogsOnly,
            TraceProviderCapability::default(),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn reports_survive_reopening_and_resume_after_last_block() {
        let directory = tempfile_dir();
        let path = directory.join("reports.sqlite3");
        ReportStore::open(&path)
            .unwrap()
            .save(&empty_report())
            .unwrap();
        let reopened = ReportStore::open(&path).unwrap();
        assert_eq!(reopened.load_recent(10).unwrap().len(), 1);
        assert_eq!(reopened.resume_block().unwrap(), Some(2));
    }

    #[test]
    fn incompatible_schema_is_quarantined() {
        let directory = tempfile_dir();
        let path = directory.join("reports.sqlite3");
        let store = ReportStore::open(&path).unwrap();
        let connection = store.connection().unwrap();
        connection
            .execute(
                "INSERT INTO reports VALUES('old', '1.0', 1, 1, 0, ?1)",
                [b"{}".as_slice()],
            )
            .unwrap();
        drop(connection);
        let reopened = ReportStore::open(&path).unwrap();
        assert_eq!(reopened.quarantine_count().unwrap(), 1);
    }

    #[test]
    fn transaction_hash_primary_key_deduplicates_replayed_blocks() {
        let directory = tempfile_dir();
        let path = directory.join("reports.sqlite3");
        let store = ReportStore::open(&path).unwrap();
        let report = empty_report();
        store.save(&report).unwrap();
        let connection = store.connection().unwrap();
        let key = report_key(&report);
        for block in [1_u64, 2] {
            connection
                .execute(
                    "INSERT INTO transactions(tx_hash, report_key, block_number, record_json) VALUES('0xabc', ?1, ?2, X'7B7D')
                     ON CONFLICT(tx_hash) DO UPDATE SET report_key=excluded.report_key, block_number=excluded.block_number, record_json=excluded.record_json",
                    params![key, block],
                )
                .unwrap();
        }
        let (count, block): (u64, u64) = connection
            .query_row(
                "SELECT COUNT(*), MAX(block_number) FROM transactions WHERE tx_hash='0xabc'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((count, block), (1, 2));
    }

    fn tempfile_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "base-forensic-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}
