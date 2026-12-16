//! utility/audit_report_001_hub.rs

use blake3;
use chrono::{DateTime, Utc};
use hex;
use rust_rocksdb::{DB, IteratorMode, Options};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

use crate::blockchain::block_002_blocks::Block;
use crate::blockchain::transaction_004_tx_kind::TxKind;
use crate::blockchain::transaction_005_tx_batch::TransactionBatch;
use crate::utility::helper::get_blockchain_db_dir;
use crate::utility::{
    alpha_001_global_configuration::GlobalConfiguration,
    alpha_002_error_detection_system::ErrorDetection, audit_report_002_pdf as audit_report_pdf,
    audit_report_003_json as audit_report_json,
};

/* ───────────────────────── transaction helper structs ───────────────────────── */

/// A single transaction in the audit report
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuditTransaction {
    pub kind: String,
    pub sender: Option<String>,
    pub receiver: Option<String>,
    pub amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_version: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genesis_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
}

/* ───────────────────────── data structs ───────────────────────── */

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuditBlock {
    pub index: u64,
    pub timestamp: u64,
    pub size: u64,
    pub tx_count: u64,
    pub transactions: Vec<AuditTransaction>,
    pub current_hash: String,
    pub previous_hash: String,
    pub merkle_root: String,
    pub guardian_sig: String,
}

impl From<Block> for AuditBlock {
    fn from(b: Block) -> Self {
        Self {
            index: b.metadata.index,
            timestamp: b.metadata.timestamp,
            size: b.metadata.size,
            tx_count: 0,
            transactions: Vec::new(),
            current_hash: hex::encode(b.block_hash),
            previous_hash: hex::encode(b.metadata.previous_hash),
            merkle_root: hex::encode(b.metadata.merkle_root),
            guardian_sig: hex::encode(b.metadata.guardian_signature),
        }
    }
}

pub struct AuditReport {
    pub blocks: Vec<AuditBlock>,
}

pub type Result<T> = std::result::Result<T, ErrorDetection>;

/* ───────────────────────── impl block ───────────────────────── */

impl AuditReport {
    /// Defensive probe for tx batch storage keys:
    fn best_batch_probe(
        db: &DB,
        tx_cf: &rust_rocksdb::ColumnFamily,
        block: &Block,
    ) -> (usize, usize, Option<Vec<u8>>) {
        let a_key_opt = block.batch_key.as_ref().map(|s| s.as_bytes());
        let b_key = format!("tx_batch_{:010}", block.metadata.index);
        let c_key = block.metadata.index.to_be_bytes();

        fn probe(
            db: &DB,
            tx_cf: &rust_rocksdb::ColumnFamily,
            key: &[u8],
        ) -> Option<(usize, usize, Vec<u8>)> {
            db.get_pinned_cf(tx_cf, key).ok().flatten().map(|pin| {
                let bytes: Vec<u8> = pin.as_ref().to_vec();
                let len = bytes.len();
                let txs = TransactionBatch::deserialize(&bytes)
                    .map(|b| b.transactions.len())
                    .unwrap_or(0);
                (len, txs, bytes)
            })
        }

        let mut best_bytes = 0usize;
        let mut best_txs = 0usize;
        let mut best_blob: Option<Vec<u8>> = None;

        // A
        if let Some(k) = a_key_opt
            && let Some((len, txs, blob)) = probe(db, tx_cf, k)
            && len >= best_bytes
        {
            best_bytes = len;
            best_txs = txs;
            best_blob = Some(blob);
        }

        // B
        if let Some((len, txs, blob)) = probe(db, tx_cf, b_key.as_bytes())
            && len >= best_bytes
        {
            best_bytes = len;
            best_txs = txs;
            best_blob = Some(blob);
        }

        // C
        if let Some((len, txs, blob)) = probe(db, tx_cf, &c_key)
            && len >= best_bytes
        {
            best_bytes = len;
            best_txs = txs;
            best_blob = Some(blob);
        }

        (best_bytes, best_txs, best_blob)
    }

    /* -------- load helpers -------- */
    pub fn load_from_blockchain() -> Result<Self> {
        // 1) Open the blockchain DB with both CFs (using universal path)
        let cf_names = &[
            GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME,
            GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME,
        ];
        let opts = Options::default();
        let db = DB::open_cf_for_read_only(&opts, get_blockchain_db_dir(), cf_names, false)
            .map_err(|e| ErrorDetection::DatabaseError {
                details: format!(
                    "open blockchain DB (read-only) at {}: {e}",
                    get_blockchain_db_dir().display()
                ),
            })?;

        // 2) Get handles for each CF
        let block_cf = db
            .cf_handle(GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME)
            .ok_or_else(|| ErrorDetection::DatabaseError {
                details: format!(
                    "CF '{}' not found",
                    GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME
                ),
            })?;
        let tx_cf = db
            .cf_handle(GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME)
            .ok_or_else(|| ErrorDetection::DatabaseError {
                details: format!(
                    "CF '{}' not found",
                    GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME
                ),
            })?;

        // 3) Iterate blocks, build AuditBlock + transactions
        let mut blocks = Vec::new();
        for (_key, v) in db.iterator_cf(block_cf, IteratorMode::Start).flatten() {
            // a) Try to deserialize the raw Block (WITH SIZES)
            // use stored_block for size math to match Menu 9
            let (blk, _actual_block, stored_block) = match Block::deserialize_with_sizes(&v) {
                Ok(blk) => blk,
                Err(e) => {
                    // Log, skip, but do NOT break!
                    eprintln!("Skipping block: failed to deserialize: {e}");
                    continue;
                }
            };

            // b) Create the AuditBlock skeleton
            let mut audit = AuditBlock::from(blk.clone());

            // c) Look up the corresponding TransactionBatch by index (best probe)
            let (batch_bytes_len, best_txs, best_batch_bytes) =
                Self::best_batch_probe(&db, tx_cf, &blk);

            // d) Align size/tx_count with Menu 9: stored block bytes + batch bytes
            // This matches Menu 9's "Current block size"
            audit.size = (stored_block.saturating_add(batch_bytes_len)) as u64;
            audit.tx_count = best_txs as u64;

            // e) Populate transactions defensively:
            // deserialize from the SAME winning batch bytes used for tx_count
            // (fallback to prior B-key behavior if probe didn't yield bytes)
            if let Some(batch_bytes) = best_batch_bytes {
                match TransactionBatch::deserialize(&batch_bytes) {
                    Ok(batch) => {
                        let mut txs = Vec::with_capacity(batch.transactions.len());
                        for kind in batch.transactions {
                            let tx = match kind {
                                TxKind::Transfer(tx) => AuditTransaction {
                                    kind: "transfer".into(),
                                    sender: Some(String::from_utf8_lossy(&tx.sender).to_string()),
                                    receiver: Some(
                                        String::from_utf8_lossy(&tx.receiver).to_string(),
                                    ),
                                    amount: Some(tx.amount),
                                    public_key: Some(hex::encode(tx.authorization.public_key)),
                                    signature: Some(hex::encode(tx.authorization.signature)),
                                    authorization_version: Some(tx.version),
                                    genesis_hash: Some(hex::encode(tx.genesis_hash)),
                                    sequence: Some(tx.sequence),
                                    timestamp: Some(tx.timestamp),
                                },
                                TxKind::Reward(rw) => AuditTransaction {
                                    kind: "reward".into(),
                                    sender: None,
                                    receiver: Some(
                                        String::from_utf8_lossy(&rw.receiver)
                                            .trim_end_matches('\0')
                                            .to_string(),
                                    ),
                                    amount: Some(rw.amount),
                                    public_key: None,
                                    signature: None,
                                    authorization_version: None,
                                    genesis_hash: None,
                                    sequence: None,
                                    timestamp: None,
                                },
                                TxKind::RegisterNode(rn) => AuditTransaction {
                                    kind: "register_node".into(),
                                    sender: None,
                                    receiver: Some(
                                        String::from_utf8_lossy(&rn.wallet_address).to_string(),
                                    ),
                                    amount: None,
                                    public_key: None,
                                    signature: None,
                                    authorization_version: None,
                                    genesis_hash: None,
                                    sequence: None,
                                    timestamp: None,
                                },
                                TxKind::NftMint(_nft) => AuditTransaction {
                                    kind: "nft_mint".into(),
                                    sender: None,
                                    receiver: None,
                                    amount: None,
                                    public_key: None,
                                    signature: None,
                                    authorization_version: None,
                                    genesis_hash: None,
                                    sequence: None,
                                    timestamp: None,
                                },
                                TxKind::NftTransfer(nft_tx) => AuditTransaction {
                                    kind: "nft_transfer".into(),
                                    sender: None,
                                    receiver: Some(nft_tx.new_owner_wallet),
                                    amount: None,
                                    public_key: None,
                                    signature: None,
                                    authorization_version: None,
                                    genesis_hash: None,
                                    sequence: None,
                                    timestamp: None,
                                },
                            };
                            txs.push(tx);
                        }
                        audit.transactions = txs;
                    }
                    Err(e) => {
                        eprintln!("Skipping transactions for block {}: {e}", audit.index);
                    }
                }
            } else {
                // Fallback: keep existing behavior exactly (B key format)
                let batch_key = format!("tx_batch_{:010}", audit.index);
                if let Ok(Some(batch_bytes)) = db.get_pinned_cf(tx_cf, batch_key.as_bytes()) {
                    match TransactionBatch::deserialize(&batch_bytes) {
                        Ok(batch) => {
                            let mut txs = Vec::with_capacity(batch.transactions.len());
                            for kind in batch.transactions {
                                let tx = match kind {
                                    TxKind::Transfer(tx) => AuditTransaction {
                                        kind: "transfer".into(),
                                        sender: Some(
                                            String::from_utf8_lossy(&tx.sender).to_string(),
                                        ),
                                        receiver: Some(
                                            String::from_utf8_lossy(&tx.receiver).to_string(),
                                        ),
                                        amount: Some(tx.amount),
                                        public_key: Some(hex::encode(tx.authorization.public_key)),
                                        signature: Some(hex::encode(tx.authorization.signature)),
                                        authorization_version: Some(tx.version),
                                        genesis_hash: Some(hex::encode(tx.genesis_hash)),
                                        sequence: Some(tx.sequence),
                                        timestamp: Some(tx.timestamp),
                                    },
                                    TxKind::Reward(rw) => AuditTransaction {
                                        kind: "reward".into(),
                                        sender: None,
                                        receiver: Some(
                                            String::from_utf8_lossy(&rw.receiver)
                                                .trim_end_matches('\0')
                                                .to_string(),
                                        ),
                                        amount: Some(rw.amount),
                                        public_key: None,
                                        signature: None,
                                        authorization_version: None,
                                        genesis_hash: None,
                                        sequence: None,
                                        timestamp: None,
                                    },
                                    TxKind::RegisterNode(rn) => AuditTransaction {
                                        kind: "register_node".into(),
                                        sender: None,
                                        receiver: Some(
                                            String::from_utf8_lossy(&rn.wallet_address).to_string(),
                                        ),
                                        amount: None,
                                        public_key: None,
                                        signature: None,
                                        authorization_version: None,
                                        genesis_hash: None,
                                        sequence: None,
                                        timestamp: None,
                                    },
                                    TxKind::NftMint(_nft) => AuditTransaction {
                                        kind: "nft_mint".into(),
                                        sender: None,
                                        receiver: None,
                                        amount: None,
                                        public_key: None,
                                        signature: None,
                                        authorization_version: None,
                                        genesis_hash: None,
                                        sequence: None,
                                        timestamp: None,
                                    },
                                    TxKind::NftTransfer(nft_tx) => AuditTransaction {
                                        kind: "nft_transfer".into(),
                                        sender: None,
                                        receiver: Some(nft_tx.new_owner_wallet),
                                        amount: None,
                                        public_key: None,
                                        signature: None,
                                        authorization_version: None,
                                        genesis_hash: None,
                                        sequence: None,
                                        timestamp: None,
                                    },
                                };
                                txs.push(tx);
                            }
                            audit.transactions = txs;
                        }
                        Err(e) => {
                            eprintln!("Skipping transactions for block {}: {e}", audit.index);
                        }
                    }
                }
            }

            blocks.push(audit);
        }

        Ok(Self { blocks })
    }

    /// Loads a range of blocks using the given blockchain DB folder path.
    pub fn load_range_with_path<P: AsRef<Path>>(db_path: P, start: u64, end: u64) -> Result<Self> {
        let cf_names = &[
            GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME,
            GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME,
        ];
        let opts = Options::default();
        let db =
            DB::open_cf_for_read_only(&opts, db_path.as_ref(), cf_names, false).map_err(|e| {
                ErrorDetection::DatabaseError {
                    details: format!("open blockchain DB at {}: {e}", db_path.as_ref().display()),
                }
            })?;

        // 2) Get handles for each CF
        let block_cf = db
            .cf_handle(GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME)
            .ok_or_else(|| ErrorDetection::DatabaseError {
                details: format!(
                    "CF '{}' not found (path: {})",
                    GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME,
                    db_path.as_ref().display()
                ),
            })?;
        let tx_cf = db
            .cf_handle(GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME)
            .ok_or_else(|| ErrorDetection::DatabaseError {
                details: format!(
                    "CF '{}' not found (path: {})",
                    GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME,
                    db_path.as_ref().display()
                ),
            })?;

        // 3) Load the requested range
        let mut blocks = Vec::new();
        for idx in start..=end {
            let blk_key = format!("block_{:010}", idx);
            match db.get_pinned_cf(block_cf, blk_key.as_bytes()) {
                Ok(Some(block_bytes)) => {
                    // a) Try to deserialize the block (WITH SIZES)
                    // ✅ IMPORTANT: use stored_block for size math to match Menu 9
                    let (blk, _actual_block, stored_block) =
                        match Block::deserialize_with_sizes(block_bytes.as_ref()) {
                            Ok(blk) => blk,
                            Err(e) => {
                                eprintln!("Skipping block {idx}: failed to deserialize: {e}");
                                continue;
                            }
                        };

                    let mut audit = AuditBlock::from(blk.clone());

                    // b) lookup the matching tx batch (best probe)
                    let (batch_bytes_len, best_txs, best_batch_bytes) =
                        Self::best_batch_probe(&db, tx_cf, &blk);

                    // c) Align size/tx_count with Menu 9: stored block bytes + batch bytes
                    audit.size = (stored_block.saturating_add(batch_bytes_len)) as u64;
                    audit.tx_count = best_txs as u64;

                    // d) Populate transactions defensively (winning batch bytes), fallback to B key
                    if let Some(batch_bytes) = best_batch_bytes {
                        match TransactionBatch::deserialize(&batch_bytes) {
                            Ok(batch) => {
                                let mut txs = Vec::with_capacity(batch.transactions.len());
                                for kind in batch.transactions {
                                    let tx = match kind {
                                        TxKind::Transfer(tx) => AuditTransaction {
                                            kind: "transfer".into(),
                                            sender: Some(
                                                String::from_utf8_lossy(&tx.sender).to_string(),
                                            ),
                                            receiver: Some(
                                                String::from_utf8_lossy(&tx.receiver).to_string(),
                                            ),
                                            amount: Some(tx.amount),
                                            public_key: Some(hex::encode(
                                                tx.authorization.public_key,
                                            )),
                                            signature: Some(hex::encode(
                                                tx.authorization.signature,
                                            )),
                                            authorization_version: Some(tx.version),
                                            genesis_hash: Some(hex::encode(tx.genesis_hash)),
                                            sequence: Some(tx.sequence),
                                            timestamp: Some(tx.timestamp),
                                        },
                                        TxKind::Reward(rw) => AuditTransaction {
                                            kind: "reward".into(),
                                            sender: None,
                                            receiver: Some(
                                                String::from_utf8_lossy(&rw.receiver)
                                                    .trim_end_matches('\0')
                                                    .to_string(),
                                            ),
                                            amount: Some(rw.amount),
                                            public_key: None,
                                            signature: None,
                                            authorization_version: None,
                                            genesis_hash: None,
                                            sequence: None,
                                            timestamp: None,
                                        },
                                        TxKind::RegisterNode(rn) => AuditTransaction {
                                            kind: "register_node".into(),
                                            sender: None,
                                            receiver: Some(
                                                String::from_utf8_lossy(&rn.wallet_address)
                                                    .to_string(),
                                            ),
                                            amount: None,
                                            public_key: None,
                                            signature: None,
                                            authorization_version: None,
                                            genesis_hash: None,
                                            sequence: None,
                                            timestamp: None,
                                        },
                                        TxKind::NftMint(_nft) => AuditTransaction {
                                            kind: "nft_mint".into(),
                                            sender: None,
                                            receiver: None,
                                            amount: None,
                                            public_key: None,
                                            signature: None,
                                            authorization_version: None,
                                            genesis_hash: None,
                                            sequence: None,
                                            timestamp: None,
                                        },
                                        TxKind::NftTransfer(nft_tx) => AuditTransaction {
                                            kind: "nft_transfer".into(),
                                            sender: None,
                                            receiver: Some(nft_tx.new_owner_wallet),
                                            amount: None,
                                            public_key: None,
                                            signature: None,
                                            authorization_version: None,
                                            genesis_hash: None,
                                            sequence: None,
                                            timestamp: None,
                                        },
                                    };
                                    txs.push(tx);
                                }
                                audit.transactions = txs;
                            }
                            Err(e) => {
                                eprintln!("Skipping transactions for block {}: {e}", audit.index);
                            }
                        }
                    } else {
                        // keep existing behavior: B key format
                        let batch_key = format!("tx_batch_{:010}", audit.index);
                        if let Ok(Some(batch_bytes)) = db.get_pinned_cf(tx_cf, batch_key.as_bytes())
                        {
                            match TransactionBatch::deserialize(&batch_bytes) {
                                Ok(batch) => {
                                    let mut txs = Vec::with_capacity(batch.transactions.len());
                                    for kind in batch.transactions {
                                        let tx = match kind {
                                            TxKind::Transfer(tx) => AuditTransaction {
                                                kind: "transfer".into(),
                                                sender: Some(
                                                    String::from_utf8_lossy(&tx.sender).to_string(),
                                                ),
                                                receiver: Some(
                                                    String::from_utf8_lossy(&tx.receiver)
                                                        .to_string(),
                                                ),
                                                amount: Some(tx.amount),
                                                public_key: Some(hex::encode(
                                                    tx.authorization.public_key,
                                                )),
                                                signature: Some(hex::encode(
                                                    tx.authorization.signature,
                                                )),
                                                authorization_version: Some(tx.version),
                                                genesis_hash: Some(hex::encode(tx.genesis_hash)),
                                                sequence: Some(tx.sequence),
                                                timestamp: Some(tx.timestamp),
                                            },
                                            TxKind::Reward(rw) => AuditTransaction {
                                                kind: "reward".into(),
                                                sender: None,
                                                receiver: Some(
                                                    String::from_utf8_lossy(&rw.receiver)
                                                        .trim_end_matches('\0')
                                                        .to_string(),
                                                ),
                                                amount: Some(rw.amount),
                                                public_key: None,
                                                signature: None,
                                                authorization_version: None,
                                                genesis_hash: None,
                                                sequence: None,
                                                timestamp: None,
                                            },
                                            TxKind::RegisterNode(rn) => AuditTransaction {
                                                kind: "register_node".into(),
                                                sender: None,
                                                receiver: Some(
                                                    String::from_utf8_lossy(&rn.wallet_address)
                                                        .to_string(),
                                                ),
                                                amount: None,
                                                public_key: None,
                                                signature: None,
                                                authorization_version: None,
                                                genesis_hash: None,
                                                sequence: None,
                                                timestamp: None,
                                            },
                                            TxKind::NftMint(_nft) => AuditTransaction {
                                                kind: "nft_mint".into(),
                                                sender: None,
                                                receiver: None,
                                                amount: None,
                                                public_key: None,
                                                signature: None,
                                                authorization_version: None,
                                                genesis_hash: None,
                                                sequence: None,
                                                timestamp: None,
                                            },
                                            TxKind::NftTransfer(nft_tx) => AuditTransaction {
                                                kind: "nft_transfer".into(),
                                                sender: None,
                                                receiver: Some(nft_tx.new_owner_wallet),
                                                amount: None,
                                                public_key: None,
                                                signature: None,
                                                authorization_version: None,
                                                genesis_hash: None,
                                                sequence: None,
                                                timestamp: None,
                                            },
                                        };
                                        txs.push(tx);
                                    }
                                    audit.transactions = txs;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "Skipping transactions for block {}: {e}",
                                        audit.index
                                    );
                                }
                            }
                        }
                    }

                    blocks.push(audit);
                }
                Ok(None) => {
                    // missing block → skip
                }
                Err(e) => {
                    eprintln!("DB error fetching {}: {}", blk_key, e);
                    // skip this one, don't fail all
                    continue;
                }
            }
        }

        Ok(Self { blocks })
    }

    /* -------- canonical serialisation (stable JSON) ---------- */
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        // Compute the real total transactions across all blocks
        let total_tx = self
            .blocks
            .iter()
            .try_fold(0u64, |total, block| total.checked_add(block.tx_count))
            .ok_or_else(|| ErrorDetection::ValidationError {
                message: "Audit transaction count exceeds u64::MAX.".to_string(),
                tx_id: None,
            })?;

        // Use the first block’s timestamp as the "snapshot" so the JSON data-hash is stable
        let snapshot_ts: i64 = self
            .blocks
            .first()
            .map(|b| i64::try_from(b.timestamp).unwrap_or(i64::MAX))
            .unwrap_or(0);

        audit_report_json::build_json(self, total_tx, snapshot_ts).map_err(to_io)
    }

    /* -------- JSON export -------- */
    pub fn export_json<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        // Total transactions
        let total_tx = self
            .blocks
            .iter()
            .try_fold(0u64, |total, block| total.checked_add(block.tx_count))
            .ok_or_else(|| ErrorDetection::ValidationError {
                message: "Audit transaction count exceeds u64::MAX.".to_string(),
                tx_id: None,
            })?;

        // Real export time for the JSON file
        let export_ts: i64 = Utc::now().timestamp();

        // Build the JSON with both snapshot and export timestamps
        let bytes = audit_report_json::build_json(self, total_tx, export_ts).map_err(to_io)?;

        fs::write(&path, &bytes).map_err(to_io)?;
        Ok(())
    }

    /* -------- PDF export (double-hash) -------- */
    pub fn export_pdf<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        // Use Utc::now() as the snapshot timestamp too
        self.export_pdf_with_time(path, Utc::now())
    }

    pub fn export_pdf_with_time<P: AsRef<Path>>(
        &self,
        path: P,
        snapshot_ts: DateTime<Utc>,
    ) -> Result<()> {
        // 1) Compute data-hash over stable JSON
        let data_bytes = self.canonical_bytes()?;
        let data_hash = blake3::hash(&data_bytes).to_hex().to_string();

        // 2) Compute total_tx
        let total_tx = self
            .blocks
            .iter()
            .try_fold(0u64, |total, block| total.checked_add(block.tx_count))
            .ok_or_else(|| ErrorDetection::ValidationError {
                message: "Audit transaction count exceeds u64::MAX.".to_string(),
                tx_id: None,
            })?;

        // 3) Capture actual export-time for the PDF
        let export_ts = Utc::now();

        // 4) First-pass PDF (no hashes yet)
        let first_pdf =
            audit_report_pdf::build_pdf(self, &snapshot_ts, &export_ts, None, total_tx)?;

        // 5) Compute PDF-hash over the first-pass bytes
        let pdf_hash = blake3::hash(&first_pdf).to_hex().to_string();

        // 6) Second-pass PDF (embed both hashes)
        let final_pdf = audit_report_pdf::build_pdf(
            self,
            &snapshot_ts,
            &export_ts,
            Some((&data_hash, &pdf_hash)),
            total_tx,
        )?;

        // 7) Write the PDF
        fs::write(&path, &final_pdf).map_err(to_io)?;
        Ok(())
    }
}

/* ───────────────────────── tiny utils ───────────────────────── */

fn to_io<E: std::fmt::Display>(e: E) -> ErrorDetection {
    ErrorDetection::IoError {
        message: e.to_string(),
        code: None,
        source: None,
    }
}

/* ───────────────── focused canonical integrity audit ───────────────── */

/// Maximum number of selected heights (the preceding parent is additional).
pub const MAX_INTEGRITY_AUDIT_BLOCKS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    Passed,
    Failed,
    Incomplete,
}

/// Exact location of evidence; binary keys are never rendered as lossy text.
#[derive(Debug, Clone, Serialize)]
pub struct IntegrityLocation {
    pub column_family: String,
    pub key_hex: String,
    pub key_text: Option<String>,
}

impl IntegrityLocation {
    fn new(column_family: &str, key: &[u8], text: Option<String>) -> Self {
        Self {
            column_family: column_family.to_string(),
            key_hex: hex::encode(key),
            key_text: text,
        }
    }

    fn canonical(height: u64) -> Self {
        Self::new(
            GlobalConfiguration::CANONICAL_HEIGHT_TO_HASH_COLUMN_NAME,
            &height.to_be_bytes(),
            None,
        )
    }

    fn block(height: u64) -> Self {
        let key = format!("block_{height:010}");
        Self::new(
            GlobalConfiguration::BLOCKMINT_DATA_COLUMN_NAME,
            key.as_bytes(),
            Some(key.clone()),
        )
    }

    fn batch(height: u64) -> Self {
        let key = format!("tx_batch_{height:010}");
        Self::new(
            GlobalConfiguration::TRANSACTION_BATCH_COLUMN_NAME,
            key.as_bytes(),
            Some(key.clone()),
        )
    }
}

/// All checks, including successful checks, are retained for problematic heights.
#[derive(Debug, Serialize)]
pub struct IntegrityCheck {
    pub check: String,
    pub status: IntegrityStatus,
    pub explanation: String,
    pub expected: serde_json::Value,
    pub actual: serde_json::Value,
    pub records: Vec<IntegrityLocation>,
}

/// A fingerprint identifies the exact bytes read; it is not a consensus hash.
#[derive(Debug, Serialize)]
pub struct IntegrityRecordEvidence {
    pub location: IntegrityLocation,
    pub byte_length: usize,
    pub stored_bytes_blake3_256: String,
    pub decoded: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct IntegrityBlockReport {
    pub height: u64,
    pub status: IntegrityStatus,
    pub checks: Vec<IntegrityCheck>,
    pub records: Vec<IntegrityRecordEvidence>,
}

#[derive(Debug, Serialize)]
pub struct IntegrityPassedRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Serialize)]
pub struct CanonicalIntegrityReport {
    pub schema_version: u32,
    pub database_path: String,
    pub generated_at_unix_secs: i64,
    pub read_consistency: String,
    pub start: u64,
    pub end: u64,
    pub parent_boundary_height: u64,
    pub checked_blocks: u64,
    pub passed_blocks: u64,
    pub failed_blocks: u64,
    /// Disjoint from failed_blocks: heights with incomplete checks but no failure.
    pub incomplete_blocks: u64,
    pub status: IntegrityStatus,
    pub first_failure_height: Option<u64>,
    pub first_problem_height: Option<u64>,
    pub failed_heights: Vec<u64>,
    /// Includes failed heights that also contain incomplete checks.
    pub heights_with_incomplete_checks: Vec<u64>,
    pub passed_ranges: Vec<IntegrityPassedRange>,
    pub problematic_blocks: Vec<IntegrityBlockReport>,
    pub scope: Vec<String>,
    pub limitations: Vec<String>,
}

type IntegrityReadResult = std::result::Result<Option<Vec<u8>>, String>;

impl IntegrityBlockReport {
    fn new(height: u64) -> Self {
        Self {
            height,
            status: IntegrityStatus::Passed,
            checks: Vec::new(),
            records: Vec::new(),
        }
    }

    fn record_check(
        &mut self,
        check: &str,
        status: IntegrityStatus,
        explanation: &str,
        expected: serde_json::Value,
        actual: serde_json::Value,
        records: &[IntegrityLocation],
    ) {
        self.checks.push(IntegrityCheck {
            check: check.to_string(),
            status,
            explanation: explanation.to_string(),
            expected,
            actual,
            records: records.to_vec(),
        });
    }

    fn compare(
        &mut self,
        check: &str,
        explanation: &str,
        expected: serde_json::Value,
        actual: serde_json::Value,
        records: &[IntegrityLocation],
    ) {
        let status = if expected == actual {
            IntegrityStatus::Passed
        } else {
            IntegrityStatus::Failed
        };
        self.record_check(check, status, explanation, expected, actual, records);
    }

    fn outcome(&mut self, check: &str, result: Result<()>, records: &[IntegrityLocation]) {
        let (status, actual) = match result {
            Ok(()) => (IntegrityStatus::Passed, serde_json::json!("valid")),
            Err(error) => (
                IntegrityStatus::Failed,
                serde_json::json!(error.to_string()),
            ),
        };
        self.record_check(
            check,
            status,
            "Existing deterministic chain validation rule.",
            serde_json::json!("valid"),
            actual,
            records,
        );
    }

    fn incomplete(&mut self, check: &str, explanation: &str, records: &[IntegrityLocation]) {
        self.record_check(
            check,
            IntegrityStatus::Incomplete,
            explanation,
            serde_json::json!("required evidence available"),
            serde_json::Value::Null,
            records,
        );
    }

    fn read(
        &mut self,
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        location: &IntegrityLocation,
    ) -> Option<Vec<u8>> {
        let locations = std::slice::from_ref(location);
        match read(location) {
            Ok(Some(bytes)) => {
                self.records.push(IntegrityRecordEvidence {
                    location: location.clone(),
                    byte_length: bytes.len(),
                    stored_bytes_blake3_256: blake3::hash(&bytes).to_hex().to_string(),
                    decoded: None,
                });
                Some(bytes)
            }
            Ok(None) => {
                self.record_check(
                    "missing_record",
                    IntegrityStatus::Failed,
                    "A required canonical record is absent; no fallback record was substituted.",
                    serde_json::json!("present"),
                    serde_json::json!("missing"),
                    locations,
                );
                None
            }
            Err(error) => {
                self.record_check(
                    "record_read_error",
                    IntegrityStatus::Incomplete,
                    "The record could not be read. This does not establish its contents.",
                    serde_json::json!("readable record"),
                    serde_json::json!(error),
                    locations,
                );
                None
            }
        }
    }

    fn decoded(&mut self, location: &IntegrityLocation, value: serde_json::Value) {
        if let Some(evidence) = self.records.iter_mut().rev().find(|evidence| {
            evidence.location.column_family == location.column_family
                && evidence.location.key_hex == location.key_hex
        }) {
            evidence.decoded = Some(value);
        }
    }

    fn canonical_hash(
        &mut self,
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        height: u64,
    ) -> Option<[u8; 64]> {
        let location = IntegrityLocation::canonical(height);
        let bytes = self.read(read, &location)?;
        self.decoded(
            &location,
            serde_json::json!({"height": height, "hash": hex::encode(&bytes)}),
        );
        self.compare(
            "canonical_hash_length_mismatch",
            "Canonical hashes must contain exactly 64 bytes.",
            serde_json::json!(64),
            serde_json::json!(bytes.len()),
            std::slice::from_ref(&location),
        );
        <[u8; 64]>::try_from(bytes.as_slice()).ok()
    }

    fn block(
        &mut self,
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        location: &IntegrityLocation,
        height: u64,
        canonical: Option<&[u8; 64]>,
    ) -> Option<Block> {
        let bytes = self.read(read, location)?;
        let locations = std::slice::from_ref(location);
        // Decode the unmodified stored fields: the regular decoder normalizes miners.
        // Preserve those fields so normalization cannot hide a storage inconsistency.
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if !(GlobalConfiguration::MIN_BLOCK_SIZE..=GlobalConfiguration::MAX_BLOCK_SIZE)
            .contains(&length)
        {
            self.record_check("block_storage_size_invalid", IntegrityStatus::Failed,
                "Stored block length is outside the existing storage limits.",
                serde_json::json!({"min": GlobalConfiguration::MIN_BLOCK_SIZE, "max": GlobalConfiguration::MAX_BLOCK_SIZE}),
                serde_json::json!(length), locations);
            return None;
        }
        let (block, trailing) = match postcard::take_from_bytes::<Block>(&bytes) {
            Ok(decoded) => decoded,
            Err(error) => {
                self.record_check(
                    "block_decode_error",
                    IntegrityStatus::Failed,
                    "Stored bytes cannot be decoded as a Block.",
                    serde_json::json!("decodable Block"),
                    serde_json::json!(error.to_string()),
                    locations,
                );
                return None;
            }
        };
        self.compare(
            "block_trailing_bytes_invalid",
            "Only zero padding is accepted by the existing block decoder.",
            serde_json::json!(false),
            serde_json::json!(trailing.iter().any(|byte| *byte != 0)),
            locations,
        );
        self.decoded(
            location,
            serde_json::json!({
                "index": block.metadata.index, "timestamp": block.metadata.timestamp,
                "header_size": block.metadata.size, "block_hash": hex::encode(block.block_hash),
                "previous_hash": hex::encode(block.metadata.previous_hash),
                "merkle_root": hex::encode(block.metadata.merkle_root),
                "guardian_signature": hex::encode(block.metadata.guardian_signature),
                "puzzle_proof": block.metadata.puzzle_proof,
                "batch_key": block.batch_key, "miner": block.miner, "reward": block.reward
            }),
        );
        self.compare(
            "block_height_mismatch",
            "The record must describe the requested storage height.",
            serde_json::json!(height),
            serde_json::json!(block.metadata.index),
            locations,
        );
        if let Some(hash) = canonical {
            self.compare(
                "canonical_hash_mismatch",
                "Stored block hash must equal the canonical height mapping.",
                serde_json::json!(hex::encode(hash)),
                serde_json::json!(hex::encode(block.block_hash)),
                &[IntegrityLocation::canonical(height), location.clone()],
            );
        } else {
            self.incomplete(
                "canonical_hash_mismatch",
                "Canonical mapping is unavailable or invalid.",
                locations,
            );
        }
        self.outcome(
            "header_structure_invalid",
            block.metadata.validate_structural(),
            locations,
        );
        self.outcome(
            "header_size_invalid",
            block.metadata.validate_size(),
            locations,
        );
        self.outcome("block_validation_failed", block.validate(None), locations);
        match block.compute_block_hash() {
            Ok(computed) => self.compare(
                "block_hash_mismatch",
                "Recomputed using Block::compute_block_hash on the stored fields.",
                serde_json::json!(computed),
                serde_json::json!(hex::encode(block.block_hash)),
                locations,
            ),
            Err(error) => self.record_check(
                "block_hash_computation_error",
                IntegrityStatus::Incomplete,
                "Unable to recompute the block hash.",
                serde_json::json!("computed block hash"),
                serde_json::json!(error.to_string()),
                locations,
            ),
        }
        Some(block)
    }

    fn batch(
        &mut self,
        bytes: &[u8],
        location: &IntegrityLocation,
        height: u64,
        targets: &[(&IntegrityLocation, Option<&Block>)],
    ) {
        let locations = std::slice::from_ref(location);
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > GlobalConfiguration::MAX_BLOCK_SIZE {
            self.record_check(
                "batch_storage_size_invalid",
                IntegrityStatus::Failed,
                "Batch exceeds the existing serialized batch size limit.",
                serde_json::json!({"max": GlobalConfiguration::MAX_BLOCK_SIZE}),
                serde_json::json!(bytes.len()),
                locations,
            );
            self.incomplete(
                "merkle_mismatch",
                "Oversized batch was not decoded or hashed.",
                locations,
            );
            return;
        }
        let batch = match TransactionBatch::deserialize(bytes) {
            Ok(decoded) => decoded,
            Err(error) => {
                self.record_check(
                    "batch_decode_error",
                    IntegrityStatus::Failed,
                    "Stored bytes cannot be decoded as a TransactionBatch.",
                    serde_json::json!("decodable batch without trailing bytes"),
                    serde_json::json!(error.to_string()),
                    locations,
                );
                self.incomplete("merkle_mismatch", "Batch decoding failed.", locations);
                return;
            }
        };
        let root_result = batch.compute_merkle_root();
        self.decoded(location, serde_json::json!({
            "index": batch.index, "timestamp": batch.timestamp, "transaction_count": batch.transactions.len(),
            "guardian_signature": batch.guardian_signature.as_ref().map(hex::encode),
            "computed_merkle_root": root_result.as_ref().ok().map(hex::encode)
        }));
        self.compare(
            "batch_height_mismatch",
            "The batch must belong to the requested height.",
            serde_json::json!(height),
            serde_json::json!(batch.index),
            locations,
        );
        match root_result {
            Ok(root) => {
                for (block_location, block) in targets {
                    if let Some(header) = block {
                        self.compare("merkle_mismatch",
                            "TransactionBatch::compute_merkle_root must reproduce this block header's commitment.",
                            serde_json::json!(hex::encode(header.metadata.merkle_root)),
                            serde_json::json!(hex::encode(root)),
                            &[(*block_location).clone(), location.clone()]);
                    } else {
                        self.incomplete(
                            "merkle_mismatch",
                            "Batch root computed, but block header is unavailable.",
                            &[(*block_location).clone(), location.clone()],
                        );
                    }
                }
            }
            Err(error) => self.record_check(
                "merkle_computation_error",
                IntegrityStatus::Incomplete,
                "Existing chain Merkle computation failed.",
                serde_json::json!("computed Merkle root"),
                serde_json::json!(error.to_string()),
                locations,
            ),
        }
    }

    fn finish(&mut self) {
        self.status = if self
            .checks
            .iter()
            .any(|check| check.status == IntegrityStatus::Failed)
        {
            IntegrityStatus::Failed
        } else if self
            .checks
            .iter()
            .any(|check| check.status == IntegrityStatus::Incomplete)
        {
            IntegrityStatus::Incomplete
        } else {
            IntegrityStatus::Passed
        };
    }
}

impl AuditReport {
    /// Focused, read-only audit of 1..=1000 selected non-genesis heights.
    /// The canonical parent immediately before `start` is also read and verified.
    /// Existing JSON/PDF report loaders and exporters are intentionally separate.
    /// Use a stopped node or a stable RocksDB checkpoint; an external read-only
    /// handle cannot inspect another process's unflushed in-memory state.
    pub fn audit_integrity_range_with_path<P: AsRef<Path>>(
        db_path: P,
        start: u64,
        end: u64,
    ) -> Result<CanonicalIntegrityReport> {
        let count = end.checked_sub(start).and_then(|span| span.checked_add(1));
        let Some(count) = count.filter(|count| start > 0 && *count <= MAX_INTEGRITY_AUDIT_BLOCKS)
        else {
            return Err(ErrorDetection::ValidationError {
                message: "Integrity range must start at height 1 or later, end >= start, and contain at most 1000 blocks.".to_string(),
                tx_id: None,
            });
        };
        let path = db_path.as_ref();
        let options = Options::default();
        // Open existing CFs, including partial/legacy databases. A missing required
        // CF becomes explicit incomplete evidence at each affected height.
        let names = DB::list_cf(&options, path).map_err(|error| ErrorDetection::DatabaseError {
            details: format!("List integrity audit CFs at {}: {error}", path.display()),
        })?;
        let database =
            DB::open_cf_for_read_only(&options, path, &names, false).map_err(|error| {
                ErrorDetection::DatabaseError {
                    details: format!(
                        "Open integrity audit DB read-only at {}: {error}",
                        path.display()
                    ),
                }
            })?;
        let snapshot = database.snapshot();
        let read = |location: &IntegrityLocation| -> IntegrityReadResult {
            let cf = database
                .cf_handle(&location.column_family)
                .ok_or_else(|| format!("Missing column family: {}", location.column_family))?;
            let key = hex::decode(&location.key_hex).map_err(|error| error.to_string())?;
            snapshot.get_cf(cf, key).map_err(|error| error.to_string())
        };
        let mut report = CanonicalIntegrityReport {
            schema_version: 1, database_path: path.display().to_string(),
            generated_at_unix_secs: Utc::now().timestamp(),
            read_consistency: "single_read_only_rocksdb_snapshot".to_string(),
            start, end, parent_boundary_height: start.saturating_sub(1), checked_blocks: count,
            passed_blocks: 0, failed_blocks: 0, incomplete_blocks: 0,
            status: IntegrityStatus::Passed, first_failure_height: None, first_problem_height: None,
            failed_heights: Vec::new(), heights_with_incomplete_checks: Vec::new(),
            passed_ranges: Vec::new(), problematic_blocks: Vec::new(),
            scope: vec![
                "Stored block/header structure and existing block hash algorithm".to_string(),
                "Canonical height/hash and decoded block projection consistency".to_string(),
                "Canonical parent hash and deterministic parent timestamp validation".to_string(),
                "Canonical height/hash batch byte equality, batch index, and recomputed Merkle commitments".to_string(),
            ],
            limitations: vec![
                "A pass establishes only the listed local consistency checks, not network consensus or historical cause.".to_string(),
                "Signature cryptography, transaction economics/rewards, full consensus proof validation, and account state replay are not checked.".to_string(),
                "Block::compute_block_hash does not commit every header field; structural checks do not prove authenticity of all metadata.".to_string(),
                "Side branches, optional legacy batch aliases, and fork-status metadata are outside this canonical audit.".to_string(),
                "Snapshot reflects this read-only handle's persisted view; audit a stopped node or stable checkpoint for authoritative results.".to_string(),
                "Non-atomic writes interrupted before this snapshot may appear as inconsistent records; cause requires additional evidence.".to_string(),
            ],
        };
        for height in start..=end {
            let mut block_report = audit_integrity_height(&read, height);
            block_report.finish();
            report.include(block_report);
        }
        Ok(report)
    }
}

fn audit_integrity_height(
    read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
    height: u64,
) -> IntegrityBlockReport {
    let mut report = IntegrityBlockReport::new(height);
    let canonical = report.canonical_hash(read, height);
    let block_location = IntegrityLocation::block(height);
    let projected = report.block(read, &block_location, height, canonical.as_ref());
    let indexed_location = canonical.as_ref().map(|hash| {
        IntegrityLocation::new(GlobalConfiguration::BLOCK_TO_HASH_COLUMN_NAME, hash, None)
    });
    let indexed = indexed_location
        .as_ref()
        .and_then(|location| report.block(read, location, height, canonical.as_ref()));
    match (
        projected.as_ref(),
        indexed.as_ref(),
        indexed_location.as_ref(),
    ) {
        (Some(projected_block), Some(indexed_block), Some(location)) => {
            report.compare("canonical_block_projection_mismatch",
                "Decoded blocks must match in every field; accepted zero storage padding is ignored.",
                serde_json::json!(true), serde_json::json!(projected_block == indexed_block),
                &[location.clone(), block_location.clone()]);
        }
        _ => report.incomplete(
            "canonical_block_projection_mismatch",
            "Both height-indexed and canonical hash-indexed blocks are required.",
            &[IntegrityLocation::canonical(height), block_location.clone()],
        ),
    }
    // Verify parent block identity/structure/hash independently of its batch.
    // A parent batch failure alone need not prevent the child link from passing.
    audit_integrity_parent(
        read,
        &mut report,
        projected.as_ref(),
        indexed.as_ref(),
        indexed_location.as_ref(),
    );

    let batch_location = IntegrityLocation::batch(height);
    let projected_batch = report.read(read, &batch_location);
    if let Some(bytes) = projected_batch.as_ref() {
        let mut targets = vec![(&block_location, projected.as_ref())];
        if let Some(location) = indexed_location.as_ref() {
            targets.push((location, indexed.as_ref()));
        }
        report.batch(bytes, &batch_location, height, &targets);
    } else {
        report.incomplete(
            "merkle_mismatch",
            "Canonical height batch is unavailable.",
            std::slice::from_ref(&batch_location),
        );
    }
    let hash_batch_location = canonical.as_ref().map(|hash| {
        IntegrityLocation::new(
            GlobalConfiguration::BATCH_BY_BLOCK_HASH_COLUMN_NAME,
            hash,
            None,
        )
    });
    let hash_batch = hash_batch_location
        .as_ref()
        .and_then(|location| report.read(read, location));
    if let (Some(bytes), Some(location), Some(header_location)) = (
        hash_batch.as_ref(),
        hash_batch_location.as_ref(),
        indexed_location.as_ref(),
    ) {
        report.batch(
            bytes,
            location,
            height,
            &[
                (header_location, indexed.as_ref()),
                (&block_location, projected.as_ref()),
            ],
        );
    } else {
        report.incomplete(
            "hash_batch_merkle_verification",
            "Canonical hash batch or its lookup hash is unavailable.",
            &[IntegrityLocation::canonical(height)],
        );
    }
    match (
        projected_batch.as_ref(),
        hash_batch.as_ref(),
        hash_batch_location.as_ref(),
    ) {
        (Some(projected_bytes), Some(hash_bytes), Some(location)) => {
            report.compare("canonical_batch_projection_mismatch",
                "Canonical height batch must contain exactly the bytes stored for the canonical block hash. Values identify the complete stored records.",
                serde_json::json!({"byte_length": hash_bytes.len(), "blake3_256": blake3::hash(hash_bytes).to_hex().to_string()}),
                serde_json::json!({"byte_length": projected_bytes.len(), "blake3_256": blake3::hash(projected_bytes).to_hex().to_string()}),
                &[location.clone(), batch_location.clone()]);
            // Compare the bytes themselves as well; fingerprints are diagnostic only.
            report.compare(
                "canonical_batch_bytes_mismatch",
                "Exact byte comparison of both canonical batch records.",
                serde_json::json!(true),
                serde_json::json!(projected_bytes == hash_bytes),
                &[location.clone(), batch_location],
            );
        }
        _ => report.incomplete(
            "canonical_batch_projection_mismatch",
            "Both canonical batch records are required.",
            &[IntegrityLocation::canonical(height), batch_location],
        ),
    }
    report
}

fn audit_integrity_parent(
    read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
    report: &mut IntegrityBlockReport,
    projected: Option<&Block>,
    indexed: Option<&Block>,
    indexed_location: Option<&IntegrityLocation>,
) {
    let parent_height = report.height.saturating_sub(1);
    let mut parent = IntegrityBlockReport::new(parent_height);
    let parent_hash = parent.canonical_hash(read, parent_height);
    let parent_location = IntegrityLocation::block(parent_height);
    let parent_block = parent.block(read, &parent_location, parent_height, parent_hash.as_ref());
    let parent_indexed_location = parent_hash.as_ref().map(|hash| {
        IntegrityLocation::new(GlobalConfiguration::BLOCK_TO_HASH_COLUMN_NAME, hash, None)
    });
    let parent_indexed = parent_indexed_location
        .as_ref()
        .and_then(|location| parent.block(read, location, parent_height, parent_hash.as_ref()));
    if let (Some(by_height), Some(by_hash), Some(location)) = (
        parent_block.as_ref(),
        parent_indexed.as_ref(),
        parent_indexed_location.as_ref(),
    ) {
        parent.compare(
            "canonical_block_projection_mismatch",
            "Parent block projections must agree.",
            serde_json::json!(true),
            serde_json::json!(by_height == by_hash),
            &[parent_location.clone(), location.clone()],
        );
    } else {
        parent.incomplete(
            "canonical_block_projection_mismatch",
            "Parent block projection unavailable.",
            std::slice::from_ref(&parent_location),
        );
    }
    parent.finish();
    // Parent failures are dependencies of this height, not fabricated failures
    // of the child's data. Preserve their full evidence with a parent prefix.
    if parent.status != IntegrityStatus::Passed {
        for mut check in parent.checks {
            check.check = format!("parent_evidence.{}", check.check);
            if check.status == IntegrityStatus::Failed {
                check.status = IntegrityStatus::Incomplete;
            }
            report.checks.push(check);
        }
    }
    report.record_check("parent_block_integrity",
        if parent.status == IntegrityStatus::Passed { IntegrityStatus::Passed } else { IntegrityStatus::Incomplete },
        "Parent identity, structure, hash, and block projections must be verified before trusting its timestamp.",
        serde_json::json!("passed"), serde_json::json!(parent.status),
        &[IntegrityLocation::canonical(parent_height), parent_location.clone()]);
    report.records.extend(parent.records);
    let child_location = IntegrityLocation::block(report.height);
    for (child, location) in [
        (projected, Some(&child_location)),
        (indexed, indexed_location),
    ] {
        let (Some(child), Some(location)) = (child, location) else {
            report.incomplete(
                "parent_continuity",
                "Child block is unavailable.",
                std::slice::from_ref(&child_location),
            );
            continue;
        };
        if let Some(hash) = parent_hash.as_ref() {
            report.compare(
                "parent_hash_mismatch",
                "Child must reference the canonical hash at the preceding height.",
                serde_json::json!(hex::encode(hash)),
                serde_json::json!(hex::encode(child.metadata.previous_hash)),
                &[
                    IntegrityLocation::canonical(parent_height),
                    location.clone(),
                ],
            );
        } else {
            report.incomplete(
                "parent_hash_mismatch",
                "Parent canonical mapping is unavailable.",
                &[
                    IntegrityLocation::canonical(parent_height),
                    location.clone(),
                ],
            );
        }
        if parent.status == IntegrityStatus::Passed {
            if let Some(verified_parent) = parent_block.as_ref() {
                report.outcome(
                    "parent_timestamp_invalid",
                    crate::utility::time_policy::TimePolicy::validate_parent_timestamp_order(
                        child.metadata.timestamp,
                        verified_parent.metadata.timestamp,
                    ),
                    &[parent_location.clone(), location.clone()],
                );
            }
        } else {
            report.incomplete("parent_timestamp_invalid", "Parent identity/structure/hash could not be verified; timestamp comparison is not authoritative.",
                &[parent_location.clone(), location.clone()]);
        }
    }
}

impl CanonicalIntegrityReport {
    fn include(&mut self, block: IntegrityBlockReport) {
        if block
            .checks
            .iter()
            .any(|check| check.status == IntegrityStatus::Incomplete)
        {
            self.heights_with_incomplete_checks.push(block.height);
        }
        match block.status {
            IntegrityStatus::Passed => {
                self.passed_blocks = self.passed_blocks.saturating_add(1);
                if let Some(range) = self.passed_ranges.last_mut()
                    && range.end.checked_add(1) == Some(block.height)
                {
                    range.end = block.height;
                } else {
                    self.passed_ranges.push(IntegrityPassedRange {
                        start: block.height,
                        end: block.height,
                    });
                }
                return;
            }
            IntegrityStatus::Failed => {
                self.failed_blocks = self.failed_blocks.saturating_add(1);
                self.failed_heights.push(block.height);
                if self.first_failure_height.is_none() {
                    self.first_failure_height = Some(block.height);
                }
                self.status = IntegrityStatus::Failed;
            }
            IntegrityStatus::Incomplete => {
                self.incomplete_blocks = self.incomplete_blocks.saturating_add(1);
                if self.status == IntegrityStatus::Passed {
                    self.status = IntegrityStatus::Incomplete;
                }
            }
        }
        if self.first_problem_height.is_none() {
            self.first_problem_height = Some(block.height);
        }
        self.problematic_blocks.push(block);
    }
}
/* ───────────────── Option 4: historical validation ───────────────── */

pub use historical_audit::{ChainProgressReport, HistoricalAuditOptions, HistoricalAuditReport};

/// Kept in this file so Options 1–3 and the module tree remain unchanged.
mod historical_audit {
    use super::{
        AuditReport, CanonicalIntegrityReport, IntegrityBlockReport, IntegrityLocation,
        IntegrityReadResult, IntegrityStatus, MAX_INTEGRITY_AUDIT_BLOCKS, Result,
        audit_integrity_height,
    };
    use crate::blockchain::block_002_blocks::Block;
    use crate::blockchain::halving_schedule::RewardHalving;
    use crate::blockchain::transaction_004_tx_kind::TxKind;
    use crate::blockchain::transaction_005_tx_account_tree::InnerTree;
    use crate::blockchain::transaction_005_tx_batch::TransactionBatch;
    use crate::blockchain::transaction_006_tx_account_tree_guards::{
        AccountGuard, ApplyContext, ApplyMode,
    };
    use crate::blockchain::validation::BlockchainValidation;
    use crate::consensus::por_002_puzzle_engine::PorPuzzleEngine;
    use crate::consensus::por_005_time_management::{TimeConfig, TimeManager};
    use crate::consensus::por_007_leader_schedule::{CommitteeSnapshot, LeaderSchedule};
    use crate::consensus::por_008_validator_lifecycle::{ValidatorLifecycle, ValidatorMeta};
    use crate::utility::alpha_001_global_configuration::GlobalConfiguration;
    use crate::utility::alpha_002_error_detection_system::ErrorDetection;
    use crate::utility::alpha_003_detection_system::DetectionSystem;
    use crate::utility::helper::canon_wallet_id_checked;
    use rust_rocksdb::{DB, Options};
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    use std::path::Path;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct HistoricalAuditOptions {
        /// Explicit work limit: history is replayed from genesis through end.
        pub max_replay_height: u64,
    }

    impl Default for HistoricalAuditOptions {
        fn default() -> Self {
            Self {
                max_replay_height: 100_000,
            }
        }
    }

    #[derive(Debug, Serialize)]
    pub struct HistoricalAuditReport {
        pub schema_version: u32,
        pub audit_kind: String,
        /// PASS requires complete retained checks and replay through replay_end.
        /// FAIL also covers unavailable required evidence; diagnostics distinguish it
        /// from a demonstrated rule violation.
        pub status: IntegrityStatus,
        pub selected: CanonicalIntegrityReport,
        pub replay_start: u64,
        pub replay_end: u64,
        pub replayed_through: Option<u64>,
        pub first_replay_blocker: Option<u64>,
        /// Failures before the selected range are retained as dependencies.
        pub history_problems: Vec<IntegrityBlockReport>,
        /// Incomplete pre-range heights are compacted; failures retain detail.
        pub history_incomplete_ranges: Vec<super::IntegrityPassedRange>,
        pub history_incomplete_blocks: u64,
        pub replay_account_count: usize,
        pub replay_validator_count: usize,
        pub replay_nft_count: usize,
        pub replay_total_issued_micro: u64,
        pub replay_rewards_issued_micro: u64,
        pub replay_balances_blake3_256: String,
        pub replay_sequences: BTreeMap<String, u64>,
    }

    struct Replay {
        accounts: InnerTree,
        validators: BTreeMap<String, ValidatorMeta>,
        nft_owners: BTreeMap<[u8; 64], String>,
        time: Option<TimeManager>,
        previous_timestamp: Option<u64>,
        blocker: Option<u64>,
        through: Option<u64>,
    }

    impl Replay {
        fn new() -> Self {
            Self {
                accounts: InnerTree::empty(),
                validators: BTreeMap::new(),
                nft_owners: BTreeMap::new(),
                time: None,
                previous_timestamp: None,
                blocker: None,
                through: None,
            }
        }

        fn block_at(&mut self, height: u64) {
            if self.blocker.is_none() {
                self.blocker = Some(height);
            }
        }
    }

    fn invalid(message: impl Into<String>) -> ErrorDetection {
        ErrorDetection::ValidationError {
            message: message.into(),
            tx_id: None,
        }
    }

    fn summary(path: &Path, start: u64, end: u64, count: u64) -> CanonicalIntegrityReport {
        CanonicalIntegrityReport {
            schema_version: 1, database_path: path.display().to_string(),
            generated_at_unix_secs: chrono::Utc::now().timestamp(),
            read_consistency: "single_read_only_rocksdb_snapshot".to_string(),
            start, end, parent_boundary_height: start.saturating_sub(1), checked_blocks: count,
            passed_blocks: 0, failed_blocks: 0, incomplete_blocks: 0,
            status: IntegrityStatus::Passed, first_failure_height: None, first_problem_height: None,
            failed_heights: Vec::new(), heights_with_incomplete_checks: Vec::new(),
            passed_ranges: Vec::new(), problematic_blocks: Vec::new(),
            scope: vec![
                "Option 3 canonical integrity checks plus historical checks below".to_string(),
                "Committed puzzle verification, reward schedule/sum/eligibility, batch and transaction structure".to_string(),
                "Historical validator lifecycle, deterministic leader and timestamp schedule".to_string(),
                "In-memory AccountGuard balance/supply replay and NFT ownership transitions from genesis".to_string(),
            ],
            limitations: vec![
                "Rules are those compiled into this executable; historical protocol-version changes are not inferred.".to_string(),
                "Local block zero is the replay anchor, not an independently authenticated network checkpoint.".to_string(),
                "Balance replay follows AccountModelTree::reload_from_db_to_height: empty initial balances plus any stored genesis batch.".to_string(),
                "Replay does not compare against a separate live account/NFT database or a committed state root.".to_string(),
                "Use a stopped node or stable checkpoint. No source database records are written.".to_string(),
            ],
        }
    }

    /// Option 4 entry point. The callback reports (current height, final height).
    /// It must not modify the audited database. Range bounds limit output;
    /// historical state always starts at block zero, never at arbitrary balances.
    impl AuditReport {
        pub fn audit_historical_range_with_path<P: AsRef<Path>>(
            db_path: P,
            start: u64,
            end: u64,
            settings: &HistoricalAuditOptions,
        ) -> Result<HistoricalAuditReport> {
            Self::audit_historical_range_with_progress(db_path, start, end, settings, |_, _| {})
        }

        pub fn audit_historical_range_with_progress<P: AsRef<Path>>(
            db_path: P,
            start: u64,
            end: u64,
            settings: &HistoricalAuditOptions,
            mut progress: impl FnMut(u64, u64),
        ) -> Result<HistoricalAuditReport> {
            let count = end
                .checked_sub(start)
                .and_then(|span| span.checked_add(1))
                .filter(|count| start > 0 && *count <= MAX_INTEGRITY_AUDIT_BLOCKS)
                .ok_or_else(|| invalid("Select 1..=1000 blocks starting at height 1 or later."))?;
            if end > settings.max_replay_height || settings.max_replay_height > 10_000_000 {
                return Err(invalid(
                    "End exceeds the explicit replay limit, or replay limit exceeds 10000000.",
                ));
            }
            let path = db_path.as_ref();
            let options = Options::default();
            let names = DB::list_cf(&options, path).map_err(super::to_io)?;
            let database =
                DB::open_cf_for_read_only(&options, path, &names, false).map_err(super::to_io)?;
            let snapshot = database.snapshot();
            let read = |location: &IntegrityLocation| -> IntegrityReadResult {
                let cf = database
                    .cf_handle(&location.column_family)
                    .ok_or_else(|| format!("Missing column family: {}", location.column_family))?;
                let key = hex::decode(&location.key_hex).map_err(|error| error.to_string())?;
                snapshot.get_cf(cf, key).map_err(|error| error.to_string())
            };
            replay_snapshot(&read, path, start, end, end, count, &mut progress)
                .map(|(report, _)| report)
        }
    }

    // Shared by options 4 and 5. All reads use the caller's single snapshot.
    fn replay_snapshot(
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        path: &Path,
        start: u64,
        end: u64,
        selected_end: u64,
        count: u64,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<(HistoricalAuditReport, Replay)> {
        let mut output = HistoricalAuditReport {
            schema_version: 3,
            audit_kind: "historical_rules_and_state".to_string(),
            status: IntegrityStatus::Failed,
            selected: summary(path, start, selected_end, count),
            replay_start: 0,
            replay_end: end,
            replayed_through: None,
            first_replay_blocker: None,
            history_problems: Vec::new(),
            history_incomplete_ranges: Vec::new(),
            history_incomplete_blocks: 0,
            replay_account_count: 0,
            replay_validator_count: 0,
            replay_nft_count: 0,
            replay_total_issued_micro: 0,
            replay_rewards_issued_micro: 0,
            replay_balances_blake3_256: String::new(),
            replay_sequences: BTreeMap::new(),
        };
        let mut replay = Replay::new();
        for height in 0..=end {
            let mut findings = if height == 0 {
                IntegrityBlockReport::new(0)
            } else {
                audit_integrity_height(&read, height)
            };
            let canonical = findings.canonical_hash(&read, height);
            let location = canonical.as_ref().map(|hash| {
                IntegrityLocation::new(GlobalConfiguration::BLOCK_TO_HASH_COLUMN_NAME, hash, None)
            });
            let block = location
                .as_ref()
                .and_then(|record| findings.block(&read, record, height, canonical.as_ref()));
            if height == 0 {
                let projected_location = IntegrityLocation::block(0);
                let projected = findings.block(&read, &projected_location, 0, canonical.as_ref());
                if let (Some(by_height), Some(by_hash)) = (projected.as_ref(), block.as_ref()) {
                    findings.compare(
                        "genesis_block_projection_mismatch",
                        "Genesis block projections must agree.",
                        serde_json::json!(true),
                        serde_json::json!(by_height == by_hash),
                        std::slice::from_ref(&projected_location),
                    );
                    findings.compare(
                        "genesis_parent_nonzero",
                        "Genesis validation requires the zero parent hash.",
                        serde_json::json!(hex::encode([0u8; 64])),
                        serde_json::json!(hex::encode(by_hash.metadata.previous_hash)),
                        std::slice::from_ref(&projected_location),
                    );
                }
            }
            let batch = load_batch(&read, &mut findings, canonical.as_ref(), height);
            // Only structurally consistent canonical data may advance replay.
            findings.finish();
            let storage_ok = findings.status == IntegrityStatus::Passed;
            match (block.as_ref(), location.as_ref()) {
                (Some(block), Some(location)) if height == 0 => {
                    if storage_ok {
                        initialize_replay(
                            &mut replay,
                            block,
                            batch.as_ref(),
                            &mut findings,
                            location,
                        );
                    } else {
                        findings.incomplete(
                            "genesis_replay_blocked",
                            "Genesis storage evidence is incomplete or invalid.",
                            std::slice::from_ref(location),
                        );
                    }
                }
                (Some(block), Some(location)) => {
                    check_independent(block, batch.as_ref(), &mut findings, location);
                    if replay.blocker.is_none() && storage_ok {
                        check_historical(
                            block,
                            batch.as_ref(),
                            &mut replay,
                            &mut findings,
                            location,
                        );
                    } else {
                        findings.incomplete("historical_state_dependency",
                                "History or current canonical data is unavailable/inconsistent; no invented state is used.",
                                std::slice::from_ref(location));
                    }
                }
                _ => findings.incomplete(
                    "historical_block_unavailable",
                    "Cannot validate this block without canonical block bytes.",
                    &[IntegrityLocation::canonical(height)],
                ),
            }
            findings.finish();
            // Unavailable required evidence cannot advance a successful replay.
            if !storage_ok || findings.status != IntegrityStatus::Passed || block.is_none() {
                replay.block_at(height);
            }
            if height < start || height > selected_end {
                if findings
                    .checks
                    .iter()
                    .any(|check| check.status == IntegrityStatus::Incomplete)
                {
                    output.history_incomplete_blocks =
                        output.history_incomplete_blocks.saturating_add(1);
                    if let Some(range) = output.history_incomplete_ranges.last_mut()
                        && range.end.checked_add(1) == Some(height)
                    {
                        range.end = height;
                    } else {
                        output
                            .history_incomplete_ranges
                            .push(super::IntegrityPassedRange {
                                start: height,
                                end: height,
                            });
                    }
                }
                if findings.status == IntegrityStatus::Failed
                    || replay.blocker == Some(height)
                    || (findings.status == IntegrityStatus::Incomplete
                        && output.history_problems.is_empty())
                {
                    output.history_problems.push(findings);
                }
            } else {
                output.selected.include(findings);
            }
            progress(height, end);
        }
        output.replayed_through = replay.through;
        output.first_replay_blocker = replay.blocker;
        output.replay_account_count = replay.accounts.balances.len();
        output.replay_sequences = replay
            .accounts
            .sequences
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        output.replay_validator_count = replay.validators.len();
        output.replay_nft_count = replay.nft_owners.len();
        output.replay_total_issued_micro = replay.accounts.total_issued_micro;
        output.replay_rewards_issued_micro = replay.accounts.rewards_issued_micro;
        let sorted: BTreeMap<&String, &u64> = replay.accounts.balances.iter().collect();
        let bytes = postcard::to_allocvec(&sorted).map_err(super::to_io)?;
        output.replay_balances_blake3_256 = blake3::hash(&bytes).to_hex().to_string();
        output.status = historical_result(&output);
        Ok((output, replay))
    }

    #[derive(Debug)]
    pub struct ChainProgressReport {
        pub schema_version: u32,
        pub audit_kind: String,
        pub database_path: String,
        pub generated_at_unix_secs: i64,
        pub read_consistency: String,
        pub compiled_policy: serde_json::Value,
        /// Overall readiness is never PASS without live runtime evidence.
        pub status: IntegrityStatus,
        pub persisted_checks_status: IntegrityStatus,
        pub tip_height: Option<u64>,
        pub tip_hash: Option<String>,
        pub next_height: Option<u64>,
        pub findings: IntegrityBlockReport,
        pub historical: Option<HistoricalAuditReport>,
        pub validators: Vec<serde_json::Value>,
        pub committee_projection_without_renewals: Vec<serde_json::Value>,
        pub warnings: Vec<String>,
        pub not_tested: Vec<String>,
        pub limitations: Vec<String>,
    }

    impl ChainProgressReport {
        fn new(path: &Path) -> Self {
            Self {
                schema_version: 4,
                audit_kind: "block_diagnostics".into(),
                database_path: path.display().to_string(),
                generated_at_unix_secs: chrono::Utc::now().timestamp(),
                read_consistency: "single_read_only_rocksdb_snapshot".into(),
                compiled_policy: serde_json::json!({
                    "block_interval_secs":GlobalConfiguration::BLOCK_CREATION_INTERVAL_SECS,
                    "failover_window_secs":GlobalConfiguration::FAILOVER_WINDOW_SECS,
                    "lease_blocks":GlobalConfiguration::CANONICAL_LEASE_BLOCKS,
                    "configured_renew_interval_blocks":GlobalConfiguration::CANONICAL_RENEW_INTERVAL_BLOCKS,
                    "build_slack_secs":GlobalConfiguration::FAILOVER_BUILD_SLACK_SECS,
                    "interpretation":"compiled rules; compare with the rules used to build this chain"
                }),
                status: IntegrityStatus::Incomplete,
                persisted_checks_status: IntegrityStatus::Incomplete,
                tip_height: None, tip_hash: None, next_height: None,
                findings: IntegrityBlockReport::new(0), historical: None,
                validators: Vec::new(), committee_projection_without_renewals: Vec::new(),
                warnings: Vec::new(),
                not_tested: vec![
                    "Live peer identities, connectivity, canonical-peer quorum and sync gates".into(),
                    "Live in-memory validator cache, mempool contents and renewal delivery".into(),
                    "Scheduler latency, lock contention, failover execution and last mint rejection".into(),
                    "End-to-end puzzle solving, signing, block publication and remote acceptance".into(),
                    "Disk capacity, write/flush success, network clock agreement and future availability".into(),
                ],
                limitations: vec![
                    "Read-only: use a stable RocksDB checkpoint or a stopped-node database; do not copy a running database directory as if it were a checkpoint.".into(),
                    "Rules are from this executable; use the protocol configuration matching the audited chain. Local genesis is not independently authenticated.".into(),
                    "PASS applies only to performed persisted checks. Overall readiness remains INCOMPLETE without runtime evidence; this audit cannot prove that a stall will never occur.".into(),
                    "Expiry projections assume no subsequent renewals, joins or exits. They are conditional risk indicators, not predictions of actual network failure.".into(),
                    "Stored validator snapshot comparison does not inspect a running miner's in-memory cache. Side branches and optional indexes are outside this audit.".into(),
                ],
            }
        }

        fn finish(&mut self) {
            self.findings.finish();
            self.persisted_checks_status = self.findings.status;
            self.status = if self.persisted_checks_status == IntegrityStatus::Failed {
                IntegrityStatus::Failed
            } else {
                IntegrityStatus::Incomplete
            };
        }
    }

    fn read_height(
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        findings: &mut IntegrityBlockReport,
        key: &str,
    ) -> Option<u64> {
        let location = IntegrityLocation::new(
            GlobalConfiguration::GLOBAL_COLUMN_NAME,
            key.as_bytes(),
            Some(key.into()),
        );
        let bytes = findings.read(read, &location)?;
        match <[u8; 8]>::try_from(bytes.as_slice()) {
            Ok(value) => Some(u64::from_be_bytes(value)),
            Err(_) => {
                findings.compare(
                    "tip_metadata_encoding",
                    "Height metadata must be exactly eight big-endian bytes.",
                    serde_json::json!(8),
                    serde_json::json!(bytes.len()),
                    &[location],
                );
                None
            }
        }
    }

    impl AuditReport {
        pub fn audit_chain_progress_with_path<P: AsRef<Path>>(
            db_path: P,
            settings: &HistoricalAuditOptions,
            select_range: impl FnOnce(u64) -> Result<(u64, u64)>,
            mut progress: impl FnMut(u64, u64),
        ) -> Result<ChainProgressReport> {
            if settings.max_replay_height > 10_000_000 {
                return Err(invalid("Replay limit exceeds 10000000."));
            }
            let path = db_path.as_ref();
            let options = Options::default();
            let names = DB::list_cf(&options, path).map_err(super::to_io)?;
            let database =
                DB::open_cf_for_read_only(&options, path, &names, false).map_err(super::to_io)?;
            let snapshot = database.snapshot();
            let read = |location: &IntegrityLocation| -> IntegrityReadResult {
                let cf = database
                    .cf_handle(&location.column_family)
                    .ok_or_else(|| format!("Missing column family: {}", location.column_family))?;
                let key = hex::decode(&location.key_hex).map_err(|e| e.to_string())?;
                snapshot.get_cf(cf, key).map_err(|e| e.to_string())
            };
            let mut tip_probe = IntegrityBlockReport::new(0);
            let range = match read_height(&read, &mut tip_probe, "tip_height") {
                Some(tip) => Some(select_range(tip)?),
                None => None, // Preserve failed/incomplete metadata evidence in the report.
            };
            audit_progress_snapshot(&read, path, settings, range, &mut progress)
        }
    }

    fn audit_progress_snapshot(
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        path: &Path,
        settings: &HistoricalAuditOptions,
        selected_range: Option<(u64, u64)>,
        progress: impl FnMut(u64, u64),
    ) -> Result<ChainProgressReport> {
        let mut out = ChainProgressReport::new(path);
        let Some(tip) = read_height(read, &mut out.findings, "tip_height") else {
            out.findings.incomplete(
                "next_height_dependency",
                "Cannot select a next height without readable tip metadata.",
                &[],
            );
            out.finish();
            return Ok(out);
        };
        out.tip_height = Some(tip);
        out.findings.height = tip;
        if let Some(latest) = read_height(read, &mut out.findings, "latest_block_index") {
            out.findings.compare(
                "tip_pointer_agreement",
                "Legacy tip pointers must agree.",
                serde_json::json!(tip),
                serde_json::json!(latest),
                &[],
            );
        }
        let next = tip.checked_add(1);
        out.next_height = next;
        out.findings.compare(
            "next_height_representable",
            "The next height must not overflow.",
            serde_json::json!(true),
            serde_json::json!(next.is_some()),
            &[],
        );
        let hash = out.findings.canonical_hash(read, tip);
        out.tip_hash = hash.map(hex::encode);
        let location = IntegrityLocation::new(
            GlobalConfiguration::CANONICAL_CHAIN_VIEW_COLUMN_NAME,
            b"canonical_tip_view",
            Some("canonical_tip_view".into()),
        );
        if let Some(bytes) = out.findings.read(read, &location) {
            match crate::storage::rocksdb_006_manager_ext::CanonicalTipView::from_bytes(&bytes) {
                Ok(view) => {
                    out.findings.compare(
                        "canonical_tip_height",
                        "Canonical and legacy tip heights must agree.",
                        serde_json::json!(tip),
                        serde_json::json!(view.tip_height),
                        std::slice::from_ref(&location),
                    );
                    if let Some(hash) = hash {
                        out.findings.compare(
                            "canonical_tip_hash",
                            "Tip hash must agree with the canonical height mapping.",
                            serde_json::json!(hex::encode(hash)),
                            serde_json::json!(hex::encode(view.tip_hash)),
                            &[location],
                        );
                    }
                }
                Err(error) => out
                    .findings
                    .outcome("canonical_tip_decode", Err(error), &[location]),
            }
        }
        // Check the actual parent even when the operator's replay budget is exceeded.
        let parent = out
            .findings
            .block(read, &IntegrityLocation::block(tip), tip, hash.as_ref());
        if let Some(hash) = hash {
            let by_hash =
                IntegrityLocation::new(GlobalConfiguration::BLOCK_TO_HASH_COLUMN_NAME, &hash, None);
            if let (Some(a), Some(b)) = (
                parent.as_ref(),
                out.findings.block(read, &by_hash, tip, Some(&hash)),
            ) {
                out.findings.compare(
                    "next_parent_projection",
                    "Both lookup paths must return the identical next-block parent.",
                    serde_json::json!(true),
                    serde_json::json!(*a == b),
                    &[by_hash],
                );
            }
        }
        if tip > settings.max_replay_height {
            out.findings.incomplete("replay_budget", "Tip exceeds the explicit replay limit. No partial registry is presented as complete.", &[]);
            out.finish();
            return Ok(out);
        }
        // Selected block diagnostics and current-tip readiness are separate.
        // Replay all dependencies through the actual tip so registry comparison
        // and next-block eligibility never use stale selected-end state.
        let (start, selected_end) = selected_range.unwrap_or_else(|| {
            (
                if tip == 0 {
                    0
                } else {
                    tip.saturating_sub(999).max(1)
                },
                tip,
            )
        });
        validate_diagnostic_range(start, selected_end, tip)?;
        let (history, replay) = replay_snapshot(
            read,
            path,
            start,
            tip,
            selected_end,
            selected_end.saturating_sub(start).saturating_add(1),
            progress,
        )?;
        let ready = history.status == IntegrityStatus::Passed
            && replay.through == Some(tip)
            && replay.blocker.is_none();
        let proven_failure = history.selected.failed_blocks > 0
            || history
                .history_problems
                .iter()
                .any(|b| b.status == IntegrityStatus::Failed);
        out.findings.record_check("complete_canonical_replay",
            if ready { IntegrityStatus::Passed } else if proven_failure { IntegrityStatus::Failed } else { IntegrityStatus::Incomplete },
            "Reuses integrity, historical rules, accounts, rewards, NFT and validator replay from option 4 in this same snapshot.",
            serde_json::json!({"through":tip,"blocker":null}),
            serde_json::json!({"through":replay.through,"blocker":replay.blocker}), &[]);
        out.historical = Some(history);
        if !ready {
            out.findings.incomplete("next_committee_dependency", "Canonical replay failed or is incomplete; do not infer eligibility from partial state.", &[]);
            out.finish();
            return Ok(out);
        }
        let state_location = IntegrityLocation::new(
            GlobalConfiguration::STATE_COLUMN_NAME,
            b"validator_state_v1",
            Some("validator_state_v1".into()),
        );
        if let Some(bytes) = out.findings.read(read, &state_location) {
            match postcard::from_bytes::<BTreeMap<String, ValidatorMeta>>(&bytes) {
                Ok(stored) => out.findings.compare("persisted_validator_state_matches_replay",
                    "Persisted snapshot must equal canonical replay; this is not a live-cache comparison.",
                    serde_json::json!(true), serde_json::json!(stored == replay.validators), &[state_location]),
                Err(error) => out.findings.outcome("persisted_validator_state_decode", Err(invalid(error.to_string())), &[state_location]),
            }
        }
        if let (Some(next), Some(tm)) = (next, replay.time.as_ref()) {
            out.findings
                .outcome("compiled_timing_configuration", tm.cfg().validate(), &[]);
            let mut cfg = ValidatorLifecycle::config();
            cfg.activation_delay_blocks = tm.proposer_delay_blocks();
            cfg.validate()?;
            describe_committee(&mut out, &replay.validators, next, cfg)?;
            let reserve = GlobalConfiguration::FAILOVER_BUILD_SLACK_SECS
                .saturating_add(GlobalConfiguration::LOCAL_MINT_CLOCK_UNCERTAINTY_SECS);
            let budget = tm.failover_window_secs().checked_sub(reserve);
            out.findings.compare(
                "round_has_puzzle_and_build_budget",
                "Static producer budget at a round start; does not measure execution speed.",
                serde_json::json!(true),
                serde_json::json!(budget.is_some_and(|b| b > tm.puzzle_interval_secs())),
                &[],
            );
            out.findings.compare(
                "proposal_window_has_puzzle_and_build_budget",
                "Proposal window must leave room for puzzle duration and reserved assembly time.",
                serde_json::json!(true),
                serde_json::json!(
                    tm.proposal_deadline_secs() > tm.puzzle_interval_secs().saturating_add(reserve)
                ),
                &[],
            );
            if let Some(parent) = parent {
                out.warnings.push(format!("Snapshot tip timestamp={} (Unix seconds); report time={}. Snapshot age alone does not establish a live stall.", parent.metadata.timestamp, out.generated_at_unix_secs));
            }
        } else {
            out.findings.incomplete(
                "next_height_timing",
                "Next height or genesis-derived timing is unavailable.",
                &[],
            );
        }
        out.finish();
        Ok(out)
    }

    fn validate_diagnostic_range(start: u64, end: u64, tip: u64) -> Result<()> {
        let count = end.checked_sub(start).and_then(|n| n.checked_add(1));
        if end > tip || count.is_none_or(|n| n > MAX_INTEGRITY_AUDIT_BLOCKS) {
            return Err(invalid(format!(
                "Select an ordered range of at most {} stored blocks, ending at or below tip {}.",
                MAX_INTEGRITY_AUDIT_BLOCKS, tip
            )));
        }
        Ok(())
    }

    fn describe_committee(
        out: &mut ChainProgressReport,
        validators: &BTreeMap<String, ValidatorMeta>,
        next: u64,
        cfg: crate::consensus::por_008_validator_lifecycle::ValidatorLifecycleConfig,
    ) -> Result<()> {
        cfg.validate()?;
        let count = validators
            .values()
            .filter(|m| m.is_proposable_at(next, cfg))
            .count();
        out.findings.compare("next_height_has_canonical_proposer",
            "At least one canonically eligible proposer is necessary; live peer count is not a substitute.",
            serde_json::json!(true), serde_json::json!(count > 0), &[]);
        let threshold = crate::utility::helper::quorum_threshold_checked(count)?;
        for (wallet, meta) in validators {
            let expiry = meta.lease_expiry_height(cfg);
            let mut reasons = Vec::new();
            if next < meta.join_height {
                reasons.push("not_joined_at_target");
            }
            if !meta.not_explicitly_exited_at(next) {
                reasons.push("explicit_exit");
            }
            if !meta.within_lease_at(next, cfg) {
                reasons.push("lease_expired");
            }
            if meta.join_height != 0
                && next < meta.join_height.saturating_add(cfg.activation_delay_blocks)
            {
                reasons.push("activation_delay");
            }
            out.validators.push(serde_json::json!({
                "wallet":wallet, "canonical_record":meta,
                "eligible_next_height":meta.is_proposable_at(next,cfg), "exclusion_reasons":reasons,
                "lease_expiry_height":expiry, "remaining_height_steps_from_target":expiry.checked_sub(next),
                "last_valid_height_is_inclusive":true,
            }));
            if meta.is_proposable_at(next, cfg) && expiry.saturating_sub(next) <= 3 {
                out.warnings.push(format!("Validator {wallet} has at most three height steps of remaining lease after target {next}; confirm renewal inclusion."));
            }
        }
        for offset in [0u64, 1, 3, 7, 15, 30] {
            if let Some(height) = next.checked_add(offset) {
                let eligible = validators
                    .values()
                    .filter(|m| m.is_proposable_at(height, cfg))
                    .count();
                out.committee_projection_without_renewals.push(serde_json::json!({
                    "height":height,"eligible_proposers":eligible,
                    "required_runtime_participants_by_current_helper":crate::utility::helper::quorum_threshold_checked(eligible)?,
                    "assumption":"no new canonical renewals, joins or exits"
                }));
            }
        }
        out.warnings.push(format!("Target {next}: {count} canonical proposers; current quorum helper requires {threshold} live participants. Actual live quorum is NOT TESTED."));
        Ok(())
    }

    /// An unavailable check fails completion of the audit without claiming that
    /// unreadable data is proven corruption. Per-check diagnostics retain that distinction.
    fn historical_result(report: &HistoricalAuditReport) -> IntegrityStatus {
        let complete = report.selected.status == IntegrityStatus::Passed
            && report.selected.passed_blocks == report.selected.checked_blocks
            && report.selected.failed_blocks == 0
            && report.selected.incomplete_blocks == 0
            && report.selected.heights_with_incomplete_checks.is_empty()
            && report.selected.problematic_blocks.is_empty()
            && report.history_problems.is_empty()
            && report.history_incomplete_blocks == 0
            && report.history_incomplete_ranges.is_empty()
            && report.first_replay_blocker.is_none()
            && report.replayed_through == Some(report.replay_end);
        if complete {
            IntegrityStatus::Passed
        } else {
            IntegrityStatus::Failed
        }
    }

    fn load_batch(
        read: &impl Fn(&IntegrityLocation) -> IntegrityReadResult,
        report: &mut IntegrityBlockReport,
        canonical: Option<&[u8; 64]>,
        height: u64,
    ) -> Option<TransactionBatch> {
        let hash = canonical?;
        let location = IntegrityLocation::new(
            GlobalConfiguration::BATCH_BY_BLOCK_HASH_COLUMN_NAME,
            hash,
            None,
        );
        let bytes = if height == 0 {
            // Existing replay permits an absent genesis batch. A present height
            // projection without hash-bound data is not silently substituted.
            match read(&location) {
                Ok(Some(bytes)) => Some(bytes),
                Ok(None) => match read(&IntegrityLocation::batch(0)) {
                    Ok(None) => None,
                    Ok(Some(_)) => {
                        report.incomplete("genesis_batch_binding_missing",
                            "Genesis height batch exists without a hash-bound batch; initial balances are not inferred.",
                            &[location.clone(), IntegrityLocation::batch(0)]);
                        None
                    }
                    Err(error) => {
                        report.record_check(
                            "genesis_batch_read_error",
                            IntegrityStatus::Incomplete,
                            "Cannot establish genesis batch absence.",
                            serde_json::json!("readable"),
                            serde_json::json!(error),
                            &[IntegrityLocation::batch(0)],
                        );
                        None
                    }
                },
                Err(error) => {
                    report.record_check(
                        "genesis_batch_read_error",
                        IntegrityStatus::Incomplete,
                        "Cannot read the genesis batch.",
                        serde_json::json!("readable"),
                        serde_json::json!(error),
                        std::slice::from_ref(&location),
                    );
                    None
                }
            }
        } else {
            report.read(read, &location)
        }?;
        if height == 0 {
            let projected_location = IntegrityLocation::batch(0);
            if let Some(projected_bytes) = report.read(read, &projected_location) {
                report.compare(
                    "genesis_batch_projection_mismatch",
                    "Present genesis batch projections must contain identical bytes.",
                    serde_json::json!(hex::encode(blake3::hash(&bytes).as_bytes())),
                    serde_json::json!(hex::encode(blake3::hash(&projected_bytes).as_bytes())),
                    &[location.clone(), projected_location.clone()],
                );
                report.compare(
                    "genesis_batch_bytes_mismatch",
                    "Exact genesis batch byte equality.",
                    serde_json::json!(true),
                    serde_json::json!(bytes == projected_bytes),
                    &[location.clone(), projected_location],
                );
            }
        }
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > GlobalConfiguration::MAX_BLOCK_SIZE {
            report.record_check(
                "historical_batch_oversized",
                IntegrityStatus::Failed,
                "Batch exceeds the existing limit.",
                serde_json::json!(GlobalConfiguration::MAX_BLOCK_SIZE),
                serde_json::json!(bytes.len()),
                std::slice::from_ref(&location),
            );
            return None;
        }
        match TransactionBatch::deserialize(&bytes) {
            Ok(batch) => {
                report.records.push(super::IntegrityRecordEvidence {
                    location: location.clone(),
                    byte_length: bytes.len(),
                    stored_bytes_blake3_256: blake3::hash(&bytes).to_hex().to_string(),
                    decoded: None,
                });
                match serde_json::to_value(&batch) {
                    Ok(value) => report.decoded(&location, value),
                    Err(error) => report.incomplete(
                        "batch_evidence_serialization",
                        &error.to_string(),
                        std::slice::from_ref(&location),
                    ),
                }
                report.compare(
                    "historical_batch_height_mismatch",
                    "Hash-bound batch must match the requested height.",
                    serde_json::json!(height),
                    serde_json::json!(batch.index),
                    std::slice::from_ref(&location),
                );
                Some(batch)
            }
            Err(error) => {
                report.outcome(
                    "historical_batch_decode_error",
                    Err(error),
                    std::slice::from_ref(&location),
                );
                None
            }
        }
    }

    fn initialize_replay(
        replay: &mut Replay,
        block: &Block,
        batch: Option<&TransactionBatch>,
        findings: &mut IntegrityBlockReport,
        location: &IntegrityLocation,
    ) {
        let mut candidate = Replay::new();
        let result = (|| -> Result<()> {
            let founder = canon_wallet_id_checked(&block.miner)?;
            let event_time =
                crate::utility::time_policy::TimePolicy::canonical_event_timestamp_from_block(
                    "historical_audit.genesis",
                    block.metadata.timestamp,
                )?;
            let metadata = ValidatorLifecycle::founder_meta(event_time)?;
            candidate.validators.insert(founder, metadata);
            candidate.time = Some(TimeManager::new_checked(TimeConfig::from_genesis_ts(
                block.metadata.timestamp,
            ))?);
            candidate.accounts.has_tip = true;
            candidate.accounts.tip_height = 0;
            candidate.accounts.tip_hash = block.block_hash;
            candidate.accounts.prev_tip_hash = block.metadata.previous_hash;
            if let Some(batch) = batch {
                let context = ApplyContext {
                    mode: ApplyMode::Replay,
                    block_height: 0,
                    block_hash: block.block_hash,
                    previous_hash: block.metadata.previous_hash,
                    allow_duplicate_reward_in_batch: false,
                };
                AccountGuard::new().apply_batch_to_state(
                    &mut candidate.accounts,
                    batch,
                    &context,
                )?;
                update_registry(&mut candidate.validators, block, batch)?;
                apply_nfts(&mut candidate.nft_owners, block, batch)?;
            }
            candidate.previous_timestamp = Some(block.metadata.timestamp);
            candidate.through = Some(0);
            Ok(())
        })();
        if result.is_ok() {
            *replay = candidate;
        } else {
            replay.block_at(0);
        }
        findings.outcome(
            "genesis_replay_initialization",
            result,
            std::slice::from_ref(location),
        );
    }

    fn check_independent(
        block: &Block,
        batch: Option<&TransactionBatch>,
        report: &mut IntegrityBlockReport,
        location: &IntegrityLocation,
    ) {
        let records = std::slice::from_ref(location);
        report.outcome(
            "full_validation_metadata_invalid",
            BlockchainValidation::validate_block_metadata(&block.metadata, &DetectionSystem::new()),
            records,
        );
        match block.metadata.puzzle_proof.as_ref() {
            Some(proof) => {
                report.compare(
                    "puzzle_validator_mismatch",
                    "Committed proof must name the block proposer.",
                    serde_json::json!(block.miner),
                    serde_json::json!(proof.validator),
                    records,
                );
                let result = proof
                    .verify_with_engine_checked(&PorPuzzleEngine::from_globals())
                    .and_then(|valid| {
                        if valid {
                            Ok(())
                        } else {
                            Err(invalid("Puzzle engine rejected the committed proof."))
                        }
                    });
                report.outcome("puzzle_verification_failed", result, records);
            }
            None => report.compare(
                "mandatory_puzzle_missing",
                "Existing full validation requires a proof for non-genesis blocks.",
                serde_json::json!("present"),
                serde_json::json!("missing"),
                records,
            ),
        }
        report.compare(
            "scheduled_reward_mismatch",
            "RewardHalving::get_block_reward at this height.",
            serde_json::json!(RewardHalving::get_block_reward(block.metadata.index)),
            serde_json::json!(block.reward),
            records,
        );
        let Some(batch) = batch else {
            report.incomplete(
                "batch_dependent_validation",
                "Reward sums and transaction validation require a decoded batch.",
                records,
            );
            return;
        };
        report.outcome(
            "batch_structure_invalid",
            AccountGuard::new().validate_batch_structure(batch),
            records,
        );
        if let Some(signature) = batch.guardian_signature.as_ref() {
            report.compare(
                "batch_signature_length_mismatch",
                "ML-DSA-65 batch signatures must have the exact signature length.",
                serde_json::json!(fips204::ml_dsa_65::SIG_LEN),
                serde_json::json!(signature.len()),
                records,
            );
        }
        let total = batch
            .transactions
            .iter()
            .try_fold(0u64, |sum, kind| match kind {
                TxKind::Reward(reward) => sum
                    .checked_add(reward.amount)
                    .ok_or_else(|| invalid("Reward sum overflow.")),
                _ => Ok(sum),
            });
        match total {
            Ok(total) => report.compare(
                "reward_total_mismatch",
                "Total reward transactions must equal block.reward.",
                serde_json::json!(block.reward),
                serde_json::json!(total),
                records,
            ),
            Err(error) => report.outcome("reward_total_overflow", Err(error), records),
        }
        let delay = u64::try_from(GlobalConfiguration::REWARD_DELAY_BLOCKS).unwrap_or(u64::MAX);
        if block.metadata.index < delay {
            report.compare(
                "reward_before_delay",
                "No reward transactions are permitted before the reward delay.",
                serde_json::json!(false),
                serde_json::json!(
                    batch
                        .transactions
                        .iter()
                        .any(|kind| matches!(kind, TxKind::Reward(_)))
                ),
                records,
            );
        }
        for (index, kind) in batch.transactions.iter().enumerate() {
            let result = match kind {
                TxKind::Transfer(tx) => BlockchainValidation::validate_transaction(tx),
                _ => kind.validate(),
            };
            report.outcome(
                &format!("transaction[{index}].validation_failed"),
                result,
                records,
            );
        }
        let size = block.serialize_for_storage().and_then(|bytes| {
            batch
                .serialize()
                .map(|batch_bytes| bytes.len().saturating_add(batch_bytes.len()))
        });
        match size {
            Ok(size) => report.compare(
                "block_and_batch_size_exceeded",
                "Combined serialized size must not exceed MAX_BLOCK_SIZE.",
                serde_json::json!(true),
                serde_json::json!(
                    u64::try_from(size).unwrap_or(u64::MAX) <= GlobalConfiguration::MAX_BLOCK_SIZE
                ),
                records,
            ),
            Err(error) => report.outcome("combined_serialization_failed", Err(error), records),
        }
    }

    fn historical_committee(
        replay: &Replay,
        block: &Block,
        tm: &TimeManager,
    ) -> Result<CommitteeSnapshot> {
        let mut config = ValidatorLifecycle::config();
        config.activation_delay_blocks = tm.proposer_delay_blocks();
        config.validate()?;
        let validators: Vec<String> = replay
            .validators
            .iter()
            .filter(|(_, meta)| meta.is_proposable_at(block.metadata.index, config))
            .map(|(wallet, _)| wallet.clone())
            .collect();
        let committee_hash = LeaderSchedule::compute_committee_hash(
            block.metadata.previous_hash,
            block.metadata.index,
            tm.proposer_delay_blocks(),
            &validators,
        );
        Ok(CommitteeSnapshot {
            height: block.metadata.index,
            parent_hash: block.metadata.previous_hash,
            activation_delay_blocks: tm.proposer_delay_blocks(),
            validators,
            committee_hash,
        })
    }

    /// Record the same deterministic timestamp decision used by core validation.
    /// Parent ordering and the height schedule are separate rules; neither is
    /// reconstructed with audit-local spacing arithmetic or the current clock.
    fn record_historical_timestamp(
        metadata: &crate::blockchain::block_001_metadata::BlockMetadata,
        previous_timestamp: Option<u64>,
        tm: &TimeManager,
        report: &mut IntegrityBlockReport,
        records: &[IntegrityLocation],
    ) {
        if metadata.index > 0 && previous_timestamp.is_none() {
            report.incomplete(
                "historical_timestamp_too_early",
                "Verified replay parent timestamp is unavailable; timestamp validation is incomplete.",
                records,
            );
            return;
        }
        let result = BlockchainValidation::validate_block_timestamp_deterministic(
            metadata,
            previous_timestamp,
            tm,
        );
        let (status, error) = match result {
            Ok(()) => (IntegrityStatus::Passed, None),
            Err(error) => (IntegrityStatus::Failed, Some(error.to_string())),
        };
        report.record_check(
            "historical_timestamp_too_early",
            status,
            "Shared core timestamp validation: strict parent ordering and the height schedule; the 30-second slot is not minimum parent spacing.",
            serde_json::json!({
                "policy": "BlockchainValidation::validate_block_timestamp_deterministic",
                "parent_timestamp": previous_timestamp,
                "height": metadata.index,
            }),
            serde_json::json!({"timestamp": metadata.timestamp, "error": error}),
            records,
        );
    }

    fn check_historical(
        block: &Block,
        batch: Option<&TransactionBatch>,
        replay: &mut Replay,
        report: &mut IntegrityBlockReport,
        location: &IntegrityLocation,
    ) {
        let records = std::slice::from_ref(location);
        let Some(tm) = replay.time.as_ref() else {
            report.incomplete(
                "historical_time_context",
                "Genesis time context is unavailable.",
                records,
            );
            replay.block_at(block.metadata.index);
            return;
        };
        let leader = historical_committee(replay, block, tm).and_then(|committee| {
            let (round, _, _, _) = LeaderSchedule::round_for_height_from_timestamp(
                tm,
                block.metadata.index,
                block.metadata.timestamp,
            )?;
            LeaderSchedule::leader_for_round(&committee, round)
        });
        match leader {
            Ok(decision) => report.compare("historical_leader_mismatch", "Deterministic leader from pre-block validator history and block timestamp.",
                serde_json::json!({"wallet": decision.leader, "round": decision.round, "committee_hash": hex::encode(decision.committee_hash)}),
                serde_json::json!({"wallet": block.miner, "round": decision.round, "committee_hash": hex::encode(decision.committee_hash)}), records),
            Err(error) => report.outcome("historical_leader_validation_failed", Err(error), records),
        }
        record_historical_timestamp(
            &block.metadata,
            replay.previous_timestamp,
            tm,
            report,
            records,
        );
        let Some(batch) = batch else {
            report.incomplete(
                "state_replay_unavailable",
                "No verified batch to replay.",
                records,
            );
            replay.block_at(block.metadata.index);
            return;
        };
        for (index, kind) in batch.transactions.iter().enumerate() {
            if let TxKind::Reward(reward) = kind {
                let wallet =
                    std::str::from_utf8(&reward.receiver).map(|text| text.trim_end_matches('\0'));
                match wallet {
                    Ok(wallet) => report.compare(
                        &format!("transaction[{index}].reward_eligibility"),
                        "Receiver must be reward-eligible in the pre-block validator history.",
                        serde_json::json!(true),
                        serde_json::json!(replay.validators.get(wallet).is_some_and(|meta| {
                            ValidatorLifecycle::reward_eligible_at(meta, block.metadata.index)
                        })),
                        records,
                    ),
                    Err(error) => report.outcome(
                        "reward_wallet_decode_error",
                        Err(invalid(error.to_string())),
                        records,
                    ),
                }
            }
        }
        // Every prerequisite must complete before advancing replay.
        if report
            .checks
            .iter()
            .any(|check| check.status != IntegrityStatus::Passed)
        {
            replay.block_at(block.metadata.index);
            report.incomplete("state_replay_blocked", "Earlier checks at this height failed or could not complete; state was not advanced.", records);
            return;
        }
        let context = ApplyContext {
            mode: ApplyMode::Replay,
            block_height: block.metadata.index,
            block_hash: block.block_hash,
            previous_hash: block.metadata.previous_hash,
            allow_duplicate_reward_in_batch: false,
        };
        let mut candidate = replay.accounts.clone();
        candidate.has_tip = true;
        candidate.tip_height = block.metadata.index;
        candidate.prev_tip_hash = block.metadata.previous_hash;
        candidate.tip_hash = block.block_hash;
        let result = AccountGuard::new().apply_batch_to_state(&mut candidate, batch, &context);
        match result {
            Ok(outcome) => {
                let mut validators = replay.validators.clone();
                let mut nfts = replay.nft_owners.clone();
                let ancillary = update_registry(&mut validators, block, batch)
                    .and_then(|()| apply_nfts(&mut nfts, block, batch));
                if ancillary.is_ok() {
                    replay.accounts = candidate;
                    replay.validators = validators;
                    replay.nft_owners = nfts;
                    replay.previous_timestamp = Some(block.metadata.timestamp);
                    replay.through = Some(block.metadata.index);
                } else {
                    replay.block_at(block.metadata.index);
                }
                report.outcome("validator_and_nft_replay_failed", ancillary, records);
                report.record_check("account_balance_and_supply_replay", IntegrityStatus::Passed,
                    "Existing AccountGuard accepted this batch on an isolated candidate state.",
                    serde_json::json!("valid balance/supply transition"),
                    serde_json::json!({"total_supply_micro": outcome.total_supply_micro, "fingerprint": outcome.fingerprint_hex,
                        "touched_accounts": outcome.touched_accounts}), records);
            }
            Err(error) => {
                replay.block_at(block.metadata.index);
                report.outcome(
                    "account_balance_or_supply_replay_failed",
                    Err(error),
                    records,
                );
            }
        }
    }

    fn update_registry(
        map: &mut BTreeMap<String, ValidatorMeta>,
        block: &Block,
        batch: &TransactionBatch,
    ) -> Result<()> {
        for kind in &batch.transactions {
            if let TxKind::RegisterNode(tx) = kind {
                tx.validate()?;
                let wallet = tx.wallet_str()?;
                let event_time =
                    crate::utility::time_policy::TimePolicy::canonical_event_timestamp_from_block(
                        "historical_audit.registration",
                        block.metadata.timestamp,
                    )?;
                let _outcome = ValidatorLifecycle::apply_register_or_renew(
                    map,
                    wallet,
                    block.metadata.index,
                    event_time,
                )?;
            }
        }
        ValidatorLifecycle::validate_map(map)
    }

    /// Dry-run equivalent of nft_001 apply logic; no database calls. The unusual
    /// already-owned destination no-op is preserved exactly, not tightened here.
    fn apply_nfts(
        owners: &mut BTreeMap<[u8; 64], String>,
        block: &Block,
        batch: &TransactionBatch,
    ) -> Result<()> {
        for (index, kind) in batch.transactions.iter().enumerate() {
            match kind {
                TxKind::NftMint(tx) => match owners.entry(tx.nft_id) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(block.miner.clone());
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(invalid(format!(
                            "transaction[{index}]: duplicate NFT mint {}",
                            hex::encode(tx.nft_id)
                        )));
                    }
                },
                TxKind::NftTransfer(tx) => {
                    let owner = owners.get_mut(&tx.nft_id).ok_or_else(|| {
                        invalid(format!(
                            "transaction[{index}]: NFT missing {}",
                            hex::encode(tx.nft_id)
                        ))
                    })?;
                    if *owner == tx.new_owner_wallet {
                        continue;
                    }
                    if *owner != block.miner || tx.new_owner_wallet.trim().is_empty() {
                        return Err(invalid(format!(
                            "transaction[{index}]: NFT transfer denied; owner={}, signer={}, destination={}",
                            owner, block.miner, tx.new_owner_wallet
                        )));
                    }
                    *owner = tx.new_owner_wallet.clone();
                }
                TxKind::Transfer(_) | TxKind::Reward(_) | TxKind::RegisterNode(_) => {}
            }
        }
        Ok(())
    }
}
