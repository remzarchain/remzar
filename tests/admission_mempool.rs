use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use remzar::blockchain::transaction_001_tx::Transaction;
use remzar::utility::helper::derive_wallet_id_from_pubkey_bytes;

fn signed(sequence: u64) -> Transaction {
    let (public, key) = ml_dsa_65::KG::keygen_from_seed(&[17; 32]);
    let sender = derive_wallet_id_from_pubkey_bytes(&public.into_bytes());
    Transaction::new(sender, format!("r{:0128x}", 7), 1, sequence, &key)
        .expect("create signed fixture")
}

use remzar::runtime::p2p_006_sync_runtime::NodeOpts;
use remzar::storage::rocksdb_005_manager::RockDBManager;
use remzar::utility::alpha_001_global_configuration::GlobalConfiguration as Config;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "remzar-{}-{}-{}",
                env!("CARGO_CRATE_NAME"),
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temporary test directory: {err}"),
            }
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn database(dir: &TestDir) -> RockDBManager {
    let mut opts = NodeOpts::default();
    opts.data_dir = dir.0.to_string_lossy().into_owned();
    opts.identity_file = dir.0.join("identity.key").to_string_lossy().into_owned();
    opts.wallet_address = Config::GENESIS_VALIDATOR.to_string();
    let path = dir.0.join(Config::BLOCKCHAIN_DATABASE_DIR);
    RockDBManager::new_blockchain(&opts, path.to_str().unwrap()).expect("open fixture database")
}

use remzar::blockchain::{mempool::MemPool, transaction_004_tx_kind::TxKind};
use remzar::utility::alpha_003_detection_system::DetectionSystem;
use std::{sync::Arc, time::Instant};

fn pool(db: &RockDBManager) -> MemPool {
    MemPool::new(Arc::new(db.clone()), Arc::new(DetectionSystem::new()))
}

// Fill through production admission. Signing, setup and occupancy checks are outside each timer.
fn measure_at(percent: usize) {
    let dir = TestDir::new();
    let db = database(&dir);
    let pool = pool(&db);
    let target = Config::TRANSACTION_BUFFER_LIMIT as usize * percent / 100;
    let mut bytes = 0;
    let mut count = 0;
    while bytes < target {
        let kind = TxKind::Transfer(signed(count));
        let size = kind.serialize().unwrap().len();
        pool.add_tx_kind(&kind).expect("admit fixture transfer");
        bytes += size;
        count += 1;
    }
    let mut samples = Vec::new();
    for _ in 0..5 {
        let kind = TxKind::Transfer(signed(count));
        let size = kind.serialize().unwrap().len();
        assert!(bytes + size <= Config::TRANSACTION_BUFFER_LIMIT as usize);
        let start = Instant::now();
        let result = pool.add_tx_kind(&kind);
        let elapsed = start.elapsed();
        result.expect("admit measured transfer");
        eprintln!("prior_entries={count} prior_bytes={bytes} admission={elapsed:?}");
        samples.push(elapsed);
        count += 1;
        bytes += size;
    }
    samples.sort_unstable();
    eprintln!(
        "initial_fill={percent}% median={:?} max={:?}",
        samples[2], samples[4]
    );
    if percent == 95 {
        // Verify the capacity boundary using actual stored entries and encoded sizes.
        loop {
            let kind = TxKind::Transfer(signed(count));
            let size = kind.serialize().unwrap().len();
            let result = pool.add_tx_kind(&kind);
            if bytes + size > Config::TRANSACTION_BUFFER_LIMIT as usize {
                let err = result.expect_err("one more complete transfer must exceed capacity");
                assert!(format!("{err:?}").contains("Mempool full"), "{err:?}");
                break;
            }
            result.expect("admit transfer within capacity");
            bytes += size;
            count += 1;
        }
    }
    assert_eq!(pool.mempool_size().unwrap() as u64, count);
}

#[test]
fn fresh_pool_admission() {
    measure_at(0);
}

#[test]
fn half_full_pool_admission() {
    measure_at(50);
}

#[test]
fn near_full_pool_admission() {
    measure_at(95);
}

#[test]
fn duplicate_preserves_size_and_allows_next_transfer() {
    let dir = TestDir::new();
    let pool = pool(&database(&dir));
    let tx = TxKind::Transfer(signed(0));
    pool.add_tx_kind(&tx).unwrap();
    assert!(pool.add_tx_kind(&tx).is_err());
    assert_eq!(pool.mempool_size().unwrap(), 1);
    pool.add_tx_kind(&TxKind::Transfer(signed(1))).unwrap();
    assert_eq!(pool.mempool_size().unwrap(), 2);
}

#[test]
fn consumed_sequence_rejected_after_committed_state_reload() {
    let dir = TestDir::new();
    let db = database(&dir);
    let tx = signed(0);
    let sender = std::str::from_utf8(&tx.sender).unwrap();
    let mut state = db.load_state().unwrap();
    state.set_balance(sender, 10);
    state.apply_transaction(&tx).unwrap();
    db.store_state(&state).unwrap();
    assert_eq!(db.load_state().unwrap().get_sequence(sender), 1);
    let pool = pool(&db);
    assert!(pool.add_transaction(&tx).is_err());
    assert_eq!(pool.mempool_size().unwrap(), 0);
    pool.add_transaction(&signed(1)).unwrap();
    assert_eq!(pool.mempool_size().unwrap(), 1);
}
