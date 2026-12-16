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

use std::time::Instant;

fn wallet(index: usize) -> String {
    format!("r{index:0128x}")
}

fn measure_load(accounts: usize) {
    let dir = TestDir::new();
    let db = database(&dir);
    let mut state = db.load_state().unwrap();
    for index in 0..accounts {
        state.set_balance(&wallet(index), index as u64 + 1);
    }
    db.store_state(&state).unwrap();
    let pool = remzar::blockchain::mempool::MemPool::new(
        std::sync::Arc::new(db.clone()),
        std::sync::Arc::new(remzar::utility::alpha_003_detection_system::DetectionSystem::new()),
    );
    let probe = signed(0);
    let start = Instant::now();
    let result = pool.add_transaction(&probe);
    let admission = start.elapsed();
    result.expect("admit one transfer to an empty pool with a persisted snapshot");
    assert_eq!(pool.mempool_size().unwrap(), 1);
    eprintln!("accounts={accounts} admission_into_empty_pool={admission:?}");
    let last = wallet(accounts - 1);
    let mut warm = Vec::new();
    for sample in 0..6 {
        let start = Instant::now();
        let loaded = db.load_state().unwrap();
        let elapsed = start.elapsed();
        assert_eq!(loaded.get_balance(&last), accounts as u64);
        assert_eq!(loaded.get_sequence(&last), 0);
        if sample == 0 {
            eprintln!("accounts={accounts} first_load={elapsed:?}");
        } else {
            warm.push(elapsed);
        }
    }
    warm.sort_unstable();
    eprintln!(
        "accounts={accounts} median_load={:?} max_load={:?}",
        warm[2], warm[4]
    );
}

#[test]
fn missing_snapshot_defaults_to_empty_state() {
    let dir = TestDir::new();
    let state = database(&dir).load_state().unwrap();
    assert!(state.get_balances().is_empty());
    assert_eq!(state.get_sequence(&wallet(1)), 0);
}

#[test]
fn load_one_account() {
    measure_load(1);
}

#[test]
fn load_128_accounts() {
    measure_load(128);
}

#[test]
fn load_1024_accounts() {
    measure_load(1024);
}

#[test]
fn uncommitted_balance_edit_is_invisible_to_admission_reader() {
    let dir = TestDir::new();
    let db = database(&dir);
    let mut writer = db.load_state().unwrap();
    let address = wallet(9);
    writer.set_balance(&address, 23);
    db.store_state(&writer).unwrap();
    writer.set_balance(&address, 42);
    assert_eq!(db.load_state().unwrap().get_balance(&address), 23);
}
