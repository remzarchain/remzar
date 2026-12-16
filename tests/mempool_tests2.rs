//! Integration tests for indexed admission and serialized mempool writes.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use remzar::{
    blockchain::{
        mempool::MemPool, transaction_001_tx::Transaction,
        transaction_002_tx_register::RegisterNodeTx, transaction_004_tx_kind::TxKind,
        transaction_005_tx_batch::TransactionBatch,
    },
    runtime::p2p_006_sync_runtime::NodeOpts,
    storage::rocksdb_005_manager::RockDBManager,
    utility::{
        alpha_001_global_configuration::GlobalConfiguration as Config,
        alpha_003_detection_system::DetectionSystem, hash_system_remzarhash::RemzarHash,
        helper::derive_wallet_id_from_pubkey_bytes,
    },
};
use rust_rocksdb::IteratorMode;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Instant,
};

const COUNTER: &[u8] = b"__mempool_bytes_used_v1";
const PRIMARY: &str = Config::TRANSACTION_COLUMN_NAME;
const INDEX: &str = Config::TX_TO_HASH_COLUMN_NAME;
type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

struct Directory(PathBuf);
impl Directory {
    fn create() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("remzar-pool2-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory: {err}"),
            }
        }
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(path: &Path) -> Arc<RockDBManager> {
    let mut opts = NodeOpts::default();
    opts.data_dir = path.to_string_lossy().into_owned();
    opts.identity_file = path.join("identity.key").to_string_lossy().into_owned();
    opts.wallet_address = Config::GENESIS_VALIDATOR.to_owned();
    let chain = path.join(Config::BLOCKCHAIN_DATABASE_DIR);
    Arc::new(RockDBManager::new_blockchain(&opts, chain.to_str().unwrap()).unwrap())
}

fn pool(db: &Arc<RockDBManager>) -> MemPool {
    MemPool::new(Arc::clone(db), Arc::new(DetectionSystem::new()))
}

struct Fixture {
    pool: MemPool,
    db: Arc<RockDBManager>,
    dir: Directory,
}
impl Fixture {
    fn new() -> Self {
        let dir = Directory::create();
        let db = open(&dir.0);
        Self {
            pool: pool(&db),
            db,
            dir,
        }
    }

    fn rows(&self, name: &str) -> Rows {
        let db = self.db.open_db_blockchain().unwrap();
        db.iterator_cf(db.cf_handle(name).unwrap(), IteratorMode::Start)
            .map(|item| {
                let (key, value) = item.unwrap();
                (key.to_vec(), value.to_vec())
            })
            .collect()
    }

    // Read the actual on-disk rows, index values and byte counter independently.
    fn check(&self, expected: &[&TxKind]) {
        let mut rows = self.rows(PRIMARY);
        let count = rows.remove(COUNTER);
        let bytes: u64 = rows.values().map(|v| v.len() as u64).sum();
        assert_eq!(
            count
                .map(|v| postcard::from_bytes::<u64>(&v).unwrap())
                .unwrap_or(0),
            bytes
        );
        let mut actual: Vec<_> = rows.into_values().collect();
        let mut wanted: Vec<_> = expected.iter().map(|k| k.serialize().unwrap()).collect();
        actual.sort();
        wanted.sort();
        assert_eq!(actual, wanted);
        let index: Rows = wanted
            .into_iter()
            .map(|v| (RemzarHash::compute_bytes_hash(&v).to_vec(), v))
            .collect();
        assert_eq!(self.rows(INDEX), index);
        assert_eq!(self.pool.mempool_size().unwrap(), expected.len());
    }

    fn put(&self, name: &str, key: &[u8], bytes: &[u8]) {
        let db = self.db.open_db_blockchain().unwrap();
        db.put_cf(db.cf_handle(name).unwrap(), key, bytes).unwrap();
    }

    fn delete(&self, name: &str, key: &[u8]) {
        let db = self.db.open_db_blockchain().unwrap();
        db.delete_cf(db.cf_handle(name).unwrap(), key).unwrap();
    }

    fn key(&self, kind: &TxKind) -> Vec<u8> {
        let target = kind.serialize().unwrap();
        self.rows(PRIMARY)
            .into_iter()
            .find(|(k, v)| k.as_slice() != COUNTER && *v == target)
            .unwrap()
            .0
    }

    fn reopen(self) -> Self {
        let Self {
            pool: old_pool,
            db: old_db,
            dir,
        } = self;
        drop(old_pool);
        drop(old_db);
        let db = open(&dir.0);
        Self {
            pool: pool(&db),
            db,
            dir,
        }
    }
}

fn signed(seq: u64) -> Transaction {
    let (public, key) = ml_dsa_65::KG::keygen_from_seed(&[23; 32]);
    let sender = derive_wallet_id_from_pubkey_bytes(&public.into_bytes());
    Transaction::new(sender, format!("r{:0128x}", 321), 1, seq, &key).unwrap()
}
fn transfer(seq: u64) -> TxKind {
    TxKind::Transfer(signed(seq))
}
fn registration() -> TxKind {
    TxKind::RegisterNode(RegisterNodeTx::new(format!("r{:0128x}", 33)).unwrap())
}
fn batch(kind: &TxKind) -> TransactionBatch {
    TransactionBatch::new(1, 1_700_000_001, vec![kind.clone()]).unwrap()
}
fn duplicate(p: &MemPool, k: &TxKind) {
    let error = p.add_tx_kind(k).unwrap_err();
    assert!(
        format!("{error:?}")
            .to_ascii_lowercase()
            .contains("duplicate"),
        "{error:?}"
    );
}

#[test]
fn first_write_persists_canonical_signed_envelope() {
    let f = Fixture::new();
    let k = transfer(0);
    f.pool.add_tx_kind(&k).unwrap();
    f.check(&[&k]);
}

#[test]
fn both_admission_entry_points_share_duplicate_identity() {
    let f = Fixture::new();
    let tx = signed(0);
    f.pool.add_transaction(&tx).unwrap();
    let k = TxKind::Transfer(tx);
    duplicate(&f.pool, &k);
    f.check(&[&k]);
}

#[test]
fn different_signed_sequences_get_distinct_index_entries() {
    let f = Fixture::new();
    let (a, b) = (transfer(0), transfer(1));
    f.pool.add_tx_kind(&a).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    f.check(&[&a, &b]);
}

#[test]
fn invalid_signature_does_not_reserve_a_slot() {
    let f = Fixture::new();
    let tx = signed(0);
    let mut bad = tx.clone();
    bad.authorization.signature[0] ^= 1;
    assert!(f.pool.add_transaction(&bad).is_err());
    f.check(&[]);
    f.pool.add_transaction(&tx).unwrap();
    f.check(&[&TxKind::Transfer(tx)]);
}

#[test]
fn consumed_sequence_is_still_rejected_after_index_initialization() {
    let f = Fixture::new();
    let first = transfer(1);
    f.pool.add_tx_kind(&first).unwrap();
    let tx = signed(0);
    let mut state = f.db.load_state().unwrap();
    state.set_balance(std::str::from_utf8(&tx.sender).unwrap(), 10);
    state.apply_transaction(&tx).unwrap();
    f.db.store_state(&state).unwrap();
    let err = f.pool.add_transaction(&tx).unwrap_err();
    assert!(format!("{err:?}").contains("Consumed transfer sequence"));
    f.check(&[&first]);
}

#[test]
fn transfer_audit_preserves_non_transfer_index() {
    let f = Fixture::new();
    let (a, b) = (registration(), transfer(0));
    f.pool.add_tx_kind(&a).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    duplicate(&f.pool, &a);
    f.check(&[&a, &b]);
}

#[test]
fn first_transfer_repairs_legacy_row_and_rejects_its_duplicate() {
    let f = Fixture::new();
    let k = transfer(0);
    let bytes = k.serialize().unwrap();
    f.put(PRIMARY, b"legacy", &bytes);
    f.put(
        PRIMARY,
        COUNTER,
        &postcard::to_allocvec(&(bytes.len() as u64)).unwrap(),
    );
    duplicate(&f.pool, &k);
    f.check(&[&k]);
}

#[test]
fn legacy_row_without_counter_is_included_in_next_commit() {
    let f = Fixture::new();
    let (a, b) = (transfer(0), transfer(1));
    f.put(PRIMARY, b"legacy", &a.serialize().unwrap());
    f.pool.add_tx_kind(&b).unwrap();
    f.check(&[&a, &b]);
}

#[test]
fn malformed_legacy_row_does_not_acquire_hash_entry() {
    let f = Fixture::new();
    f.put(PRIMARY, b"old", &[255]);
    let k = transfer(0);
    f.pool.add_tx_kind(&k).unwrap();
    assert_eq!(f.rows(INDEX).len(), 1);
    assert_eq!(f.rows(PRIMARY)[b"old".as_slice()], vec![255]);
    f.pool.remove_transactions(&[b"old".to_vec()]).unwrap();
    f.check(&[&k]);
}

#[test]
fn duplicate_legacy_rows_abort_repairs_atomically() {
    let f = Fixture::new();
    let raw = transfer(0).serialize().unwrap();
    f.put(PRIMARY, b"old1", &raw);
    f.put(PRIMARY, b"old2", &raw);
    let before = f.rows(PRIMARY);
    duplicate(&f.pool, &transfer(1));
    assert_eq!(f.rows(PRIMARY), before);
    assert!(f.rows(INDEX).is_empty());
}

#[test]
fn failed_audit_can_retry_after_conflicting_row_removed() {
    let f = Fixture::new();
    let (a, b) = (transfer(0), transfer(1));
    let raw = a.serialize().unwrap();
    f.put(PRIMARY, b"a", &raw);
    f.put(PRIMARY, b"b", &raw);
    duplicate(&f.pool, &b);
    f.pool.remove_transactions(&[b"b".to_vec()]).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    f.check(&[&a, &b]);
}

#[test]
fn reopened_database_rechecks_missing_old_index_entry() {
    let f = Fixture::new();
    let k = transfer(0);
    f.pool.add_tx_kind(&k).unwrap();
    f.delete(
        INDEX,
        &RemzarHash::compute_bytes_hash(&k.serialize().unwrap()),
    );
    let f = f.reopen();
    duplicate(&f.pool, &k);
    f.check(&[&k]);
}

#[test]
fn key_removal_releases_duplicate_identity() {
    let f = Fixture::new();
    let k = transfer(0);
    f.pool.add_tx_kind(&k).unwrap();
    f.pool.remove_transactions(&[f.key(&k)]).unwrap();
    f.check(&[]);
    f.pool.add_tx_kind(&k).unwrap();
    f.check(&[&k]);
}

#[test]
fn repeated_key_debits_only_one_row_with_survivor() {
    let f = Fixture::new();
    let (a, b) = (transfer(0), transfer(1));
    f.pool.add_tx_kind(&a).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    let key = f.key(&a);
    f.pool
        .remove_transactions(&[key.clone(), b"missing".to_vec(), key, COUNTER.to_vec()])
        .unwrap();
    f.check(&[&b]);
}

#[test]
fn batch_prune_releases_identity_across_reopen() {
    let f = Fixture::new();
    let k = transfer(0);
    f.pool.add_tx_kind(&k).unwrap();
    f.pool.remove_transactions_in_batch(&batch(&k)).unwrap();
    let f = f.reopen();
    f.pool.add_tx_kind(&k).unwrap();
    f.check(&[&k]);
}

#[test]
fn repeated_batch_prune_preserves_unrelated_index_and_counter() {
    let f = Fixture::new();
    let (a, b) = (transfer(0), transfer(1));
    f.pool.add_tx_kind(&a).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    let done = batch(&a);
    f.pool.remove_transactions_in_batch(&done).unwrap();
    f.pool.remove_transactions_in_batch(&done).unwrap();
    duplicate(&f.pool, &b);
    f.check(&[&b]);
}

#[test]
fn broken_counter_prevents_partial_admission() {
    let f = Fixture::new();
    let k = transfer(0);
    f.put(PRIMARY, COUNTER, &[128]);
    let err = f.pool.add_tx_kind(&k).unwrap_err();
    assert!(format!("{err:?}").contains("counter"));
    assert_eq!(f.rows(PRIMARY).len(), 1);
    assert!(f.rows(INDEX).is_empty());
    f.delete(PRIMARY, COUNTER);
    f.pool.add_tx_kind(&k).unwrap();
    f.check(&[&k]);
}

#[test]
fn missing_counter_during_repeated_key_removal_uses_actual_bytes() {
    let f = Fixture::new();
    let (a, b) = (registration(), transfer(0));
    f.pool.add_tx_kind(&a).unwrap();
    f.pool.add_tx_kind(&b).unwrap();
    f.delete(PRIMARY, COUNTER);
    let key = f.key(&a);
    f.pool.remove_transactions(&[key.clone(), key]).unwrap();
    f.check(&[&b]);
}

#[test]
fn at_capacity_rejection_preserves_both_columns() {
    let f = Fixture::new();
    let a = transfer(0);
    f.pool.add_tx_kind(&a).unwrap();
    f.put(
        PRIMARY,
        COUNTER,
        &postcard::to_allocvec(&Config::TRANSACTION_BUFFER_LIMIT).unwrap(),
    );
    let before = (f.rows(PRIMARY), f.rows(INDEX));
    let err = f.pool.add_tx_kind(&transfer(1)).unwrap_err();
    assert!(format!("{err:?}").contains("Mempool full"));
    assert_eq!((f.rows(PRIMARY), f.rows(INDEX)), before);
}

// Join before checking RocksDB, so every assertion sees a completed pair of operations.
fn race<A: Send, B: Send>(
    left: impl FnOnce() -> A + Send,
    right: impl FnOnce() -> B + Send,
) -> (A, B) {
    let start = Barrier::new(2);
    thread::scope(|scope| {
        let gate = &start;
        let l = scope.spawn(move || {
            gate.wait();
            left()
        });
        let r = scope.spawn(move || {
            gate.wait();
            right()
        });
        (l.join().unwrap(), r.join().unwrap())
    })
}

#[test]
fn simultaneous_same_transfer_has_one_winner() {
    let f = Fixture::new();
    let k = transfer(0);
    let submit = || f.pool.add_tx_kind(&k).map_err(|e| format!("{e:?}"));
    let (a, b) = race(submit, submit);
    let outcomes = [a, b];
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        outcomes
            .into_iter()
            .find_map(Result::err)
            .unwrap()
            .to_lowercase()
            .contains("duplicate")
    );
    f.check(&[&k]);
}

#[test]
fn independent_handles_admit_distinct_entries_without_lost_counter_update() {
    let f = Fixture::new();
    let other = pool(&f.db);
    let (a, b) = (transfer(0), registration());
    race(
        || f.pool.add_tx_kind(&a).unwrap(),
        || other.add_tx_kind(&b).unwrap(),
    );
    f.check(&[&a, &b]);
}

#[test]
fn distinct_managers_sharing_one_db_cannot_both_accept_duplicate() {
    let f = Fixture::new();
    let manager = Arc::new((*f.db).clone());
    let other = pool(&manager);
    let k = transfer(0);
    let (a, b) = race(
        || f.pool.add_tx_kind(&k).is_ok(),
        || other.add_tx_kind(&k).is_ok(),
    );
    assert_ne!(a, b);
    f.check(&[&k]);
}

#[test]
fn key_removal_racing_distinct_admission_leaves_exact_survivor() {
    let f = Fixture::new();
    let other = pool(&f.db);
    let (a, b) = (transfer(0), transfer(1));
    f.pool.add_tx_kind(&a).unwrap();
    let key = f.key(&a);
    race(
        || f.pool.remove_transactions(&[key]).unwrap(),
        || other.add_tx_kind(&b).unwrap(),
    );
    f.check(&[&b]);
}

#[test]
fn batch_prune_racing_distinct_admission_preserves_byte_total() {
    let f = Fixture::new();
    let other = pool(&f.db);
    let (a, b) = (transfer(0), transfer(1));
    f.pool.add_tx_kind(&a).unwrap();
    let included = batch(&a);
    race(
        || f.pool.remove_transactions_in_batch(&included).unwrap(),
        || other.add_tx_kind(&b).unwrap(),
    );
    f.check(&[&b]);
}

#[test]
fn occupied_pool_keeps_all_prior_hashes_and_accepts_one_more_transfer() {
    let f = Fixture::new();
    let kinds: Vec<_> = (0..33).map(transfer).collect();
    for k in &kinds[..32] {
        f.pool.add_tx_kind(k).unwrap();
    }
    let start = Instant::now();
    f.pool.add_tx_kind(&kinds[32]).unwrap();
    eprintln!(
        "admission with 32 prior signed transfers: {:?}",
        start.elapsed()
    );
    duplicate(&f.pool, &kinds[0]);
    f.check(&kinds.iter().collect::<Vec<_>>());
}
