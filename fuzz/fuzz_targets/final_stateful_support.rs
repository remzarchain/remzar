#![allow(dead_code)]
// Shared real-storage fixtures. No copied consensus or accounting implementation.
use std::{path::PathBuf, sync::{Arc, OnceLock, atomic::{AtomicU64, Ordering}}};
use fips204::{ml_dsa_65, traits::{KeyGen, SerDes}};
use remzar::{
    blockchain::{block_001_metadata::BlockMetadata, block_002_blocks::Block,
        halving_schedule::RewardHalving, transaction_003_tx_reward::RewardTx,
        transaction_004_tx_kind::TxKind, transaction_005_tx_batch::TransactionBatch,
        transaction_005_tx_account_tree::AccountModelTree},
    runtime::p2p_006_sync_runtime::NodeOpts,
    storage::{rocksdb_005_manager::RockDBManager, rocksdb_006_manager_ext::ForkBlockStatus},
    reorganization::{reorg_001_block_index::ReorgBlockIndex, reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex},
    utility::{alpha_001_global_configuration::GlobalConfiguration as Config, helper::derive_wallet_id_from_pubkey_bytes},
};
pub const GENESIS: u64 = 1_700_000_000;
pub type Hash = [u8; 64];
pub fn wallet() -> String { identity().0.clone() }
pub fn identity() -> &'static (String, ml_dsa_65::PrivateKey) {
    static ID: OnceLock<(String, ml_dsa_65::PrivateKey)> = OnceLock::new();
    ID.get_or_init(|| {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[1; 32]);
        (derive_wallet_id_from_pubkey_bytes(&pk.into_bytes()), sk)
    })
}
pub fn hash(n: u8) -> Hash { let mut h = [n;64]; h[0] = n.wrapping_add(1); h }
pub struct TempDir(PathBuf);
impl Drop for TempDir { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
pub struct Node {
    pub db: Arc<RockDBManager>,
    pub chain: AccountModelTree,
    pub root: Block,
    _dir: TempDir,
}
impl Node {
    // Consume every DB-owning fixture handle before reopening the same path.
    // Callers must drop any external pools/managers/clones before calling this.
    pub fn reopen(self) -> Self {
        let Self { db, chain, root, _dir: dir } = self;
        db.flush_blockchain_db().unwrap();
        drop(chain);
        drop(db);
        let opts = NodeOpts { data_dir:dir.0.display().to_string(),
            identity_file:dir.0.join("id.key").display().to_string(),
            wallet_address:wallet(), ..NodeOpts::default() };
        let db=Arc::new(RockDBManager::new_blockchain(&opts,
            &dir.0.join(Config::BLOCKCHAIN_DATABASE_DIR).display().to_string()).unwrap());
        let chain=db.load_state().unwrap();
        Self {db,chain,root,_dir:dir}
    }
    pub fn fixture_path(&self) -> PathBuf { self._dir.0.clone() }

    pub fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let dir = TempDir(std::env::temp_dir().join(format!("remzar_stateful_fuzz_{}_{}_{}",
            std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed), uuid::Uuid::new_v4())));
        std::fs::create_dir(&dir.0).expect("unique fuzz DB directory");
        let opts = NodeOpts { data_dir: dir.0.display().to_string(),
            identity_file: dir.0.join("id.key").display().to_string(),
            wallet_address: wallet(), ..NodeOpts::default() };
        let db = Arc::new(RockDBManager::new_blockchain(&opts,
            &dir.0.join(Config::BLOCKCHAIN_DATABASE_DIR).display().to_string()).expect("open fuzz DB"));
        let meta = BlockMetadata::new(0, GENESIS, [0;64], [9;64], [0;ml_dsa_65::SIG_LEN], None, Config::MIN_BLOCK_SIZE);
        let root = Block::new(meta, None, wallet(), 0).expect("genesis anchor");
        let bytes = root.serialize_for_storage().expect("genesis encode");
        db.store_latest_block(&bytes, 0).unwrap();
        db.index_block_by_hash(&root.block_hash, &bytes).unwrap();
        db.set_latest_block_index(0).unwrap(); db.set_tip_height(0).unwrap(); db.set_addr_index_height(0).unwrap();
        let idx = ReorgBlockIndex::new(db.clone());
        let meta = idx.make_height_meta(&root, ForkBlockStatus::Canonical);
        idx.put_block_and_meta(&root, &meta).unwrap();
        let view = ReorgChainView::new(db.clone());
        view.set_hash_at_height(0, &root.block_hash).unwrap(); view.set_tip(&root.block_hash, 0).unwrap();
        let mut chain = AccountModelTree::with_manager((*db).clone());
        chain.add_block(root.clone()).unwrap(); chain.commit().unwrap();
        Self {db, chain, root, _dir:dir}
    }
    pub fn header(&self, p: &Packet) {
        let index = ReorgBlockIndex::new(self.db.clone());
        // Redelivery must not demote an already canonical block.
        if !index.has_block(&p.block.block_hash) {
            let meta = index.make_height_meta(&p.block, ForkBlockStatus::SideBranch);
            index.ingest_validated_block(&p.block, meta, None).unwrap();
        }
    }
    pub fn body(&self, p: &Packet) {
        ReorgBatchIndex::new(self.db.clone()).put_batch_by_block_hash(&p.block.block_hash,
            &p.batch.serialize().unwrap()).unwrap();
    }
    pub fn append(&mut self, p: &Packet) {
        self.chain.add_block(p.block.clone()).unwrap(); self.chain.apply_batch(&p.batch).unwrap();
        self.chain.commit().unwrap(); self.chain.flush_balances().unwrap();
        self.header(p); self.body(p);
        let h=p.block.metadata.index;
        self.db.store_latest_block(&p.block.serialize_for_storage().unwrap(),h).unwrap();
        self.db.set_latest_block_index(h).unwrap(); self.db.set_tip_height(h).unwrap();
        ReorgBatchIndex::new(self.db.clone()).ingest_canonical_batch(&p.block.block_hash,h,&p.batch.serialize().unwrap()).unwrap();
        let view=ReorgChainView::new(self.db.clone());
        view.set_hash_at_height(h,&p.block.block_hash).unwrap(); view.set_tip(&p.block.block_hash,h).unwrap();
        self.db.set_addr_index_height(h).unwrap();
    }
    pub fn project_for_validator(&self, history: &[&Packet]) {
        // Canonical evidence changes only; ValidatorState owns its own checkpoint.
        for p in history {
            let h=p.block.metadata.index;
            self.db.store_latest_block(&p.block.serialize_for_storage().unwrap(),h).unwrap();
            self.db.store_batch_bytes(h,&p.batch.serialize().unwrap()).unwrap();
        }
        let tip=history.last().map_or(&self.root, |p| &p.block);
        self.db.set_latest_block_index(tip.metadata.index).unwrap();
        self.db.set_tip_height(tip.metadata.index).unwrap();
    }
}
#[derive(Clone)]
pub struct Packet { pub block: Block, pub batch: TransactionBatch }
pub fn packet(parent: &Block, salt: u64, mut txs: Vec<TxKind>) -> Packet {
    let height=parent.metadata.index+1; let timestamp=parent.metadata.timestamp+20+salt;
    let reward=RewardHalving::get_block_reward(height);
    if reward>0 { txs.insert(0, TxKind::Reward(RewardTx::new_with_timestamp(wallet(),reward,height,timestamp).unwrap())); }
    let mut batch=TransactionBatch::new(height,timestamp,txs).unwrap();
    let metadata=batch.finalize_block(&identity().1,parent.block_hash).unwrap();
    let block=Block::new(metadata,Some(format!("tx_batch_{height:010}")),wallet(),reward).unwrap();
    block.validate_with_parent(parent).unwrap();
    Packet {block,batch}
}
