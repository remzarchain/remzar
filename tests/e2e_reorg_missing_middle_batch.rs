#![cfg(test)]
#![deny(unsafe_code)]

use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use remzar::{
    blockchain::{
        block_001_metadata::BlockMetadata, block_002_blocks::Block,
        blockchain_001_builder::BlockchainBuilder, mempool::MemPool,
        transaction_001_tx::Transaction, transaction_005_tx_account_tree::AccountModelTree,
        transaction_005_tx_batch::TransactionBatch,
    },
    consensus::{
        por_000_ephemeral_registration::RegistryData,
        por_005_time_management::{TimeConfig, TimeManager},
    },
    runtime::p2p_006_sync_runtime::NodeOpts,
    storage::rocksdb_005_manager::RockDBManager,
    utility::{
        alpha_001_global_configuration::GlobalConfiguration as Config,
        alpha_003_detection_system::DetectionSystem, helper::derive_wallet_id_from_pubkey_bytes,
    },
};
use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

type TestResult<T = ()> = Result<T, String>;
type Hash = [u8; 64];
const GENESIS: u64 = 1_700_000_000;

fn fmt_err<E: std::fmt::Debug>(err: E) -> String {
    format!("{err:?}")
}

fn identity(seed: u8) -> (String, Arc<ml_dsa_65::PrivateKey>) {
    let (public, private) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    (
        derive_wallet_id_from_pubkey_bytes(&public.into_bytes()),
        Arc::new(private),
    )
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn genesis() -> TestResult<Block> {
    let meta = BlockMetadata::new(
        0,
        GENESIS,
        [0; 64],
        [9; 64],
        [0; ml_dsa_65::SIG_LEN],
        None,
        Config::MIN_BLOCK_SIZE,
    );
    Block::new(meta, None, identity(1).0, 0).map_err(fmt_err)
}

struct Node {
    db: Arc<RockDBManager>,
    pool: Arc<MemPool>,
    builder: BlockchainBuilder,
    chain: AccountModelTree,
    dir: TempDir,
}

impl Node {
    fn new(seed: u8) -> TestResult<Self> {
        let dir =
            TempDir(std::env::temp_dir().join(format!("remzar_e2e_{}", uuid::Uuid::new_v4())));
        std::fs::create_dir_all(&dir.0).map_err(fmt_err)?;
        let (wallet, key) = identity(seed);
        let opts = NodeOpts {
            data_dir: dir.0.display().to_string(),
            identity_file: dir.0.join("id.key").display().to_string(),
            wallet_address: wallet.clone(),
            ..NodeOpts::default()
        };
        let path = dir.0.join(Config::BLOCKCHAIN_DATABASE_DIR);
        let db = Arc::new(
            RockDBManager::new_blockchain(&opts, &path.display().to_string()).map_err(fmt_err)?,
        );
        let root = genesis()?;
        let bytes = root.serialize_for_storage().map_err(fmt_err)?;
        db.store_latest_block(&bytes, 0).map_err(fmt_err)?;
        db.index_block_by_hash(&root.block_hash, &bytes)
            .map_err(fmt_err)?;
        db.set_latest_block_index(0).map_err(fmt_err)?;
        db.set_tip_height(0).map_err(fmt_err)?;
        db.set_addr_index_height(0).map_err(fmt_err)?;
        let index = remzar::reorganization::reorg_001_block_index::ReorgBlockIndex::new(db.clone());
        let view = remzar::reorganization::reorg_002_chain_view::ReorgChainView::new(db.clone());
        index
            .put_block_and_meta(
                &root,
                &remzar::storage::rocksdb_006_manager_ext::ForkBlockMeta {
                    height: 0,
                    parent_hash: root.metadata.previous_hash,
                    cumulative_score: 0,
                    status: remzar::storage::rocksdb_006_manager_ext::ForkBlockStatus::Canonical,
                    received_at_unix_secs: root.metadata.timestamp,
                },
            )
            .map_err(fmt_err)?;
        view.set_hash_at_height(0, &root.block_hash)
            .map_err(fmt_err)?;
        view.set_tip(&root.block_hash, 0).map_err(fmt_err)?;
        let mut chain = AccountModelTree::with_manager((*db).clone());
        chain.add_block(root.clone()).map_err(fmt_err)?;
        chain.commit().map_err(fmt_err)?;
        let clock = Arc::new(TimeManager::new(TimeConfig::from_genesis_ts(GENESIS)));
        let pool = Arc::new(MemPool::new(db.clone(), Arc::new(DetectionSystem::new())));
        let mut builder =
            BlockchainBuilder::new(db.clone(), pool.clone(), wallet.clone(), clock.clone(), key)
                .map_err(fmt_err)?;
        builder
            .validator_state_mut()
            .rebuild_from_chain(None)
            .map_err(fmt_err)?;
        let mut registry = RegistryData::new();
        registry
            .register_wallet_strict(&wallet, 0)
            .map_err(fmt_err)?;
        builder.set_registry(registry);
        builder
            .consensus_mut()
            .reset_runtime_proposal_safety_state(0, root.block_hash);
        Ok(Self {
            db,
            pool,
            builder,
            chain,
            dir,
        })
    }

    fn tip(&self) -> TestResult<Hash> {
        self.db.get_latest_block_hash().map_err(fmt_err)
    }
}

#[derive(Clone)]
struct Packet {
    block: Block,
    batch: TransactionBatch,
}

use remzar::{
    blockchain::{
        halving_schedule::RewardHalving, transaction_003_tx_reward::RewardTx,
        transaction_004_tx_kind::TxKind,
    },
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex, reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex, reorg_005_fork_choice::ForkAction,
    },
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

// Signed branch fixtures enter at the reorg manager's validated-block boundary.
fn packet(parent: &Block, miner: u8, offset: u64, mut txs: Vec<TxKind>) -> TestResult<Packet> {
    let h = parent.metadata.index + 1;
    let latest_transfer = txs
        .iter()
        .filter_map(|kind| match kind {
            TxKind::Transfer(tx) => Some(tx.timestamp),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let time = (parent.metadata.timestamp + 1 + offset).max(latest_transfer);
    let (wallet, key) = identity(miner);
    let reward = RewardHalving::get_block_reward(h);
    if reward > 0 {
        txs.insert(
            0,
            TxKind::Reward(
                RewardTx::new_with_timestamp(wallet.clone(), reward, h, time).map_err(fmt_err)?,
            ),
        );
    }
    let mut batch = TransactionBatch::new(h, time, txs).map_err(fmt_err)?;
    let meta = batch
        .finalize_block(&key, parent.block_hash)
        .map_err(fmt_err)?;
    let block =
        Block::new(meta, Some(format!("tx_batch_{h:010}")), wallet, reward).map_err(fmt_err)?;
    block.validate_with_parent(parent).map_err(fmt_err)?;
    Ok(Packet { block, batch })
}

fn stage(n: &Node, p: &Packet, status: ForkBlockStatus, include_batch: bool) -> TestResult {
    let index = ReorgBlockIndex::new(n.db.clone());
    let bytes = if include_batch {
        Some(p.batch.serialize().map_err(fmt_err)?)
    } else {
        None
    };
    let meta = index.make_height_meta(&p.block, status);
    index
        .ingest_validated_block(&p.block, meta, bytes.as_deref())
        .map_err(fmt_err)
}

// Straight-line reference replay uses the live account-tree apply path. It
// never invokes the reorg manager or imports state from the node under test.
fn append(n: &mut Node, p: &Packet) -> TestResult {
    let h = p.block.metadata.index;
    assert_eq!(n.tip()?, p.block.metadata.previous_hash);
    n.chain.add_block(p.block.clone()).map_err(fmt_err)?;
    n.chain.apply_batch(&p.batch).map_err(fmt_err)?;
    n.chain.commit().map_err(fmt_err)?;
    stage(n, p, ForkBlockStatus::Canonical, true)?;
    n.db.store_latest_block(&p.block.serialize_for_storage().map_err(fmt_err)?, h)
        .map_err(fmt_err)?;
    let bytes = p.batch.serialize().map_err(fmt_err)?;
    ReorgBatchIndex::new(n.db.clone())
        .ingest_canonical_batch(&p.block.block_hash, h, &bytes)
        .map_err(fmt_err)?;
    let view = ReorgChainView::new(n.db.clone());
    view.set_hash_at_height(h, &p.block.block_hash)
        .map_err(fmt_err)?;
    view.set_tip(&p.block.block_hash, h).map_err(fmt_err)?;
    n.db.set_addr_index_height(h).map_err(fmt_err)?;
    Ok(())
}

fn replay(seed: u8, history: &[Packet]) -> TestResult<Node> {
    let mut n = Node::new(seed)?;
    for p in history {
        append(&mut n, p)?;
    }
    Ok(n)
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    hash: Hash,
    height: u64,
    path: Vec<Hash>,
    batches: Vec<Vec<u8>>,
    balances: std::collections::HashMap<String, u64>,
    sequences: Vec<u64>,
    issued: u64,
    rewards: u64,
    disk_balances: std::collections::HashMap<String, u64>,
    disk_sequences: Vec<u64>,
}

fn snapshot(n: &Node, wallets: &[String]) -> TestResult<State> {
    let height = n.db.get_tip_height().map_err(fmt_err)?;
    let view = ReorgChainView::new(n.db.clone());
    let mut path = Vec::new();
    let mut batches = Vec::new();
    for h in 0..=height {
        let hash = view
            .get_hash_at_height(h)
            .map_err(fmt_err)?
            .ok_or("missing canonical mapping")?;
        let b =
            n.db.get_block_by_index(h)
                .map_err(fmt_err)?
                .ok_or("missing height projection")?;
        assert_eq!(b.block_hash, hash, "canonical indexes disagree at {h}");
        path.push(hash);
        if h != 0 {
            let bytes =
                n.db.get_batch_bytes_by_index(h)
                    .map_err(fmt_err)?
                    .ok_or("missing canonical batch")?;
            assert_eq!(
                TransactionBatch::deserialize(&bytes)
                    .map_err(fmt_err)?
                    .compute_merkle_root()
                    .map_err(fmt_err)?,
                b.metadata.merkle_root
            );
            batches.push(bytes);
        }
    }
    let disk = n.db.load_state().map_err(fmt_err)?;
    assert_eq!(disk.total_issued_micro(), n.chain.total_issued_micro());
    assert_eq!(disk.rewards_issued_micro(), n.chain.rewards_issued_micro());
    assert_eq!(disk.latest_block_height_u64(), height);
    assert_eq!(n.chain.latest_block_height_u64(), height);
    Ok(State {
        hash: n.tip()?,
        height,
        path,
        batches,
        balances: n.chain.get_balances(),
        sequences: wallets.iter().map(|w| n.chain.get_sequence(w)).collect(),
        issued: n.chain.total_issued_micro(),
        rewards: n.chain.rewards_issued_micro(),
        disk_balances: disk.get_balances(),
        disk_sequences: wallets.iter().map(|w| disk.get_sequence(w)).collect(),
    })
}

struct Comparison {
    actual: State,
    reference: State,
}
use futures::StreamExt;
use libp2p::{Swarm, identity as p2p_identity, request_response, swarm::SwarmEvent};
use remzar::{
    network::{
        p2p_003_behaviour::{OutEvent, RemzarBehaviour},
        p2p_006_reqresp::{BlockTxRequest, BlockTxResponse},
        p2p_011_peerbook::PeerBook,
    },
    reorganization::reorg_006_manager::ReorgManager,
    runtime::p2p_001_sync_builders::P2pSync,
};
use std::sync::Mutex;

fn swarm() -> TestResult<Swarm<RemzarBehaviour>> {
    Ok(
        libp2p::SwarmBuilder::with_existing_identity(p2p_identity::Keypair::generate_ed25519())
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(fmt_err)?
            .with_behaviour(|key| RemzarBehaviour::new(key.clone()).expect("build test behaviour"))
            .map_err(fmt_err)?
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(150)))
            .build(),
    )
}

async fn connect(
    source: &mut Swarm<RemzarBehaviour>,
    receiver: &mut Swarm<RemzarBehaviour>,
) -> TestResult {
    let listener = source
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().map_err(fmt_err)?)
        .map_err(fmt_err)?;
    let address = loop {
        if let SwarmEvent::NewListenAddr {
            listener_id,
            address,
            ..
        } = source.select_next_some().await
            && listener_id == listener
        {
            break address;
        }
    };
    receiver.dial(address).map_err(fmt_err)?;
    while !receiver.is_connected(source.local_peer_id())
        || !source.is_connected(receiver.local_peer_id())
    {
        tokio::select! { _ = source.select_next_some() => {}, _ = receiver.select_next_some() => {} }
    }
    Ok(())
}

// Recover the missing body by hash. If this commits the penultimate block,
// the final block is now a straight extension and must use normal sync.
// Only that final block may be served by height; the missing body cannot bypass
// hash hydration through a canonical-chain download.
async fn hydrate(n: &mut Node, goal: &Packet, missing: &Packet) -> TestResult {
    use libp2p::gossipsub;
    let (mut remote, mut local) = (swarm()?, swarm()?);
    let topic = gossipsub::IdentTopic::new("/remzar/test/recovery");
    remote
        .behaviour_mut()
        .gossipsub
        .subscribe(&topic)
        .map_err(fmt_err)?;
    connect(&mut remote, &mut local).await?;
    let peer = *remote.local_peer_id();
    while !local
        .behaviour()
        .gossipsub
        .all_peers()
        .any(|(id, topics)| *id == peer && topics.iter().any(|t| **t == topic.hash()))
    {
        tokio::select! { _ = local.select_next_some() => {}, _ = remote.select_next_some() => {} }
    }
    let mut sync = P2pSync::new(
        n.chain.clone(),
        n.db.clone(),
        n.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        n.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(n.db.clone()),
    );
    sync.mark_pq_ready(peer);
    sync.handle_fork(goal.block.block_hash)?;
    let mut replied = false;
    let mut tail_started = false;
    let mut held_channels = Vec::new();
    tokio::time::timeout(Duration::from_secs(35), async {
        loop {
            let applied = n.db.get_addr_index_height().map_err(fmt_err)?;
            if replied && n.tip()? == goal.block.block_hash
                && applied == goal.block.metadata.index { break; }
            if replied && !tail_started && n.tip()? == goal.block.metadata.previous_hash
                && applied + 1 == goal.block.metadata.index {
                assert_eq!(ReorgBatchIndex::new(n.db.clone())
                    .get_batch_by_block_hash(&missing.block.block_hash).map_err(fmt_err)?,
                    Some(missing.batch.serialize().map_err(fmt_err)?));
                sync.begin_sync_to_target(&mut local, peer, goal.block.metadata.index);
                tail_started = true;
            }
            tokio::select! {
                event = local.select_next_some() => {
                    if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                        sync.on_swarm_event(event, &mut local, Some(&mut n.builder));
                    }
                }
                event = remote.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = event
                        && let request_response::Event::Message { message: request_response::Message::Request {request, channel, ..}, .. } = *e {
                        if request == (BlockTxRequest::GetBatchByHash { hash: missing.block.block_hash }) {
                            let bytes = missing.batch.serialize().map_err(fmt_err)?;
                            remote.behaviour_mut().blocktx.send_response(channel, BlockTxResponse::BatchData(bytes)).map_err(|_| "closed hydration request")?;
                            replied = true;
                        } else if tail_started && request == (BlockTxRequest::GetBlockByIndex { index: goal.block.metadata.index }) {
                            remote.behaviour_mut().blocktx.send_response(channel,
                                BlockTxResponse::BlockData(Box::new(goal.block.clone())))
                                .map_err(|_| "closed final-header request")?;
                        } else if tail_started && request == (BlockTxRequest::GetBatchByIndex { index: goal.block.metadata.index }) {
                            remote.behaviour_mut().blocktx.send_response(channel,
                                BlockTxResponse::BatchData(goal.batch.serialize().map_err(fmt_err)?))
                                .map_err(|_| "closed final-batch request")?;
                        } else { held_channels.push(channel); }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(30)) => {
                    let event = SwarmEvent::Behaviour(OutEvent::Gossip(Box::new(gossipsub::Event::Subscribed { peer_id: peer, topic: topic.hash() })));
                    sync.on_swarm_event(event, &mut local, Some(&mut n.builder));
                }
            }
        }
        Ok::<(), String>(())
    }).await.map_err(|_| format!("batch recovery timed out; hash served={replied}, tail sync started={tail_started}, tip={:?}, applied={:?}, pending blocks={:?}, pending batches={:?}", n.tip(), n.db.get_addr_index_height(), sync.pending_blocks, sync.pending_batches))?
}

fn spend(receiver: &str, amount: u64, sequence: u64) -> TestResult<TxKind> {
    let (sender, key) = identity(1);
    Ok(TxKind::Transfer(
        Transaction::new(sender, receiver.to_owned(), amount, sequence, &key).map_err(fmt_err)?,
    ))
}

async fn exercise(case: usize) -> TestResult<Comparison> {
    let sender = identity(1).0;
    let old_payee = identity(3).0;
    let new_payee = identity(4).0;
    let wallets = [sender.clone(), old_payee.clone(), new_payee.clone()];
    let funding = packet(&genesis()?, 1, 0, vec![])?;
    let old = packet(&funding.block, 1, 1, vec![spend(&old_payee, 19, 0)?])?;
    let mut n = replay(1, &[funding.clone(), old])?;
    let before = snapshot(&n, &wallets)?;
    assert_eq!(n.chain.get_balance(&old_payee), 19);
    let len = [3usize, 4, 5, 4, 5][case];
    let gap = [1usize, 1, 3, 2, 2][case];
    let mut branch = Vec::new();
    let mut parent = funding.block.clone();
    for j in 0..len {
        let p = packet(
            &parent,
            1,
            2,
            vec![spend(&new_payee, 2 + j as u64, j as u64)?],
        )?;
        parent = p.block.clone();
        branch.push(p);
    }
    let missing = &branch[gap];
    let goal = branch.last().ok_or("empty replacement")?;
    let index = ReorgBatchIndex::new(n.db.clone());
    for k in 0..len {
        let j = if case == 3 { len - 1 - k } else { k };
        stage(&n, &branch[j], ForkBlockStatus::SideBranch, j != gap)?;
    }
    for (j, p) in branch.iter().enumerate() {
        let bytes = index
            .get_batch_by_block_hash(&p.block.block_hash)
            .map_err(fmt_err)?;
        assert_eq!(
            bytes,
            if j == gap {
                None
            } else {
                Some(p.batch.serialize().map_err(fmt_err)?)
            }
        );
    }
    for _ in 0..if case == 4 { 2 } else { 1 } {
        let action = ReorgManager::mainnet_default(n.db.clone())
            .handle_new_block(&goal.block, &mut n.chain, Some(&mut n.builder))
            .map_err(fmt_err)?;
        assert!(
            matches!(action, ForkAction::NeedMoreData { missing_hash, .. } if missing_hash == missing.block.block_hash)
        );
        assert_eq!(snapshot(&n, &wallets)?, before);
        for h in before.height + 1..=goal.block.metadata.index {
            assert!(
                ReorgChainView::new(n.db.clone())
                    .get_hash_at_height(h)
                    .map_err(fmt_err)?
                    .is_none()
            );
            assert!(n.db.get_block_by_index(h).map_err(fmt_err)?.is_none());
            assert!(n.db.get_batch_bytes_by_index(h).map_err(fmt_err)?.is_none());
        }
    }
    hydrate(&mut n, goal, missing).await?;
    assert_eq!(n.chain.get_balance(&old_payee), 0);
    assert_eq!(n.chain.get_sequence(&sender), len as u64);
    assert_eq!(
        n.chain.get_balance(&new_payee),
        (0..len as u64).map(|j| 2 + j).sum::<u64>()
    );
    let mut history = vec![funding];
    history.extend(branch);
    let clean = replay(1, &history)?;
    Ok(Comparison {
        actual: snapshot(&n, &wallets)?,
        reference: snapshot(&clean, &wallets)?,
    })
}

fn observe(case: usize) -> TestResult<&'static Comparison> {
    static RUNS: [OnceLock<TestResult<Comparison>>; 5] = [const { OnceLock::new() }; 5];
    RUNS[case]
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(300), exercise(case))
                        .await
                        .map_err(|_| format!("schedule {case} timed out"))?
                })
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn e2e_01_three_blocks_hash() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_02_three_blocks_height() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_03_three_blocks_path() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_04_three_blocks_batches() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_05_three_blocks_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_06_three_blocks_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_07_three_blocks_issued() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_08_three_blocks_rewards() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_09_three_blocks_disk_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_10_three_blocks_disk_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_11_four_blocks_hash() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_12_four_blocks_height() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_13_four_blocks_path() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_14_four_blocks_batches() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_15_four_blocks_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_16_four_blocks_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_17_four_blocks_issued() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_18_four_blocks_rewards() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_19_four_blocks_disk_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_20_four_blocks_disk_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_21_penultimate_batch_hash() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_22_penultimate_batch_height() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_23_penultimate_batch_path() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_24_penultimate_batch_batches() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_25_penultimate_batch_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_26_penultimate_batch_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_27_penultimate_batch_issued() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_28_penultimate_batch_rewards() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_29_penultimate_batch_disk_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_30_penultimate_batch_disk_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_31_reverse_index_order_hash() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_32_reverse_index_order_height() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_33_reverse_index_order_path() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_34_reverse_index_order_batches() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_35_reverse_index_order_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_36_reverse_index_order_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_37_reverse_index_order_issued() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_38_reverse_index_order_rewards() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_39_reverse_index_order_disk_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_40_reverse_index_order_disk_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_41_repeat_deferral_hash() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_42_repeat_deferral_height() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_43_repeat_deferral_path() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_44_repeat_deferral_batches() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_45_repeat_deferral_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_46_repeat_deferral_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_47_repeat_deferral_issued() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_48_repeat_deferral_rewards() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_49_repeat_deferral_disk_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_50_repeat_deferral_disk_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}
