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
        por_007_leader_schedule::LeaderSchedule,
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    clock: Arc<TimeManager>,
    wallet: String,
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
            clock,
            wallet,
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

fn schedule(node: &Node, height: u64, parent: Hash, time: u64) -> TestResult<String> {
    LeaderSchedule::trace_for_timestamp(
        node.builder.validator_state(),
        node.builder.consensus().committee_eligibility(),
        &node.clock,
        parent,
        height,
        time,
    )
    .map(|trace| trace.decision.leader)
    .map_err(fmt_err)
}

// Wait for a usable real-clock window. A failure after admission is reported.
fn mint(node: &mut Node, second_window: bool) -> TestResult<Packet> {
    let height = node.db.get_tip_height().map_err(fmt_err)? + 1;
    let parent = node.tip()?;
    let started = Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(125) {
            return Err(format!("no admitted window for height {height}"));
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        let now = wall.as_secs();
        let offset = (now - GENESIS) % 20;
        let opening = if second_window { 9 } else { 0 };
        if wall.subsec_millis() < 180
            && offset == opening
            && node
                .clock
                .local_proposal_budget(height, now)
                .map_err(fmt_err)?
                .is_some()
            && schedule(node, height, parent, now)? == node.wallet
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let block = node.builder.create_new_block(true).map_err(fmt_err)?;
    let raw = node
        .db
        .get_batch_bytes_by_index(height)
        .map_err(fmt_err)?
        .ok_or("mint omitted batch")?;
    let batch = TransactionBatch::deserialize(&raw).map_err(fmt_err)?;
    node.chain.add_block(block.clone()).map_err(fmt_err)?;
    node.chain.apply_batch(&batch).map_err(fmt_err)?;
    node.chain.commit().map_err(fmt_err)?;
    node.db.set_addr_index_height(height).map_err(fmt_err)?;
    node.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    node.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(height, block.block_hash);
    Ok(Packet { block, batch })
}

struct History {
    opening: Packet,
    payment: Packet,
    sender: String,
    receiver: String,
}

fn build_history() -> TestResult<History> {
    let mut producer = Node::new(1)?;
    let opening = mint(&mut producer, false)?;
    let (sender, key) = identity(1);
    let receiver = identity(7).0;
    let tx = Transaction::new(sender.clone(), receiver.clone(), 73, 0, &key).map_err(fmt_err)?;
    producer.pool.add_transaction(&tx).map_err(fmt_err)?;
    let payment = mint(&mut producer, false)?;
    assert_eq!(
        producer.chain.get_balance(&receiver),
        73,
        "fixture must contain the funded transfer"
    );
    Ok(History {
        opening,
        payment,
        sender,
        receiver,
    })
}

// Cache only immutable signed inputs. Every receiver has its own database.
fn history() -> TestResult<&'static History> {
    static HISTORY: OnceLock<TestResult<History>> = OnceLock::new();
    HISTORY
        .get_or_init(build_history)
        .as_ref()
        .map_err(Clone::clone)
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

// Feed actual request-response frames to the public sync dispatcher. The
// serving peer exposes just the blocks and batches in the requested history.
async fn sync_from(node: &mut Node, packets: &[&Packet]) -> TestResult {
    let last = packets.last().ok_or("empty history")?;
    let mut source = swarm()?;
    let mut receiver = swarm()?;
    let mut sync = P2pSync::new(
        node.chain.clone(),
        node.db.clone(),
        node.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        node.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(node.db.clone()),
    );
    tokio::time::timeout(Duration::from_secs(45), async {
        connect(&mut source, &mut receiver).await?;
        let peer = *source.local_peer_id();
        sync.mark_pq_ready(peer);
        sync.begin_sync_to_target(&mut receiver, peer, last.block.metadata.index);
        while node.db.get_addr_index_height().map_err(fmt_err)? < last.block.metadata.index {
            tokio::select! {
                event = receiver.select_next_some() => {
                    if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                        sync.on_swarm_event(event, &mut receiver, Some(&mut node.builder));
                    }
                },
                event = source.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(event)) = event
                        && let request_response::Event::Message { message: request_response::Message::Request {
                            request, channel, .. }, .. } = *event {
                        let response = match request {
                            BlockTxRequest::GetBlockByIndex { index } => packets.iter()
                                .find(|p| p.block.metadata.index == index)
                                .map(|p| BlockTxResponse::BlockData(Box::new(p.block.clone()))),
                            BlockTxRequest::GetBatchByIndex { index } => packets.iter().find(|p| p.batch.index == index)
                                .map(|p| p.batch.serialize().map(BlockTxResponse::BatchData)).transpose().map_err(fmt_err)?,
                            _ => None,
                        }.unwrap_or(BlockTxResponse::NotFound);
                        source.behaviour_mut().blocktx.send_response(channel, response).map_err(|_| "closed response channel")?;
                    }
                }
            }
        }
        assert_eq!(sync.last_synced_hash(), Some(last.block.block_hash));
        assert_eq!(node.tip()?, last.block.block_hash);
        Ok::<(), String>(())
    }).await.map_err(|_| "loopback sync timed out".to_owned())?
}

use libp2p::gossipsub;
use remzar::{
    network::{
        p2p_002_protocal::RemzarMessage,
        p2p_008_broadcast::{BLOCK_TOPIC_STR, Broadcaster},
    },
    runtime::p2p_005_sync_gossipsub::handle_gossipsub_checked,
};
struct Observation {
    tips: (Hash, Hash),
    height: u64,
    applied: u64,
    blocks: usize,
    batches: usize,
    receiver: u64,
    sender: u64,
    sequence: u64,
    expected_sender: u64,
    issued: u64,
    rewards: u64,
    expected_supply: u64,
    batch_matches: bool,
    durable: bool,
    adverts: usize,
}

async fn exercise(case: usize) -> TestResult<Observation> {
    let h = history()?;
    let mut node = Node::new(8)?;
    sync_from(&mut node, &[&h.opening]).await?;
    let opts = NodeOpts {
        data_dir: node.dir.0.display().to_string(),
        wallet_address: node.wallet.clone(),
        ..NodeOpts::default()
    };
    let mut registry = RegistryData::new();
    let mut source = swarm()?;
    let mut receiver = swarm()?;
    let peer = *source.local_peer_id();
    let topic = gossipsub::IdentTopic::new(BLOCK_TOPIC_STR);
    receiver
        .behaviour_mut()
        .gossipsub
        .subscribe(&topic)
        .map_err(fmt_err)?;
    source
        .behaviour_mut()
        .gossipsub
        .add_explicit_peer(receiver.local_peer_id());
    let p = &h.payment;
    let mut sync = P2pSync::new(
        node.chain.clone(),
        node.db.clone(),
        node.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        node.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(node.db.clone()),
    );
    let (mut blocks, mut batches, mut adverts) = (0, 0, 0);
    tokio::time::timeout(Duration::from_secs(45), async {
        connect(&mut source, &mut receiver).await?;
        while !source.behaviour().gossipsub.all_peers().any(|(id, topics)|
            id == receiver.local_peer_id() && topics.iter().any(|t| **t == topic.hash())) {
            tokio::select! { _ = source.select_next_some()=>{}, _ = receiver.select_next_some()=>{} }
        }
        sync.mark_pq_ready(peer);
        let gossip_first = matches!(case, 0 | 2 | 4);
        if gossip_first { Broadcaster::new(&mut source).send_block(&p.block).map_err(fmt_err)?; }
        else { sync.begin_sync_to_target(&mut receiver, peer, p.block.metadata.index); }
        let repeats = if case >= 2 { 2 } else { 1 };
        let mut sent_after = false;
        loop {
            let applied = node.db.get_addr_index_height().map_err(fmt_err)? == p.block.metadata.index;
            if applied && adverts == repeats { break; }
            if applied && !gossip_first && !sent_after {
                Broadcaster::new(&mut source).send_block(&p.block).map_err(fmt_err)?;
                sent_after = true;
            }
            tokio::select! {
                ev = receiver.select_next_some() => match ev {
                    SwarmEvent::Behaviour(OutEvent::Gossip(e)) => {
                        if let gossipsub::Event::Message { message, propagation_source, message_id } = *e
                            && message.topic == topic.hash() {
                            let RemzarMessage::Block(decoded) = RemzarMessage::decode_from_wire(&message.data).map_err(fmt_err)?
                                else {return Err("unexpected payload".into());};
                            assert_eq!(decoded.block_hash, p.block.block_hash);
                            for _ in 0..repeats {
                                let event = gossipsub::Event::Message { propagation_source, message_id: message_id.clone(), message: message.clone() };
                                handle_gossipsub_checked(event, peer, &mut receiver, &mut node.chain, &node.db,
                                    &node.db, &node.pool, &mut registry, &mut sync, Some(&mut node.builder),
                                    &node.wallet, &opts).map_err(fmt_err)?;
                                adverts += 1;
                            }
                            if case == 4 { sync.begin_sync_to_target(&mut receiver, peer, p.block.metadata.index); }
                        }
                    }
                    e @ SwarmEvent::Behaviour(OutEvent::BlockTx(_)) => {
                        sync.on_swarm_event(e, &mut receiver, Some(&mut node.builder));
                    }
                    _ => {}
                },
                ev = source.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = ev
                        && let request_response::Event::Message { message: request_response::Message::Request {
                            request, channel, .. }, .. } = *e {
                        let response = match request {
                            BlockTxRequest::GetBlockByIndex { index: 2 } => {
                                blocks += 1; BlockTxResponse::BlockData(Box::new(p.block.clone()))
                            }
                            BlockTxRequest::GetBatchByIndex { index: 2 } => {
                                batches += 1; BlockTxResponse::BatchData(p.batch.serialize().map_err(fmt_err)?)
                            }
                            _ => BlockTxResponse::NotFound,
                        };
                        source.behaviour_mut().blocktx.send_response(channel, response).map_err(|_| "response closed")?;
                    }
                }
            }
        }
        Ok::<(),String>(())
    }).await.map_err(fmt_err)??;
    let disk = node.db.load_state().map_err(fmt_err)?;
    let expected_supply = h.opening.block.reward + p.block.reward;
    Ok(Observation {
        tips: (node.tip()?, p.block.block_hash),
        height: node.db.get_tip_height().map_err(fmt_err)?,
        applied: node.db.get_addr_index_height().map_err(fmt_err)?,
        receiver: node.chain.get_balance(&h.receiver),
        sender: node.chain.get_balance(&h.sender),
        sequence: node.chain.get_sequence(&h.sender),
        issued: node.chain.total_issued_micro(),
        rewards: node.chain.rewards_issued_micro(),
        expected_sender: expected_supply - 73,
        expected_supply,
        blocks,
        batches,
        adverts,
        batch_matches: node.db.get_batch_bytes_by_index(2).map_err(fmt_err)?
            == Some(p.batch.serialize().map_err(fmt_err)?),
        durable: disk.get_balances() == node.chain.get_balances()
            && disk.get_sequence(&h.sender) == 1,
    })
}

// Share only completed observations. Each delivery schedule uses a separate
// temporary chain and runtime; filtering to one named test runs its schedule.
fn observe(case: usize) -> TestResult<&'static Observation> {
    static RESULTS: [OnceLock<TestResult<Observation>>; 5] = [const { OnceLock::new() }; 5];
    RESULTS[case]
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?
                .block_on(exercise(case))
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn e2e_01_advertise_then_fetch_both_transport_paths_exercised() -> TestResult {
    let run = observe(0)?;
    assert!(run.adverts > 0 && run.blocks > 0 && run.batches > 0);
    Ok(())
}

#[test]
fn e2e_02_advertise_then_fetch_tip_stays_on_original_hash() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.tips.0, run.tips.1);
    Ok(())
}

#[test]
fn e2e_03_advertise_then_fetch_height_and_account_projection_agree() -> TestResult {
    let run = observe(0)?;
    assert_eq!((run.height, run.applied), (2, 2));
    Ok(())
}

#[test]
fn e2e_04_advertise_then_fetch_recipient_credited_once() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.receiver, 73);
    Ok(())
}

#[test]
fn e2e_05_advertise_then_fetch_sender_debited_once() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.sender, run.expected_sender);
    Ok(())
}

#[test]
fn e2e_06_advertise_then_fetch_sequence_advances_once() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.sequence, 1);
    Ok(())
}

#[test]
fn e2e_07_advertise_then_fetch_issued_supply_exact() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.issued, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_08_advertise_then_fetch_no_double_reward() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.rewards, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_09_advertise_then_fetch_canonical_batch_preserved() -> TestResult {
    let run = observe(0)?;
    assert!(run.batch_matches);
    Ok(())
}

#[test]
fn e2e_10_advertise_then_fetch_persisted_balances_and_sequence_match() -> TestResult {
    let run = observe(0)?;
    assert!(run.durable);
    Ok(())
}

#[test]
fn e2e_11_fetch_then_advertise_both_transport_paths_exercised() -> TestResult {
    let run = observe(1)?;
    assert!(run.adverts > 0 && run.blocks > 0 && run.batches > 0);
    Ok(())
}

#[test]
fn e2e_12_fetch_then_advertise_tip_stays_on_original_hash() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.tips.0, run.tips.1);
    Ok(())
}

#[test]
fn e2e_13_fetch_then_advertise_height_and_account_projection_agree() -> TestResult {
    let run = observe(1)?;
    assert_eq!((run.height, run.applied), (2, 2));
    Ok(())
}

#[test]
fn e2e_14_fetch_then_advertise_recipient_credited_once() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.receiver, 73);
    Ok(())
}

#[test]
fn e2e_15_fetch_then_advertise_sender_debited_once() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.sender, run.expected_sender);
    Ok(())
}

#[test]
fn e2e_16_fetch_then_advertise_sequence_advances_once() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.sequence, 1);
    Ok(())
}

#[test]
fn e2e_17_fetch_then_advertise_issued_supply_exact() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.issued, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_18_fetch_then_advertise_no_double_reward() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.rewards, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_19_fetch_then_advertise_canonical_batch_preserved() -> TestResult {
    let run = observe(1)?;
    assert!(run.batch_matches);
    Ok(())
}

#[test]
fn e2e_20_fetch_then_advertise_persisted_balances_and_sequence_match() -> TestResult {
    let run = observe(1)?;
    assert!(run.durable);
    Ok(())
}

#[test]
fn e2e_21_duplicate_advert_before_fetch_both_transport_paths_exercised() -> TestResult {
    let run = observe(2)?;
    assert!(run.adverts > 0 && run.blocks > 0 && run.batches > 0);
    Ok(())
}

#[test]
fn e2e_22_duplicate_advert_before_fetch_tip_stays_on_original_hash() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.tips.0, run.tips.1);
    Ok(())
}

#[test]
fn e2e_23_duplicate_advert_before_fetch_height_and_account_projection_agree() -> TestResult {
    let run = observe(2)?;
    assert_eq!((run.height, run.applied), (2, 2));
    Ok(())
}

#[test]
fn e2e_24_duplicate_advert_before_fetch_recipient_credited_once() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.receiver, 73);
    Ok(())
}

#[test]
fn e2e_25_duplicate_advert_before_fetch_sender_debited_once() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.sender, run.expected_sender);
    Ok(())
}

#[test]
fn e2e_26_duplicate_advert_before_fetch_sequence_advances_once() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.sequence, 1);
    Ok(())
}

#[test]
fn e2e_27_duplicate_advert_before_fetch_issued_supply_exact() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.issued, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_28_duplicate_advert_before_fetch_no_double_reward() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.rewards, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_29_duplicate_advert_before_fetch_canonical_batch_preserved() -> TestResult {
    let run = observe(2)?;
    assert!(run.batch_matches);
    Ok(())
}

#[test]
fn e2e_30_duplicate_advert_before_fetch_persisted_balances_and_sequence_match() -> TestResult {
    let run = observe(2)?;
    assert!(run.durable);
    Ok(())
}

#[test]
fn e2e_31_duplicate_advert_after_fetch_both_transport_paths_exercised() -> TestResult {
    let run = observe(3)?;
    assert!(run.adverts > 0 && run.blocks > 0 && run.batches > 0);
    Ok(())
}

#[test]
fn e2e_32_duplicate_advert_after_fetch_tip_stays_on_original_hash() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.tips.0, run.tips.1);
    Ok(())
}

#[test]
fn e2e_33_duplicate_advert_after_fetch_height_and_account_projection_agree() -> TestResult {
    let run = observe(3)?;
    assert_eq!((run.height, run.applied), (2, 2));
    Ok(())
}

#[test]
fn e2e_34_duplicate_advert_after_fetch_recipient_credited_once() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.receiver, 73);
    Ok(())
}

#[test]
fn e2e_35_duplicate_advert_after_fetch_sender_debited_once() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.sender, run.expected_sender);
    Ok(())
}

#[test]
fn e2e_36_duplicate_advert_after_fetch_sequence_advances_once() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.sequence, 1);
    Ok(())
}

#[test]
fn e2e_37_duplicate_advert_after_fetch_issued_supply_exact() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.issued, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_38_duplicate_advert_after_fetch_no_double_reward() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.rewards, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_39_duplicate_advert_after_fetch_canonical_batch_preserved() -> TestResult {
    let run = observe(3)?;
    assert!(run.batch_matches);
    Ok(())
}

#[test]
fn e2e_40_duplicate_advert_after_fetch_persisted_balances_and_sequence_match() -> TestResult {
    let run = observe(3)?;
    assert!(run.durable);
    Ok(())
}

#[test]
fn e2e_41_advert_and_explicit_sync_both_transport_paths_exercised() -> TestResult {
    let run = observe(4)?;
    assert!(run.adverts > 0 && run.blocks > 0 && run.batches > 0);
    Ok(())
}

#[test]
fn e2e_42_advert_and_explicit_sync_tip_stays_on_original_hash() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.tips.0, run.tips.1);
    Ok(())
}

#[test]
fn e2e_43_advert_and_explicit_sync_height_and_account_projection_agree() -> TestResult {
    let run = observe(4)?;
    assert_eq!((run.height, run.applied), (2, 2));
    Ok(())
}

#[test]
fn e2e_44_advert_and_explicit_sync_recipient_credited_once() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.receiver, 73);
    Ok(())
}

#[test]
fn e2e_45_advert_and_explicit_sync_sender_debited_once() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.sender, run.expected_sender);
    Ok(())
}

#[test]
fn e2e_46_advert_and_explicit_sync_sequence_advances_once() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.sequence, 1);
    Ok(())
}

#[test]
fn e2e_47_advert_and_explicit_sync_issued_supply_exact() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.issued, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_48_advert_and_explicit_sync_no_double_reward() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.rewards, run.expected_supply);
    Ok(())
}

#[test]
fn e2e_49_advert_and_explicit_sync_canonical_batch_preserved() -> TestResult {
    let run = observe(4)?;
    assert!(run.batch_matches);
    Ok(())
}

#[test]
fn e2e_50_advert_and_explicit_sync_persisted_balances_and_sequence_match() -> TestResult {
    let run = observe(4)?;
    assert!(run.durable);
    Ok(())
}
