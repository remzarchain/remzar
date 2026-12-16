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
    let mut source = swarm()?;
    let mut receiver = swarm()?;
    tokio::time::timeout(Duration::from_secs(20), connect(&mut source, &mut receiver))
        .await
        .map_err(fmt_err)??;
    sync_connected(node, packets, &mut source, &mut receiver).await
}

async fn sync_connected(
    node: &mut Node,
    packets: &[&Packet],
    source: &mut Swarm<RemzarBehaviour>,
    receiver: &mut Swarm<RemzarBehaviour>,
) -> TestResult {
    let last = packets.last().ok_or("empty history")?;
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
        let peer = *source.local_peer_id();
        sync.mark_pq_ready(peer);
        sync.begin_sync_to_target(receiver, peer, last.block.metadata.index);
        while node.db.get_addr_index_height().map_err(fmt_err)? < last.block.metadata.index {
            tokio::select! {
                event = receiver.select_next_some() => {
                    if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                        sync.on_swarm_event(event, receiver, Some(&mut node.builder));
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

use remzar::{
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex, reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex, reorg_005_fork_choice::ForkAction,
    },
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

async fn exchange(
    server: &mut Swarm<RemzarBehaviour>,
    client: &mut Swarm<RemzarBehaviour>,
    source: &Node,
    request: BlockTxRequest,
) -> TestResult<BlockTxResponse> {
    let id = client
        .behaviour_mut()
        .blocktx
        .send_request(server.local_peer_id(), request);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                e = server.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = e
                        && let request_response::Event::Message { message: request_response::Message::Request {
                            request, channel, .. }, .. } = *e {
                        let response = match request {
                            BlockTxRequest::GetBlock { hash } => source.db.get_block_by_hash(&hash)
                                .map(|b| BlockTxResponse::BlockData(Box::new(b))),
                            BlockTxRequest::GetBatchByHash { hash } => ReorgBatchIndex::new(source.db.clone())
                                .get_batch_by_block_hash(&hash).map_err(fmt_err)?.map(BlockTxResponse::BatchData),
                            _ => None,
                        }.unwrap_or(BlockTxResponse::NotFound);
                        server.behaviour_mut().blocktx.send_response(channel, response).map_err(|_| "lost client")?;
                    }
                }
                e = client.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = e
                        && let request_response::Event::Message { message: request_response::Message::Response {
                            request_id, response, .. }, .. } = *e && request_id == id {
                        return Ok::<_,String>(response);
                    }
                }
            }
        }
    }).await.map_err(fmt_err)?
}

async fn receive(
    source: &Node,
    server: &mut Swarm<RemzarBehaviour>,
    client: &mut Swarm<RemzarBehaviour>,
    hash: Hash,
    parent: &Block,
    batch_first: bool,
) -> TestResult<Packet> {
    let block = BlockTxRequest::GetBlock { hash };
    let batch = BlockTxRequest::GetBatchByHash { hash };
    let (header, body) = if batch_first {
        let body = exchange(server, client, source, batch).await?;
        (exchange(server, client, source, block).await?, body)
    } else {
        (
            exchange(server, client, source, block).await?,
            exchange(server, client, source, batch).await?,
        )
    };
    let BlockTxResponse::BlockData(block) = header else {
        return Err("missing fork block by hash".into());
    };
    let BlockTxResponse::BatchData(bytes) = body else {
        return Err("missing fork batch by hash".into());
    };
    assert_eq!(block.block_hash, hash);
    block.validate_with_parent(parent).map_err(fmt_err)?;
    let batch = TransactionBatch::deserialize(&bytes).map_err(fmt_err)?;
    assert_eq!(
        (batch.index, batch.compute_merkle_root().map_err(fmt_err)?),
        (block.metadata.index, block.metadata.merkle_root)
    );
    Ok(Packet {
        block: *block,
        batch,
    })
}

fn index_packet(node: &Node, p: &Packet, status: ForkBlockStatus) -> TestResult {
    let index = ReorgBlockIndex::new(node.db.clone());
    let meta = index.make_height_meta(&p.block, status);
    index.put_block_and_meta(&p.block, &meta).map_err(fmt_err)?;
    ReorgBatchIndex::new(node.db.clone())
        .put_batch_by_block_hash(&p.block.block_hash, &p.batch.serialize().map_err(fmt_err)?)
        .map_err(fmt_err)
}

async fn accept_direct_child(
    node: &mut Node,
    packet: &Packet,
    source: &mut Swarm<RemzarBehaviour>,
    receiver: &mut Swarm<RemzarBehaviour>,
) -> TestResult {
    let parent_hash = node.tip()?;
    let parent_height = node.db.get_tip_height().map_err(fmt_err)?;
    assert_eq!(packet.block.metadata.previous_hash, parent_hash);
    assert_eq!(packet.block.metadata.index, parent_height + 1);
    let manager = ReorgManager::mainnet_default(node.db.clone());
    let action = manager
        .fork_engine()
        .on_new_block(&packet.block)
        .map_err(fmt_err)?;
    assert!(
        matches!(action, ForkAction::Stay),
        "direct extension unexpectedly requested {action:?}"
    );
    sync_connected(node, &[packet], source, receiver).await?;
    assert_eq!(node.tip()?, packet.block.block_hash);
    assert_eq!(
        node.db.get_addr_index_height().map_err(fmt_err)?,
        packet.block.metadata.index
    );
    Ok(())
}

fn select_competing_tip(node: &mut Node, p: &Packet) -> TestResult {
    let old_hash = node.tip()?;
    let old_height = node.db.get_tip_height().map_err(fmt_err)?;
    assert_ne!(
        p.block.metadata.previous_hash, old_hash,
        "expected a competing branch"
    );
    assert!(p.block.metadata.index > old_height);
    let action = ReorgManager::mainnet_default(node.db.clone())
        .handle_new_block(&p.block, &mut node.chain, Some(&mut node.builder))
        .map_err(fmt_err)?;
    match action {
        ForkAction::Reorg(plan)
            if plan.old_tip_hash == old_hash && plan.new_tip_hash == p.block.block_hash =>
        {
            assert_eq!(node.tip()?, p.block.block_hash);
            Ok(())
        }
        other => Err(format!(
            "expected taller hydrated branch to win, got {other:?}"
        )),
    }
}

struct Observation {
    short: Hash,
    winning: Hash,
    sides: [Hash; 2],
    healed: [Hash; 2],
    child: Block,
    final_tips: [Hash; 3],
    balances: [u64; 3],
    sequences: [u64; 3],
    supplies: [u64; 3],
    expected_supply: u64,
    canonical: [Option<Hash>; 2],
    archived: [bool; 2],
}

async fn exercise(case: usize) -> TestResult<Observation> {
    let h = history()?;
    let (mut a, mut b, mut c) = (Node::new(1)?, Node::new(1)?, Node::new(8)?);
    let (mut sa, mut sb, mut sc) = (swarm()?, swarm()?, swarm()?);
    tokio::time::timeout(Duration::from_secs(20), async {
        connect(&mut sa, &mut sb).await?;
        sa.disconnect_peer_id(*sb.local_peer_id())
            .map_err(|_| "partition peer absent")?;
        while sa.is_connected(sb.local_peer_id()) || sb.is_connected(sa.local_peer_id()) {
            tokio::select! { _ = sa.select_next_some()=>{}, _ = sb.select_next_some()=>{} }
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(fmt_err)??;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    for p in [&h.opening, &h.payment] {
        index_packet(&a, p, ForkBlockStatus::Canonical)?;
    }
    let short_packet = mint(&mut b, true)?;
    let short = short_packet.block.block_hash;
    assert_ne!(short, h.opening.block.block_hash);
    // Install the fork indexes normally supplied by local mint orchestration.
    index_packet(&b, &short_packet, ForkBlockStatus::Canonical)?;
    let vb = ReorgChainView::new(b.db.clone());
    vb.set_hash_at_height(1, &short).map_err(fmt_err)?;
    vb.set_tip(&short, 1).map_err(fmt_err)?;
    ReorgBatchIndex::new(b.db.clone())
        .ingest_canonical_batch(&short, 1, &short_packet.batch.serialize().map_err(fmt_err)?)
        .map_err(fmt_err)?;
    tokio::time::timeout(Duration::from_secs(20), connect(&mut sb, &mut sc))
        .await
        .map_err(fmt_err)??;
    let observed = receive(&b, &mut sb, &mut sc, short, &genesis()?, false).await?;
    accept_direct_child(&mut c, &observed, &mut sb, &mut sc).await?;
    let sides = [b.tip()?, c.tip()?];
    let winning = h.payment.block.block_hash;
    for client in [&mut sb, &mut sc] {
        tokio::time::timeout(Duration::from_secs(20), connect(&mut sa, client))
            .await
            .map_err(fmt_err)??;
    }
    let mut clients = [(&mut b, &mut sb), (&mut c, &mut sc)];
    if case == 1 || case == 3 {
        clients.reverse();
    }
    for (node, client) in clients {
        let first = receive(
            &a,
            &mut sa,
            client,
            h.opening.block.block_hash,
            &genesis()?,
            case >= 2,
        )
        .await?;
        let second = receive(
            &a,
            &mut sa,
            client,
            winning,
            &first.block,
            case == 3 || case == 4,
        )
        .await?;
        index_packet(node, &first, ForkBlockStatus::SideBranch)?;
        index_packet(node, &second, ForkBlockStatus::SideBranch)?;
        select_competing_tip(node, &second)?;
    }
    let healed = [b.tip()?, c.tip()?];
    a.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    a.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(2, winning);
    let child = mint(&mut a, case == 4)?;
    index_packet(&a, &child, ForkBlockStatus::Canonical)?;
    for (node, client) in [(&mut b, &mut sb), (&mut c, &mut sc)] {
        let p = receive(
            &a,
            &mut sa,
            client,
            child.block.block_hash,
            &h.payment.block,
            case >= 2,
        )
        .await?;
        accept_direct_child(node, &p, &mut sa, client).await?;
    }
    let nodes = [&a, &b, &c];
    Ok(Observation {
        short,
        winning,
        sides,
        healed,
        final_tips: [a.tip()?, b.tip()?, c.tip()?],
        balances: nodes.map(|n| n.chain.get_balance(&h.receiver)),
        sequences: nodes.map(|n| n.chain.get_sequence(&h.sender)),
        supplies: nodes.map(|n| n.chain.total_issued_micro()),
        expected_supply: h.opening.block.reward + h.payment.block.reward + child.block.reward,
        canonical: [
            ReorgChainView::new(b.db.clone())
                .get_hash_at_height(2)
                .map_err(fmt_err)?,
            ReorgChainView::new(c.db.clone())
                .get_hash_at_height(2)
                .map_err(fmt_err)?,
        ],
        archived: [&b, &c].map(|n| n.db.get_block_by_hash(&short).is_some()),
        child: child.block,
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
fn e2e_01_first_receiver_headers_first_both_short_nodes_shared_isolated_tip() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.sides, [run.short; 2]);
    Ok(())
}

#[test]
fn e2e_02_first_receiver_headers_first_taller_tip_replaces_both_short_tips() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.healed, [run.winning; 2]);
    Ok(())
}

#[test]
fn e2e_03_first_receiver_headers_first_canonical_height_two_remapped() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.canonical, [Some(run.winning); 2]);
    Ok(())
}

#[test]
fn e2e_04_first_receiver_headers_first_detached_branch_remains_retrievable() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.archived, [true; 2]);
    Ok(())
}

#[test]
fn e2e_05_first_receiver_headers_first_next_child_extends_winner() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        (run.child.metadata.index, run.child.metadata.previous_hash),
        (3, run.winning)
    );
    Ok(())
}

#[test]
fn e2e_06_first_receiver_headers_first_three_tips_converge_again() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.final_tips, [run.child.block_hash; 3]);
    Ok(())
}

#[test]
fn e2e_07_first_receiver_headers_first_winning_transfer_replayed_once() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.balances, [73; 3]);
    Ok(())
}

#[test]
fn e2e_08_first_receiver_headers_first_sender_sequences_converge() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.sequences, [1; 3]);
    Ok(())
}

#[test]
fn e2e_09_first_receiver_headers_first_orphan_reward_excluded() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.supplies, [run.expected_supply; 3]);
    Ok(())
}

#[test]
fn e2e_10_first_receiver_headers_first_child_proof_tied_to_winning_hash() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.winning
    );
    Ok(())
}

#[test]
fn e2e_11_observer_heals_first_both_short_nodes_shared_isolated_tip() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.sides, [run.short; 2]);
    Ok(())
}

#[test]
fn e2e_12_observer_heals_first_taller_tip_replaces_both_short_tips() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.healed, [run.winning; 2]);
    Ok(())
}

#[test]
fn e2e_13_observer_heals_first_canonical_height_two_remapped() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.canonical, [Some(run.winning); 2]);
    Ok(())
}

#[test]
fn e2e_14_observer_heals_first_detached_branch_remains_retrievable() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.archived, [true; 2]);
    Ok(())
}

#[test]
fn e2e_15_observer_heals_first_next_child_extends_winner() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        (run.child.metadata.index, run.child.metadata.previous_hash),
        (3, run.winning)
    );
    Ok(())
}

#[test]
fn e2e_16_observer_heals_first_three_tips_converge_again() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.final_tips, [run.child.block_hash; 3]);
    Ok(())
}

#[test]
fn e2e_17_observer_heals_first_winning_transfer_replayed_once() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.balances, [73; 3]);
    Ok(())
}

#[test]
fn e2e_18_observer_heals_first_sender_sequences_converge() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.sequences, [1; 3]);
    Ok(())
}

#[test]
fn e2e_19_observer_heals_first_orphan_reward_excluded() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.supplies, [run.expected_supply; 3]);
    Ok(())
}

#[test]
fn e2e_20_observer_heals_first_child_proof_tied_to_winning_hash() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.winning
    );
    Ok(())
}

#[test]
fn e2e_21_batch_before_sibling_header_both_short_nodes_shared_isolated_tip() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.sides, [run.short; 2]);
    Ok(())
}

#[test]
fn e2e_22_batch_before_sibling_header_taller_tip_replaces_both_short_tips() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.healed, [run.winning; 2]);
    Ok(())
}

#[test]
fn e2e_23_batch_before_sibling_header_canonical_height_two_remapped() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.canonical, [Some(run.winning); 2]);
    Ok(())
}

#[test]
fn e2e_24_batch_before_sibling_header_detached_branch_remains_retrievable() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.archived, [true; 2]);
    Ok(())
}

#[test]
fn e2e_25_batch_before_sibling_header_next_child_extends_winner() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        (run.child.metadata.index, run.child.metadata.previous_hash),
        (3, run.winning)
    );
    Ok(())
}

#[test]
fn e2e_26_batch_before_sibling_header_three_tips_converge_again() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.final_tips, [run.child.block_hash; 3]);
    Ok(())
}

#[test]
fn e2e_27_batch_before_sibling_header_winning_transfer_replayed_once() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.balances, [73; 3]);
    Ok(())
}

#[test]
fn e2e_28_batch_before_sibling_header_sender_sequences_converge() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.sequences, [1; 3]);
    Ok(())
}

#[test]
fn e2e_29_batch_before_sibling_header_orphan_reward_excluded() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.supplies, [run.expected_supply; 3]);
    Ok(())
}

#[test]
fn e2e_30_batch_before_sibling_header_child_proof_tied_to_winning_hash() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.winning
    );
    Ok(())
}

#[test]
fn e2e_31_reverse_heal_batches_first_both_short_nodes_shared_isolated_tip() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.sides, [run.short; 2]);
    Ok(())
}

#[test]
fn e2e_32_reverse_heal_batches_first_taller_tip_replaces_both_short_tips() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.healed, [run.winning; 2]);
    Ok(())
}

#[test]
fn e2e_33_reverse_heal_batches_first_canonical_height_two_remapped() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.canonical, [Some(run.winning); 2]);
    Ok(())
}

#[test]
fn e2e_34_reverse_heal_batches_first_detached_branch_remains_retrievable() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.archived, [true; 2]);
    Ok(())
}

#[test]
fn e2e_35_reverse_heal_batches_first_next_child_extends_winner() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        (run.child.metadata.index, run.child.metadata.previous_hash),
        (3, run.winning)
    );
    Ok(())
}

#[test]
fn e2e_36_reverse_heal_batches_first_three_tips_converge_again() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.final_tips, [run.child.block_hash; 3]);
    Ok(())
}

#[test]
fn e2e_37_reverse_heal_batches_first_winning_transfer_replayed_once() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.balances, [73; 3]);
    Ok(())
}

#[test]
fn e2e_38_reverse_heal_batches_first_sender_sequences_converge() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.sequences, [1; 3]);
    Ok(())
}

#[test]
fn e2e_39_reverse_heal_batches_first_orphan_reward_excluded() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.supplies, [run.expected_supply; 3]);
    Ok(())
}

#[test]
fn e2e_40_reverse_heal_batches_first_child_proof_tied_to_winning_hash() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.winning
    );
    Ok(())
}

#[test]
fn e2e_41_backup_window_extension_both_short_nodes_shared_isolated_tip() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.sides, [run.short; 2]);
    Ok(())
}

#[test]
fn e2e_42_backup_window_extension_taller_tip_replaces_both_short_tips() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.healed, [run.winning; 2]);
    Ok(())
}

#[test]
fn e2e_43_backup_window_extension_canonical_height_two_remapped() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.canonical, [Some(run.winning); 2]);
    Ok(())
}

#[test]
fn e2e_44_backup_window_extension_detached_branch_remains_retrievable() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.archived, [true; 2]);
    Ok(())
}

#[test]
fn e2e_45_backup_window_extension_next_child_extends_winner() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        (run.child.metadata.index, run.child.metadata.previous_hash),
        (3, run.winning)
    );
    Ok(())
}

#[test]
fn e2e_46_backup_window_extension_three_tips_converge_again() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.final_tips, [run.child.block_hash; 3]);
    Ok(())
}

#[test]
fn e2e_47_backup_window_extension_winning_transfer_replayed_once() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.balances, [73; 3]);
    Ok(())
}

#[test]
fn e2e_48_backup_window_extension_sender_sequences_converge() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.sequences, [1; 3]);
    Ok(())
}

#[test]
fn e2e_49_backup_window_extension_orphan_reward_excluded() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.supplies, [run.expected_supply; 3]);
    Ok(())
}

#[test]
fn e2e_50_backup_window_extension_child_proof_tied_to_winning_hash() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.winning
    );
    Ok(())
}
