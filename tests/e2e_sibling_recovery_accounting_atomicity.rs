#![cfg(test)]
#![deny(unsafe_code)]

// Regression overlapping sibling-recovery schedule test.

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

use libp2p::{PeerId, gossipsub};
use remzar::reorganization::reorg_002_chain_view::ReorgChainView;

use request_response::{Message, OutboundRequestId, ResponseChannel};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Server {
    A,
    B,
}

struct Incoming {
    server: Server,
    request: BlockTxRequest,
    channel: ResponseChannel<BlockTxResponse>,
}

struct Rig {
    node: Node,
    sync: P2pSync,
    local: Swarm<RemzarBehaviour>,
    a: Swarm<RemzarBehaviour>,
    b: Swarm<RemzarBehaviour>,
    inbox: Vec<Incoming>,
    closed_a: bool,
}

impl Rig {
    async fn new(node: Node, both: bool) -> TestResult<Self> {
        let sync = P2pSync::new(
            node.chain.clone(),
            node.db.clone(),
            node.pool.clone(),
            Arc::new(Mutex::new(PeerBook::default())),
            node.dir.0.join(Config::PEER_LIST_DIR),
            Some(genesis()?.hash_hex()),
            ReorgManager::mainnet_default(node.db.clone()),
        );
        let (mut local, mut a, mut b) = (swarm()?, swarm()?, swarm()?);
        let topic = gossipsub::IdentTopic::new("/remzar/test/recovery");
        for remote in [&mut a, &mut b].into_iter().take(if both { 2 } else { 1 }) {
            remote
                .behaviour_mut()
                .gossipsub
                .subscribe(&topic)
                .map_err(fmt_err)?;
            connect(remote, &mut local).await?;
            while !local.behaviour().gossipsub.all_peers().any(|(id, topics)| {
                id == remote.local_peer_id() && topics.iter().any(|t| **t == topic.hash())
            }) {
                tokio::select! { _ = local.select_next_some() => {}, _ = remote.select_next_some() => {} }
            }
        }
        let mut rig = Self {
            node,
            sync,
            local,
            a,
            b,
            inbox: Vec::new(),
            closed_a: false,
        };
        rig.ready(Server::A);
        Ok(rig)
    }

    fn id(&self, server: Server) -> PeerId {
        *match server {
            Server::A => self.a.local_peer_id(),
            Server::B => self.b.local_peer_id(),
        }
    }

    fn ready(&mut self, server: Server) {
        let id = self.id(server);
        self.sync.mark_pq_ready(id);
    }

    fn route(&mut self, e: SwarmEvent<OutEvent>) {
        if let SwarmEvent::ConnectionClosed {
            peer_id,
            num_established: 0,
            ..
        } = &e
            && *peer_id == self.id(Server::A)
        {
            self.closed_a = true;
        }
        self.sync
            .on_swarm_event(e, &mut self.local, Some(&mut self.node.builder));
    }

    fn tick(&mut self) {
        // Same neutral swarm event used in Remzar's sync-handler integration tests.
        self.route(SwarmEvent::Behaviour(OutEvent::Gossip(Box::new(
            gossipsub::Event::Subscribed {
                peer_id: self.id(Server::B),
                topic: gossipsub::IdentTopic::new("/remzar/test/recovery").hash(),
            },
        ))));
    }

    fn record(&mut self, server: Server, e: SwarmEvent<OutEvent>) {
        if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = e
            && let request_response::Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } = *e
        {
            assert_eq!(peer, *self.local.local_peer_id());
            self.inbox.push(Incoming {
                server,
                request,
                channel,
            });
        }
    }

    // Optionally stop a real reply after transport receipt and before sync dispatch.
    async fn step(&mut self, capture: Option<OutboundRequestId>) -> Option<SwarmEvent<OutEvent>> {
        tokio::select! {
            event = self.local.select_next_some() => {
                if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = &event
                    && let request_response::Event::Message { message: Message::Response { request_id, .. }, .. } = &**e
                    && Some(*request_id) == capture { return Some(event); }
                if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_)) | SwarmEvent::ConnectionClosed { .. }) {
                    self.route(event);
                }
            }
            event = self.a.select_next_some() => self.record(Server::A, event),
            event = self.b.select_next_some() => self.record(Server::B, event),
            _ = tokio::time::sleep(Duration::from_millis(40)) => self.tick(),
        }
        None
    }

    async fn request(&mut self, server: Server, wanted: BlockTxRequest) -> TestResult<Incoming> {
        tokio::time::timeout(Duration::from_secs(22), async {
            loop {
                if let Some(i) = self
                    .inbox
                    .iter()
                    .position(|x| x.server == server && x.request == wanted)
                {
                    return self.inbox.remove(i);
                }
                let _ = self.step(None).await;
            }
        })
        .await
        .map_err(|_| {
            format!(
                "no {wanted:?} request at {server:?}; tip={:?}, pending batches={:?}",
                self.sync.last_synced_index(),
                self.sync.pending_batches
            )
        })
    }

    fn reply(&mut self, req: Incoming, response: BlockTxResponse) -> TestResult {
        let sw = match req.server {
            Server::A => &mut self.a,
            Server::B => &mut self.b,
        };
        sw.behaviour_mut()
            .blocktx
            .send_response(req.channel, response)
            .map_err(|_| "reply channel closed".into())
    }

    fn ledger(&self, h: &History) -> TestResult<(Hash, u64, u64, u64, u64)> {
        Ok((
            self.node.tip()?,
            self.node.chain.get_balance(&h.receiver),
            self.node.chain.get_balance(&h.sender),
            self.node.chain.get_sequence(&h.sender),
            self.node.chain.total_issued_micro(),
        ))
    }
}
#[derive(Debug, PartialEq, Eq)]
struct Observation {
    tip: Hash,
    canonical: Option<Hash>,
    height: u64,
    applied: u64,
    recipient: u64,
    sender: u64,
    sequence: u64,
    supply: u64,
    batch: Vec<u8>,
    durable: bool,
}

fn snapshot(node: &Node, h: &History) -> TestResult<Observation> {
    let height = node.db.get_tip_height().map_err(fmt_err)?;
    let disk = node.db.load_state().map_err(fmt_err)?;
    Ok(Observation {
        tip: node.tip()?,
        canonical: ReorgChainView::new(node.db.clone())
            .get_hash_at_height(height)
            .map_err(fmt_err)?,
        height,
        applied: node.db.get_addr_index_height().map_err(fmt_err)?,
        recipient: node.chain.get_balance(&h.receiver),
        sender: node.chain.get_balance(&h.sender),
        sequence: node.chain.get_sequence(&h.sender),
        supply: node.chain.total_issued_micro(),
        batch: node
            .db
            .get_batch_bytes_by_index(height)
            .map_err(fmt_err)?
            .ok_or("missing canonical batch")?,
        durable: disk.get_balances() == node.chain.get_balances()
            && disk.get_sequence(&h.sender) == node.chain.get_sequence(&h.sender)
            && disk.total_issued_micro() == node.chain.total_issued_micro(),
    })
}

struct Outcome {
    actual: Observation,
    expected: Observation,
}

fn expected(h: &History, goal: &Packet, paid: u64) -> TestResult<Observation> {
    let height = goal.block.metadata.index;
    let supply = if height == 1 {
        goal.block.reward
    } else {
        h.opening.block.reward + goal.block.reward
    };
    Ok(Observation {
        tip: goal.block.block_hash,
        canonical: Some(goal.block.block_hash),
        height,
        applied: height,
        recipient: paid,
        sender: supply - paid,
        sequence: u64::from(paid != 0),
        supply,
        batch: goal.batch.serialize().map_err(fmt_err)?,
        durable: true,
    })
}

// The standard scheduler requests one canonical height at a time. Give each
// peer an independently correlated request so both responses reach the same
// production dispatcher before any copy of the common parent is released.
async fn deliver_header(r: &mut Rig, server: Server, packet: &Packet) -> TestResult {
    let peer = r.id(server);
    let height = packet.block.metadata.index;
    let request = BlockTxRequest::GetBlock {
        hash: packet.block.block_hash,
    };
    let id = r
        .local
        .behaviour_mut()
        .blocktx
        .send_request(&peer, request.clone());
    assert!(
        r.sync
            .pending_blocks
            .insert(id, (peer, height, 3))
            .is_none()
    );
    let incoming = r.request(server, request).await?;
    r.reply(
        incoming,
        BlockTxResponse::BlockData(Box::new(packet.block.clone())),
    )?;
    loop {
        if let Some(event) = r.step(Some(id)).await {
            r.route(event);
            break;
        }
    }
    assert!(!r.sync.pending_blocks.contains_key(&id));
    Ok(())
}

async fn sibling(h: &History) -> TestResult<Packet> {
    let mut miner = Node::new(1)?;
    sync_from(&mut miner, &[&h.opening]).await?;
    miner
        .builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    miner
        .builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(1, h.opening.block.block_hash);
    mint(&mut miner, true)
}

fn check_issuance_ceiling(node: &Node, ceiling: u64, phase: &str) -> TestResult {
    let memory = node.chain.total_issued_micro();
    let disk = node.db.load_state().map_err(fmt_err)?.total_issued_micro();
    if memory > ceiling || disk > ceiling {
        return Err(format!(
            "ISSUANCE REGRESSION after {phase}: memory={memory}, persisted={disk}, maximum={ceiling}, tip={:?}, applied={:?}",
            node.tip(),
            node.db.get_addr_index_height()
        ));
    }
    Ok(())
}

async fn exercise(case: usize) -> TestResult<Outcome> {
    use remzar::reorganization::{
        reorg_001_block_index::ReorgBlockIndex, reorg_004_batch_index::ReorgBatchIndex,
    };
    let h = history()?;
    let other = sibling(h).await?;
    let children = [&h.payment, &other];
    for p in children {
        p.block
            .validate_with_parent(&h.opening.block)
            .map_err(fmt_err)?;
    }
    assert_ne!(other.block.block_hash, h.payment.block.block_hash);
    let mut r = Rig::new(Node::new(1)?, true).await?;
    r.ready(Server::B);
    let before = r.ledger(h)?;
    let index = ReorgBlockIndex::new(r.node.db.clone());
    let bodies = ReorgBatchIndex::new(r.node.db.clone());
    let winner = if matches!(case, 2 | 3) { 1 } else { 0 };
    let first = usize::from(matches!(case, 1 | 3));
    for (server, n) in [(Server::A, first), (Server::B, 1 - first)] {
        deliver_header(&mut r, server, children[n]).await?;
    }
    for p in children {
        assert!(index.has_block(&p.block.block_hash));
        assert_eq!(
            index.parent_hash(&p.block.block_hash).map_err(fmt_err)?,
            Some(h.opening.block.block_hash)
        );
    }
    assert!(!index.has_block(&h.opening.block.block_hash));
    assert_eq!(r.ledger(h)?, before);
    // Make one sibling fully evidenced first, without choosing its canonical
    // status. The pending-tip recovery code must decide when to switch.
    for p in [&h.opening, children[winner]] {
        bodies
            .put_batch_by_block_hash(&p.block.block_hash, &p.batch.serialize().map_err(fmt_err)?)
            .map_err(fmt_err)?;
    }
    // The receiver starts at genesis and only these two reward-bearing blocks
    // can enter the winning history. Detached rewards must never add issuance.
    let ceiling = h
        .opening
        .block
        .reward
        .checked_add(children[winner].block.reward)
        .ok_or("expected issuance overflow")?;
    assert_eq!(r.node.chain.total_issued_micro(), 0);
    check_issuance_ceiling(&r.node, ceiling, "body staging")?;
    let mut parent_replies = 0;
    let recovery_started = Instant::now();
    while r.node.db.get_addr_index_height().map_err(fmt_err)? < 2 {
        if recovery_started.elapsed() > Duration::from_secs(40) {
            return Err(format!(
                "sibling recovery stalled: parent replies={parent_replies}, tip={:?}, applied={:?}, issued={}, sender={}, sequence={}, pending blocks={:?}, pending batches={:?}",
                r.node.tip(),
                r.node.db.get_addr_index_height(),
                r.node.chain.total_issued_micro(),
                r.node.chain.get_balance(&h.sender),
                r.node.chain.get_sequence(&h.sender),
                r.sync.pending_blocks,
                r.sync.pending_batches
            ));
        }
        // Hash hydration can hand a recovered parent to canonical sync, which
        // still requests its body by height. Serve both protocol paths from
        // the same fixture, withholding the losing sibling's body until later.
        let mut i = 0;
        while i < r.inbox.len() {
            let request = &r.inbox[i].request;
            let packet = [&h.opening, children[winner]]
                .into_iter()
                .find(|p| match request {
                    BlockTxRequest::GetBlock { hash } | BlockTxRequest::GetBatchByHash { hash } => {
                        *hash == p.block.block_hash
                    }
                    BlockTxRequest::GetBlockByIndex { index }
                    | BlockTxRequest::GetBatchByIndex { index } => *index == p.block.metadata.index,
                    _ => false,
                });
            let Some(packet) = packet else {
                i += 1;
                continue;
            };
            let response = match request {
                BlockTxRequest::GetBlock { .. } | BlockTxRequest::GetBlockByIndex { .. } => {
                    if packet.block.block_hash == h.opening.block.block_hash {
                        parent_replies += 1;
                    }
                    BlockTxResponse::BlockData(Box::new(packet.block.clone()))
                }
                _ => BlockTxResponse::BatchData(packet.batch.serialize().map_err(fmt_err)?),
            };
            let req = r.inbox.remove(i);
            r.reply(req, response)?;
        }
        r.tick();
        check_issuance_ceiling(&r.node, ceiling, "recovery tick")?;
        let _ = r.step(None).await;
        check_issuance_ceiling(&r.node, ceiling, "swarm event")?;
    }
    assert!(parent_replies > 0);
    let goal = children[winner];
    let losing = children[1 - winner];
    assert_eq!(r.node.tip()?, goal.block.block_hash);
    for p in children {
        let hash = p.block.block_hash;
        assert_eq!(index.height_of(&hash).map_err(fmt_err)?, Some(2));
        assert_eq!(
            index.parent_hash(&hash).map_err(fmt_err)?,
            Some(h.opening.block.block_hash)
        );
        assert!(
            index.has_block(&hash),
            "parent recovery lost an original child"
        );
    }
    bodies
        .put_batch_by_block_hash(
            &losing.block.block_hash,
            &losing.batch.serialize().map_err(fmt_err)?,
        )
        .map_err(fmt_err)?;
    deliver_header(&mut r, Server::B, losing).await?;
    if case == 4 {
        deliver_header(&mut r, Server::A, goal).await?;
    }
    for p in children {
        let saved = index
            .get_block(&p.block.block_hash)
            .map_err(fmt_err)?
            .ok_or("sibling lost")?;
        assert_eq!(
            saved.serialize_for_storage().map_err(fmt_err)?,
            p.block.serialize_for_storage().map_err(fmt_err)?
        );
    }
    assert_eq!(
        ReorgChainView::new(r.node.db.clone())
            .get_hash_at_height(1)
            .map_err(fmt_err)?,
        Some(h.opening.block.block_hash)
    );
    check_issuance_ceiling(&r.node, ceiling, "losing sibling and duplicate delivery")?;
    let mut clean = Node::new(1)?;
    sync_from(&mut clean, &[&h.opening, goal]).await?;
    let reference = snapshot(&clean, h)?;
    assert_eq!(
        reference,
        expected(h, goal, if winner == 0 { 73 } else { 0 })?,
        "fresh canonical receiver must match explicit reward and transfer accounting"
    );
    Ok(Outcome {
        actual: snapshot(&r.node, h)?,
        expected: reference,
    })
}
fn observe(case: usize) -> TestResult<&'static Outcome> {
    static RESULTS: [OnceLock<TestResult<Outcome>>; 5] = [const { OnceLock::new() }; 5];
    RESULTS[case]
        .get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?;
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(360), exercise(case))
                    .await
                    .map_err(|_| format!("schedule {case}: recovery deadline exceeded"))?
                    .map_err(|e| format!("schedule {case}: {e}"))
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn regression_01_payment_wins_payment_header_first() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(
        outcome.actual, outcome.expected,
        "overlapping recovery must match a fresh receiver: tip, balances, sequence, supply, batch and persistence"
    );
    Ok(())
}

#[test]
fn regression_02_payment_wins_empty_header_first() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(
        outcome.actual, outcome.expected,
        "overlapping recovery must match a fresh receiver: tip, balances, sequence, supply, batch and persistence"
    );
    Ok(())
}

#[test]
fn regression_03_empty_wins_payment_header_first() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(
        outcome.actual, outcome.expected,
        "overlapping recovery must match a fresh receiver: tip, balances, sequence, supply, batch and persistence"
    );
    Ok(())
}

#[test]
fn regression_04_empty_wins_empty_header_first() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(
        outcome.actual, outcome.expected,
        "overlapping recovery must match a fresh receiver: tip, balances, sequence, supply, batch and persistence"
    );
    Ok(())
}

#[test]
fn regression_05_winner_redelivery_does_not_issue_again() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(
        outcome.actual, outcome.expected,
        "overlapping recovery must match a fresh receiver: tip, balances, sequence, supply, batch and persistence"
    );
    Ok(())
}

// Additional independent regressions. The original five tests above are intact.
// These exercise the validated-block manager boundary and real correlated
// request-response frames; they do not claim crash-atomic multi-write storage.
use remzar::{
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex,
        reorg_005_fork_choice::{ForkAction, ReForkConfig},
    },
    runtime::p2p_001_sync_builders::PendingBatchRequest,
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

fn extra_empty_sibling() -> TestResult<&'static Packet> {
    static EMPTY: OnceLock<TestResult<Packet>> = OnceLock::new();
    EMPTY
        .get_or_init(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?;
            rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(180), sibling(history()?))
                    .await
                    .map_err(|_| "empty sibling fixture timed out".to_owned())?
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn extra_stage(node: &Node, packet: &Packet, with_body: bool) -> TestResult {
    let index = ReorgBlockIndex::new(node.db.clone());
    let bytes = if with_body {
        Some(packet.batch.serialize().map_err(fmt_err)?)
    } else {
        None
    };
    let meta = index.make_height_meta(&packet.block, ForkBlockStatus::SideBranch);
    index
        .ingest_validated_block(&packet.block, meta, bytes.as_deref())
        .map_err(fmt_err)
}

fn extra_apply(node: &mut Node, goal: &Packet) -> TestResult<ForkAction> {
    ReorgManager::mainnet_default(node.db.clone())
        .handle_new_block(&goal.block, &mut node.chain, Some(&mut node.builder))
        .map_err(fmt_err)
}

fn extra_install(node: &mut Node, h: &History, goal: &Packet) -> TestResult {
    extra_stage(node, &h.opening, true)?;
    extra_stage(node, goal, true)?;
    assert!(
        matches!(extra_apply(node, goal)?, ForkAction::Reorg(_)),
        "fixture must perform a real reorg from genesis to the two-block branch"
    );
    assert_eq!(
        node.db.get_addr_index_height().map_err(fmt_err)?,
        2,
        "successful reorg returned without publishing its applied height"
    );
    Ok(())
}

async fn extra_reference(h: &History, goal: &Packet) -> TestResult<Observation> {
    let mut clean = Node::new(1)?;
    sync_from(&mut clean, &[&h.opening, goal]).await?;
    let paid = if goal.block.block_hash == h.payment.block.block_hash {
        73
    } else {
        0
    };
    let reference = snapshot(&clean, h)?;
    assert_eq!(
        reference,
        expected(h, goal, paid)?,
        "straight-line reference disagrees with explicit reward/transfer arithmetic"
    );
    Ok(reference)
}

fn extra_check(node: &Node, h: &History, reference: &Observation, phase: &str) -> TestResult {
    check_issuance_ceiling(node, reference.supply, phase)?;
    assert_eq!(
        &snapshot(node, h)?,
        reference,
        "accounting mismatch after {phase}"
    );
    // Check total balance conservation in addition to the named account assertions.
    let balances = node.chain.get_balances();
    let total = balances.values().try_fold(0u64, |sum, amount| {
        sum.checked_add(*amount).ok_or("balance sum overflow")
    })?;
    assert_eq!(
        total, reference.supply,
        "balances do not sum to issued supply after {phase}"
    );
    Ok(())
}

// Capture a real response before production dispatch. Keep its request ID in
// pending_batches, then complete a reorg and release the obsolete response.
async fn extra_capture_batch(
    rig: &mut Rig,
    server: Server,
    height: u64,
    response: BlockTxResponse,
) -> TestResult<(OutboundRequestId, SwarmEvent<OutEvent>)> {
    let peer = rig.id(server);
    let wanted = BlockTxRequest::GetBatchByIndex { index: height };
    let id = rig
        .local
        .behaviour_mut()
        .blocktx
        .send_request(&peer, wanted.clone());
    assert!(
        rig.sync
            .pending_batches
            .insert(
                id,
                PendingBatchRequest {
                    peer,
                    idx: height,
                    retries_left: 3,
                    expected_block_hash: None,
                }
            )
            .is_none()
    );
    let request = rig.request(server, wanted).await?;
    rig.reply(request, response)?;
    let event = tokio::time::timeout(Duration::from_secs(22), async {
        loop {
            if let Some(event) = rig.step(Some(id)).await {
                break event;
            }
        }
    })
    .await
    .map_err(|_| format!("response capture timed out at height {height}"))?;
    assert!(
        rig.sync.pending_batches.contains_key(&id),
        "capture dispatched too early"
    );
    Ok((id, event))
}

// A true clean shutdown: drop all DB owners before reopening the same directory.
fn extra_restart(node: Node) -> TestResult<Node> {
    let raw = node.db.open_db_blockchain().map_err(fmt_err)?;
    let weak = Arc::downgrade(&raw);
    drop(raw);
    let Node {
        db,
        pool,
        builder,
        chain,
        clock,
        wallet: old_wallet,
        dir,
    } = node;
    drop((builder, chain, pool, clock, db));
    assert!(
        weak.upgrade().is_none(),
        "restart still has a live RocksDB owner"
    );
    let (wallet, key) = identity(1);
    assert_eq!(wallet, old_wallet);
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
    let chain = db.load_state().map_err(fmt_err)?;
    let pool = Arc::new(MemPool::new(db.clone(), Arc::new(DetectionSystem::new())));
    let clock = Arc::new(TimeManager::new(TimeConfig::from_genesis_ts(GENESIS)));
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
    builder.consensus_mut().reset_runtime_proposal_safety_state(
        db.get_tip_height().map_err(fmt_err)?,
        db.get_latest_block_hash().map_err(fmt_err)?,
    );
    Ok(Node {
        db,
        pool,
        builder,
        chain,
        clock,
        wallet,
        dir,
    })
}

async fn extra_case(case: u8, h: &History, empty: &Packet) -> TestResult {
    let goal = if matches!(case, 7 | 23 | 27) {
        empty
    } else {
        &h.payment
    };
    let reference = extra_reference(h, goal).await?;

    if matches!(case, 8 | 9) {
        let mut node = Node::new(1)?;
        let before_tip = node.tip()?;
        let before_state = node.chain.serialize_state().map_err(fmt_err)?;
        extra_stage(&node, &h.opening, case != 8)?;
        extra_stage(&node, goal, case != 9)?;
        let missing = if case == 8 { &h.opening } else { goal };
        assert!(matches!(extra_apply(&mut node, goal)?,
            ForkAction::NeedMoreData { missing_hash, .. } if missing_hash == missing.block.block_hash));
        assert_eq!(node.tip()?, before_tip);
        assert_eq!(
            node.db.get_addr_index_height().map_err(fmt_err)?,
            0,
            "deferred reorg advanced the applied marker"
        );
        assert_eq!(node.chain.serialize_state().map_err(fmt_err)?, before_state);
        assert_eq!(
            node.db
                .load_state()
                .map_err(fmt_err)?
                .serialize_state()
                .map_err(fmt_err)?,
            before_state
        );
        extra_stage(&node, missing, true)?;
        assert!(matches!(
            extra_apply(&mut node, goal)?,
            ForkAction::Reorg(_)
        ));
        return extra_check(&node, h, &reference, "previously missing body supplied");
    }

    if case == 21 {
        // Use the explicit equal-height policy and compute its lower-hash winner.
        // The mainnet default deliberately does not switch equal-height tips.
        let (winner, loser) = if h.payment.block.block_hash < empty.block.block_hash {
            (&h.payment, empty)
        } else {
            (empty, &h.payment)
        };
        assert_ne!(winner.block.block_hash, loser.block.block_hash);
        let mut node = Node::new(1)?;
        sync_from(&mut node, &[&h.opening, loser]).await?;
        extra_stage(&node, winner, true)?;
        let manager = ReorgManager::new(
            node.db.clone(),
            ReForkConfig {
                allow_equal_height_reorg: true,
                ..ReForkConfig::default()
            },
        );
        assert!(matches!(
            manager
                .handle_new_block(&winner.block, &mut node.chain, Some(&mut node.builder))
                .map_err(fmt_err)?,
            ForkAction::Reorg(_)
        ));
        let winning_reference = extra_reference(h, winner).await?;
        return extra_check(&node, h, &winning_reference, "same-height hash switch");
    }

    if matches!(case, 6 | 7 | 10 | 22 | 23 | 25..=30) {
        let mut node = Node::new(1)?;
        extra_install(&mut node, h, goal)?;
        extra_check(&node, h, &reference, "manager return")?;
        if case == 10 {
            for _ in 0..3 {
                assert!(matches!(extra_apply(&mut node, goal)?, ForkAction::Stay));
                extra_check(&node, h, &reference, "repeated manager evaluation")?;
            }
        }
        if matches!(case, 22 | 23 | 25 | 27..=30) {
            node = extra_restart(node)?;
            extra_check(&node, h, &reference, "database reopen")?;
        }
        if (25..=30).contains(&case) {
            let (minted_node, child) = extra_mint_through_engine(node).await?;
            node = minted_node;
            assert_eq!(child.block.metadata.previous_hash, goal.block.block_hash);
            assert_eq!(child.block.metadata.index, 3);
            let mut clean = Node::new(1)?;
            sync_from(&mut clean, &[&h.opening, goal, &child]).await?;
            let extended = snapshot(&clean, h)?;
            assert_eq!(
                extended.supply,
                reference
                    .supply
                    .checked_add(child.block.reward)
                    .ok_or("extended supply overflow")?
            );
            assert_eq!(extended.sequence, reference.sequence);
            assert_eq!(extended.recipient, reference.recipient);
            extra_check(&node, h, &extended, "local mint completed")?;
            if case == 28 {
                node = extra_restart(node)?;
                extra_check(&node, h, &extended, "reopen after local mint")?;
            }
            if matches!(case, 29 | 30) {
                let mut rig = Rig::new(node, true).await?;
                rig.ready(Server::B);
                // Real request/response frames held before dispatch. These batches
                // are already applied; dispatch must retire each request without
                // issuing rewards or advancing account sequences again.
                let deliveries = if case == 29 {
                    vec![(Server::A, &child)]
                } else {
                    vec![
                        (Server::A, goal),
                        (Server::B, &child),
                        (Server::B, goal),
                        (Server::A, &child),
                    ]
                };
                let mut captured = Vec::new();
                for (server, packet) in deliveries {
                    captured.push(
                        extra_capture_batch(
                            &mut rig,
                            server,
                            packet.block.metadata.index,
                            BlockTxResponse::BatchData(packet.batch.serialize().map_err(fmt_err)?),
                        )
                        .await?,
                    );
                }
                extra_check(&rig.node, h, &extended, "minted batch responses captured")?;
                for (id, event) in captured {
                    assert!(rig.sync.pending_batches.contains_key(&id));
                    rig.route(event);
                    assert!(
                        !rig.sync.pending_batches.contains_key(&id),
                        "already-applied minted batch request was not retired"
                    );
                    extra_check(&rig.node, h, &extended, "minted batch redelivery")?;
                }
                for _ in 0..3 {
                    rig.tick();
                    extra_check(
                        &rig.node,
                        h,
                        &extended,
                        "sync tick after minted batch redelivery",
                    )?;
                }
                assert!(rig.sync.pending_batches.is_empty());
                assert!(rig.sync.batch_queue.is_empty());
            }
        }
        return Ok(());
    }

    let mut node = Node::new(1)?;
    if case == 24 {
        extra_install(&mut node, h, goal)?;
        node = extra_restart(node)?;
    }
    let mut rig = Rig::new(node, true).await?;
    rig.ready(Server::B);
    // Each entry is an independently correlated transport response. The list
    // order is the dispatch order after the manager has committed the branch.
    let schedule: Vec<(Server, u64)> = match case {
        11 | 19 | 24 => vec![(Server::A, 1)],
        12 => vec![(Server::B, 1)],
        13 | 20 => vec![(Server::A, 2)],
        14 => vec![(Server::B, 2)],
        15 => vec![(Server::A, 1), (Server::B, 2)],
        16 => vec![(Server::B, 2), (Server::A, 1)],
        17 => vec![(Server::A, 1), (Server::B, 1), (Server::A, 1)],
        18 => vec![(Server::A, 2), (Server::B, 2), (Server::A, 2)],
        _ => return Err(format!("unknown additional case {case}")),
    };
    let mut captured = Vec::new();
    for (server, height) in schedule {
        let packet = if height == 1 { &h.opening } else { goal };
        let response = if case == 19 {
            BlockTxResponse::NotFound
        } else if case == 20 {
            assert_ne!(
                empty.batch.serialize().map_err(fmt_err)?,
                goal.batch.serialize().map_err(fmt_err)?
            );
            BlockTxResponse::BatchData(empty.batch.serialize().map_err(fmt_err)?)
        } else {
            BlockTxResponse::BatchData(packet.batch.serialize().map_err(fmt_err)?)
        };
        captured.push(extra_capture_batch(&mut rig, server, height, response).await?);
    }
    if case != 24 {
        extra_install(&mut rig.node, h, goal)?;
    }
    extra_check(
        &rig.node,
        h,
        &reference,
        "before obsolete response dispatch",
    )?;
    for (id, event) in captured {
        assert!(rig.sync.pending_batches.contains_key(&id));
        rig.route(event);
        assert!(
            !rig.sync.pending_batches.contains_key(&id),
            "response ID was not retired"
        );
        extra_check(&rig.node, h, &reference, "obsolete response dispatch")?;
    }
    for _ in 0..3 {
        rig.tick();
        extra_check(&rig.node, h, &reference, "post-response recovery tick")?;
    }
    assert!(rig.sync.pending_batches.is_empty());
    assert!(
        rig.sync.batch_queue.is_empty(),
        "obsolete response created new batch work"
    );
    Ok(())
}

fn run_extra(case: u8) -> TestResult {
    // Initialize immutable fixture outside this test's async runtime.
    let h = history()?;
    let empty = extra_empty_sibling()?;
    // The mint API returns (), and reports rejection reasons only through tracing.
    // Scope diagnostics to this test thread; do not install a global subscriber.
    // This runtime is current-thread, so the guard also covers each async poll.
    let diagnostic_dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_env_filter("remzar::blockchain::blockchain_003_orchestration_engine=debug")
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .without_time()
            .finish(),
    );
    let _diagnostic_guard = if (25..=30).contains(&case) {
        Some(tracing::dispatcher::set_default(&diagnostic_dispatch))
    } else {
        None
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(fmt_err)?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(240), extra_case(case, h, empty))
            .await
            .map_err(|_| format!("additional regression {case}: deadline exceeded"))?
    })
}

#[test]
fn regression_06_manager_publishes_payment_branch_applied_height() -> TestResult {
    run_extra(6)
}

#[test]
fn regression_07_manager_publishes_empty_branch_applied_height() -> TestResult {
    run_extra(7)
}

#[test]
fn regression_08_missing_parent_body_preserves_state_then_recovers() -> TestResult {
    run_extra(8)
}

#[test]
fn regression_09_missing_child_body_preserves_state_then_recovers() -> TestResult {
    run_extra(9)
}

#[test]
fn regression_10_repeated_manager_evaluation_does_not_reapply_rewards() -> TestResult {
    run_extra(10)
}

#[test]
fn regression_11_captured_parent_batch_from_peer_a_after_reorg() -> TestResult {
    run_extra(11)
}

#[test]
fn regression_12_captured_parent_batch_from_peer_b_after_reorg() -> TestResult {
    run_extra(12)
}

#[test]
fn regression_13_captured_child_batch_from_peer_a_after_reorg() -> TestResult {
    run_extra(13)
}

#[test]
fn regression_14_captured_child_batch_from_peer_b_after_reorg() -> TestResult {
    run_extra(14)
}

#[test]
fn regression_15_captured_parent_then_child_responses_after_reorg() -> TestResult {
    run_extra(15)
}

#[test]
fn regression_16_captured_child_then_parent_responses_after_reorg() -> TestResult {
    run_extra(16)
}

#[test]
fn regression_17_repeated_parent_responses_from_two_peers() -> TestResult {
    run_extra(17)
}

#[test]
fn regression_18_repeated_child_responses_from_two_peers() -> TestResult {
    run_extra(18)
}

#[test]
fn regression_19_obsolete_notfound_does_not_requeue_applied_batch() -> TestResult {
    run_extra(19)
}

#[test]
fn regression_20_obsolete_sibling_body_cannot_replace_winning_batch() -> TestResult {
    run_extra(20)
}

#[test]
fn regression_21_equal_height_switch_preserves_accounting_alignment() -> TestResult {
    run_extra(21)
}

#[test]
fn regression_22_payment_reorg_marker_and_accounts_survive_restart() -> TestResult {
    run_extra(22)
}

#[test]
fn regression_23_empty_reorg_marker_and_accounts_survive_restart() -> TestResult {
    run_extra(23)
}

#[test]
fn regression_24_reopened_node_ignores_already_applied_parent_batch() -> TestResult {
    run_extra(24)
}

#[test]
fn regression_25_restart_then_mint_child_matches_fresh_receiver() -> TestResult {
    run_extra(25)
}

// A post-restart mint must run the orchestration path: the builder alone does
// not publish the canonical fork-graph mappings checked by extra_check().
async fn extra_mint_through_engine(mut node: Node) -> TestResult<(Node, Packet)> {
    use remzar::{
        blockchain::blockchain_003_orchestration_engine::{
            OrchestrationEngine, OrchestrationEngineArgs,
        },
        commandline::s_04_view_blockchain_console::ConsoleBus,
        consensus::por_000_ephemeral_registration::NodeEphemeral,
    };
    let height = node
        .db
        .get_tip_height()
        .map_err(fmt_err)?
        .checked_add(1)
        .ok_or("mint height overflow")?;
    let parent = node.tip()?;
    let mut sw = swarm()?;
    let mut witness = swarm()?;
    tokio::time::timeout(Duration::from_secs(20), connect(&mut witness, &mut sw))
        .await
        .map_err(fmt_err)??;
    let sync = P2pSync::new(
        node.chain.clone(),
        node.db.clone(),
        node.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        node.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(node.db.clone()),
    );
    let live = NodeEphemeral::new();
    live.register_wallet_strict(&node.wallet, 0)
        .map_err(fmt_err)?;
    let witness_wallet = identity(8).0;
    live.register_wallet_strict(&witness_wallet, 0)
        .map_err(fmt_err)?;
    live.map_peer_identity(&witness.local_peer_id().to_base58(), &witness_wallet)
        .map_err(fmt_err)?;
    let engine = OrchestrationEngine::new(OrchestrationEngineArgs {
        db: node.db.clone(),
        node_ephemeral: live,
        mempool: node.pool.clone(),
        sync_engine: Arc::new(tokio::sync::Mutex::new(sync)),
        signing_key: identity(1).1,
        tm: node.clock.clone(),
        reorg_manager: ReorgManager::mainnet_default(node.db.clone()),
        local_wallet: node.wallet.clone(),
        console_bus: ConsoleBus::new(),
    });
    let started = Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(125) {
            return Err(format!("no admitted engine-mint window at height {height}"));
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        let now = wall.as_secs();
        if wall.subsec_millis() < 180
            && (now - GENESIS) % 20 == 0
            && node
                .clock
                .local_proposal_budget(height, now)
                .map_err(fmt_err)?
                .is_some()
            && schedule(&node, height, parent, now)? == node.wallet
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    let mut logged = height - 1;
    let mut last = None;
    let mut ticks = 0;
    let mut builder = Some(node.builder);
    engine
        .handle_mint_tick(
            &mut node.chain,
            &mut sw,
            &mut builder,
            &mut logged,
            &mut last,
            &mut ticks,
            false,
        )
        .await;
    node.builder = builder.ok_or("engine mint lost builder")?;
    // last is a display hint: print_new_blocks_since intentionally consumes it.
    // Durable and in-memory progress, not that hint, prove mint completion.
    assert_eq!(
        node.chain.latest_block_height() as u64,
        height,
        "local mint did not advance the account-state tip"
    );
    assert_eq!(
        node.db.get_tip_height().map_err(fmt_err)?,
        height,
        "local mint did not persist the tip"
    );
    assert_eq!(
        node.db.get_addr_index_height().map_err(fmt_err)?,
        height,
        "LOCAL MINT APPLIED-MARKER REGRESSION: committed batch is still eligible for replay"
    );
    let block = node
        .db
        .get_block_by_index(height)
        .map_err(fmt_err)?
        .ok_or("engine mint omitted child block")?;
    assert_eq!(block.metadata.previous_hash, parent);
    assert_eq!(
        ReorgChainView::new(node.db.clone())
            .get_hash_at_height(height)
            .map_err(fmt_err)?,
        Some(block.block_hash),
        "production mint omitted canonical mapping"
    );
    let bytes = node
        .db
        .get_batch_bytes_by_index(height)
        .map_err(fmt_err)?
        .ok_or("engine mint omitted child batch")?;
    let batch = TransactionBatch::deserialize(&bytes).map_err(fmt_err)?;
    Ok((node, Packet { block, batch }))
}

// Focused local-mint applied-height regressions (26–30).
#[test]
fn regression_26_local_mint_without_restart_publishes_applied_height() -> TestResult {
    run_extra(26)
}

#[test]
fn regression_27_empty_branch_restart_then_mint_publishes_applied_height() -> TestResult {
    run_extra(27)
}

#[test]
fn regression_28_locally_minted_marker_and_accounts_survive_reopen() -> TestResult {
    run_extra(28)
}

#[test]
fn regression_29_locally_minted_batch_redelivery_does_not_issue_again() -> TestResult {
    run_extra(29)
}

#[test]
fn regression_30_minted_parent_and_child_repeated_from_two_peers() -> TestResult {
    run_extra(30)
}
