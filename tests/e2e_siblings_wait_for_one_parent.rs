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

use libp2p::{PeerId, gossipsub};
use remzar::reorganization::reorg_002_chain_view::ReorgChainView;

use request_response::{InboundRequestId, Message, OutboundRequestId, ResponseChannel};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Server {
    A,
    B,
}

struct Incoming {
    id: InboundRequestId,
    received_at: Instant,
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
    transport_events: Vec<String>,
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
            transport_events: Vec::new(),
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

    fn note_transport(&mut self, message: String) {
        eprintln!("[SIBLING TRANSPORT] {message}");
        if self.transport_events.len() == 32 {
            self.transport_events.remove(0);
        }
        self.transport_events.push(message);
    }

    fn route(&mut self, e: SwarmEvent<OutEvent>) {
        if let SwarmEvent::Behaviour(OutEvent::BlockTx(event)) = &e {
            if let request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } = &**event
            {
                self.note_transport(format!(
                    "receiver outbound failure peer={peer} id={request_id:?} error={error:?}; pending_blocks={:?}; pending_batches={:?}",
                    self.sync.pending_blocks, self.sync.pending_batches));
            }
        }
        if let SwarmEvent::ConnectionClosed { peer_id, cause, .. } = &e {
            self.note_transport(format!(
                "receiver connection closed peer={peer_id} cause={cause:?}"
            ));
        }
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
        if let SwarmEvent::ConnectionClosed { peer_id, cause, .. } = &e {
            self.note_transport(format!(
                "server={server:?} connection closed peer={peer_id} cause={cause:?}"
            ));
        }
        if let SwarmEvent::Behaviour(OutEvent::BlockTx(e)) = e {
            match *e {
                request_response::Event::Message {
                    peer,
                    message:
                        Message::Request {
                            request_id,
                            request,
                            channel,
                        },
                    ..
                } => {
                    assert_eq!(peer, *self.local.local_peer_id());
                    self.inbox.push(Incoming {
                        id: request_id,
                        received_at: Instant::now(),
                        server,
                        request,
                        channel,
                    });
                }
                request_response::Event::InboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    // A failed inbound exchange no longer has a usable response
                    // channel. Remove only that peer's exact request, then let
                    // production sync drive retries. Do not count it as served.
                    let details = self
                        .inbox
                        .iter()
                        .find(|q| q.server == server && q.id == request_id)
                        .map(|q| {
                            format!(
                                "request={:?} age_ms={}",
                                q.request,
                                q.received_at.elapsed().as_millis()
                            )
                        })
                        .unwrap_or_else(|| "request already dequeued".to_owned());
                    self.note_transport(format!(
                        "server={server:?} peer={peer} inbound failure id={request_id:?} error={error:?} {details}"));
                    self.inbox
                        .retain(|q| !(q.server == server && q.id == request_id));
                }
                _ => {}
            }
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
        let description = format!(
            "server={:?} inbound_id={:?} request={:?} age_ms={}",
            req.server,
            req.id,
            req.request,
            req.received_at.elapsed().as_millis()
        );
        let sw = match req.server {
            Server::A => &mut self.a,
            Server::B => &mut self.b,
        };
        sw.behaviour_mut().blocktx.send_response(req.channel, response)
            .map_err(|_| format!(
                "reply channel closed: {description}; tip={:?}; applied={:?}; pending_blocks={:?}; pending_batches={:?}; recent_transport={:?}",
                self.node.tip(), self.node.db.get_addr_index_height(),
                self.sync.pending_blocks, self.sync.pending_batches, self.transport_events))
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
    // Deliver bodies through request-response, never by writing into the
    // receiver's DB. Both child headers are already retained as orphans.
    let serving_peer = r.id(Server::A);
    r.sync.begin_sync_to_target(&mut r.local, serving_peer, 2);
    let mut parent_checked = false;
    let mut parent_replies = 0;
    let recovery_started = Instant::now();
    while r.node.db.get_addr_index_height().map_err(fmt_err)? < 2 {
        if recovery_started.elapsed() > Duration::from_secs(40) {
            return Err(format!(
                "sibling recovery stalled: parent replies={parent_replies}, parent_checked={parent_checked}, tip={:?}, applied={:?}, issued={}, sender={}, sequence={}, pending blocks={:?}, pending batches={:?}",
                r.node.tip(),
                r.node.db.get_addr_index_height(),
                r.node.chain.total_issued_micro(),
                r.node.chain.get_balance(&h.sender),
                r.node.chain.get_sequence(&h.sender),
                r.sync.pending_blocks,
                r.sync.pending_batches
            ));
        }
        if !parent_checked && r.node.db.get_addr_index_height().map_err(fmt_err)? == 1 {
            assert_eq!(
                snapshot(&r.node, h)?,
                expected(h, &h.opening, 0)?,
                "parent recovery must apply exactly one reward and no child transfer"
            );
            parent_checked = true;
            r.sync.begin_sync_to_target(&mut r.local, serving_peer, 2);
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
            // Recover and check the common parent before releasing child bodies.
            // Retain only live exchanges; record() removes channels whose
            // transport has reported failure. Holding a channel does not
            // suspend the transport timeout.
            if packet.block.metadata.index == 2 && !parent_checked {
                i += 1;
                continue;
            }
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
        let _ = r.step(None).await;
    }
    assert!(parent_replies > 0);
    assert!(
        parent_checked,
        "child committed before the parent checkpoint"
    );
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
    assert_eq!(
        snapshot(&r.node, h)?,
        expected(h, goal, if winner == 0 { 73 } else { 0 })?,
        "winning child must apply its transfer and reward exactly once"
    );
    let committed = snapshot(&r.node, h)?;
    deliver_header(&mut r, Server::B, losing).await?;
    // Supply the remaining body using the production hash-batch retry queue.
    // Equal-height siblings must still follow mainnet fork choice (Stay).
    let peer = r.id(Server::B);
    let hash = Some(losing.block.block_hash);
    if !r
        .sync
        .pending_batches
        .values()
        .any(|q| q.expected_block_hash == hash)
        && !r
            .sync
            .batch_queue
            .iter()
            .any(|q| q.expected_block_hash == hash)
    {
        r.sync.batch_queue.push_back(
            remzar::runtime::p2p_001_sync_builders::PendingBatchRequest {
                peer,
                idx: 2,
                retries_left: 3,
                expected_block_hash: hash,
            },
        );
    }
    tokio::time::timeout(Duration::from_secs(22), async {
        loop {
            r.tick();
            if bodies
                .get_batch_by_block_hash(&losing.block.block_hash)
                .map_err(fmt_err)?
                .is_some()
            {
                break;
            }
            if let Some(i) = r.inbox.iter().position(|q| {
                q.request
                    == (BlockTxRequest::GetBatchByHash {
                        hash: losing.block.block_hash,
                    })
            }) {
                let request = r.inbox.remove(i);
                r.reply(
                    request,
                    BlockTxResponse::BatchData(losing.batch.serialize().map_err(fmt_err)?),
                )?;
            }
            let _ = r.step(None).await;
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "losing sibling body was not retained through hash sync".to_owned())??;
    assert_eq!(
        snapshot(&r.node, h)?,
        committed,
        "equal-height losing sibling changed committed accounting"
    );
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
    Ok(Outcome {
        actual: snapshot(&r.node, h)?,
        expected: expected(h, goal, if winner == 0 { 73 } else { 0 })?,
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
fn e2e_01_payment_first_tip() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_02_payment_first_canonical() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_03_payment_first_height() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_04_payment_first_applied() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_05_payment_first_recipient() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_06_payment_first_sender() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_07_payment_first_sequence() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_08_payment_first_supply() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_09_payment_first_batch() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_10_payment_first_durable() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_11_empty_first_tip() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_12_empty_first_canonical() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_13_empty_first_height() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_14_empty_first_applied() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_15_empty_first_recipient() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_16_empty_first_sender() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_17_empty_first_sequence() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_18_empty_first_supply() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_19_empty_first_batch() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_20_empty_first_durable() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_21_empty_wins_tip() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_22_empty_wins_canonical() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_23_empty_wins_height() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_24_empty_wins_applied() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_25_empty_wins_recipient() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_26_empty_wins_sender() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_27_empty_wins_sequence() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_28_empty_wins_supply() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_29_empty_wins_batch() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_30_empty_wins_durable() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_31_empty_first_wins_tip() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_32_empty_first_wins_canonical() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_33_empty_first_wins_height() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_34_empty_first_wins_applied() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_35_empty_first_wins_recipient() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_36_empty_first_wins_sender() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_37_empty_first_wins_sequence() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_38_empty_first_wins_supply() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_39_empty_first_wins_batch() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_40_empty_first_wins_durable() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_41_redeliver_winner_tip() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_42_redeliver_winner_canonical() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_43_redeliver_winner_height() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_44_redeliver_winner_applied() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_45_redeliver_winner_recipient() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_46_redeliver_winner_sender() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_47_redeliver_winner_sequence() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_48_redeliver_winner_supply() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_49_redeliver_winner_batch() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_50_redeliver_winner_durable() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}
