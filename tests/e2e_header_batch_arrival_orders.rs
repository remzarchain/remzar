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
fn answer(h: &History, req: &BlockTxRequest) -> TestResult<BlockTxResponse> {
    for p in [&h.opening, &h.payment] {
        match req {
            BlockTxRequest::GetBlock { hash } if *hash == p.block.block_hash => {
                return Ok(BlockTxResponse::BlockData(Box::new(p.block.clone())));
            }
            BlockTxRequest::GetBlockByIndex { index } if *index == p.block.metadata.index => {
                return Ok(BlockTxResponse::BlockData(Box::new(p.block.clone())));
            }
            BlockTxRequest::GetBatchByHash { hash } if *hash == p.block.block_hash => {
                return Ok(BlockTxResponse::BatchData(
                    p.batch.serialize().map_err(fmt_err)?,
                ));
            }
            BlockTxRequest::GetBatchByIndex { index } if *index == p.batch.index => {
                return Ok(BlockTxResponse::BatchData(
                    p.batch.serialize().map_err(fmt_err)?,
                ));
            }
            _ => {}
        }
    }
    Ok(BlockTxResponse::NotFound)
}

impl Rig {
    async fn serve_until_applied(
        &mut self,
        h: &History,
        server: Server,
        height: u64,
    ) -> TestResult {
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                while let Some(req) = self.inbox.pop() {
                    if req.server == Server::A && self.closed_a {
                        continue;
                    }
                    assert_eq!(req.server, server, "unexpected owner of a recovery request");
                    let response = answer(h, &req.request)?;
                    self.reply(req, response)?;
                }
                self.tick();
                if self.node.db.get_addr_index_height().map_err(fmt_err)? == height
                    && self.sync.has_synced()
                    && !self.sync.is_syncing()
                    && !self.sync.has_background_sync_work()
                {
                    return Ok(());
                }
                let _ = self.step(None).await;
            }
        })
        .await
        .map_err(|_| {
            format!(
                "sync at height {height} stalled; blocks={:?}, batches={:?}",
                self.sync.pending_blocks, self.sync.pending_batches
            )
        })?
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

use remzar::network::{
    p2p_002_protocal::RemzarMessage,
    p2p_008_broadcast::{BLOCK_TOPIC_STR, TXBATCH_TOPIC_STR},
};
use remzar::runtime::p2p_005_sync_gossipsub::handle_gossipsub_checked;

// Inject a decoded transport event at the same dispatcher the node uses.
// Requests triggered by it still travel over the loopback swarms.
fn gossip(r: &mut Rig, server: Server, msg: RemzarMessage, topic: &str, nonce: u64) -> TestResult {
    let peer = r.id(server);
    assert!(r.local.is_connected(&peer));
    let event = gossipsub::Event::Message {
        propagation_source: peer,
        message_id: gossipsub::MessageId::from(nonce.to_be_bytes().to_vec()),
        message: gossipsub::Message {
            source: Some(peer),
            data: msg.encode_to_wire().map_err(fmt_err)?,
            sequence_number: Some(nonce),
            topic: gossipsub::IdentTopic::new(topic).hash(),
        },
    };
    let n = &mut r.node;
    let opts = NodeOpts {
        data_dir: n.dir.0.display().to_string(),
        wallet_address: n.wallet.clone(),
        ..NodeOpts::default()
    };
    handle_gossipsub_checked(
        event,
        peer,
        &mut r.local,
        &mut n.chain,
        &n.db,
        &n.db,
        &n.pool,
        &mut RegistryData::new(),
        &mut r.sync,
        Some(&mut n.builder),
        &n.wallet,
        &opts,
    )
    .map_err(fmt_err)
}

async fn exercise(case: usize) -> TestResult<Outcome> {
    let h = history()?;
    let mut node = Node::new(1)?;
    sync_from(&mut node, &[&h.opening]).await?;
    let mut r = Rig::new(node, false).await?;
    let before = r.ledger(h)?;
    let p = &h.payment;
    let early = matches!(case, 1 | 3);
    let repeats = if case >= 2 { 2 } else { 1 };
    let deliver_batch = |r: &mut Rig, nonce| {
        gossip(
            r,
            Server::A,
            RemzarMessage::TxBatch(p.batch.clone()),
            TXBATCH_TOPIC_STR,
            nonce,
        )
    };
    if early {
        for i in 0..repeats {
            deliver_batch(&mut r, i)?;
        }
        assert_eq!(
            r.node.db.get_batch_bytes_by_index(2).map_err(fmt_err)?,
            Some(p.batch.serialize().map_err(fmt_err)?)
        );
        assert_eq!(
            r.ledger(h)?,
            before,
            "early gossip applied a transfer or moved the tip"
        );
    }
    gossip(
        &mut r,
        Server::A,
        RemzarMessage::Block(Box::new(p.block.clone())),
        BLOCK_TOPIC_STR,
        10,
    )?;
    let header = r
        .request(Server::A, BlockTxRequest::GetBlockByIndex { index: 2 })
        .await?;
    r.reply(
        header,
        BlockTxResponse::BlockData(Box::new(p.block.clone())),
    )?;
    let body = r
        .request(Server::A, BlockTxRequest::GetBatchByIndex { index: 2 })
        .await?;
    assert_eq!(r.node.db.get_addr_index_height().map_err(fmt_err)?, 1);
    if !early {
        for i in 0..repeats {
            deliver_batch(&mut r, i + 20)?;
        }
    }
    assert_eq!(r.node.chain.get_sequence(&h.sender), 0);
    r.reply(
        body,
        BlockTxResponse::BatchData(p.batch.serialize().map_err(fmt_err)?),
    )?;
    r.serve_until_applied(h, Server::A, 2).await?;
    if case == 4 {
        gossip(
            &mut r,
            Server::A,
            RemzarMessage::Block(Box::new(p.block.clone())),
            BLOCK_TOPIC_STR,
            40,
        )?;
        deliver_batch(&mut r, 41)?;
    }
    let mut control = Node::new(1)?;
    sync_from(&mut control, &[&h.opening, p]).await?;
    let reference = snapshot(&control, h)?;
    assert_eq!(reference, expected(h, p, 73)?);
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
fn e2e_01_header_first_tip() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_02_header_first_canonical() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_03_header_first_height() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_04_header_first_applied() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_05_header_first_recipient() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_06_header_first_sender() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_07_header_first_sequence() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_08_header_first_supply() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_09_header_first_batch() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_10_header_first_durable() -> TestResult {
    let outcome = observe(0)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_11_batch_first_tip() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_12_batch_first_canonical() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_13_batch_first_height() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_14_batch_first_applied() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_15_batch_first_recipient() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_16_batch_first_sender() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_17_batch_first_sequence() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_18_batch_first_supply() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_19_batch_first_batch() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_20_batch_first_durable() -> TestResult {
    let outcome = observe(1)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_21_repeat_after_header_tip() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_22_repeat_after_header_canonical() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_23_repeat_after_header_height() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_24_repeat_after_header_applied() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_25_repeat_after_header_recipient() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_26_repeat_after_header_sender() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_27_repeat_after_header_sequence() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_28_repeat_after_header_supply() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_29_repeat_after_header_batch() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_30_repeat_after_header_durable() -> TestResult {
    let outcome = observe(2)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_31_repeat_before_header_tip() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_32_repeat_before_header_canonical() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_33_repeat_before_header_height() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_34_repeat_before_header_applied() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_35_repeat_before_header_recipient() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_36_repeat_before_header_sender() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_37_repeat_before_header_sequence() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_38_repeat_before_header_supply() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_39_repeat_before_header_batch() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_40_repeat_before_header_durable() -> TestResult {
    let outcome = observe(3)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}

#[test]
fn e2e_41_repeat_after_commit_tip() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.tip, outcome.expected.tip);
    Ok(())
}

#[test]
fn e2e_42_repeat_after_commit_canonical() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.canonical, outcome.expected.canonical);
    Ok(())
}

#[test]
fn e2e_43_repeat_after_commit_height() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.height, outcome.expected.height);
    Ok(())
}

#[test]
fn e2e_44_repeat_after_commit_applied() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.applied, outcome.expected.applied);
    Ok(())
}

#[test]
fn e2e_45_repeat_after_commit_recipient() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.recipient, outcome.expected.recipient);
    Ok(())
}

#[test]
fn e2e_46_repeat_after_commit_sender() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.sender, outcome.expected.sender);
    Ok(())
}

#[test]
fn e2e_47_repeat_after_commit_sequence() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.sequence, outcome.expected.sequence);
    Ok(())
}

#[test]
fn e2e_48_repeat_after_commit_supply() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.supply, outcome.expected.supply);
    Ok(())
}

#[test]
fn e2e_49_repeat_after_commit_batch() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.batch, outcome.expected.batch);
    Ok(())
}

#[test]
fn e2e_50_repeat_after_commit_durable() -> TestResult {
    let outcome = observe(4)?;
    assert_eq!(outcome.actual.durable, outcome.expected.durable);
    Ok(())
}
