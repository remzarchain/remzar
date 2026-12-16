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

use libp2p::{
    PeerId,
    gossipsub::{
        Event as GossipsubEvent, IdentTopic, Message as GossipsubMessage, MessageId, TopicHash,
    },
    identity,
    swarm::Swarm,
};
use remzar::{
    blockchain::{
        mempool::MemPool, transaction_004_tx_kind::TxKind,
        transaction_005_tx_account_tree::AccountModelTree,
    },
    consensus::por_000_ephemeral_registration::RegistryData,
    network::{
        p2p_002_protocal::RemzarMessage, p2p_003_behaviour::RemzarBehaviour,
        p2p_011_peerbook::PeerBook,
    },
    reorganization::reorg_006_manager::ReorgManager,
    runtime::{
        p2p_001_sync_builders::P2pSync, p2p_005_sync_gossipsub::handle_gossipsub_checked,
        p2p_006_sync_runtime::NodeOpts,
    },
    storage::rocksdb_005_manager::RockDBManager,
    utility::{
        alpha_001_global_configuration::GlobalConfiguration,
        alpha_003_detection_system::DetectionSystem,
    },
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
type TestResult<T = ()> = Result<T, String>;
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

struct GossipHarness {
    sync: P2pSync,
    swarm: Swarm<RemzarBehaviour>,
    chain: AccountModelTree,
    db: Arc<RockDBManager>,
    registry_db: Arc<RockDBManager>,
    mempool: Arc<MemPool>,
    registry_data: RegistryData,
    opts: NodeOpts,
    _dir: TestDir,
}
fn fmt_err<E: std::fmt::Debug>(err: E) -> String {
    format!("{err:?}")
}

fn build_node_opts(data_dir: &Path) -> NodeOpts {
    NodeOpts {
        identity_file: "identity.key".to_string(),
        listen: "/ip4/127.0.0.1/tcp/0".to_string(),
        bootstrap: Vec::new(),
        log: "error".to_string(),
        data_dir: data_dir.to_string_lossy().into_owned(),
        wallet_address: GlobalConfiguration::GENESIS_VALIDATOR.to_string(),
        founder: false,
    }
}

fn build_swarm() -> TestResult<Swarm<RemzarBehaviour>> {
    let keypair = identity::Keypair::generate_ed25519();

    let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .map_err(fmt_err)?
        .with_behaviour(|key| {
            RemzarBehaviour::new(key.clone()).unwrap_or_else(|err| {
                panic!("failed to build RemzarBehaviour for e2e test swarm: {err}");
            })
        })
        .map_err(fmt_err)?
        .build();

    Ok(swarm)
}

fn build_gossip_harness() -> TestResult<GossipHarness> {
    let dir = TestDir::new();
    let data_dir = &dir.0;

    let opts = build_node_opts(data_dir);
    let blockchain_path = data_dir.join(GlobalConfiguration::BLOCKCHAIN_DATABASE_DIR);
    let blockchain_path_text = blockchain_path.to_string_lossy().into_owned();

    let db = Arc::new(
        RockDBManager::new_blockchain(&opts, blockchain_path_text.as_str()).map_err(fmt_err)?,
    );

    let sync_chain = AccountModelTree::with_manager((*db).clone());
    let handler_chain = AccountModelTree::with_manager((*db).clone());

    let detection = Arc::new(DetectionSystem::new());
    let mempool = Arc::new(MemPool::new(Arc::clone(&db), detection));
    let peerbook = Arc::new(Mutex::new(PeerBook::default()));
    let reorg_manager = ReorgManager::mainnet_default(Arc::clone(&db));

    let sync = P2pSync::new(
        sync_chain,
        Arc::clone(&db),
        Arc::clone(&mempool),
        peerbook,
        data_dir.join(GlobalConfiguration::PEER_LIST_DIR),
        Some(GlobalConfiguration::GENESIS_HASH_HEX.to_string()),
        reorg_manager,
    );

    Ok(GossipHarness {
        sync,
        swarm: build_swarm()?,
        chain: handler_chain,
        db: Arc::clone(&db),
        registry_db: Arc::clone(&db),
        mempool,
        registry_data: RegistryData::default(),
        opts,
        _dir: dir,
    })
}

fn test_peer_id() -> PeerId {
    PeerId::from(identity::Keypair::generate_ed25519().public())
}

fn make_message_event_with_hash(
    propagation_source: PeerId,
    topic_hash: TopicHash,
    data: Vec<u8>,
    message_id_suffix: &str,
) -> GossipsubEvent {
    GossipsubEvent::Message {
        propagation_source,
        message_id: MessageId::from(format!("msg-{message_id_suffix}")),
        message: GossipsubMessage {
            source: Some(propagation_source),
            data,
            sequence_number: None,
            topic: topic_hash,
        },
    }
}

fn make_message_event(
    propagation_source: PeerId,
    topic: &str,
    data: Vec<u8>,
    message_id_suffix: &str,
) -> GossipsubEvent {
    make_message_event_with_hash(
        propagation_source,
        IdentTopic::new(topic).hash(),
        data,
        message_id_suffix,
    )
}

fn handle_checked(
    h: &mut GossipHarness,
    event: GossipsubEvent,
    propagation_source: PeerId,
    local_wallet: &str,
) -> TestResult {
    handle_gossipsub_checked(
        event,
        propagation_source,
        &mut h.swarm,
        &mut h.chain,
        &h.db,
        &h.registry_db,
        &h.mempool,
        &mut h.registry_data,
        &mut h.sync,
        None,
        local_wallet,
        &h.opts,
    )
    .map_err(fmt_err)
}

fn deliver(
    h: &mut GossipHarness,
    source: PeerId,
    message: RemzarMessage,
    label: &str,
) -> TestResult {
    let bytes = message.encode_to_wire().map_err(fmt_err)?;
    let event = make_message_event(source, "/remzar/tx/1.0.0", bytes, label);
    let start = Instant::now();
    let outcome = handle_checked(h, event, source, GlobalConfiguration::GENESIS_VALIDATOR);
    eprintln!("{label}: handler={:?}", start.elapsed());
    outcome
}

#[tokio::test]
async fn plain_transfer_reaches_storage() -> TestResult {
    let mut h = build_gossip_harness()?;
    deliver(
        &mut h,
        test_peer_id(),
        RemzarMessage::Transaction(signed(0)),
        "plain",
    )?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 1);
    Ok(())
}

#[tokio::test]
async fn generic_transfer_reaches_storage() -> TestResult {
    let mut h = build_gossip_harness()?;
    let message = RemzarMessage::TxKind(TxKind::Transfer(signed(0)));
    deliver(&mut h, test_peer_id(), message, "generic")?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 1);
    Ok(())
}

#[tokio::test]
async fn both_envelopes_for_same_transfer_create_one_entry() -> TestResult {
    let mut h = build_gossip_harness()?;
    let tx = signed(0);
    let peer = test_peer_id();
    deliver(
        &mut h,
        peer,
        RemzarMessage::Transaction(tx.clone()),
        "first",
    )?;
    deliver(
        &mut h,
        peer,
        RemzarMessage::TxKind(TxKind::Transfer(tx)),
        "second",
    )?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 1);
    Ok(())
}

#[tokio::test]
async fn rejected_transfer_leaves_handler_ready_for_next_event() -> TestResult {
    let mut h = build_gossip_harness()?;
    // Admit ordinary transfers before timing this pair of consecutive handler calls.
    for sequence in 0..8 {
        h.mempool
            .add_transaction(&signed(sequence))
            .map_err(fmt_err)?;
    }
    let good = signed(8);
    let mut bad = good.clone();
    bad.amount += 1;
    let peer = test_peer_id();
    deliver(&mut h, peer, RemzarMessage::Transaction(bad), "rejected")?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 8);
    deliver(&mut h, peer, RemzarMessage::Transaction(good), "follow-up")?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 9);
    Ok(())
}

#[tokio::test]
async fn local_echo_is_skipped_and_remote_delivery_is_accepted() -> TestResult {
    let mut h = build_gossip_harness()?;
    let local = *h.swarm.local_peer_id();
    let message = RemzarMessage::Transaction(signed(0));
    deliver(&mut h, local, message.clone(), "local")?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 0);
    deliver(&mut h, test_peer_id(), message, "remote")?;
    assert_eq!(h.mempool.mempool_size().map_err(fmt_err)?, 1);
    Ok(())
}
