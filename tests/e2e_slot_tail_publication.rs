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
        transaction_005_tx_account_tree::AccountModelTree,
    },
    consensus::{
        por_000_ephemeral_registration::RegistryData,
        por_005_time_management::{LocalMintStage, TimeConfig, TimeManager},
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
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type TestResult<T = ()> = Result<T, String>;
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
}

use remzar::consensus::por_007_leader_schedule::LeaderSchedule;
const START: u64 = GENESIS;
fn clock() -> TimeManager {
    TimeManager::new(TimeConfig::from_genesis_ts(START))
}

use futures::StreamExt;
use libp2p::{Swarm, identity as p2p_identity, swarm::SwarmEvent};
use remzar::network::p2p_003_behaviour::{OutEvent, RemzarBehaviour};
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

use libp2p::gossipsub;
use remzar::{
    blockchain::blockchain_003_orchestration_engine::{
        OrchestrationEngine, OrchestrationEngineArgs,
    },
    commandline::s_04_view_blockchain_console::ConsoleBus,
    consensus::por_000_ephemeral_registration::NodeEphemeral,
    network::p2p_011_peerbook::PeerBook,
    network::{p2p_002_protocal::RemzarMessage, p2p_008_broadcast::BLOCK_TOPIC_STR},
    reorganization::reorg_006_manager::ReorgManager,
    runtime::p2p_001_sync_builders::P2pSync,
};
use std::sync::Mutex;

async fn observed_tick(offset: u64) -> TestResult<(Vec<Block>, u64)> {
    let node = Node::new(1)?;
    let mut producer = swarm()?;
    let mut observer = swarm()?;
    let topic = gossipsub::IdentTopic::new(BLOCK_TOPIC_STR);
    producer
        .behaviour_mut()
        .gossipsub
        .add_explicit_peer(observer.local_peer_id());
    tokio::time::timeout(Duration::from_secs(20), async {
        connect(&mut producer, &mut observer).await?;
        observer
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic)
            .map_err(fmt_err)?;
        loop {
            tokio::select! {
                _ = observer.select_next_some() => {},
                e = producer.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::Gossip(event)) = e
                        && let gossipsub::Event::Subscribed {peer_id, topic: received} = *event
                        && peer_id == *observer.local_peer_id() && received == topic.hash() {
                        break;
                    }
                }
            }
        }
        Ok::<(), String>(())
    })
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
    let ephemeral = NodeEphemeral::new();
    ephemeral
        .register_wallet_strict(&node.wallet, 0)
        .map_err(fmt_err)?;
    let engine = OrchestrationEngine::new(OrchestrationEngineArgs {
        db: node.db.clone(),
        node_ephemeral: ephemeral,
        mempool: node.pool.clone(),
        sync_engine: Arc::new(tokio::sync::Mutex::new(sync)),
        signing_key: identity(1).1,
        tm: node.clock.clone(),
        reorg_manager: ReorgManager::mainnet_default(node.db.clone()),
        local_wallet: node.wallet.clone(),
        console_bus: ConsoleBus::new(),
    });
    let mut builder = Some(node.builder);
    let mut chain = node.chain;
    let mut logged = 0;
    let mut minted = None;
    let mut ticks = 0;
    loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        if (now.as_secs() - GENESIS) % 20 == offset && now.subsec_millis() < 160 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    engine
        .handle_failover_retry_tick(
            &mut chain,
            &mut producer,
            &mut builder,
            &mut logged,
            &mut minted,
            &mut ticks,
            true,
        )
        .await;
    let mut proposals = Vec::new();
    let wait = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(wait);
    loop {
        tokio::select! {
            _ = &mut wait => break,
            _ = producer.select_next_some() => {},
            event = observer.select_next_some() => {
                if let SwarmEvent::Behaviour(OutEvent::Gossip(event)) = event
                    && let gossipsub::Event::Message { message, .. } = *event
                    && message.topic == topic.hash()
                    && let RemzarMessage::Block(block) = RemzarMessage::decode_from_wire(&message.data).map_err(fmt_err)? {
                    proposals.push(*block);
                }
            }
        }
    }
    Ok((proposals, node.db.get_tip_height().map_err(fmt_err)?))
}

#[test]
fn e2e_01_primary_at_open_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 0)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 9);

    Ok(())
}

#[tokio::test]
async fn e2e_02_open_backup_tick_publishes_to_subscribed_peer() -> TestResult {
    let (seen, height) = observed_tick(9).await?;
    assert_eq!(height, 1);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].metadata.previous_hash, genesis()?.block_hash);

    Ok(())
}

#[test]
fn e2e_03_primary_last_second_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 8)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 9);

    Ok(())
}

#[tokio::test]
async fn e2e_04_deadline_tick_produces_no_outbound_proposal() -> TestResult {
    let (seen, height) = observed_tick(18).await?;
    assert_eq!(height, 0);
    assert!(seen.is_empty());

    Ok(())
}

#[tokio::test]
async fn e2e_05_final_slot_second_produces_no_outbound_proposal() -> TestResult {
    let (seen, height) = observed_tick(19).await?;
    assert_eq!(height, 0);
    assert!(seen.is_empty());

    Ok(())
}

#[test]
fn e2e_06_backup_last_second_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 17)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 18);

    Ok(())
}

#[test]
fn e2e_07_tail_at_deadline_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 18)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 18);

    Ok(())
}

#[test]
fn e2e_08_tail_after_deadline_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 19)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 18);

    Ok(())
}

#[test]
fn e2e_09_next_slot_primary_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 20)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 29);

    Ok(())
}

#[test]
fn e2e_10_next_slot_backup_retains_original_publication_boundary() -> TestResult {
    let end = clock()
        .local_publication_end_unix(1, START + 29)
        .map_err(fmt_err)?;
    assert_eq!(end, START + 38);

    Ok(())
}

#[test]
fn e2e_11_primary_full_budget() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 0, START + 0)
        .map_err(fmt_err)?;
    assert_eq!(remaining, Some(8));

    Ok(())
}

#[test]
fn e2e_12_primary_first_second_spent() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 0, START + 1)
        .map_err(fmt_err)?;
    assert_eq!(remaining, Some(7));

    Ok(())
}

#[test]
fn e2e_13_primary_last_usable_assembly_second() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 0, START + 7)
        .map_err(fmt_err)?;
    assert_eq!(remaining, Some(1));

    Ok(())
}

#[test]
fn e2e_14_primary_clock_margin() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 0, START + 8)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_15_primary_exact_close() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 0, START + 9)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_16_backup_full_budget() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 9)
        .map_err(fmt_err)?;
    assert_eq!(remaining, Some(8));

    Ok(())
}

#[test]
fn e2e_17_backup_last_usable_assembly_second() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 16)
        .map_err(fmt_err)?;
    assert_eq!(remaining, Some(1));

    Ok(())
}

#[test]
fn e2e_18_backup_clock_margin() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 17)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_19_backup_exact_close() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 18)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_20_backup_after_close() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 19)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_21_old_candidate_at_next_slot() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 20)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_22_clock_before_candidate() -> TestResult {
    let remaining = clock()
        .local_assembly_budget_secs(1, START + 9, START + 8)
        .map_err(fmt_err)?;
    assert_eq!(remaining, None);

    Ok(())
}

#[test]
fn e2e_23_new_puzzle_at_second_0() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 0, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(0));

    Ok(())
}

#[test]
fn e2e_24_new_puzzle_at_second_1() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 1, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(0));

    Ok(())
}

#[test]
fn e2e_25_new_puzzle_at_second_2() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 2, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_26_new_puzzle_at_second_9() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 9, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(1));

    Ok(())
}

#[test]
fn e2e_27_new_puzzle_at_second_10() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 10, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(1));

    Ok(())
}

#[test]
fn e2e_28_new_puzzle_at_second_11() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 11, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_29_new_puzzle_at_second_18() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 18, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_30_new_puzzle_at_second_19() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 19, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_31_new_puzzle_at_second_20() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 20, LocalMintStage::NeedsPuzzle)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(2));

    Ok(())
}

#[test]
fn e2e_32_staged_proof_at_second_0() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 0, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(0));

    Ok(())
}

#[test]
fn e2e_33_staged_proof_at_second_4() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 4, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(0));

    Ok(())
}

#[test]
fn e2e_34_staged_proof_at_second_5() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 5, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_35_staged_proof_at_second_9() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 9, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(1));

    Ok(())
}

#[test]
fn e2e_36_staged_proof_at_second_13() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 13, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(1));

    Ok(())
}

#[test]
fn e2e_37_staged_proof_at_second_14() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 14, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_38_staged_proof_at_second_17() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 17, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_39_staged_proof_at_second_18() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 18, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_40_staged_proof_at_second_19() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 19, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, None);

    Ok(())
}

#[test]
fn e2e_41_staged_proof_at_second_20() -> TestResult {
    let round = clock()
        .local_attempt_round(1, START + 20, LocalMintStage::PuzzleStaged)
        .map_err(fmt_err)?;
    assert_eq!(round, Some(2));

    Ok(())
}

#[test]
fn e2e_42_proposal_guard_at_second_17() -> TestResult {
    let gate = LeaderSchedule::ensure_within_slot_proposal_window(&clock(), 17);
    assert!(gate.is_ok());

    Ok(())
}

#[test]
fn e2e_43_proposal_guard_at_second_18() -> TestResult {
    let gate = LeaderSchedule::ensure_within_slot_proposal_window(&clock(), 18);
    assert!(gate.is_err());

    Ok(())
}

#[test]
fn e2e_44_proposal_guard_at_second_19() -> TestResult {
    let gate = LeaderSchedule::ensure_within_slot_proposal_window(&clock(), 19);
    assert!(gate.is_err());

    Ok(())
}

#[test]
fn e2e_45_future_height_has_no_puzzle_budget() -> TestResult {
    assert!(
        clock()
            .local_proposal_budget(2, START + 19)
            .map_err(fmt_err)?
            .is_none()
    );

    Ok(())
}

#[test]
fn e2e_46_new_height_restarts_at_round_zero() -> TestResult {
    assert_eq!(
        clock()
            .local_attempt_round(2, START + 20, LocalMintStage::NeedsPuzzle)
            .map_err(fmt_err)?,
        Some(0)
    );

    Ok(())
}

#[test]
fn e2e_47_missed_height_keeps_counting_across_closed_tail() -> TestResult {
    let tm = clock();
    let rounds: Vec<_> = [17, 18, 19, 20, 29]
        .map(|s| tm.round_for_height_at_time(1, START + s))
        .into();
    assert_eq!(rounds, [1, 1, 1, 2, 3]);

    Ok(())
}

#[test]
fn e2e_48_genesis_has_no_publication_deadline() -> TestResult {
    assert!(clock().local_publication_end_unix(0, START).is_err());

    Ok(())
}

#[test]
fn e2e_49_deadline_does_not_extend_when_clock_crosses_round() -> TestResult {
    let tm = clock();
    assert_eq!(
        tm.local_publication_end_unix(1, START + 8)
            .map_err(fmt_err)?,
        START + 9
    );
    assert_eq!(
        tm.local_assembly_budget_secs(1, START + 8, START + 10)
            .map_err(fmt_err)?,
        None
    );

    Ok(())
}

#[test]
fn e2e_50_no_local_stage_admits_either_tail_second_across_multiple_slots() -> TestResult {
    let tm = clock();
    for slot in 0..6 {
        for tail in [18, 19] {
            for stage in [LocalMintStage::NeedsPuzzle, LocalMintStage::PuzzleStaged] {
                assert_eq!(
                    tm.local_attempt_round(1, START + slot * 20 + tail, stage)
                        .map_err(fmt_err)?,
                    None
                );
            }
        }
    }

    Ok(())
}
