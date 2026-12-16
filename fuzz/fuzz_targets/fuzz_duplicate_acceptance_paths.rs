#![no_main]
pub use remzar::{blockchain,consensus,network,reorganization,storage,utility};
#[path="final_runtime_support.rs"]
pub mod runtime;
#[path = "final_stateful_support.rs"]
mod stateful_support;
#[path = "final_replay_support.rs"]
mod replay_fuzz_support;
use libfuzzer_sys::fuzz_target;
use libp2p::{PeerId,gossipsub};
use std::sync::{Arc,Mutex};
use stateful_support::{Node,packet,wallet};
use replay_fuzz_support::{recipient,transfer,check_ledger};
use blockchain::mempool::MemPool;
use network::{p2p_003_behaviour::RemzarBehaviour,p2p_002_protocal::RemzarMessage,
    p2p_008_broadcast::{BLOCK_TOPIC_STR,TXBATCH_TOPIC_STR},p2p_011_peerbook::PeerBook};
use runtime::{p2p_001_sync_builders::P2pSync,p2p_006_sync_runtime::NodeOpts};
use utility::alpha_003_detection_system::DetectionSystem;

fuzz_target!(|data:&[u8]| {
    let executor=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let _entered=executor.enter();
    let mut node=Node::new();let to=recipient(2);let accounts=vec![wallet(),to.clone()];
    let funding=packet(&node.root,1,vec![]);node.append(&funding);
    let amount = 1 + u64::from(data.get(1).copied().unwrap_or(72));
    let payment=packet(&funding.block,1,vec![transfer(&to,amount,0,funding.block.metadata.timestamp+21)]);
    // Local-first runs start after the local commit boundary. Remote-first runs
    // must reach the same result exclusively through the response handlers.
    let local_first=data.first().copied().unwrap_or(0)&1!=0;
    if local_first {node.append(&payment);}
    let pool=Arc::new(MemPool::new(node.db.clone(),Arc::new(DetectionSystem::new())));
    let mut sync=P2pSync::new(node.chain.clone(),node.db.clone(),pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),node.fixture_path().join("peers"),
        Some(node.root.hash_hex()),reorganization::reorg_006_manager::ReorgManager::mainnet_default(node.db.clone()));
    let mut swarm=libp2p::SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_ed25519())
        .with_tokio().with_tcp(libp2p::tcp::Config::default(),libp2p::noise::Config::new,libp2p::yamux::Config::default).unwrap()
        .with_behaviour(|key|RemzarBehaviour::new(key.clone()).unwrap()).unwrap().build();
    let peer=PeerId::from_public_key(&libp2p::identity::Keypair::ed25519_from_bytes([9;32]).unwrap().public());
    sync.mark_pq_ready(peer);
    let opts=NodeOpts{data_dir:node.fixture_path().display().to_string(),wallet_address:wallet(),..NodeOpts::default()};
    let mut registry=consensus::por_000_ephemeral_registration::RegistryData::new();
    if local_first {sync.on_local_tip_advanced();}
    let mut committed=local_first;
    // Prefix probes batch-before-header. Suffix guarantees complete evidence and
    // repeated submissions through each handler after successful acceptance.
    for (step,op) in [3u8,0].into_iter().chain(data.iter().copied().take(10)).chain([2,3,0,1,2,3,4]).enumerate() {
        match op%5 {
            0|1=>{
                let (message,topic)=if op%5==0 {(RemzarMessage::Block(Box::new(payment.block.clone())),BLOCK_TOPIC_STR)}
                    else{(RemzarMessage::TxBatch(payment.batch.clone()),TXBATCH_TOPIC_STR)};
                let event=gossipsub::Event::Message {propagation_source:peer,
                    message_id:gossipsub::MessageId::from(step.to_le_bytes().to_vec()),
                    message:gossipsub::Message {source:Some(peer),data:message.encode_to_wire().unwrap(),
                        sequence_number:Some(step as u64),topic:gossipsub::IdentTopic::new(topic).hash()}};
                runtime::p2p_005_sync_gossipsub::handle_gossipsub_checked(event,peer,&mut swarm,&mut node.chain,
                    &node.db,&node.db,&pool,&mut registry,&mut sync,None,&wallet(),&opts).unwrap();
            }
            2=>runtime::block_response(&mut sync,&mut swarm,peer,&payment),
            3=>runtime::batch_response(&mut sync,&mut swarm,peer,&payment),
            _=>sync.on_local_tip_advanced(),
        }
        let applied=node.db.get_addr_index_height().unwrap();
        assert!(applied==1||applied==2);
        if committed {assert_eq!(applied,2,"duplicate delivery rolled back committed state");}
        committed|=applied==2;
        let credited=if committed{amount}else{0};let seq=if committed{1}else{0};
        let issued=funding.block.reward+if committed{payment.block.reward}else{0};
        let disk=node.db.load_state().unwrap();
        assert_eq!(node.chain.get_balance(&to),credited);assert_eq!(disk.get_balance(&to),credited);
        assert_eq!(node.chain.get_sequence(&wallet()),seq);assert_eq!(disk.get_sequence(&wallet()),seq);
        assert_eq!(node.chain.total_issued_micro(),issued);assert_eq!(disk.total_issued_micro(),issued);
        assert_eq!(node.chain.get_balance(&wallet()),issued-credited);
        assert_eq!(disk.get_balance(&wallet()),issued-credited);
        assert_eq!(node.chain.get_balances().values().sum::<u64>(),issued);
        assert_eq!(disk.get_balances().values().sum::<u64>(),issued);
        let expected_tip = if committed { &payment.block } else { &funding.block };
        // Header delivery can advance stored headers before application. Once
        // committed, all canonical and durable projections must agree.
        if committed {
            assert_eq!(node.db.get_latest_block_hash().unwrap(),expected_tip.block_hash);
            check_ledger(&node,&[&funding,&payment],&accounts);
        }
    }
    assert!(committed,"complete evidence did not commit");
    check_ledger(&node,&[&funding,&payment],&accounts);
    // Release every additional DB owner before fixture directory cleanup.
    drop(swarm); drop(sync); drop(pool);
});
