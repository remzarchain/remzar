#![allow(dead_code)]
#[path="../../src/runtime/p2p_001_sync_builders.rs"]
pub mod p2p_001_sync_builders;
#[path="../../src/runtime/p2p_002_sync_handlers.rs"]
pub mod p2p_002_sync_handlers;
#[path="../../src/runtime/p2p_003_sync_swarmevent.rs"]
pub mod p2p_003_sync_swarmevent;
#[path="../../src/runtime/p2p_004_sync_entrypoint.rs"]
pub mod p2p_004_sync_entrypoint;
#[path="../../src/runtime/p2p_005_sync_gossipsub.rs"]
pub mod p2p_005_sync_gossipsub;
#[path="../../src/runtime/p2p_007_sync_helper.rs"]
pub mod p2p_007_sync_helper;
pub use remzar::runtime::p2p_006_sync_runtime;
use libp2p::{PeerId,Swarm};
use remzar::network::{p2p_003_behaviour::RemzarBehaviour,p2p_006_reqresp::BlockTxResponse};
use p2p_001_sync_builders::P2pSync;
pub fn block_response(sync:&mut P2pSync,swarm:&mut Swarm<RemzarBehaviour>,peer:PeerId,p:&crate::stateful_support::Packet) {
    sync.handle_block_tx_response(swarm,peer,p.block.metadata.index,0,
        BlockTxResponse::BlockData(Box::new(p.block.clone())),None);
}
pub fn batch_response(sync:&mut P2pSync,swarm:&mut Swarm<RemzarBehaviour>,peer:PeerId,p:&crate::stateful_support::Packet) {
    sync.handle_batch_tx_response(swarm,p2p_002_sync_handlers::BatchTxResponseContext {
        origin_peer:peer,idx:p.batch.index,expected_block_hash:None,retries_left:0},
        BlockTxResponse::BatchData(p.batch.serialize().unwrap()),None);
}
