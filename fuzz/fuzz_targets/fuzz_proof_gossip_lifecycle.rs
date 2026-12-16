#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;
// The included production file resolves its normal crate imports here.
pub use remzar::{blockchain,consensus,storage,utility};
mod production { include!(concat!(env!("OUT_DIR"),"/stateful_consensus.rs")); }
mod stateful_support;
use stateful_support::{Node,hash,wallet,GENESIS};
use consensus::{por_004_puzzle_proof::PorPuzzleProof,por_005_time_management::{TimeConfig,TimeManager}};
fn identity(p:Option<&PorPuzzleProof>)->Option<(u64,[u8;64],String,u128)> {
    p.map(|p|(p.height,p.prev_block_hash,p.validator.clone(),p.output))
}
fuzz_target!(|data:&[u8]| {
    let node=Node::new();
    let mut engine=production::BlockchainConsensus::new(node.db.clone(),wallet(),
        Arc::new(TimeManager::new(TimeConfig::from_genesis_ts(GENESIS)))).unwrap();
    let mut parent=hash(1); let mut height=1; let mut generation=0u128;
    let mut staged:Option<PorPuzzleProof>=None; let mut outbound:Option<PorPuzzleProof>=None;
    let mut retry:Option<PorPuzzleProof>=None;
    for op in [0,1,2,3,2,0,1,4,2].into_iter().chain(data.iter().copied().take(64)) {
        match op%8 {
            0 => {
                generation+=1;
                let p=PorPuzzleProof {height,validator:wallet(),prev_block_hash:parent,output:generation};
                engine.fuzz_store_verified(p.clone()); staged=Some(p.clone());outbound=Some(p);
            }
            1 => {let got=engine.take_pending_puzzle_proof();assert_eq!(identity(got.as_ref()),identity(outbound.as_ref()));
                outbound=None; if got.is_some(){retry=got;}}
            2 => {if let Some(p)=retry.clone(){
                engine.retry_puzzle_proof_gossip(p.clone());
                if identity(staged.as_ref())==identity(Some(&p)){outbound=Some(p);}
            }}
            3 => {let got=engine.clear_pending_puzzle_proof();assert_eq!(identity(got.as_ref()),identity(staged.as_ref()));
                staged=None;outbound=None;}
            4 => {parent=hash((generation as u8).wrapping_add(23));height+=1;
                engine.fuzz_invalidate_context(height,parent);staged=None;outbound=None;}
            5 => {engine.set_runtime_rejoin_catchup_gate(true,Some("fuzz".into()));staged=None;outbound=None;
                engine.set_runtime_rejoin_catchup_gate(false,None);}
            6 => {engine.set_runtime_branch_hydration_active(true);staged=None;outbound=None;
                engine.set_runtime_branch_hydration_active(false);}
            _ => {if let Some(mut p)=retry.clone(){p.output=p.output.wrapping_add(1000);engine.retry_puzzle_proof_gossip(p);}}
        }
        assert_eq!(identity(engine.pending_puzzle_proof()),identity(staged.as_ref()));
        assert_eq!(identity(engine.fuzz_outbound()),identity(outbound.as_ref()));
        if let Some(p)=engine.pending_puzzle_proof(){assert_eq!((p.height,p.prev_block_hash),(height,parent));}
    }
});
