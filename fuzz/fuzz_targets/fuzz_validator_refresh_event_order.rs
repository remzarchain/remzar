#![no_main]
use libfuzzer_sys::fuzz_target;
pub use remzar::{blockchain,consensus,storage,utility,network};
#[path="../../src/blockchain/validatorstate.rs"]
mod production;
mod stateful_support;
use stateful_support::{Node,packet,GENESIS};
use blockchain::{transaction_002_tx_register::RegisterNodeTx,transaction_004_tx_kind::TxKind};
use production::ValidatorState;
fn registration(digit:char,timestamp:u64)->TxKind {
    let text=format!("r{}",digit.to_string().repeat(128));
    let mut wallet_address=[0u8;129];wallet_address.copy_from_slice(text.as_bytes());
    TxKind::RegisterNode(RegisterNodeTx {wallet_address,timestamp})
}
fuzz_target!(|data:&[u8]| {
    let node=Node::new();
    let a=packet(&node.root,1,vec![registration('a',GENESIS+21)]);
    let b=packet(&node.root,2,vec![registration('b',GENESIS+22)]);
    let aa=packet(&a.block,1,vec![]);let bb=packet(&b.block,2,vec![]);
    let mut branch=0usize;let mut depth=0usize;
    let mut state=ValidatorState::with_manager((*node.db).clone());
    let mut prepared=None;
    let mut checkpoint:Option<(u64,[u8;64])>=None;
    // Prepare on one tip, advance/switch before installation, then refresh.
    for op in [0,1,3,0,2,3,4].into_iter().chain(data.iter().copied().take(48)) {
        let current=match (branch,depth){(_,0)=>&node.root,(0,1)=>&a.block,(0,_)=>&aa.block,(1,1)=>&b.block,_=>&bb.block};
        match op%6 {
            0 => {prepared=Some((state.prepare_refresh(None).unwrap(),current.metadata.index,current.block_hash));}
            1 => {depth=(depth+1).min(2);}
            2 => {branch^=1;}
            3 => {if let Some((work,h,hash))=prepared.take(){
                let before=state.all();
                let disk=node.db.read(utility::alpha_001_global_configuration::GlobalConfiguration::STATE_COLUMN_NAME,b"validator_state_v1").unwrap();
                let accepted=state.install_prepared(work).unwrap();
                assert_eq!(accepted,(h,hash)==(current.metadata.index,current.block_hash));
                if accepted {checkpoint=Some((h,hash));} else {
                    assert_eq!(state.all(),before);
                    assert_eq!(node.db.read(utility::alpha_001_global_configuration::GlobalConfiguration::STATE_COLUMN_NAME,b"validator_state_v1").unwrap(),disk);
                }
            }}
            4 => {state.rebuild_from_chain(None).unwrap();checkpoint=Some((current.metadata.index,current.block_hash));}
            _ => {depth=0;}
        }
        let history=match (branch,depth){(_,0)=>vec![],(0,1)=>vec![&a],(0,_)=>vec![&a,&aa],(1,1)=>vec![&b],_=>vec![&b,&bb]};
        node.project_for_validator(&history);
        let tip=history.last().map_or(&node.root,|p|&p.block);
        let ready=state.is_verified_at_current_tip().unwrap();
        assert_eq!(ready,checkpoint==Some((tip.metadata.index,tip.block_hash)));
        if ready {
            // Preparation is read-only: the comparison cannot repair this node.
            let replay_node=Node::new();replay_node.project_for_validator(&history);
            let mut replay=ValidatorState::with_manager((*replay_node.db).clone());
            replay.rebuild_from_chain(None).unwrap();
            assert_eq!(state.all(),replay.all());
            let next=tip.metadata.index+1;
            assert_eq!(state.proposable_at(next,1),replay.proposable_at(next,1));
        }
    }
});
