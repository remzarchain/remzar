#![no_main]
use libfuzzer_sys::fuzz_target;
extern crate libp2p;
pub use remzar::{blockchain,network,utility};
#[path="../../src/reorganization/reorg_007_branch_hydration.rs"]
mod production;
mod stateful_support;
use production::{Hydration,HydrationConfig,HydrationReason};
use stateful_support::{Node,packet};
use libp2p::{PeerId,request_response::OutboundRequestId};
use std::time::Duration;
#[derive(Clone,Copy)]
struct Model {owner:usize,left:u8,flight:Option<OutboundRequestId>}
fuzz_target!(|data:&[u8]| {
    let node=Node::new();
    let packets:Vec<_>=(0..4).map(|n|packet(&node.root,n+1,vec![])).collect();
    let peers=[PeerId::from_public_key(&libp2p::identity::Keypair::ed25519_from_bytes([1u8;32]).unwrap().public()),
               PeerId::from_public_key(&libp2p::identity::Keypair::ed25519_from_bytes([2u8;32]).unwrap().public())];
    let mut transport=network::p2p_006_reqresp::build_blocktx_exchange();
    let mut hydration=Hydration::new(HydrationConfig {max_retries_per_hash:4,retry_cooldown:Duration::ZERO,
        max_tracked_hashes:4,auto_chase_parent:false});
    let mut model:[Option<Model>;4]=[None;4];
    let mut sent:Vec<(OutboundRequestId,usize)>=Vec::new();
    for (step,op) in [0,1,2,3,1,4].into_iter().chain(data.iter().copied().take(72)).enumerate() {
        let i=(op as usize/8)%4;let owner=(op as usize/32)%2;let hash=packets[i].block.block_hash;
        match op%8 {
            0 => {hydration.note_need_more_data(peers[owner],hash,Some(1),HydrationReason::Explicit,"fuzz");
                match &mut model[i]{Some(m)=>{if m.flight.is_none(){m.owner=owner;}},None=>model[i]=Some(Model{owner,left:4,flight:None})}}
            1 => {if let Some((peer,h))=hydration.next_request(){
                let j=packets.iter().position(|p|p.block.block_hash==h).unwrap();
                let m=model[j].as_mut().unwrap();assert!(m.flight.is_none()&&m.left>0);assert_eq!(peer,peers[m.owner]);
                let id=transport.send_request(&peer,network::p2p_006_reqresp::BlockTxRequest::GetBlock{hash:h});
                hydration.mark_issued(id,h);m.flight=Some(id);sent.push((id,j));
            }}
            2|7 => {hydration.on_peer_disconnected(peers[owner]);
                for m in model.iter_mut().flatten(){if m.owner==owner&&m.flight.take_if(|_|true).is_some(){m.left-=1;}}}
            3 => {let allowed=model[i].is_some_and(|m|m.flight.is_none()&&m.left>0);
                assert_eq!(hydration.reassign_request(&hash,peers[1-owner]),allowed);
                if allowed{model[i].as_mut().unwrap().owner=1-owner;}}
            4|5 => {if !sent.is_empty(){
                let (id,j)=sent[(op as usize+step)%sent.len()];
                let live=model[j].is_some_and(|m|m.flight==Some(id));
                if op%8==4 {
                    let mut persisted=false;
                    hydration.on_block_received(id,&packets[j].block,|_|{persisted=true;Ok(())},|_|true).unwrap();
                    assert_eq!(persisted,live,"late response persisted reassigned work");
                    if live{model[j]=None;}
                } else {
                    hydration.on_request_failed(id);
                    if live{let m=model[j].as_mut().unwrap();m.flight=None;m.left-=1;}
                }
            }}
            _ => {hydration.clear_if_known(&hash);model[i]=None;}
        }
        assert_eq!(hydration.tracked_len(),model.iter().flatten().count());
        assert_eq!(hydration.inflight_len(),model.iter().flatten().filter(|m|m.flight.is_some()).count());
        for j in 0..4 {assert_eq!(hydration.is_tracking(&packets[j].block.block_hash),model[j].is_some());
            assert_eq!(hydration.is_inflight_hash(&packets[j].block.block_hash),model[j].is_some_and(|m|m.flight.is_some()));}
    }
    // Final explicit knowledge releases all tracking, including stale IDs.
    for p in &packets{hydration.clear_if_known(&p.block.block_hash);}
    assert_eq!((hydration.tracked_len(),hydration.inflight_len()),(0,0));
    for (id,j) in sent {let mut wrote=false;
        hydration.on_block_received(id,&packets[j].block,|_|{wrote=true;Ok(())},|_|true).unwrap();assert!(!wrote);}
});
