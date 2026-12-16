#![no_main]
use libfuzzer_sys::fuzz_target;
mod stateful_support;
use stateful_support::{Node,Packet,packet};
use remzar::reorganization::{reorg_001_block_index::ReorgBlockIndex,
    reorg_002_chain_view::ReorgChainView,reorg_006_manager::ReorgManager};

#[derive(Debug,PartialEq,Eq)]
struct Snapshot {
    tip:[u8;64], height:u64, applied:u64, supply:u64,
    balances:std::collections::BTreeMap<String,u64>,
    canonical:Vec<Option<[u8;64]>>, batches:Vec<Option<Vec<u8>>>,
}
fn snapshot(n:&Node)->Snapshot {
    let height=n.db.get_tip_height().unwrap();
    Snapshot {tip:n.db.get_latest_block_hash().unwrap(),height,
        applied:n.db.get_addr_index_height().unwrap(),supply:n.chain.total_issued_micro(),
        balances:n.chain.get_balances().into_iter().collect(),
        canonical:(0..=height).map(|h|ReorgChainView::new(n.db.clone()).get_hash_at_height(h).unwrap()).collect(),
        batches:(1..=height).map(|h|n.db.get_batch_bytes_by_index(h).unwrap()).collect()}
}
fn evaluate(n:&mut Node,goal:&Packet,old:&Snapshot,winning:&Snapshot) {
    if ReorgBlockIndex::new(n.db.clone()).has_block(&goal.block.block_hash) {
        // Validated-block ingress; missing ancestors or bodies must defer safely.
        ReorgManager::mainnet_default(n.db.clone())
            .handle_new_block(&goal.block,&mut n.chain,None).unwrap();
    }
    let state=snapshot(n);
    assert!(state==*old||state==*winning,"partial canonical transition: {state:?}");
    let persisted=n.db.load_state().unwrap();
    assert_eq!(persisted.get_balances(),n.chain.get_balances());
    assert_eq!(persisted.total_issued_micro(),n.chain.total_issued_micro());
}
fuzz_target!(|data:&[u8]| {
    let mut receiver=Node::new();let mut ordered=Node::new();
    let a=packet(&receiver.root,1,vec![]);
    let b=packet(&a.block,1+data.first().copied().unwrap_or(0) as u64%3,vec![]);
    let c=packet(&b.block,1,vec![]);
    let losing=packet(&receiver.root,7,vec![]);
    receiver.append(&losing);
    for p in [&a,&b,&c]{ordered.append(p);}
    let old=snapshot(&receiver);let winning=snapshot(&ordered);
    let expected_supply=a.block.reward+b.block.reward+c.block.reward;
    assert_eq!(winning.supply,expected_supply);
    assert_eq!(winning.balances.get(&stateful_support::wallet()).copied(),Some(expected_supply));
    let packets=[&a,&b,&c];
    // A mandatory child-header-first prefix exercises missing ancestry.
    for op in [4,5].into_iter().chain(data.iter().copied().take(32)) {
        let i=(op as usize/2)%3;
        if op&1==0 {receiver.header(packets[i]);}else{receiver.body(packets[i]);}
        evaluate(&mut receiver,&c,&old,&winning);
    }
    // Healing: every required item is eventually delivered, in stable order.
    for p in packets {
        receiver.header(p);evaluate(&mut receiver,&c,&old,&winning);
        receiver.body(p);evaluate(&mut receiver,&c,&old,&winning);
    }
    assert_eq!(snapshot(&receiver),winning);
    // Duplicate both pieces of evidence after commit; accounting stays exact.
    for p in [&c,&b,&a]{receiver.header(p);receiver.body(p);evaluate(&mut receiver,&c,&old,&winning);}
    assert_eq!(snapshot(&receiver),winning);
});
