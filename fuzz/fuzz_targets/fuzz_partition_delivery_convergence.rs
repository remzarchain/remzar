#![no_main]
use libfuzzer_sys::fuzz_target;
mod stateful_support;
mod replay_fuzz_support;
use stateful_support::{Node,Packet,packet,wallet};
use replay_fuzz_support::check_ledger;
use remzar::reorganization::{reorg_001_block_index::ReorgBlockIndex,reorg_006_manager::ReorgManager};

fn reconsider(n:&mut Node,graph:&[Packet]) {
    // Retain and reconsider the advertised terminal candidate. Intermediate
    // headers are evidence, not separately submitted extension candidates.
    for p in graph.iter().rev().take(1) {
        if ReorgBlockIndex::new(n.db.clone()).has_block(&p.block.block_hash) {
            ReorgManager::mainnet_default(n.db.clone()).handle_new_block(&p.block,&mut n.chain,None).unwrap();
        }
    }
}
fn check(n:&Node,graph:&[Packet],accounts:&[String]) {
    let mut hash=n.db.get_latest_block_hash().unwrap();let mut path=Vec::new();
    while hash!=n.root.block_hash {
        let p=graph.iter().find(|p|p.block.block_hash==hash).expect("canonical tip must belong to fixture graph");
        path.push(p);hash=p.block.metadata.previous_hash;
        assert!(path.len()<=graph.len());
    }
    path.reverse();check_ledger(n,&path,accounts);
}
fuzz_target!(|data:&[u8]| {
    let mut left=Node::new();let mut right=Node::new();let accounts=vec![wallet()];
    let l=packet(&left.root,20,vec![]);let r=packet(&left.root,30,vec![]);
    left.append(&l);right.append(&r);
    let a=packet(&left.root,1,vec![]);let b=packet(&a.block,1,vec![]);
    let c=packet(&b.block,1+data.first().copied().unwrap_or(0) as u64%5,vec![]);
    let graph=vec![l,r,a,b,c];
    check(&left,&graph,&accounts);check(&right,&graph,&accounts);
    // Isolated receivers get different evidence schedules, including duplicates.
    for op in [8u8,9,28,29].into_iter().chain(data.iter().copied().take(40)) {
        let node=if op&16==0 {&mut left}else{&mut right};
        let i=(op as usize/2)%graph.len();
        if op&1==0 {node.header(&graph[i]);}else{node.body(&graph[i]);}
        reconsider(node,&graph);check(node,&graph,&accounts);
    }
    // Heal in opposite orders; re-evaluate retained tips after each delivery.
    for i in 0..graph.len() {
        left.header(&graph[i]);left.body(&graph[i]);reconsider(&mut left,&graph);check(&left,&graph,&accounts);
        let p=&graph[graph.len()-1-i];right.body(p);right.header(p);
        reconsider(&mut right,&graph);check(&right,&graph,&accounts);
    }
    // Unique height-three winner, independent of equal-height tie behavior.
    for n in [&mut left,&mut right] {
        reconsider(n,&graph);check_ledger(n,&[&graph[2],&graph[3],&graph[4]],&accounts);
    }
    assert_eq!(left.db.get_latest_block_hash().unwrap(),right.db.get_latest_block_hash().unwrap());
    assert_eq!(left.chain.get_balances(),right.chain.get_balances());
});
