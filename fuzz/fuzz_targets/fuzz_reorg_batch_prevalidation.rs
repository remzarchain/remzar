#![no_main]
use libfuzzer_sys::fuzz_target;
mod stateful_support;
mod replay_fuzz_support;
use stateful_support::{Node,packet,wallet};
use replay_fuzz_support::{plan,snapshot,check_ledger};
use remzar::reorganization::{reorg_004_batch_index::ReorgBatchIndex,reorg_006_manager::ReorgManager};

fuzz_target!(|data:&[u8]| {
    let mut n=Node::new();let accounts=vec![wallet()];
    let old=vec![packet(&n.root,17,vec![])];n.append(&old[0]);
    let count=2+data.first().copied().unwrap_or(0) as usize%3;
    let mut branch=Vec::new();let mut parent=n.root.clone();
    for i in 0..count {let p=packet(&parent,1+i as u64,vec![]);parent=p.block.clone();n.header(&p);branch.push(p);}
    let p=plan(&n.root,&old,&branch);let manager=ReorgManager::mainnet_default(n.db.clone());
    let before=snapshot(&n,&accounts);let mut valid=vec![false;count];
    // Mandatory absent-body check, then generated correct/mismatched evidence.
    assert_eq!(manager.missing_reorg_batches(&p).unwrap().len(),count);
    assert!(manager.apply_reorg_plan(&p,&mut n.chain,None).is_err());
    assert_eq!(snapshot(&n,&accounts),before);
    for op in [1u8,0,5].into_iter().chain(data.iter().copied().take(24)) {
        let i=(op as usize/3)%count;
        match op%3 {
            0=>{n.body(&branch[i]);valid[i]=true;}
            1=>{ // Valid encoding, wrong batch identity/commitment for this hash.
                let wrong=&branch[(i+1)%count];
                ReorgBatchIndex::new(n.db.clone()).put_batch_by_block_hash(&branch[i].block.block_hash,&wrong.batch.serialize().unwrap()).unwrap();
                valid[i]=false;
            }
            _=>{}
        }
        let availability=manager.missing_reorg_batches(&p);
        if valid.iter().all(|x|*x) {assert!(availability.unwrap().is_empty());}
        else {
            assert!(availability.is_err()||!availability.unwrap().is_empty());
            assert!(manager.apply_reorg_plan(&p,&mut n.chain,None).is_err());
        }
        // The availability probe is read-only even when every batch is ready.
        assert_eq!(snapshot(&n,&accounts),before,"prevalidation mutated canonical accounts");
    }
    for packet in &branch {n.body(packet);}
    assert!(manager.missing_reorg_batches(&p).unwrap().is_empty());
    assert_eq!(snapshot(&n,&accounts),before);
    manager.apply_reorg_plan(&p,&mut n.chain,None).unwrap();
    check_ledger(&n,&branch.iter().collect::<Vec<_>>(),&accounts);
});
