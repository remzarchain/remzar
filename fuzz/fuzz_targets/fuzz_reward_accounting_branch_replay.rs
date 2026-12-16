#![no_main]
use libfuzzer_sys::fuzz_target;
mod stateful_support;
mod replay_fuzz_support;
use stateful_support::{Node,wallet};
use replay_fuzz_support::{recipient,rewarded,switch,check_ledger};

fuzz_target!(|data:&[u8]| {
    let mut n=Node::new();let accounts=vec![wallet(),recipient(2),recipient(3),recipient(4)];
    let mut branches=[Vec::new(),Vec::new()];
    for side in 0..2 {
        let len=1+data.get(side).copied().unwrap_or((side+1) as u8) as usize%4;
        let mut parent=n.root.clone();
        for i in 0..len {
            let seed=1+data.get(2+side*4+i).copied().unwrap_or((side+i) as u8)%4;
            let p=rewarded(&parent,1+side as u64,seed);parent=p.block.clone();branches[side].push(p);
        }
    }
    for p in &branches[0]{n.append(p);}
    let ancestor=n.root.clone();let mut current=0;
    check_ledger(&n,&branches[current].iter().collect::<Vec<_>>(),&accounts);
    for op in [1u8,0,1].into_iter().chain(data.iter().copied().take(16)) {
        let next=op as usize%2;
        if next!=current {switch(&mut n,&ancestor,&branches[current],&branches[next]);current=next;}
        else {for p in &branches[current]{n.header(p);n.body(p);}
            remzar::reorganization::reorg_006_manager::ReorgManager::mainnet_default(n.db.clone())
                .handle_new_block(&branches[current].last().unwrap().block,&mut n.chain,None).unwrap();}
        check_ledger(&n,&branches[current].iter().collect::<Vec<_>>(),&accounts);
    }
});
