#![no_main]
use libfuzzer_sys::fuzz_target;
mod stateful_support;
mod replay_fuzz_support;
use stateful_support::{Node,packet,wallet};
use replay_fuzz_support::{recipient,transfer,switch,check_ledger};

fuzz_target!(|data:&[u8]| {
    let mut n=Node::new();let payees=[recipient(2),recipient(3)];
    let accounts=vec![wallet(),payees[0].clone(),payees[1].clone()];
    let funding=packet(&n.root,1,vec![]);n.append(&funding);
    let mut branches=[Vec::new(),Vec::new()];
    for side in 0..2 {
        let len=1+data.get(side).copied().unwrap_or(side as u8) as usize%3;
        let mut parent=funding.block.clone();let mut seq=0;
        for i in 0..len {
            let byte=data.get(2+side*3+i).copied().unwrap_or(13);
            let amount=1+u64::from(byte)*1000;
            let ts=parent.metadata.timestamp+20+side as u64+1;
            let mut txs=vec![transfer(&payees[(side+i)%2],amount,seq,ts)];seq+=1;
            if byte&1!=0 {txs.push(transfer(&payees[(side+i+1)%2],amount+1,seq,ts));seq+=1;}
            let p=packet(&parent,side as u64+1,txs);parent=p.block.clone();branches[side].push(p);
        }
    }
    for p in &branches[0]{n.append(p);}
    let mut current=0;
    let history=|side:usize|std::iter::once(&funding).chain(branches[side].iter()).collect::<Vec<_>>();
    check_ledger(&n,&history(current),&accounts);
    // Force both detach directions, then mutate branch-switch/redelivery schedule.
    for op in [1u8,0,1].into_iter().chain(data.iter().copied().take(16)) {
        let next=op as usize%2;
        if next!=current {switch(&mut n,&funding.block,&branches[current],&branches[next]);current=next;}
        else {for p in &branches[current]{n.header(p);n.body(p);}
            remzar::reorganization::reorg_006_manager::ReorgManager::mainnet_default(n.db.clone())
                .handle_new_block(&branches[current].last().unwrap().block,&mut n.chain,None).unwrap();}
        check_ledger(&n,&history(current),&accounts);
    }
});
