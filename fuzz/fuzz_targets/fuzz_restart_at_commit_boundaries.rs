#![no_main]
use libfuzzer_sys::fuzz_target;
#[path = "final_stateful_support.rs"]
mod stateful_support;
#[path = "final_replay_support.rs"]
mod replay_fuzz_support;
use stateful_support::{Node,packet,wallet};
use replay_fuzz_support::{recipient,transfer,snapshot,check_ledger};

fuzz_target!(|data:&[u8]| {
    let mut running=Node::new();let mut reopened=Node::new();
    let to=recipient(2);let accounts=vec![wallet(),to.clone()];
    let mut history=Vec::new();let mut parent=running.root.clone();let mut seq=0;
    // Minimum two commits ensures a real extension after an initial reopen.
    for (i,op) in [1u8,3].into_iter().chain(data.iter().copied().take(6)).enumerate() {
        assert_eq!(snapshot(&running,&accounts),snapshot(&reopened,&accounts));
        let txs=if i>0&&op&2!=0 {
            let tx=transfer(&to,1+u64::from(op)*100,seq,parent.metadata.timestamp+21);
            seq+=1;vec![tx]
        }else{vec![]};
        let p=packet(&parent,1,txs);parent=p.block.clone();
        running.append(&p);reopened.append(&p);history.push(p);
        let refs=history.iter().collect::<Vec<_>>();
        check_ledger(&running,&refs,&accounts);check_ledger(&reopened,&refs,&accounts);
        assert_eq!(snapshot(&running,&accounts),snapshot(&reopened,&accounts));
        // Always reopen once; the generated event can request a second reopen.
        reopened=reopened.reopen();
        check_ledger(&reopened,&refs,&accounts);
        if op&1!=0 {reopened=reopened.reopen();}
        assert_eq!(snapshot(&running,&accounts),snapshot(&reopened,&accounts));
    }
    // Final common child detects a stale persisted parent/sequence after reopen.
    let child=packet(&parent,2,vec![transfer(&to,7,seq,parent.metadata.timestamp+22)]);
    running.append(&child);reopened.append(&child);history.push(child);
    check_ledger(&reopened,&history.iter().collect::<Vec<_>>(),&accounts);
    assert_eq!(snapshot(&running,&accounts),snapshot(&reopened,&accounts));
});
