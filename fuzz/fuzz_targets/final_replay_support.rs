#![allow(dead_code)]
use std::collections::BTreeMap;
use fips204::{ml_dsa_65, traits::{KeyGen, SerDes}};
use crate::stateful_support::{Node, Packet, Hash, identity, wallet};
use remzar::{blockchain::{block_002_blocks::Block, transaction_001_tx::Transaction,
    transaction_003_tx_reward::RewardTx, transaction_004_tx_kind::TxKind,
    transaction_005_tx_batch::TransactionBatch, halving_schedule::RewardHalving,
    transaction_007_authorization::{sign_transfer, TransferSigningPayload, TRANSFER_AUTH_VERSION}},
    utility::{helper::{derive_wallet_id_from_pubkey_bytes, decode_hex_to_64},
    alpha_001_global_configuration::GlobalConfiguration as Config},
    reorganization::{reorg_002_chain_view::ReorgChainView,
    reorg_005_fork_choice::{ReorgPlan,ReorgStep},reorg_006_manager::ReorgManager}};

pub fn recipient(seed:u8)->String {
    let (pk,_) = ml_dsa_65::KG::keygen_from_seed(&[seed;32]);
    derive_wallet_id_from_pubkey_bytes(&pk.into_bytes())
}
// Deterministic historical authorization: no runtime clock or mempool freshness gate.
pub fn transfer(to:&str, amount:u64, sequence:u64, timestamp:u64)->TxKind {
    let sender=wallet();
    let genesis=decode_hex_to_64(Config::GENESIS_HASH_HEX).unwrap();
    let payload=TransferSigningPayload { version:TRANSFER_AUTH_VERSION,genesis_hash:&genesis,
        sender:&sender,receiver:to,amount_atomic:amount,sequence,timestamp };
    let authorization=sign_transfer(&payload,&genesis,&identity().1).unwrap();
    let tx=Transaction {sender:sender.as_bytes().try_into().unwrap(),
        receiver:to.as_bytes().try_into().unwrap(),amount,sequence,timestamp,
        version:TRANSFER_AUTH_VERSION,genesis_hash:genesis,authorization:Box::new(authorization)};
    tx.validate().unwrap();
    TxKind::Transfer(tx)
}
// A reward recipient is also the block signer, keeping the fixture consistent.
pub fn rewarded(parent:&Block,salt:u64,seed:u8)->Packet {
    let (pk,sk)=ml_dsa_65::KG::keygen_from_seed(&[seed;32]);
    let receiver=derive_wallet_id_from_pubkey_bytes(&pk.into_bytes());
    let h=parent.metadata.index+1;let ts=parent.metadata.timestamp+20+salt;
    let amount=RewardHalving::get_block_reward(h);
    let reward=RewardTx::new_with_timestamp(receiver.clone(),amount,h,ts).unwrap();
    let mut batch=TransactionBatch::new(h,ts,vec![TxKind::Reward(reward)]).unwrap();
    let metadata=batch.finalize_block(&sk,parent.block_hash).unwrap();
    let block=Block::new(metadata,Some(format!("tx_batch_{h:010}")),receiver,amount).unwrap();
    block.validate_with_parent(parent).unwrap();Packet{block,batch}
}
pub fn plan(ancestor:&Block,old:&[Packet],new:&[Packet])->ReorgPlan {
    let old_tip=&old.last().unwrap().block;let new_tip=&new.last().unwrap().block;
    ReorgPlan {old_tip_height:old_tip.metadata.index,old_tip_hash:old_tip.block_hash,
        new_tip_height:new_tip.metadata.index,new_tip_hash:new_tip.block_hash,
        common_ancestor_height:ancestor.metadata.index,common_ancestor_hash:ancestor.block_hash,
        detach:old.iter().rev().map(|p|ReorgStep{height:p.block.metadata.index,hash:p.block.block_hash}).collect(),
        attach:new.iter().map(|p|ReorgStep{height:p.block.metadata.index,hash:p.block.block_hash}).collect()}
}
pub fn switch(n:&mut Node,ancestor:&Block,old:&[Packet],new:&[Packet]) {
    for p in new {n.header(p);n.body(p);}
    ReorgManager::mainnet_default(n.db.clone()).apply_reorg_plan(&plan(ancestor,old,new),&mut n.chain,None).unwrap();
}
#[derive(Debug,PartialEq,Eq)]
pub struct Snapshot {
    tip:Hash,height:u64,applied:u64,supply:u64,
    balances:BTreeMap<String,u64>,sequences:Vec<u64>,
    disk_balances:BTreeMap<String,u64>,disk_sequences:Vec<u64>,disk_supply:u64,
    canonical:Vec<Option<Hash>>,batches:Vec<Option<Vec<u8>>>,
}
pub fn snapshot(n:&Node,accounts:&[String])->Snapshot {
    let h=n.db.get_tip_height().unwrap();let disk=n.db.load_state().unwrap();
    Snapshot {tip:n.db.get_latest_block_hash().unwrap(),height:h,
        applied:n.db.get_addr_index_height().unwrap(),supply:n.chain.total_issued_micro(),
        balances:n.chain.get_balances().into_iter().collect(),
        sequences:accounts.iter().map(|a|n.chain.get_sequence(a)).collect(),
        disk_balances:disk.get_balances().into_iter().collect(),
        disk_sequences:accounts.iter().map(|a|disk.get_sequence(a)).collect(),disk_supply:disk.total_issued_micro(),
        canonical:(0..=h).map(|i|ReorgChainView::new(n.db.clone()).get_hash_at_height(i).unwrap()).collect(),
        batches:(1..=h).map(|i|n.db.get_batch_bytes_by_index(i).unwrap()).collect()}
}
// Independent arithmetic oracle, deliberately not AccountGuard or production replay.
pub fn check_ledger(n:&Node,history:&[&Packet],accounts:&[String]) {
    let mut balances=BTreeMap::<String,u64>::new();let mut sequences=BTreeMap::<String,u64>::new();
    let mut issued=0u64;
    for p in history {
        for tx in &p.batch.transactions {
            match tx {
                TxKind::Reward(r)=>{
                    let a=std::str::from_utf8(&r.receiver).unwrap().to_string();
                    *balances.entry(a).or_default()+=r.amount;issued+=r.amount;
                }
                TxKind::Transfer(t)=>{
                    let a=std::str::from_utf8(&t.sender).unwrap().to_string();
                    let b=std::str::from_utf8(&t.receiver).unwrap().to_string();
                    let seq=sequences.entry(a.clone()).or_default();assert_eq!(*seq,t.sequence);*seq+=1;
                    let value=balances.entry(a).or_default();*value=value.checked_sub(t.amount).unwrap();
                    *balances.entry(b).or_default()+=t.amount;
                }
                _=>panic!("unexpected fixture transaction"),
            }
        }
    }
    let disk=n.db.load_state().unwrap();
    assert_eq!(n.chain.total_issued_micro(),issued);assert_eq!(disk.total_issued_micro(),issued);
    let normalize=|map:std::collections::HashMap<String,u64>|map.into_iter().filter(|(_,v)|*v!=0).collect::<BTreeMap<_,_>>();
    balances.retain(|_,v|*v!=0);
    assert_eq!(normalize(n.chain.get_balances()),balances);assert_eq!(normalize(disk.get_balances()),balances);
    assert_eq!(balances.values().sum::<u64>(),issued);
    for a in accounts {
        let expected=*sequences.get(a).unwrap_or(&0);
        assert_eq!(n.chain.get_sequence(a),expected);assert_eq!(disk.get_sequence(a),expected);
    }
    let tip=&history.last().unwrap().block;
    assert_eq!(n.db.get_latest_block_hash().unwrap(),tip.block_hash);
    assert_eq!(n.db.get_tip_height().unwrap(),tip.metadata.index);
    assert_eq!(n.db.get_addr_index_height().unwrap(),tip.metadata.index,"applied marker must follow commit");
    for p in history {
        assert_eq!(ReorgChainView::new(n.db.clone()).get_hash_at_height(p.block.metadata.index).unwrap(),Some(p.block.block_hash));
        assert_eq!(n.db.get_batch_bytes_by_index(p.block.metadata.index).unwrap(),Some(p.batch.serialize().unwrap()));
    }
}
