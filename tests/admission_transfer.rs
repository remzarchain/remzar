use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use remzar::blockchain::transaction_001_tx::Transaction;
use remzar::utility::helper::derive_wallet_id_from_pubkey_bytes;

fn signed(sequence: u64) -> Transaction {
    let (public, key) = ml_dsa_65::KG::keygen_from_seed(&[17; 32]);
    let sender = derive_wallet_id_from_pubkey_bytes(&public.into_bytes());
    Transaction::new(sender, format!("r{:0128x}", 7), 1, sequence, &key)
        .expect("create signed fixture")
}

use remzar::utility::alpha_001_global_configuration::GlobalConfiguration as Config;
use std::time::Instant;

#[test]
fn authorized_transfer_passes_structural_and_runtime_validation() {
    let tx = signed(4);
    let start = Instant::now();
    tx.validate_structural().unwrap();
    eprintln!("transfer structural validation={:?}", start.elapsed());
    tx.validate_for_mempool_at(tx.timestamp).unwrap();
}

#[test]
fn signature_binds_sequence() {
    let mut tx = signed(4);
    tx.sequence += 1;
    assert!(tx.validate_structural().is_err());
}

#[test]
fn signature_binds_amount() {
    let mut tx = signed(0);
    tx.amount += 1;
    assert!(tx.validate_structural().is_err());
}

#[test]
fn exact_future_skew_boundary_is_accepted() {
    let tx = signed(0);
    let now = tx.timestamp - Config::MAX_FUTURE_SKEW_SECS;
    tx.validate_for_mempool_at(now).unwrap();
}

#[test]
fn one_second_beyond_future_skew_is_rejected() {
    let tx = signed(0);
    let now = tx.timestamp - Config::MAX_FUTURE_SKEW_SECS - 1;
    tx.validate_structural().unwrap();
    assert!(tx.validate_for_mempool_at(now).is_err());
}
