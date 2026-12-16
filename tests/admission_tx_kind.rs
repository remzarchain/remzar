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

use remzar::blockchain::transaction_004_tx_kind::TxKind;
use std::time::Instant;

#[test]
fn canonical_transfer_round_trips_with_identical_bytes() {
    let kind = TxKind::Transfer(signed(12));
    let bytes = kind.serialize().unwrap();
    let start = Instant::now();
    let decoded = TxKind::deserialize(&bytes).unwrap();
    eprintln!(
        "canonical transfer decode and validate={:?}",
        start.elapsed()
    );
    assert_eq!(decoded, kind);
    assert_eq!(decoded.serialize().unwrap(), bytes);
}

#[test]
fn two_concatenated_transfers_are_rejected_as_one_entry() {
    let mut bytes = TxKind::Transfer(signed(0)).serialize().unwrap();
    bytes.extend(TxKind::Transfer(signed(1)).serialize().unwrap());
    assert!(TxKind::deserialize(&bytes).is_err());
}

#[test]
fn truncated_transfer_is_rejected() {
    let mut bytes = TxKind::Transfer(signed(0)).serialize().unwrap();
    bytes.pop().unwrap();
    assert!(TxKind::deserialize(&bytes).is_err());
}

#[test]
fn decoded_transfer_revalidates_authorization() {
    let mut tx = signed(0);
    tx.authorization.signature[0] ^= 1;
    let bytes = TxKind::Transfer(tx).serialize().unwrap();
    assert!(TxKind::deserialize(&bytes).is_err());
}

#[test]
fn stored_registration_round_trips_without_changing_variant() {
    use remzar::blockchain::transaction_002_tx_register::RegisterNodeTx;
    let register = RegisterNodeTx::new(format!("r{:0128x}", 17)).unwrap();
    let kind = TxKind::RegisterNode(register);
    assert_eq!(
        TxKind::deserialize(&kind.serialize().unwrap()).unwrap(),
        kind
    );
}
