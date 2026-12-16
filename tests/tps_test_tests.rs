//! Remzar v2 payment throughput and component benchmarks.
// tests/tps_test_tests.rs

/*
Result	Latest release run
Signed-payment capacity at target cadence	37.20 payments/s
Local batch assembly, including root signing and verification	6,364.64 tx/s
Build and serialize signed transfers	790.82 tx/s
*/

use remzar::blockchain::transaction_001_tx::Transaction;
use remzar::cryptography::ml_dsa_65_001_keypairs::MlDsa65Keypair;
use remzar::cryptography::ml_dsa_65_002_merkleproof::compute_merkle_root as compute_merkle_root_65;
use remzar::cryptography::ml_dsa_65_006_edwallet::MLDSA65Wallet;
use remzar::utility::alpha_001_global_configuration::GlobalConfiguration;
use remzar::utility::alpha_002_error_detection_system::ErrorDetection;
use remzar::utility::hash_system_remzarhash::RemzarHash;
use remzar::utility::helper::Hash64;

use fips204::ml_dsa_65;
use fips204::traits::{Signer, Verifier};
use rand::RngExt;
use std::hint::black_box;
use std::time::{Duration, Instant};

const MESSAGE: &[u8] = b"benchmark message";
const DUMMY_TX: &[u8] = b"The quick brown fox jumps over the lazy dog";
const PASSPHRASE: &str = "benchmark-secret";
const CONSENSUS_CTX: &[u8] = b"";

// Keep normal `cargo test` responsive.
const STAGE_BUDGET: Duration = Duration::from_secs(2);
const DEBUG_BULK_N: usize = 200_000;
const RELEASE_BULK_N: usize = 10_000_000;
const MAX_LOOP_N: usize = 50_000;
const MAX_SIGS_STORED: usize = 2_000;
const SAMPLE_COUNT: usize = 1_000;
const BLOCK_TXIDS: usize = 10_000;
const STATE_ACCOUNTS: usize = 50_000;
const STATE_TARGET_TXS: usize = 200_000;

fn tps(n: usize, secs: f64) -> f64 {
    if secs <= 0.0 {
        f64::INFINITY
    } else {
        (n as f64) / secs
    }
}

fn bulk_n() -> usize {
    if cfg!(debug_assertions) {
        DEBUG_BULK_N
    } else {
        RELEASE_BULK_N
    }
}

fn consensus_batch_cap() -> usize {
    GlobalConfiguration::MAX_BATCH_ITEMS
}

fn safe_merkle_n(target: usize) -> usize {
    target.min(consensus_batch_cap()).max(1)
}

fn run_for_budget(mut f: impl FnMut(usize), budget: Duration, max_iters: usize) -> (usize, f64) {
    let start = Instant::now();
    let mut i = 0usize;

    while i < max_iters && start.elapsed() < budget {
        f(i);
        i += 1;
    }

    (i, start.elapsed().as_secs_f64())
}

fn make_wallet_pair() -> Result<(String, String, fips204::ml_dsa_65::PrivateKey), ErrorDetection> {
    use fips204::traits::SerDes;
    let (public, key) = fips204::ml_dsa_65::try_keygen().expect("generate benchmark sender");
    let sender = remzar::utility::helper::derive_wallet_id_from_pubkey_bytes(&public.into_bytes());
    let w2 = MLDSA65Wallet::new(PASSPHRASE)?;
    Ok((sender, w2.address, key))
}

fn make_transactions(n: usize) -> Result<Vec<Transaction>, ErrorDetection> {
    let (sender, receiver, key) = make_wallet_pair()?;
    let mut txs = Vec::with_capacity(n);

    for i in 0..n {
        txs.push(Transaction::new(
            sender.clone(),
            receiver.clone(),
            (i as u64) + 1,
            i as u64,
            &key,
        )?);
    }

    Ok(txs)
}

fn txids_from_transactions(txs: &[Transaction]) -> Result<Vec<[u8; 64]>, ErrorDetection> {
    txs.iter()
        .map(|tx| {
            tx.serialize()
                .map(|bytes| RemzarHash::compute_bytes_hash(&bytes))
        })
        .collect()
}

fn print_metric(label: &str, n: usize, secs: f64, unit: &str) {
    if secs <= 0.0 {
        println!("{label}: {n} {unit}; elapsed time below timer resolution");
        return;
    }
    println!(
        "🔹 {label:<34}: {n:>8} {unit:<10} in {secs:>7.3}s ⇒ {rate:>12.2} {unit}/s",
        rate = tps(n, secs)
    );
}

#[test]
fn remzarhash_expected_lengths() -> Result<(), ErrorDetection> {
    let payload = b"abc".to_vec();

    // Current chain hash width is 64 bytes => 128 lowercase hex chars.
    let full_raw = RemzarHash::compute_bytes_hash_hex(&payload);
    assert_eq!(full_raw.len(), 128);

    let full_postcard = RemzarHash::compute_data_hash(&payload)?;
    assert_eq!(full_postcard.len(), 128);

    // Short IDs remain intentionally truncated display IDs.
    let trunc = RemzarHash::compute_truncated_hash(&payload)?;
    assert_eq!(trunc.len(), 16);

    assert!(RemzarHash::verify_data_hash(&payload, &full_postcard)?);
    assert!(RemzarHash::verify_truncated_hash(&payload, &trunc)?);

    assert!(
        !RemzarHash::verify_header_hash(&[0u8; 64], &[0u8; 64], 0, "not-hex"),
        "malformed expected header hash must return false"
    );

    Ok(())
}

#[test]
fn wallet_signature_is_mldsa65_len_and_wrong_message_fails() -> Result<(), ErrorDetection> {
    let wallet = MLDSA65Wallet::new(PASSPHRASE)?;
    let sig = wallet.sign(PASSPHRASE, MESSAGE)?;

    assert_eq!(sig.len(), ml_dsa_65::SIG_LEN);
    assert!(wallet.verify(MESSAGE, &sig));
    assert!(!wallet.verify(b"definitely not the same message", &sig));

    Ok(())
}

#[test]
fn tx_roundtrip_and_id_stability() -> Result<(), ErrorDetection> {
    let (sender, receiver, key) = make_wallet_pair()?;
    let tx1 = Transaction::new(sender, receiver, 42, 0, &key)?;
    let bytes = tx1.serialize()?;
    let tx2 = Transaction::deserialize(&bytes)?;

    assert_eq!(tx1, tx2);
    assert_eq!(tx1.id()?, tx2.id()?);

    Ok(())
}

#[test]
fn raw_hash_tps() {
    // Warmup keeps tiny-loop timings less noisy.
    for _ in 0..1_000 {
        black_box(RemzarHash::compute_bytes_hash(DUMMY_TX));
    }

    let (n, secs) = run_for_budget(
        |_| {
            black_box(RemzarHash::compute_bytes_hash(DUMMY_TX));
        },
        STAGE_BUDGET,
        DEBUG_BULK_N,
    );

    print_metric("Raw Blake3-XOF(64)", n, secs, "hashes");
}

#[test]
fn data_hash_tps() -> Result<(), ErrorDetection> {
    let payloads: Vec<Vec<u8>> = (0..SAMPLE_COUNT)
        .map(|i| format!("payload #{i:05}").into_bytes())
        .collect();

    let start = Instant::now();
    for payload in &payloads {
        black_box(RemzarHash::compute_data_hash(payload)?);
    }

    print_metric(
        "Data Hash postcard",
        payloads.len(),
        start.elapsed().as_secs_f64(),
        "items",
    );

    Ok(())
}

#[derive(serde::Serialize)]
struct DummyStruct {
    id: u32,
    payload: Vec<u8>,
}

#[test]
fn data_hash_batch_tps() -> Result<(), ErrorDetection> {
    let n = bulk_n();
    let items: Vec<DummyStruct> = (0..n as u32)
        .map(|id| DummyStruct {
            id,
            payload: vec![id as u8; 32],
        })
        .collect();

    let start = Instant::now();
    let hashes = RemzarHash::compute_data_hash_batch(&items)?;
    let secs = start.elapsed().as_secs_f64();

    assert_eq!(hashes.len(), n);
    print_metric("Batch Hash structs", n, secs, "structs");
    black_box(hashes);

    Ok(())
}

#[test]
fn truncated_hash_tps() -> Result<(), ErrorDetection> {
    let n = bulk_n();
    let payloads: Vec<Vec<u8>> = (0..n)
        .map(|i| format!("blob_{i:08}").into_bytes())
        .collect();

    let start = Instant::now();
    let hashes: Vec<String> = payloads
        .iter()
        .map(RemzarHash::compute_truncated_hash)
        .collect::<Result<_, _>>()?;
    let secs = start.elapsed().as_secs_f64();

    print_metric("Truncated Hash", n, secs, "ops");
    black_box(hashes);

    Ok(())
}

#[test]
fn header_hash_tps() {
    let prev = [0u8; 64];
    let merkle = [1u8; 64];

    let (n, secs) = run_for_budget(
        |i| {
            black_box(RemzarHash::compute_header_hash_bytes(
                &prev, &merkle, i as u64,
            ));
        },
        STAGE_BUDGET,
        DEBUG_BULK_N,
    );

    print_metric("Header Hash", n, secs, "headers");
}

#[test]
fn transaction_serialization_and_id_tps() -> Result<(), ErrorDetection> {
    let (sender, receiver, key) = make_wallet_pair()?;
    let mut rng = rand::rng();
    let values: Vec<u64> = (0..SAMPLE_COUNT)
        .map(|_| rng.random_range(1..1_000_000u64))
        .collect();

    let start = Instant::now();
    let serialized: Vec<Vec<u8>> = values
        .iter()
        .enumerate()
        .map(|(sequence, amount)| {
            Transaction::new(
                sender.clone(),
                receiver.clone(),
                *amount,
                sequence as u64,
                &key,
            )?
            .serialize()
        })
        .collect::<Result<_, _>>()?;
    let ser_secs = start.elapsed().as_secs_f64();
    print_metric("Tx Build + Serialize", SAMPLE_COUNT, ser_secs, "txs");

    let start = Instant::now();
    let ids: Vec<String> = serialized
        .iter()
        .map(|bytes| RemzarHash::compute_bytes_hash_hex(bytes))
        .collect();
    let hash_secs = start.elapsed().as_secs_f64();
    print_metric("Tx ID Hash hex", SAMPLE_COUNT, hash_secs, "txs");

    assert!(ids.iter().all(|id| id.len() == 128));
    black_box((serialized, ids));

    Ok(())
}

#[test]
fn tx_realistic_pipeline_tps_fast() -> Result<(), ErrorDetection> {
    let (sender, receiver, key) = make_wallet_pair()?;

    let mut txs = Vec::new();
    let (n_build, build_secs) = run_for_budget(
        |i| {
            txs.push(
                Transaction::new(
                    sender.clone(),
                    receiver.clone(),
                    (i as u64) + 1,
                    i as u64,
                    &key,
                )
                .expect("build tx"),
            );
        },
        STAGE_BUDGET,
        MAX_LOOP_N,
    );
    print_metric("Build Tx", n_build, build_secs, "txs");

    let n = txs.len();
    assert_eq!(n, n_build);

    let start = Instant::now();
    let bytes: Vec<Vec<u8>> = txs
        .iter()
        .map(Transaction::serialize)
        .collect::<Result<_, _>>()?;
    let ser_secs = start.elapsed().as_secs_f64();
    print_metric("Serialize", n, ser_secs, "txs");

    let start = Instant::now();
    let txids: Vec<[u8; 64]> = bytes
        .iter()
        .map(|bytes| RemzarHash::compute_bytes_hash(bytes))
        .collect();
    let hash_secs = start.elapsed().as_secs_f64();
    print_metric("Tx Hash 64B", n, hash_secs, "txs");

    black_box((bytes, txids));
    Ok(())
}

#[test]
fn merkle_consensus_cap_tps() -> Result<(), ErrorDetection> {
    // This replaces the old failing `merkle_1m_tps`.
    // The current Merkle implementation rejects more than MAX_BATCH_ITEMS.
    // So this test measures the largest legal consensus batch instead of panicking.
    let requested = bulk_n();
    let n = safe_merkle_n(requested);

    assert!(
        n <= consensus_batch_cap(),
        "test must never exceed the configured Merkle batch cap"
    );

    let txids: Vec<[u8; 64]> = (0..n)
        .map(|i| RemzarHash::compute_bytes_hash(format!("tx #{i:08}").as_bytes()))
        .collect();

    let start = Instant::now();
    let (root, levels) = compute_merkle_root_65(&txids)?;
    let secs = start.elapsed().as_secs_f64();

    assert_eq!(levels.first().map(Vec::len), Some(n));
    assert_eq!(levels.last().map(Vec::len), Some(1));

    println!(
        "🔹 Merkle Consensus Cap              : requested {requested}, measured {n}, cap {}",
        consensus_batch_cap()
    );
    print_metric("Merkle root 64B", n, secs, "txids");

    black_box(root);
    Ok(())
}

#[test]
fn merkle_rejects_above_consensus_cap_without_panic() {
    // This locks in the new safety behavior: above-cap input must be an Err,
    // not a panic and not a hanging benchmark.
    let cap = consensus_batch_cap();
    let above = cap.saturating_add(1);

    let txids: Vec<[u8; 64]> = (0..above)
        .map(|i| RemzarHash::compute_bytes_hash(format!("above-cap tx #{i}").as_bytes()))
        .collect();

    let err = match compute_merkle_root_65(&txids) {
        Ok(_) => panic!("above-cap Merkle input unexpectedly succeeded"),
        Err(err) => err,
    };
    let msg = format!("{err:?}");

    assert!(
        msg.contains("exceeds MAX_BATCH_ITEMS"),
        "unexpected error for above-cap Merkle input: {msg}"
    );
}

#[test]
fn block_batch_single_signature_model_tps() -> Result<(), ErrorDetection> {
    // N transactions => one Merkle root => one ML-DSA-65 signature.
    let n = safe_merkle_n(BLOCK_TXIDS);
    let txs = make_transactions(n)?;

    let start = Instant::now();
    let txids = txids_from_transactions(&txs)?;
    let hash_secs = start.elapsed().as_secs_f64();
    print_metric("Block tx serialize+hash", n, hash_secs, "txs");

    let start = Instant::now();
    let (root, _levels) = compute_merkle_root_65(&txids)?;
    let merkle_secs = start.elapsed().as_secs_f64();
    print_metric("Block Merkle root", n, merkle_secs, "txids");

    let kp = MlDsa65Keypair::generate()?;
    let sk = kp.get_signing_key()?;
    let vk = kp.get_verifying_key()?;

    let start = Instant::now();
    let sig =
        sk.try_sign(&root, CONSENSUS_CTX)
            .map_err(|e| ErrorDetection::CryptographicError {
                message: format!("ML-DSA-65 block-root sign failed: {e}"),
            })?;
    let sign_secs = start.elapsed().as_secs_f64();

    let start = Instant::now();
    assert!(vk.verify(&root, &sig, CONSENSUS_CTX));
    let verify_secs = start.elapsed().as_secs_f64();

    println!(
        "🔹 One block signature              : 1 ML-DSA-65 sign in {sign_secs:.3}s, 1 verify in {verify_secs:.3}s"
    );
    println!(
        "🔹 Local batch assembly model : {n} txs / {:.3}s ⇒ {:>12.0} tx/s before fixed one-sig cost",
        hash_secs + merkle_secs,
        tps(n, hash_secs + merkle_secs)
    );

    print_metric(
        "Local batch model incl. root sign and verify",
        n,
        hash_secs + merkle_secs + sign_secs + verify_secs,
        "txs",
    );
    black_box((root, sig));
    Ok(())
}

#[test]
fn mldsa65_keypair_sign_verify_microbench_tps() -> Result<(), ErrorDetection> {
    // Primitive microbench only. This is useful for regression detection, but it
    // is not the production transaction TPS ceiling for a batch-signed chain.
    let kp = MlDsa65Keypair::generate()?;
    let sk = kp.get_signing_key()?;
    let vk = kp.get_verifying_key()?;

    let calib_n = 10usize;
    let start = Instant::now();
    for _ in 0..calib_n {
        black_box(sk.try_sign(MESSAGE, CONSENSUS_CTX).map_err(|e| {
            ErrorDetection::CryptographicError {
                message: format!("ML-DSA-65 calibration sign failed: {e}"),
            }
        })?);
    }
    let sign_est = tps(calib_n, start.elapsed().as_secs_f64().max(1e-9));
    let sign_n = ((STAGE_BUDGET.as_secs_f64() * sign_est) as usize).clamp(1, MAX_SIGS_STORED);

    let start = Instant::now();
    let sigs: Vec<[u8; ml_dsa_65::SIG_LEN]> = (0..sign_n)
        .map(|_| {
            sk.try_sign(MESSAGE, CONSENSUS_CTX)
                .map_err(|e| ErrorDetection::CryptographicError {
                    message: format!("ML-DSA-65 sign failed: {e}"),
                })
        })
        .collect::<Result<_, _>>()?;
    let sign_secs = start.elapsed().as_secs_f64();
    print_metric("ML-DSA-65 sign microbench", sign_n, sign_secs, "sigs");

    let start = Instant::now();
    for sig in &sigs {
        assert!(vk.verify(MESSAGE, sig, CONSENSUS_CTX));
    }
    let verify_secs = start.elapsed().as_secs_f64();
    print_metric(
        "ML-DSA-65 verify microbench",
        sigs.len(),
        verify_secs,
        "sigs",
    );

    black_box(sigs);
    Ok(())
}

#[test]
fn wallet_sign_verify_path_tps_fast() -> Result<(), ErrorDetection> {
    // Wallet signing includes wallet secret decrypt / validation path, so it is
    // expected to be slower than raw keypair signing.
    let wallet = MLDSA65Wallet::new(PASSPHRASE)?;

    let mut sigs: Vec<Vec<u8>> = Vec::new();
    let (n_sign, sign_secs) = run_for_budget(
        |_| {
            sigs.push(wallet.sign(PASSPHRASE, MESSAGE).expect("wallet sign"));
        },
        STAGE_BUDGET,
        MAX_SIGS_STORED,
    );
    print_metric("Wallet sign path", n_sign, sign_secs, "sigs");

    let start = Instant::now();
    for sig in &sigs {
        assert!(wallet.verify(MESSAGE, sig));
    }
    let verify_secs = start.elapsed().as_secs_f64();
    print_metric("Wallet verify path", sigs.len(), verify_secs, "sigs");

    black_box(sigs);
    Ok(())
}

#[test]
fn wallet_generation_tps_fast() -> Result<(), ErrorDetection> {
    let mut wallets = Vec::new();
    let (n, secs) = run_for_budget(
        |_| {
            wallets.push(MLDSA65Wallet::new(PASSPHRASE).expect("wallet generation"));
        },
        STAGE_BUDGET,
        100,
    );

    print_metric("Wallet generation", n, secs, "wallets");
    black_box(wallets);

    Ok(())
}

#[test]
fn state_apply_tps_fast() {
    use std::collections::HashMap;

    const INITIAL_BAL: u64 = 1_000_000_000;

    #[derive(Clone, Copy, Debug)]
    struct AccountState {
        bal: u64,
        nonce: u64,
    }

    let mut state: HashMap<[u8; 32], AccountState> = HashMap::with_capacity(STATE_ACCOUNTS);

    for i in 0..STATE_ACCOUNTS {
        let mut addr = [0u8; 32];
        addr[..8].copy_from_slice(&(i as u64).to_le_bytes());
        state.insert(
            addr,
            AccountState {
                bal: INITIAL_BAL,
                nonce: 0,
            },
        );
    }

    let sends: Vec<([u8; 32], [u8; 32], u64)> = (0..STATE_TARGET_TXS)
        .map(|i| {
            let s_idx = i % STATE_ACCOUNTS;
            let r_idx = (i * 7 + 13) % STATE_ACCOUNTS;
            let mut sender = [0u8; 32];
            let mut receiver = [0u8; 32];
            sender[..8].copy_from_slice(&(s_idx as u64).to_le_bytes());
            receiver[..8].copy_from_slice(&(r_idx as u64).to_le_bytes());
            (sender, receiver, ((i as u64) % 100) + 1)
        })
        .collect();

    let start = Instant::now();
    let mut applied = 0usize;

    while applied < sends.len() && start.elapsed() < STAGE_BUDGET {
        let (from, to, amount) = sends[applied];

        let sender = match state.get_mut(&from) {
            Some(v) => v,
            None => break,
        };

        if sender.bal >= amount {
            sender.nonce = sender.nonce.wrapping_add(1);
            sender.bal -= amount;
            let receiver = state.get_mut(&to).expect("receiver exists");
            receiver.bal = receiver.bal.saturating_add(amount);
        }

        applied += 1;
    }

    let secs = start.elapsed().as_secs_f64();
    print_metric("Synthetic balance updates", applied, secs, "updates");
    black_box(state);
}

#[test]
fn block_encode_decode_tps_fast() -> Result<(), ErrorDetection> {
    use serde::{Deserialize, Serialize};

    // Hash64 is used because serde does not derive fixed-array serialization for
    // every large array shape by default.
    #[derive(Serialize, Deserialize, Clone)]
    struct BlockLike {
        height: u64,
        prev: Hash64,
        merkle: Hash64,
        txids: Vec<Hash64>,
    }

    let tx_count = BLOCK_TXIDS.min(consensus_batch_cap()).min(MAX_LOOP_N);
    let txids: Vec<Hash64> = (0..tx_count)
        .map(|i| {
            let mut id = [0u8; 64];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Hash64::from_bytes(id)
        })
        .collect();

    let block = BlockLike {
        height: 1,
        prev: Hash64::from_bytes([1u8; 64]),
        merkle: Hash64::from_bytes([2u8; 64]),
        txids,
    };

    let mut last_bytes = Vec::new();
    let (enc_n, enc_secs) = run_for_budget(
        |_| {
            last_bytes = postcard::to_allocvec(&block).expect("block encode");
            black_box(&last_bytes);
        },
        STAGE_BUDGET,
        MAX_LOOP_N,
    );

    println!(
        "🔹 Block Encode                      : {enc_n:>8} blocks    in {enc_secs:>7.3}s ⇒ {rate:>12.0} blocks/s ({tx_count} txids/block, {} bytes)",
        last_bytes.len(),
        rate = tps(enc_n, enc_secs)
    );

    let (dec_n, dec_secs) = run_for_budget(
        |_| {
            let decoded: BlockLike = postcard::from_bytes(&last_bytes).expect("block decode");
            black_box(decoded);
        },
        STAGE_BUDGET,
        MAX_LOOP_N,
    );

    println!(
        "🔹 Block Decode                      : {dec_n:>8} blocks    in {dec_secs:>7.3}s ⇒ {rate:>12.0} blocks/s ({tx_count} txids/block)",
        rate = tps(dec_n, dec_secs)
    );

    Ok(())
}

#[test]
#[ignore]
fn long_release_merkle_sweep_tps() -> Result<(), ErrorDetection> {
    // Ignored by default. Use manually in release mode only:
    //   cargo test --release --package remzar --test tps_test_tests long_release_merkle_sweep_tps -- --ignored --nocapture
    // It still respects MAX_BATCH_ITEMS, because current consensus rejects above-cap batches.
    let n = safe_merkle_n(RELEASE_BULK_N);
    let txids: Vec<[u8; 64]> = (0..n)
        .map(|i| RemzarHash::compute_bytes_hash(format!("release tx #{i:08}").as_bytes()))
        .collect();

    let start = Instant::now();
    let (root, _levels) = compute_merkle_root_65(&txids)?;
    let secs = start.elapsed().as_secs_f64();

    print_metric("Release Merkle sweep", n, secs, "txids");
    black_box(root);

    Ok(())
}

mod payment_metrics {
    use anyhow::{Context, Result, ensure};
    use fips204::{ml_dsa_65, traits::SerDes};
    use remzar::blockchain::{
        block_002_blocks::Block, halving_schedule::RewardHalving, transaction_001_tx::Transaction,
        transaction_002_tx_register::RegisterNodeTx, transaction_003_tx_reward::RewardTx,
        transaction_004_tx_kind::TxKind, transaction_005_tx_batch::TransactionBatch,
    };
    use remzar::reorganization::reorg_002_chain_view::ReorgChainView;
    use remzar::runtime::p2p_006_sync_runtime::NodeOpts;
    use remzar::storage::rocksdb_005_manager::RockDBManager;
    use remzar::utility::{
        alpha_001_global_configuration::GlobalConfiguration as Config,
        helper::derive_wallet_id_from_pubkey_bytes,
    };
    use std::{env, path::PathBuf, sync::Arc};
    const PAYMENT_AMOUNT: u64 = 1;

    struct Account {
        address: String,
        key: ml_dsa_65::PrivateKey,
    }

    impl Account {
        fn generate() -> Self {
            let (public, key) = ml_dsa_65::try_keygen().expect("generate benchmark keypair");
            Self {
                address: derive_wallet_id_from_pubkey_bytes(&public.into_bytes()),
                key,
            }
        }

        fn pay(&self, receiver: &str, amount: u64, sequence: u64) -> Result<Transaction> {
            Ok(Transaction::new(
                self.address.clone(),
                receiver.to_owned(),
                amount,
                sequence,
                &self.key,
            )?)
        }
    }

    fn block_limit() -> usize {
        usize::try_from(Config::MAX_BLOCK_SIZE).expect("block limit fits usize")
    }

    fn item_limit() -> usize {
        let max_txs = usize::try_from(Config::MAX_TXS_PER_BLOCK).expect("block count fits usize");
        Config::MAX_BATCH_ITEMS.min(max_txs)
    }

    fn payload_budget() -> usize {
        block_limit()
            .checked_sub(Config::BLOCK_OVERHEAD_RESERVE)
            .expect("block overhead exceeds size")
    }

    // Mirrors the builder's initial selection. The builder also checks final block + batch bytes.
    fn packing_limit(payment_bytes: usize, system_bytes: usize, system_items: usize) -> usize {
        assert!(payment_bytes > 0);
        (payload_budget().saturating_sub(system_bytes) / payment_bytes)
            .min(item_limit().saturating_sub(system_items))
    }

    pub(super) fn signed_transfer_capacity_per_slot() -> Result<()> {
        let sender = Account::generate();
        let receiver = Account::generate();
        let kind = TxKind::Transfer(sender.pay(&receiver.address, PAYMENT_AMOUNT, 0)?);
        let bytes = kind.serialize()?;
        assert_eq!(TxKind::deserialize(&bytes)?, kind);
        let second = TxKind::Transfer(sender.pay(&receiver.address, Config::MAX_TX_AMOUNT, 256)?);
        assert_eq!(second.serialize()?.len(), bytes.len());

        let height = 2;
        let reward = TxKind::Reward(RewardTx::new(
            sender.address.clone(),
            RewardHalving::get_block_reward(height),
            height,
        )?);
        let registration = TxKind::RegisterNode(RegisterNodeTx::new(receiver.address)?);
        let slot = Config::BLOCK_CREATION_INTERVAL_SECS;
        ensure!(slot > 0);
        println!(
            "Remzar {}: slot={slot}s block={} B reserve={} B selection={} B item cap={} Merkle cap={} envelope={} B",
            env!("CARGO_PKG_VERSION"),
            block_limit(),
            Config::BLOCK_OVERHEAD_RESERVE,
            payload_budget(),
            Config::MAX_TXS_PER_BLOCK,
            Config::MAX_BATCH_ITEMS,
            bytes.len()
        );
        for (label, system_bytes, system_items) in [
            ("payments only", 0, 0),
            ("one reward", reward.serialize()?.len(), 1),
            (
                "one reward + one registration",
                reward.serialize()?.len() + registration.serialize()?.len(),
                2,
            ),
        ] {
            let n = packing_limit(bytes.len(), system_bytes, system_items);
            assert!(system_bytes + n * bytes.len() <= payload_budget());
            assert!(n + system_items <= item_limit());
            let next_bytes = system_bytes + (n + 1) * bytes.len();
            assert!(next_bytes > payload_budget() || n + 1 + system_items > item_limit());
            println!(
                "Builder ceiling ({label}): {n} payments/slot = {:.2} payments/s at nominal cadence",
                n as f64 / slot as f64
            );
        }
        println!(
            "Entry-count ceiling: {} / {slot}s = {:.2} entries/s before byte limits",
            Config::MAX_TXS_PER_BLOCK,
            Config::MAX_TXS_PER_BLOCK as f64 / slot as f64
        );
        for target in [7_u64, 20, 40] {
            let required = target.checked_mul(slot).context("target count overflow")?;
            let capacity = packing_limit(bytes.len(), reward.serialize()?.len(), 1);
            println!(
                "{target} payment TPS requires {required} payments/slot. Fits selection with one reward: {}",
                if required <= capacity as u64 {
                    "yes"
                } else {
                    "no"
                }
            );
        }
        Ok(())
    }

    #[derive(Default)]
    struct Counts {
        payments: u64,
        rewards: u64,
        registrations: u64,
        nft_mints: u64,
        nft_transfers: u64,
        blocks_without_payments: u64,
    }

    impl Counts {
        fn include_block(&mut self, transactions: &[TxKind]) {
            let before = self.payments;
            for kind in transactions {
                match kind {
                    TxKind::Transfer(_) => self.payments += 1,
                    TxKind::Reward(_) => self.rewards += 1,
                    TxKind::RegisterNode(_) => self.registrations += 1,
                    TxKind::NftMint(_) => self.nft_mints += 1,
                    TxKind::NftTransfer(_) => self.nft_transfers += 1,
                }
            }
            if self.payments == before {
                self.blocks_without_payments += 1;
            }
        }

        fn entries(&self) -> u64 {
            self.payments + self.rewards + self.registrations + self.nft_mints + self.nft_transfers
        }
    }

    struct Window {
        anchor_height: u64,
        tip_height: u64,
        tip_hash: [u8; 64],
        anchor_timestamp: u64,
        tip_timestamp: u64,
        counts: Counts,
    }

    impl Window {
        fn elapsed_secs(&self) -> u64 {
            self.tip_timestamp - self.anchor_timestamp
        }

        fn payment_tps(&self) -> f64 {
            self.counts.payments as f64 / self.elapsed_secs() as f64
        }
    }

    // Resolve the particular ancestor of the pinned tip. The legacy height
    // projection can supply missing hash-index records only when it agrees.
    fn stored_block(db: &RockDBManager, height: u64, hash: &[u8; 64]) -> Result<Block> {
        let block = match db.read(Config::BLOCK_TO_HASH_COLUMN_NAME, hash)? {
            Some(bytes) => Block::deserialize_from_storage(&bytes)?,
            None => db
                .get_block_by_index(height)?
                .with_context(|| format!("missing block {height}"))?,
        };
        ensure!(
            block.metadata.index == height && &block.block_hash == hash,
            "block index/hash mismatch at height {height}"
        );
        Ok(block)
    }

    fn canonical_window(db: Arc<RockDBManager>, requested: u64) -> Result<Window> {
        ensure!(requested > 0, "request at least one block interval");
        let view = ReorgChainView::new(Arc::clone(&db));
        let tip = view
            .get_tip_with_legacy_fallback()?
            .context("no stored canonical tip")?;
        ensure!(
            tip.tip_height > 0,
            "need at least one non-genesis block and its parent"
        );
        let anchor = tip.tip_height.saturating_sub(requested);
        let mut block = stored_block(&db, tip.tip_height, &tip.tip_hash)?;
        let tip_timestamp = block.metadata.timestamp;
        let mut counts = Counts::default();
        while block.metadata.index > anchor {
            let height = block.metadata.index;
            let bytes = match db.get_batch_by_block_hash(&block.block_hash)? {
                Some(bytes) => bytes,
                None => db
                    .get_batch_bytes_by_index(height)?
                    .with_context(|| format!("missing batch at {height}"))?,
            };
            let batch = TransactionBatch::deserialize(&bytes)
                .with_context(|| format!("invalid batch at {height}"))?;
            ensure!(
                batch.index == height && batch.timestamp == block.metadata.timestamp,
                "batch height/time mismatch at {height}"
            );
            ensure!(
                batch.compute_merkle_root()? == block.metadata.merkle_root,
                "batch commitment mismatch at {height}"
            );
            let parent = stored_block(&db, height - 1, &block.metadata.previous_hash)?;
            block.validate_with_parent(&parent)?;
            counts.include_block(&batch.transactions);
            block = parent;
        }
        ensure!(
            tip_timestamp > block.metadata.timestamp,
            "zero or reversed observation window"
        );
        Ok(Window {
            anchor_height: anchor,
            tip_height: tip.tip_height,
            tip_hash: tip.tip_hash,
            anchor_timestamp: block.metadata.timestamp,
            tip_timestamp,
            counts,
        })
    }

    #[test]
    fn history_accounting_keeps_empty_intervals_and_separates_rewards() -> Result<()> {
        let sender = Account::generate();
        let receiver = Account::generate();
        let mut counts = Counts::default();
        counts.include_block(&[]);
        counts.include_block(&[TxKind::Reward(RewardTx::new(sender.address.clone(), 1, 1)?)]);
        counts.include_block(&[
            TxKind::RegisterNode(RegisterNodeTx::new(sender.address.clone())?),
            TxKind::Transfer(sender.pay(&receiver.address, PAYMENT_AMOUNT, 0)?),
            TxKind::Transfer(sender.pay(&receiver.address, PAYMENT_AMOUNT, 1)?),
        ]);
        let window = Window {
            anchor_height: 8,
            tip_height: 11,
            tip_hash: [1; 64],
            anchor_timestamp: 1_800_000_000,
            tip_timestamp: 1_800_000_100,
            counts,
        };
        assert_eq!(window.counts.blocks_without_payments, 2);
        assert_eq!(
            (
                window.counts.payments,
                window.counts.rewards,
                window.counts.registrations
            ),
            (2, 1, 1)
        );
        assert_eq!(window.counts.entries(), 4);
        assert_eq!(window.elapsed_secs(), 100);
        assert_eq!(window.payment_tps(), 2.0 / 100.0);
        Ok(())
    }

    pub(super) fn observed_canonical_transfer_tps() -> Result<()> {
        let path = PathBuf::from(
            env::var_os("REMZAR_TPS_DB")
                .context("set REMZAR_TPS_DB to the blockchain RocksDB directory")?,
        );
        ensure!(
            path.join("CURRENT").is_file(),
            "REMZAR_TPS_DB must point to the directory containing CURRENT"
        );
        let requested = match env::var("REMZAR_TPS_BLOCKS") {
            Ok(s) => s
                .parse::<u64>()
                .context("REMZAR_TPS_BLOCKS must be a positive integer")?,
            Err(env::VarError::NotPresent) => 60,
            Err(e) => return Err(e.into()),
        };
        let db = Arc::new(RockDBManager::from_existing_readonly(
            &NodeOpts::default(),
            path,
        )?);
        let window = canonical_window(db, requested)?;
        let counts = &window.counts;
        println!(
            "Recorded canonical heights {}..={} (preceding height {}), {} intervals, {}s of chain time, {} intervals without payments, tip={}",
            window.anchor_height + 1,
            window.tip_height,
            window.anchor_height,
            window.tip_height - window.anchor_height,
            window.elapsed_secs(),
            counts.blocks_without_payments,
            hex::encode(window.tip_hash)
        );
        println!(
            "Recorded entries: {} payments, {} rewards, {} registrations, {} NFT mints, {} NFT transfers",
            counts.payments,
            counts.rewards,
            counts.registrations,
            counts.nft_mints,
            counts.nft_transfers
        );
        println!(
            "Observed canonical payment TPS = {} / {}s = {:.4} payments/s; all entries = {:.4} entries/s",
            counts.payments,
            window.elapsed_secs(),
            window.payment_tps(),
            counts.entries() as f64 / window.elapsed_secs() as f64
        );
        Ok(())
    }
}

#[test]
fn remzar_tps_results() -> anyhow::Result<()> {
    println!(
        "{}",
        r#"Historical local measurements from the original benchmark file (earlier transaction format)
Raw Blake3-XOF(64)          : 1,890,688 ops/sec
Data Hash postcard          :   189,876 ops/sec
Batch Hash structs          :   831,031 ops/sec
Header Hash                 :   669,052 ops/sec
Truncated Hash              :   379,217 ops/sec
Merkle Consensus Cap        : requested 200,000, measured 50,000, cap 50,000
Merkle root 64B             :   770,131 tx/sec
Release Merkle sweep        : 1,921,333 tx/sec
Block tx serialize+hash     :   168,870 tx/sec
Block Merkle root           : 1,683,162 tx/sec
Effective block assembly    :   153,472 tx/sec
Block Encode                : 77 blocks/sec with 10,000 txids/block
Block Decode                : 19 blocks/sec with 10,000 txids/block
Tx Build + Serialize        :   131,595 tx/sec
Tx ID Hash hex              :   345,387 tx/sec
Build Tx                    :   376,319 tx/sec
Serialize                   :   237,670 tx/sec
Tx Hash 64B                 : 1,827,198 tx/sec
State Apply                 :   614,052 tx/sec
ML-DSA-65 sign microbench   :        45 sig/sec
ML-DSA-65 verify microbench :       136 sig/sec
Wallet sign path            :     ~0.50 sig/sec
Wallet verify path          :       139 sig/sec
One block signature         : 1 sign in 0.007s, 1 verify in 0.005s
Wallet generation           : ~0.39 wallets/sec
Original published estimate: 250 TPS = 7,500 entries / 30 seconds (count-only projection).

Historical local measurements from the supplied v2 Windows debug run
Raw BLAKE3: 1,073,206 hashes/s; data hash: 182,715 items/s; batch hash: 945,268 structs/s
Header hash: 594,120 headers/s; truncated hash: 311,241 ops/s
Merkle at 50,000 IDs: 400,329 IDs/s; Merkle at 10,000 IDs: 1,955,761 IDs/s
10,000-item serialize/hash: 149 tx/s; assembly before fixed signature cost: 149 tx/s
One root signature: 0.010 s sign, 0.005 s verify
Synthetic state: 575,022 updates/s; codec: 73 encoded and 21 decoded blocks/s
Build and serialize: 16 tx/s; build alone: 28 tx/s; transaction ID hash: 149,905 hashes/s
Timed serialize-only and transfer-hash-only stages: previously printed 188 and 290,782 tx/s
with a miscount (100 reported, 56 built); use the corrected live output for those two stages.
Primitive signing: 38 signatures/s; verification: 144 signatures/s
Wallet signing: 2 in 5.087 s; wallet verification: 158/s; wallet generation: 1 in 2.927 s
Current configuration and measured checkpoint results follow."#
    );
    payment_metrics::signed_transfer_capacity_per_slot()?;
    match std::env::var_os("REMZAR_TPS_DB").map(std::path::PathBuf::from) {
        Some(path) if path.join("CURRENT").is_file() => {
            payment_metrics::observed_canonical_transfer_tps()?;
        }
        Some(path) => println!(
            "Observed payment TPS skipped: no RocksDB CURRENT file in '{}'. Local benchmarks remain available.",
            path.display()
        ),
        None => println!("Observed payment TPS skipped: no REMZAR_TPS_DB checkpoint configured."),
    }
    Ok(())
}

#[test]
#[ignore = "requires REMZAR_TPS_DB"]
fn observed_canonical_transfer_tps() -> anyhow::Result<()> {
    payment_metrics::observed_canonical_transfer_tps()
}
