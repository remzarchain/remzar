#![no_main]
use libfuzzer_sys::fuzz_target;
use postcard::{from_bytes, to_allocvec};
use std::time::Duration;
type Hash64 = [u8; 64];
const MAX_VALIDATOR_LEN: usize = 256;
const MAX_REASONABLE_HEIGHT: u64 = 10_000_000;
const ZERO_HASH_64: Hash64 = [0; 64];
const FF_HASH_64: Hash64 = [0xff; 64];
#[path = "../../src/utility/alpha_001_global_configuration.rs"]
mod real_global_configuration;
#[path = "../../src/utility/time_policy.rs"]
mod real_time_policy;
#[path = "../../src/utility/hash_system_remzarhash.rs"]
mod real_remzarhash;
#[path = "../../src/consensus/por_001_consensus_config.rs"]
mod real_por_config;
#[path = "../../src/consensus/por_002_puzzle_engine.rs"]
mod real_por_engine;
#[path = "../../src/consensus/por_003_puzzle_pool.rs"]
mod real_por_pool;
#[path = "../../src/consensus/por_004_puzzle_proof.rs"]
mod real_por_proof;

mod utility {
    pub mod alpha_001_global_configuration {
        pub use crate::real_global_configuration::*;
    }

    pub mod alpha_002_error_detection_system {
        use core::fmt;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum ErrorDetection {
            ValidationError {
                message: String,
                tx_id: Option<String>,
            },
            SerializationError {
                details: String,
            },
            TimestampError {
                message: String,
                details: String,
                source: Option<String>,
            },
        }

        impl fmt::Display for ErrorDetection {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::ValidationError { message, .. } => write!(f, "{message}"),
                    Self::SerializationError { details } => write!(f, "{details}"),
                    Self::TimestampError { message, details, .. } => {
                        write!(f, "{message}: {details}")
                    }
                }
            }
        }

        impl std::error::Error for ErrorDetection {}
    }

    pub mod helper {
        pub const UNIT_DIVISOR: u64 = 100_000_000;
        use crate::utility::alpha_002_error_detection_system::ErrorDetection;
        use serde::de::{Error as DeError, SeqAccess, Visitor};
        use serde::ser::SerializeTuple;
        use serde::{Deserializer, Serializer};
        use std::fmt;

        pub const REMZAR_WALLET_LEN: usize = 129;
        pub const REMZAR_WALLET_PREFIX: u8 = b'r';

        pub mod serde_u8_array_64 {
            use super::*;

            pub fn serialize<S>(arr: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                let mut tup = serializer.serialize_tuple(64)?;
                for b in arr.iter() {
                    tup.serialize_element(b)?;
                }
                tup.end()
            }

            pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
            where
                D: Deserializer<'de>,
            {
                struct Arr64Visitor;

                impl<'de> Visitor<'de> for Arr64Visitor {
                    type Value = [u8; 64];

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "a 64-byte array")
                    }

                    fn visit_seq<A>(self, mut seq: A) -> Result<[u8; 64], A::Error>
                    where
                        A: SeqAccess<'de>,
                    {
                        let mut out = [0u8; 64];

                        for (i, slot) in out.iter_mut().enumerate() {
                            *slot = seq
                                .next_element::<u8>()?
                                .ok_or_else(|| DeError::invalid_length(i, &self))?;
                        }

                        if let Some(_extra) = seq.next_element::<u8>()? {
                            return Err(DeError::invalid_length(65, &self));
                        }

                        Ok(out)
                    }
                }

                deserializer.deserialize_tuple(64, Arr64Visitor)
            }
        }

        #[inline]
        pub fn canon_wallet_id_checked(id: &str) -> Result<String, ErrorDetection> {
            let s = id.trim();

            if s.len() != REMZAR_WALLET_LEN {
                return Err(ErrorDetection::ValidationError {
                    message: "Wallet address is invalid or incomplete".into(),
                    tx_id: None,
                });
            }

            let lower = s.to_ascii_lowercase();
            let b = lower.as_bytes();

            if b.first() != Some(&REMZAR_WALLET_PREFIX) {
                return Err(ErrorDetection::ValidationError {
                    message: "Wallet address is invalid or incomplete".into(),
                    tx_id: None,
                });
            }

            if !b
                .get(1..)
                .is_some_and(|body| body.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
            {
                return Err(ErrorDetection::ValidationError {
                    message: "Wallet address is invalid or incomplete".into(),
                    tx_id: None,
                });
            }

            Ok(lower)
        }
    }

    pub mod time_policy {
        pub use crate::real_time_policy::*;
    }

    pub mod hash_system_remzarhash {
        pub use crate::real_remzarhash::*;
    }
}
mod consensus {
    pub mod por_001_consensus_config { pub use crate::real_por_config::*; }
    pub mod por_002_puzzle_engine { pub use crate::real_por_engine::*; }
    pub mod por_003_puzzle_pool { pub use crate::real_por_pool::*; }
    pub mod por_004_puzzle_proof { pub use crate::real_por_proof::*; }
}
#[path = "../../src/blockchain/block_003_puzzleproof.rs"]
mod real_block_proof;
use real_block_proof::BlockPuzzleProof;
use real_por_config::{PorConsensusConfig, PorPuzzleKind};
use real_por_engine::PorPuzzleEngine;
use real_por_proof::PorPuzzleProof;
use utility::helper::canon_wallet_id_checked;

// Independent, bounded Fibonacci oracle. Do not invoke the timed local solver.
fn expected_output(engine: &PorPuzzleEngine, height: u64, wallet: &str, prev: Hash64) -> u128 {
    let header = engine.derive_puzzle(height, wallet, prev);
    assert_eq!(header.kind, PorPuzzleKind::FibonacciDelayDev);
    assert!(header.param <= 44);
    let (mut a, mut b) = (0u128, 1u128);
    for _ in 0..header.param { (a, b) = (b, a + b); }
    a
}
fn hash64_with_domain(domain: &[u8], bytes: &[u8]) -> Hash64 {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(bytes);

    let mut out = [0u8; 64];
    h.finalize_xof().fill(&mut out);
    out
}

fn non_sentinel_hash64(domain: &[u8], bytes: &[u8]) -> Hash64 {
    let mut out = hash64_with_domain(domain, bytes);

    if out == ZERO_HASH_64 || out == FF_HASH_64 {
        out[0] ^= 0x01;
    }

    out
}

fn derive_wallet_id_from_bytes(bytes: &[u8]) -> String {
    format!("r{}", hex::encode(hash64_with_domain(b"wallet", bytes)))
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    let mut out = [0u8; 8];
    if let Some(slice) = data.get(offset..offset.saturating_add(8)) {
        let len = slice.len().min(8);
        out[..len].copy_from_slice(&slice[..len]);
    }
    u64::from_le_bytes(out)
}

fn read_u128(data: &[u8], offset: usize) -> u128 {
    let mut out = [0u8; 16];
    if let Some(slice) = data.get(offset..offset.saturating_add(16)) {
        let len = slice.len().min(16);
        out[..len].copy_from_slice(&slice[..len]);
    }
    u128::from_le_bytes(out)
}

fn selector(data: &[u8], offset: usize) -> u8 {
    data.get(offset).copied().unwrap_or(0)
}

fn ascii_lossy_bounded(bytes: &[u8], max_len: usize) -> String {
    let take = bytes.len().min(max_len);
    String::from_utf8_lossy(&bytes[..take]).into_owned()
}

fn make_validator(data: &[u8]) -> String {
    let canonical = derive_wallet_id_from_bytes(data);

    match selector(data, 24) % 10 {
        0 => canonical,
        1 => canonical.to_ascii_uppercase(),
        2 => format!(" {canonical} "),
        3 => "".to_string(),
        4 => "r".to_string(),
        5 => format!("r{}", "0".repeat(128)),
        6 => format!("r{}", "g".repeat(128)),
        7 => format!("x{}", "0".repeat(128)),
        8 => format!("r{}", "a".repeat(300)),
        _ => ascii_lossy_bounded(data.get(25..).unwrap_or_default(), 300),
    }
}

fn make_prev_hash(data: &[u8]) -> Hash64 {
    match selector(data, 25) % 5 {
        0 => ZERO_HASH_64,
        1 => FF_HASH_64,
        2 => {
            let mut out = [0u8; 64];
            if let Some(slice) = data.get(26..) {
                let len = slice.len().min(64);
                out[..len].copy_from_slice(&slice[..len]);
            }
            out
        }
        _ => non_sentinel_hash64(b"prev", data),
    }
}

fn mutate_output(output: u128) -> u128 {
    let mutated = output.wrapping_add(1);
    if mutated == 0 { 1 } else { mutated }
}

// ─────────────────────────────────────────────────────────────────────────────
// Invariant checks
// ─────────────────────────────────────────────────────────────────────────────

fn fuzz_untrusted_postcard_decode(data: &[u8]) {
    if let Ok(proof) = from_bytes::<BlockPuzzleProof>(data) {
        let _ = proof.validate_structural();
        let _ = proof.commitment_bytes();
        let _ = proof.commitment_hex();

        let gossip = proof.to_gossip();
        let _ = BlockPuzzleProof::from_gossip(&gossip);

        if let Ok(serialized) = to_allocvec(&proof) {
            let decoded = from_bytes::<BlockPuzzleProof>(&serialized)
                .expect("serializing then deserializing BlockPuzzleProof must roundtrip");
            assert_eq!(proof, decoded);
        }
    }

    if let Ok(gossip) = from_bytes::<PorPuzzleProof>(data) {
        let _ = BlockPuzzleProof::from_gossip(&gossip);
    }
}

fn assert_valid_proof_invariants(proof: &BlockPuzzleProof) {
    assert!(proof.validate_structural().is_ok());
    assert_eq!(proof.validator, canon_wallet_id_checked(&proof.validator).unwrap());
    assert!(proof.height <= MAX_REASONABLE_HEIGHT);
    assert!(proof.validator.len() <= MAX_VALIDATOR_LEN);
    assert_ne!(proof.prev_block_hash, ZERO_HASH_64);
    assert_ne!(proof.prev_block_hash, FF_HASH_64);
    assert_ne!(proof.output, 0);

    let gossip = proof.to_gossip();
    assert_eq!(gossip.height, proof.height);
    assert_eq!(gossip.validator, proof.validator);
    assert_eq!(gossip.prev_block_hash, proof.prev_block_hash);
    assert_eq!(gossip.output, proof.output);

    let from_gossip = BlockPuzzleProof::from_gossip(&gossip)
        .expect("valid proof converted to gossip must convert back");
    assert_eq!(*proof, from_gossip);

    let encoded = to_allocvec(proof).expect("valid proof must serialize");
    let decoded = from_bytes::<BlockPuzzleProof>(&encoded).expect("valid proof must deserialize");
    assert_eq!(*proof, decoded);

    let commitment_a = proof.commitment_bytes().expect("commitment bytes must compute");
    let commitment_b = proof.commitment_bytes().expect("commitment bytes must be deterministic");
    assert_eq!(commitment_a, commitment_b);

    let commitment_hex = proof.commitment_hex().expect("commitment hex must compute");
    assert_eq!(commitment_hex.len(), 128);
    assert!(commitment_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(hex::decode(commitment_hex).unwrap().len(), 64);
}

fn fuzz_constructor_and_structural_rules(data: &[u8]) {
    let raw_height = read_u64(data, 0);
    let raw_output = read_u128(data, 8);
    let validator = make_validator(data);
    let prev_hash = make_prev_hash(data);

    let constructed = BlockPuzzleProof::new(raw_height, validator.clone(), prev_hash, raw_output);

    if let Ok(proof) = constructed {
        assert_valid_proof_invariants(&proof);

        let zero_output = BlockPuzzleProof {
            output: 0,
            ..proof.clone()
        };
        assert!(zero_output.validate_structural().is_err());

        let zero_hash = BlockPuzzleProof {
            prev_block_hash: ZERO_HASH_64,
            ..proof.clone()
        };
        assert!(zero_hash.validate_structural().is_err());

        let ff_hash = BlockPuzzleProof {
            prev_block_hash: FF_HASH_64,
            ..proof.clone()
        };
        assert!(ff_hash.validate_structural().is_err());

        let too_high = BlockPuzzleProof {
            height: MAX_REASONABLE_HEIGHT.saturating_add(1),
            ..proof.clone()
        };
        assert!(too_high.validate_structural().is_err());

        let uppercase_direct = BlockPuzzleProof {
            validator: proof.validator.to_ascii_uppercase(),
            ..proof.clone()
        };
        assert!(uppercase_direct.validate_structural().is_err());
    }

    let canonical = derive_wallet_id_from_bytes(data);
    let uppercase = canonical.to_ascii_uppercase();
    let good_hash = non_sentinel_hash64(b"canonicalization-prev", data);
    let good_height = raw_height % (MAX_REASONABLE_HEIGHT + 1);
    let good_output = if raw_output == 0 { 1 } else { raw_output };

    let from_uppercase = BlockPuzzleProof::new(good_height, uppercase, good_hash, good_output)
        .expect("constructor should canonicalize uppercase wallet input");
    assert_eq!(from_uppercase.validator, canonical);
    assert_valid_proof_invariants(&from_uppercase);
}

fn fuzz_engine_verification(data: &[u8]) {
    let height = read_u64(data, 0) % (MAX_REASONABLE_HEIGHT + 1);
    let validator = derive_wallet_id_from_bytes(data);
    let prev = non_sentinel_hash64(b"engine-prev", data);
    let cfg = PorConsensusConfig::from_globals();
    cfg.validate().expect("valid network puzzle configuration");
    let engine = PorPuzzleEngine::new(cfg.clone());
    let output = expected_output(&engine, height, &validator, prev);
    let proof = BlockPuzzleProof::new(height, validator.clone(), prev, output)
        .expect("valid network proof");
    assert!(proof.verify_with_engine_checked(&engine).expect("proof verification"));
    assert!(proof.verify_with_engine(&engine));
    let wrong = BlockPuzzleProof { output: mutate_output(output), ..proof.clone() };
    assert!(!wrong.verify_with_engine(&engine));
    // Fibonacci parameters can collide across contexts. Compare expected outputs
    // rather than claiming every change of height/wallet/hash must fail.
    let changed = [
        BlockPuzzleProof { height: (height + 1) % (MAX_REASONABLE_HEIGHT + 1), ..proof.clone() },
        BlockPuzzleProof { validator: derive_wallet_id_from_bytes(&[data, b"other"].concat()), ..proof.clone() },
        BlockPuzzleProof { prev_block_hash: non_sentinel_hash64(b"other-prev", data), ..proof.clone() },
    ];
    for candidate in changed {
        let expected = expected_output(&engine, candidate.height, &candidate.validator, candidate.prev_block_hash);
        assert_eq!(candidate.verify_with_engine(&engine), output == expected);
    }
    let mut invalid_duration = cfg.clone();
    invalid_duration.target_block_time += Duration::from_secs(1);
    let mut invalid_kind = cfg.clone();
    invalid_kind.puzzle_kind = PorPuzzleKind::FactorizationDelayDev;
    let mut invalid_cap = cfg;
    invalid_cap.max_local_puzzle_ms = 0;
    for invalid in [invalid_duration, invalid_kind, invalid_cap] {
        assert!(invalid.validate().is_err());
        let bad_engine = PorPuzzleEngine::new(invalid);
        assert!(!proof.verify_with_engine(&bad_engine));
        assert!(!proof.verify_with_engine_checked(&bad_engine).unwrap_or(false));
    }
    let arbitrary = BlockPuzzleProof { output: read_u128(data, 8), ..proof };
    assert_eq!(arbitrary.verify_with_engine(&engine),
        arbitrary.verify_with_engine_checked(&engine).unwrap_or(false));
}
fuzz_target!(|data: &[u8]| {
    fuzz_untrusted_postcard_decode(data);
    fuzz_constructor_and_structural_rules(data);
    fuzz_engine_verification(data);
});
