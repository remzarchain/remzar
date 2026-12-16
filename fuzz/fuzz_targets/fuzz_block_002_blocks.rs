#![no_main]

use fips204::ml_dsa_65;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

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
            CryptographicError {
                message: String,
            },
            MerkleProofGenerationError {
                reason: String,
            },
            SignatureVerificationFailed {
                message: String,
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
                    Self::CryptographicError { message } => write!(f, "{message}"),
                    Self::MerkleProofGenerationError { reason } => write!(f, "{reason}"),
                    Self::SignatureVerificationFailed { message } => write!(f, "{message}"),
                    Self::TimestampError { message, details, .. } => write!(f, "{message}: {details}"),
                }
            }
        }

        impl std::error::Error for ErrorDetection {}
    }

    pub mod helper {
        #[derive(Debug, Copy, Clone, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        pub struct Hash64(#[serde(with = "serde_u8_array_64")] pub [u8; 64]);
        impl Hash64 {
            pub fn from_bytes(bytes: [u8; 64]) -> Self { Self(bytes) }
            pub fn as_bytes(&self) -> &[u8; 64] { &self.0 }
        }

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
                    message: format!(
                        "Wallet address length mismatch: expected {}, got {}",
                        REMZAR_WALLET_LEN,
                        s.len()
                    ),
                    tx_id: None,
                });
            }

            let lower = s.to_ascii_lowercase();
            let b = lower.as_bytes();

            if b.first() != Some(&REMZAR_WALLET_PREFIX) {
                return Err(ErrorDetection::ValidationError {
                    message: "Wallet address must start with r".into(),
                    tx_id: None,
                });
            }

            if !b
                .get(1..)
                .is_some_and(|body| body.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
            {
                return Err(ErrorDetection::ValidationError {
                    message: "Wallet address body must be 128 lowercase hex chars".into(),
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

#[path = "../../src/cryptography/ml_dsa_65_004_guardian_signature.rs"]
mod real_guardian_signature;

#[path = "../../src/cryptography/ml_dsa_65_002_merkleproof.rs"]
mod real_merkleproof;

mod cryptography {
    pub mod ml_dsa_65_002_merkleproof {
        pub use crate::real_merkleproof::*;
    }

    pub mod ml_dsa_65_004_guardian_signature {
        pub use crate::real_guardian_signature::*;
    }
}

#[path = "../../src/blockchain/block_003_puzzleproof.rs"]
mod real_block_003_puzzleproof;

#[path = "../../src/blockchain/block_001_metadata.rs"]
mod real_block_001_metadata;

mod blockchain {
    pub mod genesis_001_block {
        use crate::utility::alpha_001_global_configuration::GlobalConfiguration;
        use crate::utility::alpha_002_error_detection_system::ErrorDetection;
        use crate::utility::helper::canon_wallet_id_checked;
        use crate::utility::time_policy::TimePolicy;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct GenesisBlock {
            pub genesis_hash: [u8; 64],
            pub merkle_root: [u8; 64],
            pub prev_hash: [u8; 64],
            pub timestamp: u64,
            pub data: String,
            pub founder_wallet: Option<String>,
        }

        impl GenesisBlock {
            pub fn validate(&self) -> Result<(), ErrorDetection> {
                TimePolicy::validate_unix_secs_structural("genesis.timestamp", self.timestamp)?;

                if self.prev_hash != [0u8; 64] {
                    return Err(ErrorDetection::ValidationError {
                        message: "GenesisBlock.prev_hash must be all zeros".into(),
                        tx_id: None,
                    });
                }

                if self.genesis_hash == [0u8; 64] {
                    return Err(ErrorDetection::ValidationError {
                        message: "GenesisBlock.genesis_hash must not be all zeros".into(),
                        tx_id: None,
                    });
                }

                if self.merkle_root == [0u8; 64] {
                    return Err(ErrorDetection::ValidationError {
                        message: "GenesisBlock.merkle_root must not be all zeros".into(),
                        tx_id: None,
                    });
                }

                if self.data.len() > GlobalConfiguration::MAX_METADATA_DECOMPRESSED_BYTES {
                    return Err(ErrorDetection::ValidationError {
                        message: format!(
                            "GenesisBlock.data too large: {} bytes exceeds {}",
                            self.data.len(),
                            GlobalConfiguration::MAX_METADATA_DECOMPRESSED_BYTES
                        ),
                        tx_id: None,
                    });
                }

                if let Some(founder_wallet) = self.founder_wallet.as_deref() {
                    let _ = canon_wallet_id_checked(founder_wallet)?;
                }

                Ok(())
            }
        }
    }

    pub mod block_003_puzzleproof {
        pub use crate::real_block_003_puzzleproof::*;
    }

    pub mod block_001_metadata {
        pub use crate::real_block_001_metadata::*;
    }
}

#[path = "../../src/blockchain/block_002_blocks.rs"]
mod block_002_blocks;

use blockchain::block_001_metadata::BlockMetadata;
use blockchain::block_003_puzzleproof::BlockPuzzleProof;
use block_002_blocks::Block;
use utility::alpha_001_global_configuration::GlobalConfiguration;
use utility::alpha_002_error_detection_system::ErrorDetection;
use utility::time_policy::{ChainTimePolicyConfig, TimePolicy};

fn touch_error(error: &ErrorDetection) {
    match error {
        ErrorDetection::ValidationError { message, tx_id } => {
            let _ = message.len();
            let _ = tx_id.as_ref().map(|s| s.len());
        }
        ErrorDetection::SerializationError { details } => {
            let _ = details.len();
        }
        ErrorDetection::CryptographicError { message } => {
            let _ = message.len();
        }
        ErrorDetection::MerkleProofGenerationError { reason } => {
            let _ = reason.len();
        }
        ErrorDetection::SignatureVerificationFailed { message } => {
            let _ = message.len();
        }
        ErrorDetection::TimestampError {
            message,
            details,
            source,
        } => {
            let _ = message.len();
            let _ = details.len();
            let _ = source.as_ref().map(|s| s.len());
        }
    }
}

fn touch_result<T>(result: Result<T, ErrorDetection>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            touch_error(&error);
            None
        }
    }
}

fn keypair() -> Option<&'static (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey)> {
    static KEYS: OnceLock<Option<(ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey)>> = OnceLock::new();

    KEYS.get_or_init(|| ml_dsa_65::try_keygen().ok()).as_ref()
}

fn byte_at(data: &[u8], index: usize, fallback: u8) -> u8 {
    if data.is_empty() {
        fallback
    } else {
        data[index % data.len()]
    }
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    let mut out = [0u8; 8];

    for i in 0..8 {
        out[i] = byte_at(data, offset + i, i as u8);
    }

    u64::from_le_bytes(out)
}

fn read_u128(data: &[u8], offset: usize) -> u128 {
    let mut out = [0u8; 16];

    for i in 0..16 {
        out[i] = byte_at(data, offset + i, i as u8);
    }

    u128::from_le_bytes(out)
}

fn fuzz_hash(data: &[u8], salt: usize) -> [u8; 64] {
    let mut out = [0u8; 64];

    if data.is_empty() {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(salt as u8).wrapping_add(1);
        }
        return out;
    }

    for i in 0..64 {
        let a = data[(i + salt) % data.len()];
        let b = data[(i.wrapping_mul(7).wrapping_add(salt)) % data.len()];
        out[i] = a ^ b ^ (i as u8).wrapping_add(salt as u8);
    }

    out
}

fn non_sentinel_hash(data: &[u8], salt: usize) -> [u8; 64] {
    let mut h = fuzz_hash(data, salt);

    if h == [0u8; 64] {
        h[0] = 1;
    }

    if h == [0xFFu8; 64] {
        h[0] = 0x7F;
    }

    h
}

fn different_nonzero_hash(data: &[u8], salt: usize, other: &[u8; 64]) -> [u8; 64] {
    let mut h = non_sentinel_hash(data, salt);

    if &h == other {
        h[0] ^= 0xA5;
        if h == [0u8; 64] {
            h[0] = 1;
        }
    }

    h
}

fn fuzz_signature(data: &[u8], salt: usize) -> [u8; ml_dsa_65::SIG_LEN] {
    let mut out = [0u8; ml_dsa_65::SIG_LEN];

    if data.is_empty() {
        out[0] = 1;
        return out;
    }

    for i in 0..out.len() {
        let a = data[(i + salt) % data.len()];
        let b = data[(i.wrapping_mul(13).wrapping_add(salt)) % data.len()];
        out[i] = a ^ b ^ (salt as u8);
    }

    if out == [0u8; ml_dsa_65::SIG_LEN] {
        out[0] = 1;
    }

    out
}

fn canonical_wallet(data: &[u8], salt: usize) -> String {
    let h = non_sentinel_hash(data, salt);
    format!("r{}", hex::encode(h))
}

fn maybe_uppercase_wallet(wallet: String, data: &[u8]) -> String {
    if byte_at(data, 701, 0) & 1 == 0 {
        wallet
    } else {
        wallet.to_ascii_uppercase().replacen('R', "r", 1)
    }
}

fn bounded_height(data: &[u8], offset: usize) -> u64 {
    (read_u64(data, offset) % 10_000_000) + 1
}

fn valid_timestamp(data: &[u8], offset: usize) -> u64 {
    GlobalConfiguration::MIN_TIMESTAMP_SECS + (read_u64(data, offset) % 2_000_000)
}

fn valid_size(data: &[u8], offset: usize) -> u64 {
    GlobalConfiguration::MIN_BLOCK_SIZE + (read_u64(data, offset) % 7_500)
}

fn bounded_reward(data: &[u8], offset: usize) -> u64 {
    read_u64(data, offset) % 10_000_000_000
}

fn fuzz_batch_key(data: &[u8], salt: usize) -> Option<String> {
    match byte_at(data, salt, 0) % 5 {
        0 => None,
        1 => Some(String::new()),
        2 => Some(hex::encode(non_sentinel_hash(data, salt + 1))),
        3 => {
            let len = byte_at(data, salt + 2, 0) as usize % 256;
            let mut s = String::with_capacity(len);
            for i in 0..len {
                let ch = b'a'.wrapping_add(byte_at(data, salt + 3 + i, i as u8) % 26);
                s.push(char::from(ch));
            }
            Some(s)
        }
        _ => Some("remzar_batch_key".to_string()),
    }
}

fn overlong_batch_key(data: &[u8]) -> String {
    let fill = char::from(b'a'.wrapping_add(byte_at(data, 777, 0) % 26));
    std::iter::repeat(fill).take(4097).collect()
}

fn make_valid_proof(
    height: u64,
    prev_block_hash: [u8; 64],
    data: &[u8],
    salt: usize,
) -> Option<BlockPuzzleProof> {
    let output = read_u128(data, salt).max(1);
    let validator = canonical_wallet(data, salt.wrapping_add(33));

    touch_result(BlockPuzzleProof::new(
        height,
        validator,
        prev_block_hash,
        output,
    ))
}

fn make_valid_metadata(data: &[u8], with_proof: bool) -> BlockMetadata {
    let index = bounded_height(data, 0);
    let timestamp = valid_timestamp(data, 8);
    let previous_hash = non_sentinel_hash(data, 21);
    let merkle_root = different_nonzero_hash(data, 37, &previous_hash);
    let guardian_signature = fuzz_signature(data, 53);
    let size = valid_size(data, 69);

    let puzzle_proof = if with_proof {
        make_valid_proof(index, previous_hash, data, 85)
    } else {
        None
    };

    BlockMetadata::new(
        index,
        timestamp,
        previous_hash,
        merkle_root,
        guardian_signature,
        puzzle_proof,
        size,
    )
}

fn make_genesis_metadata(data: &[u8]) -> BlockMetadata {
    BlockMetadata::new(
        0,
        valid_timestamp(data, 501),
        [0u8; 64],
        non_sentinel_hash(data, 502),
        [0u8; ml_dsa_65::SIG_LEN],
        None,
        valid_size(data, 503),
    )
}

fn is_lower_hex_128(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn mutate_bytes(buf: &mut [u8], data: &[u8], salt: usize) {
    if buf.is_empty() {
        return;
    }

    if data.is_empty() {
        buf[salt % buf.len()] ^= 0xA5;
        return;
    }

    let stride = ((data[0] as usize) % 31) + 1;

    for (i, byte) in data.iter().enumerate() {
        let idx = i
            .wrapping_mul(stride)
            .wrapping_add(salt)
            .wrapping_rem(buf.len());

        buf[idx] ^= *byte;
    }
}

fn mutate_length(mut buf: Vec<u8>, data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        if !buf.is_empty() {
            buf.pop();
        }
        return buf;
    }

    match data[0] % 7 {
        0 => buf.clear(),
        1 => {
            let new_len = byte_at(data, 1, 0) as usize % buf.len().saturating_add(1);
            buf.truncate(new_len);
        }
        2 => buf.push(byte_at(data, 2, 0)),
        3 => buf.extend_from_slice(data),
        4 => {
            if !buf.is_empty() {
                let idx = byte_at(data, 3, 0) as usize % buf.len();
                buf.remove(idx);
            }
        }
        5 => {
            let remove = ((byte_at(data, 4, 0) as usize) % 32) + 1;
            let new_len = buf.len().saturating_sub(remove);
            buf.truncate(new_len);
        }
        _ => {}
    }

    buf
}

fn exercise_block(mut block: Block, data: &[u8]) {
    let _ = format!("{:?}", &block);

    let _ = block.miner_wallet().len();

    let hash_hex = block.hash_hex();
    assert!(is_lower_hex_128(&hash_hex));

    if let Some(computed) = touch_result(block.compute_block_hash()) {
        assert!(is_lower_hex_128(&computed));
    }

    let _ = touch_result(block.verify_block_hash());
    let _ = touch_result(block.validate(None));

    let prev_ts = block
        .metadata
        .timestamp
        .saturating_sub(GlobalConfiguration::BLOCK_CREATION_INTERVAL_SECS);
    let _ = touch_result(block.validate(Some(prev_ts)));

    if let Some(unpadded_len) = touch_result(block.encoded_len_unpadded()) {
        assert!(
            unpadded_len <= usize::try_from(GlobalConfiguration::MAX_BLOCK_SIZE).unwrap_or(usize::MAX)
        );
    }

    let padded_len = block.encoded_len_padded();
    let _ = padded_len;

    if let Some(storage) = touch_result(block.serialize_for_storage()) {
        assert!(
            storage.len() <= usize::try_from(GlobalConfiguration::MAX_BLOCK_SIZE).unwrap_or(usize::MAX)
        );

        if let Some(decoded) = touch_result(Block::deserialize_from_storage(&storage)) {
            let _ = touch_result(decoded.validate(None));
            let _ = touch_result(decoded.verify_block_hash());
        }

        if let Some((decoded, actual, stored)) = touch_result(Block::deserialize_with_sizes(&storage))
        {
            assert!(actual > 0);
            assert!(actual <= stored);
            assert_eq!(stored, storage.len());
            let _ = touch_result(decoded.validate(None));
        }

        let mut mutated = storage.clone();
        mutate_bytes(&mut mutated, data, 101);
        let _ = touch_result(Block::deserialize_from_storage(&mutated));
        let _ = touch_result(Block::deserialize_with_sizes(&mutated));

        let resized = mutate_length(storage.clone(), data);
        let _ = touch_result(Block::deserialize_from_storage(&resized));
        let _ = touch_result(Block::deserialize_with_sizes(&resized));

        let mut padded_zero = storage.clone();
        padded_zero.extend(std::iter::repeat(0u8).take(byte_at(data, 111, 0) as usize % 64));
        let _ = touch_result(Block::deserialize_from_storage(&padded_zero));
        let _ = touch_result(Block::deserialize_with_sizes(&padded_zero));

        let mut padded_nonzero = storage;
        padded_nonzero.push(byte_at(data, 112, 1).max(1));
        let _ = touch_result(Block::deserialize_from_storage(&padded_nonzero));
        let _ = touch_result(Block::deserialize_with_sizes(&padded_nonzero));
    }

    let mut bad_hash = block.clone();
    bad_hash.block_hash[0] ^= 0xA5;
    let _ = touch_result(bad_hash.verify_block_hash());
    let _ = touch_result(bad_hash.validate(None));

    if let Some((vk, sk)) = keypair() {
        let _ = touch_result(block.sign_block(sk));

        let _ = touch_result(block.verify_block_signature(vk));
        let _ = touch_result(block.verify_block_hash());
        let _ = touch_result(block.validate(None));

        let mut tampered_after_sign = block.clone();
        tampered_after_sign.reward ^= 1;
        let _ = touch_result(tampered_after_sign.verify_block_hash());
        let _ = touch_result(tampered_after_sign.validate(None));

        let mut tampered_sig = block.clone();
        tampered_sig.metadata.guardian_signature[0] ^= 0x5A;
        let _ = touch_result(tampered_sig.verify_block_signature(vk));
        let _ = touch_result(tampered_sig.verify_block_hash());
    }
}

fn exercise_constructors(data: &[u8]) {
    let metadata = make_valid_metadata(data, true);
    let miner = maybe_uppercase_wallet(canonical_wallet(data, 200), data);
    let reward = bounded_reward(data, 208);
    let batch_key = fuzz_batch_key(data, 216);

    if let Some(block) = touch_result(Block::new(
        metadata.clone(),
        batch_key.clone(),
        miner.clone(),
        reward,
    )) {
        exercise_block(block, data);
    }

    if let Some(block_none) = touch_result(Block::new(
        metadata.clone(),
        None,
        miner.clone(),
        reward,
    )) {
        if let Some(block_empty) = touch_result(Block::new(
            metadata.clone(),
            Some(String::new()),
            miner.clone(),
            reward,
        )) {
            assert_eq!(
                block_none.compute_block_hash().ok(),
                block_empty.compute_block_hash().ok(),
                "None and Some(empty) batch_key must hash identically"
            );
        }

        exercise_block(block_none, data);
    }

    let _ = touch_result(Block::new(
        metadata.clone(),
        Some(overlong_batch_key(data)),
        miner.clone(),
        reward,
    ));

    let _ = touch_result(Block::new(
        metadata.clone(),
        batch_key.clone(),
        String::new(),
        reward,
    ));

    let _ = touch_result(Block::new(
        metadata.clone(),
        batch_key.clone(),
        "not_a_wallet".to_string(),
        reward,
    ));

    let mut zero_hash_metadata = metadata.clone();
    zero_hash_metadata.previous_hash = [0u8; 64];
    let _ = touch_result(Block::new(
        zero_hash_metadata,
        batch_key.clone(),
        miner.clone(),
        reward,
    ))
    .map(|block| exercise_block(block, data));

    let genesis_metadata = make_genesis_metadata(data);
    if let Some(genesis_block) = touch_result(Block::new(
        genesis_metadata,
        None,
        String::new(),
        0,
    )) {
        exercise_block(genesis_block, data);
    }

    let mut bad_genesis_metadata = make_genesis_metadata(data);
    bad_genesis_metadata.puzzle_proof =
        make_valid_proof(0, bad_genesis_metadata.previous_hash, data, 333);
    let _ = touch_result(Block::new(
        bad_genesis_metadata,
        None,
        String::new(),
        0,
    ))
    .map(|block| exercise_block(block, data));
}

fn exercise_raw_deserialize(data: &[u8]) {
    let _ = touch_result(Block::deserialize_from_storage(data));
    let _ = touch_result(Block::deserialize_with_sizes(data));

    if let Ok(block) = postcard::from_bytes::<Block>(data) {
        exercise_block(block, data);
    }

    let over_cap = vec![
        0xAB;
        usize::try_from(GlobalConfiguration::MAX_BLOCK_SIZE)
            .unwrap_or(0)
            .saturating_add(1)
    ];
    let _ = touch_result(Block::deserialize_from_storage(&over_cap));
    let _ = touch_result(Block::deserialize_with_sizes(&over_cap));

    let tiny_len = byte_at(data, 900, 0) as usize % GlobalConfiguration::MIN_BLOCK_SIZE as usize;
    let tiny = vec![byte_at(data, 901, 0xCD); tiny_len];
    let _ = touch_result(Block::deserialize_from_storage(&tiny));
    let _ = touch_result(Block::deserialize_with_sizes(&tiny));
}

fn exercise_invalid_shapes(data: &[u8]) {
    let metadata = make_valid_metadata(data, true);
    let miner = canonical_wallet(data, 1000);
    let reward = bounded_reward(data, 1008);

    if let Some(mut block) = touch_result(Block::new(metadata.clone(), None, miner.clone(), reward)) {
        block.miner.clear();
        let _ = touch_result(block.validate(None));

        block.miner = "r".repeat(130);
        let _ = touch_result(block.validate(None));

        block.miner = canonical_wallet(data, 1016);
        block.batch_key = Some(overlong_batch_key(data));
        let _ = touch_result(block.validate(None));

        block.batch_key = None;
        block.block_hash = [0u8; 64];
        let _ = touch_result(block.validate(None));
        let _ = touch_result(block.verify_block_hash());

        block.block_hash = non_sentinel_hash(data, 1024);
        block.metadata.size = GlobalConfiguration::MAX_BLOCK_SIZE.saturating_add(1);
        let _ = touch_result(block.validate(None));
        let _ = touch_result(block.serialize_for_storage());

        block.metadata.size = GlobalConfiguration::MIN_BLOCK_SIZE.saturating_sub(1);
        let _ = touch_result(block.validate(None));
    }
}

fn exercise_time_policy(data: &[u8]) {
    let base = GlobalConfiguration::MIN_TIMESTAMP_SECS;
    let block_interval = GlobalConfiguration::BLOCK_CREATION_INTERVAL_SECS.max(1);
    let slot_gate_drift = GlobalConfiguration::SLOT_GATE_DRIFT_SECS;

    let genesis_ts = base.saturating_add(read_u64(data, 1200) % 1_000_000);
    let slot = read_u64(data, 1208) % 100_000;
    let cfg = ChainTimePolicyConfig::new(genesis_ts, block_interval, slot_gate_drift);

    let _ = touch_result(cfg.validate());

    if let Some(slot_start) = touch_result(cfg.slot_start_unix_checked(slot)) {
        let block_ts = slot_start.saturating_add(read_u64(data, 1216) % block_interval);
        let _ = touch_result(TimePolicy::validate_unix_secs_structural(
            "fuzz.block_ts",
            block_ts,
        ));
        let _ = touch_result(cfg.slot_for_timestamp_checked(block_ts));
        let _ = touch_result(cfg.secs_into_slot_checked(slot, block_ts));
        let _ = touch_result(TimePolicy::derive_slot_from_block_timestamp(cfg, block_ts));
        let _ = touch_result(TimePolicy::validate_block_timestamp_for_declared_slot(
            cfg, slot, block_ts,
        ));

        let parent_ts = block_ts.saturating_sub(1);
        let _ = touch_result(TimePolicy::validate_parent_timestamp_order(block_ts, parent_ts));

        let now = block_ts.saturating_add(read_u64(data, 1224) % 100_000);
        let _ = touch_result(TimePolicy::validate_runtime_future_skew_secs_default(
            "fuzz.block_ts",
            block_ts,
            now,
        ));
    }

    let _ = touch_result(TimePolicy::now_unix_secs_runtime());
    let _ = touch_result(TimePolicy::now_unix_millis_runtime());
}

fn exercise_parent_context(data: &[u8]) {
    let mut parent = Block::new(make_genesis_metadata(data), None, canonical_wallet(data, 901), 0)
        .expect("valid parent fixture");
    parent.metadata.timestamp = GlobalConfiguration::MIN_TIMESTAMP_SECS + 1000;
    parent.block_hash = hex::decode(parent.compute_block_hash().expect("parent hash"))
        .expect("parent hex").try_into().expect("64-byte parent hash");
    assert!(parent.validate_structural().is_ok());
    let mut metadata = make_valid_metadata(data, false);
    metadata.index = 1;
    metadata.previous_hash = parent.block_hash;
    metadata.merkle_root = different_nonzero_hash(data, 902, &parent.block_hash);
    metadata.timestamp = parent.metadata.timestamp + 1;
    let child = Block::new(metadata, None, canonical_wallet(data, 903), 0)
        .expect("valid child fixture");
    assert!(child.validate_with_parent(&parent).is_ok());
    for timestamp in [parent.metadata.timestamp, parent.metadata.timestamp - 1] {
        let mut metadata = child.metadata.clone();
        metadata.timestamp = timestamp;
        let bad = Block::new(metadata, None, child.miner_wallet().to_string(), 0)
            .expect("structurally valid but contextually invalid child");
        assert!(bad.validate_with_parent(&parent).is_err());
    }
    let mut metadata = child.metadata.clone();
    metadata.index = 2;
    let bad = Block::new(metadata, None, child.miner_wallet().to_string(), 0).expect("height fixture");
    assert!(bad.validate_with_parent(&parent).is_err());
    let mut metadata = child.metadata.clone();
    metadata.previous_hash = different_nonzero_hash(data, 904, &metadata.merkle_root);
    if metadata.previous_hash == parent.block_hash { metadata.previous_hash[0] ^= 1; }
    let bad = Block::new(metadata, None, child.miner_wallet().to_string(), 0).expect("parent hash fixture");
    assert!(bad.validate_with_parent(&parent).is_err());
}

fuzz_target!(|data: &[u8]| {
    exercise_parent_context(data);
    exercise_time_policy(data);
    exercise_constructors(data);
    exercise_raw_deserialize(data);
    exercise_invalid_shapes(data);
});
