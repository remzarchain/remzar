//! Sender authorization for Remzar transfers.

use crate::utility::alpha_001_global_configuration::GlobalConfiguration;
use crate::utility::alpha_002_error_detection_system::ErrorDetection;
use crate::utility::helper::{
    REMZAR_WALLET_LEN, canon_wallet_id_checked, derive_wallet_id_from_pubkey_bytes,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};

/// Authorization encoding version; this is not the P2P protocol version.
pub const TRANSFER_AUTH_VERSION: u16 = 1;
/// independent of configurable batch hashing settings.
const TRANSFER_DOMAIN: &[u8] = b"REMZAR/TRANSFER/AUTHORIZATION/V1";
/// ML-DSA context separates transfer signatures from all other signatures.
const TRANSFER_CONTEXT: &[u8] = b"REMZAR/TRANSFER/V1";

/// raw proof sizes, ML-DSA-65 implementation.
pub const TRANSFER_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const TRANSFER_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const TRANSFER_AUTHORIZATION_LEN: usize = TRANSFER_PUBLIC_KEY_LEN + TRANSFER_SIGNATURE_LEN;
/// Signing payload size, not the serialized transaction size.
pub const TRANSFER_SIGNING_BYTES_LEN: usize =
    TRANSFER_DOMAIN.len() + 2 + 64 + 2 * REMZAR_WALLET_LEN + 8 + 8 + 8;

/// Borrowed view of every field authorized by the sender.
#[derive(Clone, Copy, Debug)]
pub struct TransferSigningPayload<'a> {
    pub version: u16,
    pub genesis_hash: &'a [u8; 64],
    pub sender: &'a str,
    pub receiver: &'a str,
    pub amount_atomic: u64,
    pub sequence: u64,
    pub timestamp: u64,
}

/// public authorization proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferAuthorization {
    #[serde(with = "serde_big_array::BigArray")]
    pub public_key: [u8; TRANSFER_PUBLIC_KEY_LEN],
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; TRANSFER_SIGNATURE_LEN],
}

fn invalid(message: &str) -> ErrorDetection {
    ErrorDetection::ValidationError {
        message: message.to_owned(),
        tx_id: None,
    }
}

fn require_canonical_address(address: &str) -> Result<(), ErrorDetection> {
    // Check length before normalization to bound work on untrusted strings.
    if address.len() != REMZAR_WALLET_LEN {
        return Err(invalid("Transfer address has incorrect length"));
    }
    if canon_wallet_id_checked(address)? != address {
        return Err(invalid("Transfer address is not canonical lowercase ASCII"));
    }
    Ok(())
}

fn validate_payload(
    payload: &TransferSigningPayload<'_>,
    expected_genesis_hash: &[u8; 64],
) -> Result<(), ErrorDetection> {
    if payload.version != TRANSFER_AUTH_VERSION {
        return Err(invalid("Unsupported transfer authorization version"));
    }
    if expected_genesis_hash.iter().all(|byte| *byte == 0) {
        return Err(invalid("Trusted genesis hash must not be zero"));
    }
    if payload.genesis_hash != expected_genesis_hash {
        return Err(invalid("Transfer belongs to a different genesis/network"));
    }
    require_canonical_address(payload.sender)?;
    require_canonical_address(payload.receiver)?;
    if payload.sender == payload.receiver {
        return Err(invalid("Transfer sender and receiver must differ"));
    }
    if payload.amount_atomic == 0 || payload.amount_atomic > GlobalConfiguration::MAX_TX_AMOUNT {
        return Err(invalid("Transfer amount is outside consensus limits"));
    }
    // Reserve MAX so state application can always checked_add(1).
    if payload.sequence == u64::MAX {
        return Err(invalid("Transfer account sequence is exhausted"));
    }
    // Timestamp is authenticated here; structural/time-policy checks remain in
    // the transaction validator. Never use wall-clock time in this module.
    Ok(())
}

/// Canonical, width signing encoding, without JSON/Postcard ambiguity.
pub fn canonical_signing_bytes(
    payload: &TransferSigningPayload<'_>,
    expected_genesis_hash: &[u8; 64],
) -> Result<Vec<u8>, ErrorDetection> {
    validate_payload(payload, expected_genesis_hash)?;
    let mut bytes = Vec::with_capacity(TRANSFER_SIGNING_BYTES_LEN);
    bytes.extend_from_slice(TRANSFER_DOMAIN);
    bytes.extend_from_slice(&payload.version.to_be_bytes());
    bytes.extend_from_slice(payload.genesis_hash);
    bytes.extend_from_slice(payload.sender.as_bytes());
    bytes.extend_from_slice(payload.receiver.as_bytes());
    bytes.extend_from_slice(&payload.amount_atomic.to_be_bytes());
    bytes.extend_from_slice(&payload.sequence.to_be_bytes());
    bytes.extend_from_slice(&payload.timestamp.to_be_bytes());
    debug_assert_eq!(bytes.len(), TRANSFER_SIGNING_BYTES_LEN);
    Ok(bytes)
}

/// Sign only with the sender's unlocked key, never the winning guardian's key.
/// The caller remains responsible for secure key unlocking and key lifetime.
pub fn sign_transfer(
    payload: &TransferSigningPayload<'_>,
    expected_genesis_hash: &[u8; 64],
    signing_key: &ml_dsa_65::PrivateKey,
) -> Result<TransferAuthorization, ErrorDetection> {
    let bytes = canonical_signing_bytes(payload, expected_genesis_hash)?;
    let public_key = signing_key.get_public_key().into_bytes();
    if derive_wallet_id_from_pubkey_bytes(&public_key) != payload.sender {
        return Err(invalid("Signing key does not belong to transfer sender"));
    }
    let signature = signing_key
        .try_sign(&bytes, TRANSFER_CONTEXT)
        .map_err(|_| ErrorDetection::CryptographicError {
            message: "Transfer authorization signing failed".to_owned(),
        })?;
    let authorization = TransferAuthorization {
        public_key,
        signature,
    };
    // Fail closed if local signing produces a proof that does not verify.
    verify_transfer(payload, expected_genesis_hash, &authorization)?;
    Ok(authorization)
}

/// Verify sender ownership and authorization of the exact payment payload.
pub fn verify_transfer(
    payload: &TransferSigningPayload<'_>,
    expected_genesis_hash: &[u8; 64],
    authorization: &TransferAuthorization,
) -> Result<(), ErrorDetection> {
    let bytes = canonical_signing_bytes(payload, expected_genesis_hash)?;
    if derive_wallet_id_from_pubkey_bytes(&authorization.public_key) != payload.sender {
        return Err(invalid("Authorization public key does not match sender"));
    }
    let public_key = ml_dsa_65::PublicKey::try_from_bytes(authorization.public_key)
        .map_err(|_| invalid("Invalid transfer authorization public key"))?;
    if !public_key.verify(&bytes, &authorization.signature, TRANSFER_CONTEXT) {
        return Err(ErrorDetection::SignatureVerificationFailed {
            message: "Invalid sender authorization signature".to_owned(),
        });
    }
    Ok(())
}
