// Proof of Registry

use blake3::Hasher;
use std::time::Instant;

use crate::consensus::por_001_consensus_config::{PorConsensusConfig, PorPuzzleKind};
use crate::utility::alpha_002_error_detection_system::ErrorDetection;
use crate::utility::helper::canon_wallet_id_checked;

/* ============================ safety helpers ============================ */

#[inline]
fn validation_err(msg: String) -> ErrorDetection {
    ErrorDetection::ValidationError {
        message: msg,
        tx_id: None,
    }
}

/// Deterministic canonicalizer.
/// - If a wallet is invalid, we return a fixed marker string.
/// - This avoids “best effort” divergence and ensures derived headers are deterministic.
/// - Normal protocol paths should never hit this because callers already validate wallets.
#[inline]
fn canon_wallet_deterministic(addr: &str) -> String {
    canon_wallet_id_checked(addr).unwrap_or_else(|_| "por:<invalid-wallet>".to_string())
}

/// Hard safety caps to guarantee bounded work even if a peer sends a malicious header/solution.
const MAX_FIB_N: u32 = 44;

/// Bound worst-case trial division iterations (each loop checks one odd p).
const MAX_FACT_TRIAL_STEPS: u64 = 2_000_000;

/// Bound factor candidate value: if n grows too large, cap the work by failing gracefully.
const MAX_FACT_N: u64 = 1u64 << 48;

/* ============================ types ============================ */

/// Header that uniquely defines a puzzle instance for
/// (height, validator, prev_hash, puzzle_kind).
#[derive(Clone, Debug)]
pub struct PorPuzzleHeader {
    pub height: u64,
    pub validator: String,
    pub prev_block_hash: [u8; 64],
    pub kind: PorPuzzleKind,
    pub param: u32,
}

/// Concrete solution to a puzzle.
#[derive(Clone, Debug)]
pub struct PorPuzzleSolution {
    pub header: PorPuzzleHeader,
    pub output: u128,
    pub solved_in_ms: u64,
}

/// Stateless puzzle engine (apart from configuration).
#[derive(Clone, Debug)]
pub struct PorPuzzleEngine {
    cfg: PorConsensusConfig,
}

impl PorPuzzleEngine {
    /// Construct a new puzzle engine with the given configuration.
    pub fn new(cfg: PorConsensusConfig) -> Self {
        Self { cfg }
    }

    /// Access the underlying configuration.
    pub fn config(&self) -> &PorConsensusConfig {
        &self.cfg
    }

    /// Construct from the mandatory global config.
    pub fn from_globals() -> Self {
        Self {
            cfg: PorConsensusConfig::from_globals(),
        }
    }

    /// Derive the deterministic puzzle header for (height, validator, prev_hash).
    pub fn derive_puzzle(
        &self,
        height: u64,
        validator_wallet: &str,
        prev_block_hash: [u8; 64],
    ) -> PorPuzzleHeader {
        let validator = canon_wallet_deterministic(validator_wallet);
        let kind = self.cfg.puzzle_kind;

        let mut hasher = Hasher::new();
        hasher.update(&prev_block_hash);
        hasher.update(&height.to_be_bytes());
        hasher.update(validator.as_bytes());
        let seed = hasher.finalize();
        let sb = seed.as_bytes();

        let target_secs = self.cfg.target_block_time.as_secs().max(1);

        let param = match kind {
            PorPuzzleKind::FibonacciDelayDev => {
                let base_n: u32 = if target_secs <= 10 {
                    26
                } else if target_secs <= 20 {
                    30
                } else if target_secs <= 40 {
                    32
                } else if target_secs <= 60 {
                    34
                } else {
                    36
                };

                let jitter: u32 = (sb[0] as u32) & 0x07;
                base_n.saturating_add(jitter).min(MAX_FIB_N)
            }

            PorPuzzleKind::FactorizationDelayDev => ((sb[0] as u32) & 0x03).saturating_add(1),
        };

        PorPuzzleHeader {
            height,
            validator,
            prev_block_hash,
            kind,
            param,
        }
    }

    /// Solve locally with the configured minimum delay; callers must recheck their round.
    pub fn solve_locally_checked(
        &self,
        header: &PorPuzzleHeader,
    ) -> Result<PorPuzzleSolution, ErrorDetection> {
        self.solve_with_deadline(header, None)
    }

    /// Solve only while a caller-supplied monotonic puzzle deadline remains valid.
    pub fn solve_locally_before_deadline(
        &self,
        header: &PorPuzzleHeader,
        deadline: Instant,
    ) -> Result<PorPuzzleSolution, ErrorDetection> {
        self.solve_with_deadline(header, Some(deadline))
    }

    fn solve_with_deadline(
        &self,
        header: &PorPuzzleHeader,
        deadline: Option<Instant>,
    ) -> Result<PorPuzzleSolution, ErrorDetection> {
        self.cfg.validate()?;
        canon_wallet_id_checked(&header.validator)?;
        let expected = self.derive_puzzle(header.height, &header.validator, header.prev_block_hash);
        if header.validator != expected.validator
            || header.kind != expected.kind
            || header.param != expected.param
        {
            return Err(validation_err(
                "Noncanonical local puzzle header".to_string(),
            ));
        }
        let start = Instant::now();
        let finish_not_before = start
            .checked_add(self.cfg.target_block_time)
            .ok_or_else(|| {
                validation_err("Puzzle duration overflows monotonic clock".to_string())
            })?;
        if deadline.is_some_and(|limit| finish_not_before >= limit) {
            return Err(validation_err(
                "Insufficient time before puzzle deadline".to_string(),
            ));
        }
        let output = match header.kind {
            PorPuzzleKind::FibonacciDelayDev => fib_iter_u128(header.param),
            PorPuzzleKind::FactorizationDelayDev => solve_factorization_dev_checked(header)?,
        };
        loop {
            let now = Instant::now();
            if deadline.is_some_and(|limit| now >= limit) {
                return Err(validation_err(
                    "Puzzle completed after its deadline".to_string(),
                ));
            }
            let Some(remaining) = finish_not_before.checked_duration_since(now) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining);
        }
        let total = start.elapsed();
        let ms = u64::try_from(total.as_millis()).unwrap_or(u64::MAX);
        if ms > self.cfg.max_local_puzzle_ms {
            tracing::debug!(
                solved_in_ms = ms,
                soft_cap_ms = self.cfg.max_local_puzzle_ms,
                "Local puzzle exceeded its telemetry threshold"
            );
        }
        Ok(PorPuzzleSolution {
            header: header.clone(),
            output,
            solved_in_ms: ms,
        })
    }

    /// Verify a puzzle solution for a given expected (height, validator, prev_hash).
    pub fn verify_checked(
        &self,
        solution: &PorPuzzleSolution,
        expected_height: u64,
        expected_validator: &str,
        expected_prev_block_hash: [u8; 64],
    ) -> Result<(), ErrorDetection> {
        self.cfg.validate()?;
        canon_wallet_id_checked(expected_validator)?;
        canon_wallet_id_checked(&solution.header.validator)?;
        let expected_header = self.derive_puzzle(
            expected_height,
            expected_validator,
            expected_prev_block_hash,
        );

        let normalized_solution_header = &solution.header;

        if normalized_solution_header.height != expected_header.height
            || normalized_solution_header.validator != expected_header.validator
            || normalized_solution_header.prev_block_hash != expected_header.prev_block_hash
            || normalized_solution_header.kind != expected_header.kind
            || normalized_solution_header.param != expected_header.param
        {
            return Err(validation_err(
                "Puzzle header mismatch (height/validator/hash/kind/param)".to_string(),
            ));
        }

        match normalized_solution_header.kind {
            PorPuzzleKind::FibonacciDelayDev => {
                let expected_output = fib_iter_u128(normalized_solution_header.param);
                if expected_output == solution.output {
                    Ok(())
                } else {
                    Err(validation_err(
                        "Fibonacci puzzle output mismatch".to_string(),
                    ))
                }
            }

            PorPuzzleKind::FactorizationDelayDev => {
                if verify_factorization_dev(normalized_solution_header, solution.output) {
                    Ok(())
                } else {
                    Err(validation_err(
                        "Factorization puzzle output mismatch".to_string(),
                    ))
                }
            }
        }
    }

    /// Boolean wrapper.
    pub fn verify(
        &self,
        solution: &PorPuzzleSolution,
        expected_height: u64,
        expected_validator: &str,
        expected_prev_block_hash: [u8; 64],
    ) -> bool {
        self.verify_checked(
            solution,
            expected_height,
            expected_validator,
            expected_prev_block_hash,
        )
        .is_ok()
    }
}

/* ───────────────────────── Fibonacci puzzle ───────────────────────── */

fn fib_iter_u128(n: u32) -> u128 {
    if n == 0 {
        return 0;
    }
    if n == 1 {
        return 1;
    }

    let mut a: u128 = 0;
    let mut b: u128 = 1;

    for _ in 0..n {
        let next = a.saturating_add(b);
        a = b;
        b = next;
    }

    a
}

/* ────────────────────── Factorization puzzle ─────────────────────── */

fn derive_n_from_header(header: &PorPuzzleHeader) -> u64 {
    let mut hasher = Hasher::new();
    hasher.update(&header.prev_block_hash);
    hasher.update(&header.height.to_be_bytes());
    hasher.update(header.validator.as_bytes());
    let seed = hasher.finalize();
    let sb = seed.as_bytes();

    let mut n: u64 = u64::from_be_bytes([sb[0], sb[1], sb[2], sb[3], sb[4], sb[5], sb[6], sb[7]]);
    n |= 1;
    n = n.max(3);

    let shift = header.param & 0x03;
    n >>= shift;

    n
}

fn solve_factorization_dev_checked(header: &PorPuzzleHeader) -> Result<u128, ErrorDetection> {
    let n = derive_n_from_header(header);

    if n > MAX_FACT_N {
        return Err(validation_err(format!(
            "Factorization puzzle n too large for safety (n={}, max={})",
            n, MAX_FACT_N
        )));
    }

    let mut candidate_p: u64 = 3;
    let mut found_p: Option<u64> = None;
    let mut steps: u64 = 0;

    while candidate_p.saturating_mul(candidate_p) <= n {
        if steps >= MAX_FACT_TRIAL_STEPS {
            return Err(validation_err(format!(
                "Factorization puzzle exceeded trial division step cap (cap={})",
                MAX_FACT_TRIAL_STEPS
            )));
        }

        if n.is_multiple_of(candidate_p) {
            found_p = Some(candidate_p);
            break;
        }
        candidate_p = candidate_p.saturating_add(2);
        steps = steps.saturating_add(1);
    }

    let p = found_p.unwrap_or(n);
    Ok(((n as u128) << 64) | (p as u128))
}

fn verify_factorization_dev_checked(
    header: &PorPuzzleHeader,
    packed: u128,
) -> Result<bool, ErrorDetection> {
    let n_expected = derive_n_from_header(header);

    if n_expected > MAX_FACT_N {
        return Err(validation_err(format!(
            "Factorization verify refused: n too large for safety (n={}, max={})",
            n_expected, MAX_FACT_N
        )));
    }

    let n_part = (packed >> 64) as u64;
    let p_part = (packed & 0xFFFF_FFFF_FFFF_FFFFu128) as u64;

    if n_part != n_expected {
        return Ok(false);
    }
    if p_part < 3 {
        return Ok(false);
    }
    if !n_expected.is_multiple_of(p_part) {
        return Ok(false);
    }

    Ok(true)
}

fn verify_factorization_dev(header: &PorPuzzleHeader, packed: u128) -> bool {
    verify_factorization_dev_checked(header, packed).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_binding_and_expired_deadline() -> Result<(), ErrorDetection> {
        let engine = PorPuzzleEngine::from_globals();
        let wallet = format!("r{}", "1".repeat(128));
        let header = engine.derive_puzzle(42, &wallet, [9; 64]);
        let mut proof = PorPuzzleSolution {
            output: fib_iter_u128(header.param),
            header,
            solved_in_ms: 0,
        };
        engine.verify_checked(&proof, 42, &wallet, [9; 64])?;
        assert!(engine.verify_checked(&proof, 43, &wallet, [9; 64]).is_err());
        assert!(engine.verify_checked(&proof, 42, &wallet, [8; 64]).is_err());
        assert!(
            engine
                .solve_locally_before_deadline(&proof.header, Instant::now())
                .is_err()
        );
        proof.header.param = u32::MAX;
        assert!(engine.verify_checked(&proof, 42, &wallet, [9; 64]).is_err());
        assert!(engine.solve_locally_checked(&proof.header).is_err());
        Ok(())
    }

    #[test]
    fn local_solve_observes_minimum_duration() -> Result<(), ErrorDetection> {
        let engine = PorPuzzleEngine::from_globals();
        let wallet = format!("r{}", "1".repeat(128));
        let header = engine.derive_puzzle(1, &wallet, [7; 64]);
        let start = Instant::now();
        let proof = engine.solve_locally_checked(&header)?;
        assert!(start.elapsed() >= engine.config().target_block_time);
        engine.verify_checked(&proof, 1, &wallet, [7; 64])?;
        Ok(())
    }
}
