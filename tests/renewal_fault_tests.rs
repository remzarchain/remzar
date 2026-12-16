//! tests/renewal_fault_tests.rs in the Remzar project.

use remzar::consensus::por_008_validator_lifecycle::{
    RegisterOutcome, ValidatorLifecycle, ValidatorLifecycleConfig, ValidatorMeta,
};
use remzar::utility::alpha_001_global_configuration::GlobalConfiguration;
use std::collections::BTreeMap;

const TS: u64 = 1_790_000_000;
// Harness scheduling assumption, not a replacement for testing the private
// canonical_renewal_due function. Current project starts renewal at age 7.
const FIRST_ATTEMPT_AGE: u64 = 7;
fn wallet(n: u64) -> String {
    format!("r{n:0128x}")
}
fn timestamp(h: u64) -> u64 {
    TS + h * 20
}
fn record(h: u64) -> ValidatorMeta {
    ValidatorMeta {
        join_height: 1,
        join_timestamp: TS,
        last_renew_height: h,
        last_renew_timestamp: timestamp(h),
        exit_height: None,
    }
}
fn state(h: u64) -> BTreeMap<String, ValidatorMeta> {
    BTreeMap::from([(wallet(1), record(h))])
}
fn include(map: &mut BTreeMap<String, ValidatorMeta>, w: &str, h: u64) -> RegisterOutcome {
    ValidatorLifecycle::apply_register_or_renew(map, w, h, timestamp(h))
        .expect("valid scheduled canonical renewal")
}
fn eligible(map: &BTreeMap<String, ValidatorMeta>, w: &str, h: u64) -> bool {
    ValidatorLifecycle::proposable_wallets_at(map, h)
        .unwrap()
        .iter()
        .any(|x| x == w)
}
fn rng_next(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}
fn cfg() -> ValidatorLifecycleConfig {
    let cfg = ValidatorLifecycleConfig::from_globals();
    cfg.validate().unwrap();
    assert_eq!(
        cfg.lease_blocks, 15,
        "suite targets the current 15-block lease"
    );
    cfg
}

#[test]
fn current_configuration_is_20_seconds_and_15_block_lease() {
    let _ = cfg();
    assert_eq!(GlobalConfiguration::BLOCK_CREATION_INTERVAL_SECS, 20);
    assert_eq!(GlobalConfiguration::CANONICAL_RENEW_INTERVAL_BLOCKS, 15);
}

#[test]
fn expiry_is_inclusive_at_1000_starting_heights() {
    let cfg = cfg();
    for base in 24_000..25_000 {
        let map = state(base);
        for age in 0..=16 {
            assert_eq!(
                eligible(&map, &wallet(1), base + age),
                age <= 15,
                "base={base} age={age}"
            );
        }
        assert_eq!(map[&wallet(1)].lease_expiry_height(cfg), base + 15);
    }
}

#[test]
fn bounded_failed_delivery_and_delayed_inclusion_225_cases() {
    let _ = cfg();
    let w = wallet(1);
    let mut count = 0;
    for base in [100, 20_000, 24_356, 25_000, 1_000_000] {
        for failed_attempt_heights in 0..=8 {
            for inclusion_delay in 0..=8 - failed_attempt_heights {
                let mut map = state(base);
                let included_at =
                    base + FIRST_ATTEMPT_AGE + failed_attempt_heights + inclusion_delay;
                for h in base + 1..=base + 16 {
                    // Must be eligible BEFORE applying a renewal at this height.
                    assert!(
                        eligible(&map, &w, h),
                        "base={base} failures={failed_attempt_heights} delay={inclusion_delay} h={h}"
                    );
                    if h == included_at {
                        include(&mut map, &w, h);
                    }
                    if h < included_at {
                        assert_eq!(map[&w].last_renew_height, base);
                    }
                }
                assert_eq!(map[&w].last_renew_height, included_at);
                count += 1;
            }
        }
    }
    assert_eq!(count, 225);
    println!("225 bounded failure/delay cases checked against real lifecycle code");
}

#[test]
fn randomized_delivery_schedules_1000_seeds_and_300000_heights() {
    let _ = cfg();
    let w = wallet(1);
    for seed in 1..=1000u64 {
        let mut random = seed;
        let base = 24_000 + seed;
        let mut map = state(base);
        let mut pending: Option<u64> = None;
        for h in base + 1..=base + 300 {
            assert!(eligible(&map, &w, h), "seed={seed} h={h}");
            let age = h - map[&w].last_renew_height;
            if age >= FIRST_ATTEMPT_AGE && pending.is_none() {
                // The model permits random loss, but GUARANTEES delivery at age
                // 11 and inclusion <=3 heights later. It does not promise liveness
                // under an unbounded outage. No real staging function is invoked.
                if age >= 11 || rng_next(&mut random) % 3 != 0 {
                    pending = Some(h + rng_next(&mut random) % 4);
                }
            }
            if pending.is_some_and(|at| h >= at) {
                include(&mut map, &w, h);
                pending = None;
            }
            ValidatorLifecycle::validate_map(&map).unwrap();
        }
    }
    println!("1000 seeds x 300 simulated heights; all delivery faults bounded");
}

#[test]
fn hundred_offline_validators_leave_rotation_over_10000_heights() {
    let _ = cfg();
    let base = 24_000;
    let survivor = wallet(1);
    let mut map: BTreeMap<_, _> = (1..=101).map(|n| (wallet(n), record(base))).collect();
    for h in base + 1..=base + 10_000 {
        let members = ValidatorLifecycle::proposable_wallets_at(&map, h).unwrap();
        assert!(members.contains(&survivor), "h={h}");
        if h > base + 15 {
            assert_eq!(members, vec![survivor.clone()]);
        }
        if h - map[&survivor].last_renew_height >= FIRST_ATTEMPT_AGE {
            include(&mut map, &survivor, h);
        }
    }
    assert_eq!(map.len(), 101, "historical records must remain");
    for n in 2..=101 {
        assert_eq!(map[&wallet(n)].last_renew_height, base);
    }
}

#[test]
fn returning_validator_requires_inclusion_not_merely_reconnection() {
    let _ = cfg();
    let w = wallet(2);
    let mut map = BTreeMap::from([(wallet(1), record(25_019)), (w.clone(), record(25_000))]);
    assert!(!eligible(&map, &w, 25_020));
    // No canonical event: reconnecting/submitting is not included renewal.
    let unchanged = map.clone();
    assert_eq!(map, unchanged);
    assert!(!eligible(&map, &w, 25_020));
    include(&mut map, &w, 25_020); // An eligible peer includes the renewal.
    assert!(eligible(&map, &w, 25_021));
    assert_eq!(
        map[&w].join_height, 1,
        "lease expiry alone is not explicit exit"
    );
}

#[test]
fn explicit_exit_reactivation_obeys_activation_delay() {
    let cfg = cfg();
    let w = wallet(1);
    let mut map = state(25_000);
    ValidatorLifecycle::apply_exit(&mut map, &w, 25_005).unwrap();
    assert!(eligible(&map, &w, 25_004));
    assert!(!eligible(&map, &w, 25_005));
    assert_eq!(include(&mut map, &w, 25_004), RegisterOutcome::NoChange);
    assert_eq!(map[&w].exit_height, Some(25_005));
    assert_eq!(include(&mut map, &w, 25_010), RegisterOutcome::Reactivated);
    assert_eq!(map[&w].join_height, 25_010);
    for delay in 0..cfg.activation_delay_blocks {
        assert!(!eligible(&map, &w, 25_010 + delay));
    }
    let activation = 25_010 + cfg.activation_delay_blocks;
    assert_eq!(
        eligible(&map, &w, activation),
        cfg.activation_delay_blocks <= cfg.lease_blocks
    );
}

#[test]
fn duplicate_inclusion_is_idempotent_at_1000_heights() {
    let _ = cfg();
    let w = wallet(1);
    for h in 24_000..25_000 {
        let mut map = state(h - 7);
        assert_eq!(include(&mut map, &w, h), RegisterOutcome::Renewed);
        let once = map.clone();
        assert_eq!(include(&mut map, &w, h), RegisterOutcome::NoChange);
        assert_eq!(map, once, "h={h}");
    }
}

#[test]
fn stale_renewal_cannot_reduce_confirmed_height_at_1000_heights() {
    let _ = cfg();
    let w = wallet(1);
    for h in 24_000..25_000 {
        let mut map = state(h);
        let before = map.clone();
        assert_eq!(include(&mut map, &w, h - 1), RegisterOutcome::NoChange);
        assert_eq!(map, before, "h={h}");
    }
}

#[test]
fn independent_validator_renewal_order_is_deterministic_1000_cases() {
    let _ = cfg();
    for h in 24_000..25_000 {
        let initial: BTreeMap<_, _> = (1..=6).map(|n| (wallet(n), record(h - 7))).collect();
        let mut forward = initial.clone();
        let mut backward = initial;
        for n in 1..=6 {
            include(&mut forward, &wallet(n), h);
        }
        for n in (1..=6).rev() {
            include(&mut backward, &wallet(n), h);
        }
        assert_eq!(forward, backward, "h={h}");
        assert_eq!(
            ValidatorLifecycle::proposable_wallets_at(&forward, h + 1)
                .unwrap()
                .len(),
            6
        );
    }
}

#[test]
fn missing_all_renewals_is_detected_as_empty_committee() {
    let _ = cfg();
    let map: BTreeMap<_, _> = (1..=6).map(|n| (wallet(n), record(25_000))).collect();
    assert_eq!(
        ValidatorLifecycle::proposable_wallets_at(&map, 25_015)
            .unwrap()
            .len(),
        6
    );
    assert!(
        ValidatorLifecycle::proposable_wallets_at(&map, 25_016)
            .unwrap()
            .is_empty()
    );
    // Expected risk boundary: this passing test does NOT mean permanent
    // submission failure is recovered from. There is no implicit recovery here.
}

#[test]
fn lease_expiry_arithmetic_saturates_instead_of_wrapping() {
    let cfg = cfg();
    for offset in 0..=30 {
        let last = u64::MAX - offset;
        let m = ValidatorMeta {
            join_height: 1,
            join_timestamp: TS,
            last_renew_height: last,
            last_renew_timestamp: TS,
            exit_height: None,
        };
        m.validate_invariants(&wallet(1)).unwrap();
        assert_eq!(m.lease_expiry_height(cfg), last.saturating_add(15));
        assert!(m.within_lease_at(last, cfg));
    }
}

// Additional boundary, negative-input and metamorphic property tests.
// Seeded properties use a deterministic local generator: no proptest dependency
// or automatic shrinking. Assertion seed/height identifies a reproducible case.

#[test]
fn invalid_lease_configuration_is_rejected() {
    for lease in [0, 1_000_001, u64::MAX] {
        let mut c = cfg();
        c.lease_blocks = lease;
        assert!(c.validate().is_err(), "lease={lease}");
    }
}

#[test]
fn invalid_activation_and_reward_delays_are_rejected() {
    for delay in [1_000_001, u64::MAX] {
        let mut c = cfg();
        c.activation_delay_blocks = delay;
        assert!(c.validate().is_err());
        c = cfg();
        c.reward_delay_blocks = delay;
        assert!(c.validate().is_err());
    }
}

#[test]
fn valid_configuration_boundaries_are_accepted() {
    for lease in [1, 2, 15, 1_000_000] {
        for delay in [0, 1, 1_000_000] {
            ValidatorLifecycleConfig {
                lease_blocks: lease,
                activation_delay_blocks: delay,
                reward_delay_blocks: delay,
            }
            .validate()
            .unwrap();
        }
    }
}

#[test]
fn founder_lease_expires_without_renewal() {
    let c = cfg();
    let founder = ValidatorLifecycle::founder_meta(TS).unwrap();
    assert!(founder.is_proposable_at(0, c));
    assert!(founder.is_proposable_at(15, c));
    assert!(!founder.is_proposable_at(16, c));
}

#[test]
fn founder_reactivation_preserves_genesis_join_height() {
    let _ = cfg();
    let w = wallet(1);
    let mut map = BTreeMap::from([(w.clone(), ValidatorLifecycle::founder_meta(TS).unwrap())]);
    ValidatorLifecycle::apply_exit(&mut map, &w, 5).unwrap();
    assert!(!eligible(&map, &w, 5));
    assert_eq!(include(&mut map, &w, 6), RegisterOutcome::Reactivated);
    assert_eq!(map[&w].join_height, 0);
    assert_eq!(map[&w].join_timestamp, TS);
    assert!(eligible(&map, &w, 6));
}

#[test]
fn activation_boundaries_across_1000_configs() {
    for seed in 1..=1000 {
        let delay = seed % 32;
        let c = ValidatorLifecycleConfig {
            lease_blocks: 40,
            activation_delay_blocks: delay,
            reward_delay_blocks: 0,
        };
        c.validate().unwrap();
        let join = 25_000 + seed;
        let m = ValidatorMeta::joined(join, TS).unwrap();
        assert!(!m.is_proposable_at(join - 1, c));
        if delay > 0 {
            assert!(!m.is_proposable_at(join + delay - 1, c));
        }
        assert!(m.is_proposable_at(join + delay, c), "seed={seed}");
    }
}

#[test]
fn future_join_is_never_active_before_join() {
    let c = cfg();
    for join in 25_000..26_000 {
        let m = ValidatorMeta::joined(join, TS).unwrap();
        for h in [0, 1, join - 1] {
            assert!(!m.is_active_at(h, c));
            assert!(!m.is_proposable_at(h, c));
        }
    }
}

#[test]
fn expired_renewal_preserves_original_join_without_explicit_exit() {
    let _ = cfg();
    let w = wallet(1);
    for base in 24_000..25_000 {
        let mut map = state(base);
        let original_join = (map[&w].join_height, map[&w].join_timestamp);
        assert!(!eligible(&map, &w, base + 100));
        assert_eq!(include(&mut map, &w, base + 100), RegisterOutcome::Renewed);
        assert_eq!((map[&w].join_height, map[&w].join_timestamp), original_join);
        assert!(eligible(&map, &w, base + 101));
    }
}

#[test]
fn renewing_one_wallet_does_not_change_100_other_records() {
    let _ = cfg();
    let mut map: BTreeMap<_, _> = (1..=101).map(|n| (wallet(n), record(25_000))).collect();
    let before = map.clone();
    include(&mut map, &wallet(1), 25_007);
    for n in 2..=101 {
        assert_eq!(map[&wallet(n)], before[&wallet(n)]);
    }
}

#[test]
fn exit_of_unknown_wallet_is_noop() {
    let mut map = state(25_000);
    let before = map.clone();
    assert!(!ValidatorLifecycle::apply_exit(&mut map, &wallet(2), 25_005).unwrap());
    assert_eq!(map, before);
}

#[test]
fn repeated_exit_keeps_earliest_valid_exit() {
    let w = wallet(1);
    let mut map = state(25_000);
    assert!(ValidatorLifecycle::apply_exit(&mut map, &w, 25_010).unwrap());
    assert!(!ValidatorLifecycle::apply_exit(&mut map, &w, 25_012).unwrap());
    assert!(ValidatorLifecycle::apply_exit(&mut map, &w, 25_005).unwrap());
    assert_eq!(map[&w].exit_height, Some(25_005));
}

#[test]
fn malformed_wallet_renewal_is_rejected_without_mutation() {
    let malformed = [
        String::new(),
        "r".into(),
        format!("x{}", "a".repeat(128)),
        format!("r{}", "g".repeat(128)),
        format!("r{}", "a".repeat(127)),
        format!("r{}", "a".repeat(129)),
        format!("r{}\0", "a".repeat(127)),
    ];
    for bad in malformed {
        let mut map = state(25_000);
        let before = map.clone();
        assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &bad, 25_007, TS).is_err());
        assert_eq!(map, before);
    }
}

#[test]
fn invalid_timestamp_is_rejected_without_mutation() {
    for ts in [0, 1, u64::MAX] {
        for w in [wallet(1), wallet(2)] {
            let mut map = state(25_000);
            let before = map.clone();
            assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &w, 25_007, ts).is_err());
            assert_eq!(map, before, "timestamp={ts}");
        }
    }
}

#[test]
fn rejected_exit_must_not_mutate_canonical_map() {
    // Regression assertion, NOT should_panic/ignored. This failed on the old
    // mutation-before-validation code and must pass with the atomic exit fix.
    // It is not evidence that explicit exits caused the original live stall.
    for exit in [0, 1] {
        let mut map = state(25_000);
        let before = map.clone();
        assert!(ValidatorLifecycle::apply_exit(&mut map, &wallet(1), exit).is_err());
        assert_eq!(
            map, before,
            "rejected exit={exit} must leave state unchanged"
        );
    }
}

#[test]
fn duplicate_exit_is_idempotent_1000_cases() {
    let w = wallet(1);
    for h in 24_000..25_000 {
        let mut map = state(h);
        assert!(ValidatorLifecycle::apply_exit(&mut map, &w, h + 1).unwrap());
        let once = map.clone();
        assert!(!ValidatorLifecycle::apply_exit(&mut map, &w, h + 1).unwrap());
        assert_eq!(map, once);
    }
}

#[test]
fn serialized_lifecycle_snapshot_roundtrips_1000_cases() {
    for h in 24_000..25_000 {
        let mut map = state(h);
        include(&mut map, &wallet(2), h + 1);
        let bytes = postcard::to_allocvec(&map).unwrap();
        let decoded: BTreeMap<String, ValidatorMeta> = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(map, decoded);
        ValidatorLifecycle::validate_map(&decoded).unwrap();
    }
}

#[test]
fn wallet_case_and_whitespace_normalize_to_one_record() {
    let w = wallet(0xabcdef);
    let mut map = BTreeMap::new();
    include(&mut map, &w, 25_000);
    include(&mut map, &format!("  {}\n", w.to_uppercase()), 25_007);
    assert_eq!(map.len(), 1);
    assert_eq!(map[&w].last_renew_height, 25_007);
}

#[test]
fn height_translation_preserves_eligibility_1000_cases() {
    let c = cfg();
    for seed in 1..=1000 {
        let shift = seed * 31;
        let mut a = record(100);
        a.join_height = 90;
        if seed % 2 == 0 {
            a.exit_height = Some(110);
        }
        let mut b = a.clone();
        b.join_height += shift;
        b.last_renew_height += shift;
        b.exit_height = b.exit_height.map(|h| h + shift);
        for h in 85..=120 {
            assert_eq!(
                a.is_proposable_at(h, c),
                b.is_proposable_at(h + shift, c),
                "seed={seed} h={h}"
            );
        }
    }
}

#[test]
fn longer_lease_cannot_remove_eligible_validator_1000_cases() {
    for seed in 1..=1000 {
        let short = ValidatorLifecycleConfig {
            lease_blocks: 1 + seed % 31,
            activation_delay_blocks: seed % 7,
            reward_delay_blocks: 0,
        };
        let mut long = short;
        long.lease_blocks += 31;
        let m = ValidatorMeta::joined(25_000, TS).unwrap();
        for h in 24_999..=25_070 {
            if m.is_proposable_at(h, short) {
                assert!(m.is_proposable_at(h, long));
            }
        }
    }
}

#[test]
fn explicit_exit_cannot_add_committee_members_1000_cases() {
    for seed in 1..=1000 {
        let mut map: BTreeMap<_, _> = (1..=6).map(|n| (wallet(n), record(25_000))).collect();
        let before = ValidatorLifecycle::proposable_wallets_at(&map, 25_005).unwrap();
        ValidatorLifecycle::apply_exit(&mut map, &wallet(1 + seed % 6), 25_005).unwrap();
        let after = ValidatorLifecycle::proposable_wallets_at(&map, 25_005).unwrap();
        assert_eq!(after.len(), before.len() - 1);
        assert!(after.iter().all(|w| before.contains(w)));
    }
}

#[test]
fn without_events_mature_committee_only_shrinks() {
    let _ = cfg();
    let map: BTreeMap<_, _> = (1..=100)
        .map(|n| (wallet(n), record(25_000 + n % 15)))
        .collect();
    let mut previous = ValidatorLifecycle::proposable_wallets_at(&map, 25_015).unwrap();
    for h in 25_016..=25_031 {
        let current = ValidatorLifecycle::proposable_wallets_at(&map, h).unwrap();
        assert!(current.iter().all(|w| previous.contains(w)));
        previous = current;
    }
    assert!(previous.is_empty());
}

#[test]
fn newer_timestamp_alone_does_not_extend_height_lease() {
    let c = cfg();
    let w = wallet(1);
    let mut map = state(25_000);
    let expiry = map[&w].lease_expiry_height(c);
    ValidatorLifecycle::apply_register_or_renew(&mut map, &w, 25_000, timestamp(25_100)).unwrap();
    assert_eq!(map[&w].lease_expiry_height(c), expiry);
    assert!(!eligible(&map, &w, expiry + 1));
}

#[test]
fn last_valid_height_inclusion_preserves_next_height_1000_cases() {
    let _ = cfg();
    let w = wallet(1);
    for base in 24_000..25_000 {
        let mut map = state(base);
        assert!(eligible(&map, &w, base + 15));
        include(&mut map, &w, base + 15);
        assert!(eligible(&map, &w, base + 16));
    }
}

#[test]
fn no_eligible_producer_exists_one_height_after_last_chance() {
    let _ = cfg();
    for base in 24_000..25_000 {
        let map = state(base);
        assert!(
            ValidatorLifecycle::proposable_wallets_at(&map, base + 16)
                .unwrap()
                .is_empty()
        );
        // Do not simulate self-inclusion after expiry: that would assume the
        // unavailable producer into existence and hide the original risk.
    }
}

#[test]
fn checkpoint_roundtrip_and_suffix_replay_match_1000_cases() {
    let w = wallet(1);
    for base in 24_000..25_000 {
        let mut uninterrupted = state(base);
        for h in base + 1..=base + 10 {
            include(&mut uninterrupted, &w, h);
        }
        let bytes = postcard::to_allocvec(&uninterrupted).unwrap();
        let mut resumed: BTreeMap<String, ValidatorMeta> = postcard::from_bytes(&bytes).unwrap();
        for h in base + 11..=base + 30 {
            include(&mut uninterrupted, &w, h);
            include(&mut resumed, &w, h);
        }
        assert_eq!(uninterrupted, resumed);
    }
    // In-memory serialization boundary, NOT a RocksDB restart/reorg test.
}

#[test]
fn replaying_duplicate_events_preserves_final_state_1000_cases() {
    let w = wallet(1);
    for seed in 1..=1000 {
        let base = 24_000 + seed;
        let mut once = state(base);
        let mut repeated = once.clone();
        for h in base + 1..=base + 20 {
            include(&mut once, &w, h);
            for _ in 0..1 + seed % 5 {
                include(&mut repeated, &w, h);
            }
        }
        assert_eq!(once, repeated, "seed={seed}");
    }
}

#[test]
fn malformed_metadata_invariants_are_rejected() {
    for case in 0..5 {
        let mut m = record(25_000);
        match case {
            0 => m.last_renew_height = 0,
            1 => m.last_renew_timestamp = TS - 1,
            2 => m.exit_height = Some(0),
            3 => m.exit_height = Some(1),
            _ => m.join_timestamp = 0,
        }
        assert!(m.validate_invariants(&wallet(1)).is_err(), "case={case}");
        assert!(ValidatorLifecycle::validate_map(&BTreeMap::from([(wallet(1), m)])).is_err());
    }
}

#[test]
fn seeded_event_histories_match_independent_eligibility_model() {
    let c = cfg();
    for seed in 1..=1000u64 {
        let mut random = seed;
        let w = wallet(1);
        let base = 24_000 + seed;
        let mut map = state(base);
        // Separate specification state: join, renewal inclusion, explicit exit.
        let (mut join, mut renewed, mut exited) = (1u64, base, false);
        for h in base + 1..=base + 200 {
            match rng_next(&mut random) % 5 {
                0 => {
                    include(&mut map, &w, h);
                    if exited {
                        join = h;
                        exited = false;
                    }
                    renewed = h;
                }
                1 => {
                    ValidatorLifecycle::apply_exit(&mut map, &w, h).unwrap();
                    exited = true;
                }
                _ => {} // No canonical event despite any runtime activity.
            }
            // u128 oracle avoids using the production saturating arithmetic.
            let age_ok = u128::from(h) <= u128::from(renewed) + u128::from(c.lease_blocks);
            let activated =
                u128::from(h) >= u128::from(join) + u128::from(c.activation_delay_blocks);
            let expected = !exited && age_ok && activated;
            assert_eq!(eligible(&map, &w, h), expected, "seed={seed} h={h}");
            ValidatorLifecycle::validate_map(&map).unwrap();
        }
    }
}

#[test]
fn rejected_earlier_exit_preserves_existing_exit_and_committee() {
    let w = wallet(1);
    for invalid in [0, 1] {
        let mut map = state(25_000);
        ValidatorLifecycle::apply_exit(&mut map, &w, 25_010).unwrap();
        let before = map.clone();
        let members = ValidatorLifecycle::proposable_wallets_at(&map, 25_005).unwrap();
        assert!(ValidatorLifecycle::apply_exit(&mut map, &w, invalid).is_err());
        assert_eq!(map, before, "invalid earlier exit={invalid}");
        assert_eq!(
            ValidatorLifecycle::proposable_wallets_at(&map, 25_005).unwrap(),
            members
        );
    }
}

#[test]
fn rejected_exit_preserves_direct_record_for_1000_join_heights() {
    let w = wallet(1);
    for join in 24_000..25_000 {
        for existing_exit in [None, Some(join + 10)] {
            for invalid in [0, join - 1, join] {
                let mut m = ValidatorMeta::joined(join, timestamp(join)).unwrap();
                m.exit_height = existing_exit;
                let before = m.clone();
                assert!(
                    m.mark_exit(&w, invalid).is_err(),
                    "join={join} exit={invalid}"
                );
                assert_eq!(m, before, "join={join} exit={invalid}");
            }
        }
    }
}

#[test]
fn valid_exit_after_rejected_exit_still_works_for_1000_heights() {
    let w = wallet(1);
    for h in 24_000..25_000 {
        let mut map = state(h);
        assert!(ValidatorLifecycle::apply_exit(&mut map, &w, 0).is_err());
        ValidatorLifecycle::validate_map(&map).unwrap();
        assert!(eligible(&map, &w, h + 1));
        assert!(ValidatorLifecycle::apply_exit(&mut map, &w, h + 2).unwrap());
        assert!(eligible(&map, &w, h + 1));
        assert!(!eligible(&map, &w, h + 2));
        assert!(!ValidatorLifecycle::apply_exit(&mut map, &w, h + 2).unwrap());
    }
}

#[test]
fn rejected_founder_exit_preserves_record_and_allows_valid_exit() {
    let w = wallet(1);
    for existing in [None, Some(10)] {
        let mut founder = ValidatorLifecycle::founder_meta(TS).unwrap();
        founder.exit_height = existing;
        let before = founder.clone();
        assert!(founder.mark_exit(&w, 0).is_err());
        assert_eq!(founder, before);
        assert!(founder.mark_exit(&w, 5).unwrap());
        assert_eq!(founder.join_height, 0);
        assert_eq!(founder.exit_height, Some(5));
    }
}

// Failure atomicity and recovery from rejected calls. These operate on test-owned
// in-memory records only. They do not exercise database write failure/rollback.
fn atomicity_states() -> Vec<ValidatorMeta> {
    let active = record(25_000);
    let mut exited = active.clone();
    exited.exit_height = Some(25_005);
    let mut founder = ValidatorLifecycle::founder_meta(TS).unwrap();
    founder.last_renew_height = 25_000;
    founder.last_renew_timestamp = timestamp(25_000);
    let mut exited_founder = founder.clone();
    exited_founder.exit_height = Some(25_005);
    vec![active, exited, founder, exited_founder]
}
fn malformed_records() -> Vec<ValidatorMeta> {
    (0..5)
        .map(|case| {
            let mut m = record(25_000);
            match case {
                0 => m.last_renew_height = 0,
                1 => m.last_renew_timestamp = TS - 1,
                2 => m.exit_height = Some(0),
                3 => m.exit_height = Some(1),
                _ => m.join_timestamp = 0,
            }
            m
        })
        .collect()
}

#[test]
fn direct_renewal_invalid_wallet_preserves_all_record_states() {
    for initial in atomicity_states() {
        for bad in ["", "not-a-wallet", "r000"] {
            let mut m = initial.clone();
            assert!(
                m.renew_or_reactivate(bad, 25_010, timestamp(25_010))
                    .is_err()
            );
            assert_eq!(m, initial);
        }
    }
}

#[test]
fn direct_renewal_invalid_timestamp_preserves_all_record_states() {
    for initial in atomicity_states() {
        for ts in [0, 1, u64::MAX] {
            let mut m = initial.clone();
            assert!(m.renew_or_reactivate(&wallet(1), 25_010, ts).is_err());
            assert_eq!(m, initial);
        }
    }
}

#[test]
fn direct_exit_invalid_wallet_preserves_all_record_states() {
    for initial in atomicity_states() {
        let mut m = initial.clone();
        assert!(m.mark_exit("bad-wallet", 25_003).is_err());
        assert_eq!(m, initial);
    }
}

#[test]
fn map_exit_invalid_wallet_preserves_every_record() {
    let initial: BTreeMap<_, _> = (1..=100).map(|n| (wallet(n), record(25_000))).collect();
    for bad in ["", "bad-wallet", "r\0"] {
        let mut map = initial.clone();
        assert!(ValidatorLifecycle::apply_exit(&mut map, bad, 25_005).is_err());
        assert_eq!(map, initial);
    }
}

#[test]
fn malformed_registration_never_inserts_into_empty_map() {
    for bad in [String::new(), "r".into(), format!("r{}", "z".repeat(128))] {
        let mut map = BTreeMap::new();
        assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &bad, 100, TS).is_err());
        assert!(map.is_empty());
    }
}

#[test]
fn invalid_timestamp_never_inserts_into_empty_map() {
    for ts in [0, 1, u64::MAX] {
        let mut map = BTreeMap::new();
        assert!(
            ValidatorLifecycle::apply_register_or_renew(&mut map, &wallet(1), 100, ts).is_err()
        );
        assert!(map.is_empty());
    }
}

#[test]
fn renewal_on_corrupt_existing_record_errors_without_further_mutation() {
    for initial in malformed_records() {
        let mut m = initial.clone();
        assert!(
            m.renew_or_reactivate(&wallet(1), 25_010, timestamp(25_010))
                .is_err()
        );
        assert_eq!(m, initial);
    }
}

#[test]
fn exit_on_corrupt_existing_record_errors_without_further_mutation() {
    for initial in malformed_records() {
        let mut m = initial.clone();
        assert!(m.mark_exit(&wallet(1), 25_010).is_err());
        assert_eq!(m, initial);
    }
}

#[test]
fn founder_constructor_rejects_invalid_timestamps() {
    for ts in [0, 1, u64::MAX] {
        assert!(ValidatorLifecycle::founder_meta(ts).is_err());
        assert!(ValidatorMeta::founder(ts).is_err());
    }
}

#[test]
fn joined_constructor_rejects_invalid_timestamps_at_boundary_heights() {
    for h in [0, 1, 25_000, u64::MAX] {
        for ts in [0, 1, u64::MAX] {
            assert!(ValidatorMeta::joined(h, ts).is_err());
        }
    }
}

#[test]
fn new_validator_constructor_rejects_invalid_wallets() {
    for bad in [String::new(), "r".into(), format!("x{}", "a".repeat(128))] {
        assert!(ValidatorLifecycle::new_validator_meta(&bad, 25_000, TS).is_err());
    }
}

#[test]
fn map_validation_is_read_only_even_when_it_fails() {
    for m in malformed_records() {
        let map = BTreeMap::from([(wallet(1), m)]);
        let before = map.clone();
        assert!(ValidatorLifecycle::validate_map(&map).is_err());
        assert_eq!(map, before);
    }
}

#[test]
fn eligibility_queries_do_not_mutate_lease_or_exit_state() {
    let map: BTreeMap<_, _> = atomicity_states()
        .into_iter()
        .enumerate()
        .map(|(i, m)| (wallet(i as u64 + 1), m))
        .collect();
    let before = map.clone();
    for h in 24_990..=25_100 {
        ValidatorLifecycle::active_wallets_at(&map, h).unwrap();
        ValidatorLifecycle::proposable_wallets_at(&map, h).unwrap();
    }
    assert_eq!(map, before);
}

#[test]
fn failed_exit_preserves_future_eligibility_projection() {
    for initial in atomicity_states() {
        let mut map = BTreeMap::from([(wallet(1), initial)]);
        let before: Vec<_> = (25_000..=25_020)
            .map(|h| ValidatorLifecycle::proposable_wallets_at(&map, h).unwrap())
            .collect();
        assert!(ValidatorLifecycle::apply_exit(&mut map, &wallet(1), 0).is_err());
        let after: Vec<_> = (25_000..=25_020)
            .map(|h| ValidatorLifecycle::proposable_wallets_at(&map, h).unwrap())
            .collect();
        assert_eq!(before, after);
    }
}

#[test]
fn failed_exit_preserves_serialized_snapshot_bytes() {
    for initial in atomicity_states() {
        let mut map = BTreeMap::from([(wallet(1), initial)]);
        let before = postcard::to_allocvec(&map).unwrap();
        assert!(ValidatorLifecycle::apply_exit(&mut map, &wallet(1), 0).is_err());
        assert_eq!(postcard::to_allocvec(&map).unwrap(), before);
    }
}

#[test]
fn thousand_consecutive_rejected_exits_do_not_accumulate_damage() {
    let mut map = state(25_000);
    let before = map.clone();
    for attempt in 0..1000 {
        assert!(ValidatorLifecycle::apply_exit(&mut map, &wallet(1), attempt % 2).is_err());
        assert_eq!(map, before, "attempt={attempt}");
    }
    assert_eq!(
        include(&mut map, &wallet(1), 25_007),
        RegisterOutcome::Renewed
    );
    assert!(eligible(&map, &wallet(1), 25_016));
}

#[test]
fn mixed_rejections_then_valid_renewal_match_clean_execution_1000_cases() {
    for base in 24_000..25_000 {
        let mut noisy = state(base);
        let mut clean = noisy.clone();
        assert!(ValidatorLifecycle::apply_exit(&mut noisy, &wallet(1), 0).is_err());
        assert!(
            ValidatorLifecycle::apply_register_or_renew(&mut noisy, "bad", base + 7, TS).is_err()
        );
        assert!(
            ValidatorLifecycle::apply_register_or_renew(&mut noisy, &wallet(1), base + 7, 0)
                .is_err()
        );
        include(&mut noisy, &wallet(1), base + 7);
        include(&mut clean, &wallet(1), base + 7);
        assert_eq!(noisy, clean, "base={base}");
    }
}

#[test]
fn rejected_reactivation_keeps_explicit_exit_effective() {
    let mut map = state(25_000);
    let w = wallet(1);
    ValidatorLifecycle::apply_exit(&mut map, &w, 25_005).unwrap();
    let before = map.clone();
    assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &w, 25_010, 0).is_err());
    assert_eq!(map, before);
    assert!(!eligible(&map, &w, 25_010));
}

#[test]
fn renewal_before_recorded_exit_cannot_cancel_that_exit() {
    let mut map = state(25_000);
    let w = wallet(1);
    ValidatorLifecycle::apply_exit(&mut map, &w, 25_010).unwrap();
    let before = map.clone();
    // Even a newer timestamp cannot turn an earlier historical event into reactivation.
    assert_eq!(
        ValidatorLifecycle::apply_register_or_renew(&mut map, &w, 25_009, timestamp(25_100))
            .unwrap(),
        RegisterOutcome::NoChange
    );
    assert_eq!(map, before);
    assert!(!eligible(&map, &w, 25_010));
}

#[test]
fn renewal_exactly_at_exit_height_reactivates_with_correct_join() {
    for base in 24_000..25_000 {
        let mut map = state(base);
        let w = wallet(1);
        ValidatorLifecycle::apply_exit(&mut map, &w, base + 5).unwrap();
        assert_eq!(
            include(&mut map, &w, base + 5),
            RegisterOutcome::Reactivated
        );
        assert_eq!(map[&w].exit_height, None);
        assert_eq!(map[&w].join_height, base + 5);
        assert_eq!(map[&w].last_renew_height, base + 5);
    }
}

#[test]
fn duplicate_reactivation_event_is_no_change() {
    let mut map = state(25_000);
    let w = wallet(1);
    ValidatorLifecycle::apply_exit(&mut map, &w, 25_005).unwrap();
    assert_eq!(include(&mut map, &w, 25_006), RegisterOutcome::Reactivated);
    let once = map.clone();
    assert_eq!(include(&mut map, &w, 25_006), RegisterOutcome::NoChange);
    assert_eq!(map, once);
}

#[test]
fn ordinary_renewals_never_decrease_height_or_time_1000_sequences() {
    for seed in 1..=1000u64 {
        let mut random = seed;
        let mut m = record(25_000);
        let w = wallet(1);
        for step in 0..100 {
            let old = m.clone();
            let h = 24_990 + rng_next(&mut random) % 100;
            let ts = timestamp(24_990 + rng_next(&mut random) % 100);
            m.renew_or_reactivate(&w, h, ts).unwrap();
            assert!(
                m.last_renew_height >= old.last_renew_height,
                "seed={seed} step={step}"
            );
            assert!(m.last_renew_timestamp >= old.last_renew_timestamp);
            assert_eq!(m.join_height, old.join_height);
            assert_eq!(m.join_timestamp, old.join_timestamp);
            m.validate_invariants(&w).unwrap();
        }
    }
}

#[test]
fn successful_exit_changes_only_exit_field() {
    for mut initial in atomicity_states() {
        initial.exit_height = None;
        let mut after = initial.clone();
        assert!(after.mark_exit(&wallet(1), 25_005).unwrap());
        let mut expected = initial;
        expected.exit_height = Some(25_005);
        assert_eq!(after, expected);
    }
}

#[test]
fn exit_near_u64_max_preserves_atomicity_and_earliest_exit_rule() {
    for gap in 1..=1000 {
        let join = u64::MAX - gap;
        let mut m = ValidatorMeta::joined(join, TS).unwrap();
        let before = m.clone();
        assert!(m.mark_exit(&wallet(1), join).is_err());
        assert_eq!(m, before);
        assert!(m.mark_exit(&wallet(1), u64::MAX).unwrap());
        assert!(!m.mark_exit(&wallet(1), u64::MAX).unwrap());
        if gap > 1 {
            assert!(m.mark_exit(&wallet(1), join + 1).unwrap());
            assert_eq!(m.exit_height, Some(join + 1));
        }
    }
}

#[test]
fn renewal_near_u64_max_does_not_wrap_or_corrupt_metadata() {
    for gap in 1..=1000 {
        let mut m = ValidatorMeta::joined(u64::MAX - gap, TS).unwrap();
        assert_eq!(
            m.renew_or_reactivate(&wallet(1), u64::MAX, TS + 1).unwrap(),
            RegisterOutcome::Renewed
        );
        assert_eq!(m.last_renew_height, u64::MAX);
        assert_eq!(m.lease_expiry_height(cfg()), u64::MAX);
        m.validate_invariants(&wallet(1)).unwrap();
    }
}

#[test]
fn missing_wallet_exit_never_creates_records_over_1000_requests() {
    let mut map = state(25_000);
    let before = map.clone();
    for n in 2..=1001 {
        assert!(!ValidatorLifecycle::apply_exit(&mut map, &wallet(n), 25_005).unwrap());
        assert_eq!(map, before);
    }
}

#[test]
fn rejected_exit_isolated_from_other_validators_1000_cases() {
    let initial: BTreeMap<_, _> = (1..=20).map(|n| (wallet(n), record(25_000))).collect();
    for seed in 1..=1000 {
        let mut map = initial.clone();
        let target = wallet(1 + seed % 20);
        assert!(ValidatorLifecycle::apply_exit(&mut map, &target, 0).is_err());
        assert_eq!(map, initial, "seed={seed}");
    }
}

#[test]
fn decoded_snapshot_rejects_invalid_exit_without_mutation() {
    for initial in atomicity_states() {
        let original = BTreeMap::from([(wallet(1), initial)]);
        let bytes = postcard::to_allocvec(&original).unwrap();
        let mut decoded: BTreeMap<String, ValidatorMeta> = postcard::from_bytes(&bytes).unwrap();
        assert!(ValidatorLifecycle::apply_exit(&mut decoded, &wallet(1), 0).is_err());
        assert_eq!(decoded, original);
        ValidatorLifecycle::validate_map(&decoded).unwrap();
    }
}

#[test]
fn random_rejected_calls_do_not_change_valid_event_history_1000_seeds() {
    for seed in 1..=1000u64 {
        let mut random = seed;
        let mut noisy: BTreeMap<_, _> = (1..=20).map(|n| (wallet(n), record(25_000))).collect();
        let mut clean = noisy.clone();
        for h in 25_001..=25_100 {
            let w = wallet(1 + rng_next(&mut random) % 20);
            let before = noisy.clone();
            match rng_next(&mut random) % 3 {
                0 => assert!(ValidatorLifecycle::apply_exit(&mut noisy, &w, 0).is_err()),
                1 => assert!(
                    ValidatorLifecycle::apply_register_or_renew(&mut noisy, &w, h, 0).is_err()
                ),
                _ => assert!(
                    ValidatorLifecycle::apply_register_or_renew(&mut noisy, "bad", h, TS).is_err()
                ),
            }
            assert_eq!(noisy, before, "rejection seed={seed} h={h}");
            if rng_next(&mut random) % 3 == 0 {
                assert_eq!(
                    ValidatorLifecycle::apply_exit(&mut noisy, &w, h).unwrap(),
                    ValidatorLifecycle::apply_exit(&mut clean, &w, h).unwrap()
                );
            } else {
                assert_eq!(include(&mut noisy, &w, h), include(&mut clean, &w, h));
            }
            assert_eq!(noisy, clean, "history seed={seed} h={h}");
            ValidatorLifecycle::validate_map(&noisy).unwrap();
        }
    }
}

#[test]
fn every_truncated_nonempty_snapshot_is_rejected_by_decoder() {
    let map: BTreeMap<_, _> = (1..=6).map(|n| (wallet(n), record(25_000))).collect();
    let bytes = postcard::to_allocvec(&map).unwrap();
    for end in 0..bytes.len() {
        assert!(
            postcard::from_bytes::<BTreeMap<String, ValidatorMeta>>(&bytes[..end]).is_err(),
            "length={end}"
        );
    }
    assert_eq!(
        postcard::from_bytes::<BTreeMap<String, ValidatorMeta>>(&bytes).unwrap(),
        map
    );
}

#[test]
fn rejected_operation_order_is_irrelevant_to_resulting_state() {
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for initial in atomicity_states() {
        let original = BTreeMap::from([(wallet(1), initial)]);
        for order in orders {
            let mut map = original.clone();
            for op in order {
                match op {
                    0 => assert!(ValidatorLifecycle::apply_exit(&mut map, &wallet(1), 0).is_err()),
                    1 => assert!(
                        ValidatorLifecycle::apply_register_or_renew(
                            &mut map,
                            &wallet(1),
                            25_010,
                            0
                        )
                        .is_err()
                    ),
                    _ => assert!(ValidatorLifecycle::apply_exit(&mut map, "bad", 25_010).is_err()),
                }
                assert_eq!(map, original);
            }
        }
    }
}

// Actual proptest properties with shrinking. 25 x 50,000 = 1,250,000
// configured successful generated cases (additional executions may occur while
// shrinking failures). These are state transitions, NOT real chain blocks.
// Off disables saved regression seeds as requested; retain failing output.
mod generated_properties {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};

    proptest! {
        #![proptest_config(Config {
            cases: 50_000,
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            .. Config::default()
        })]

        #[test]
        fn prop_rejected_first_exit_preserves_record(join in 1u64..2_000_000, raw in any::<u64>()) {
            let mut m = ValidatorMeta::joined(join, TS).unwrap(); let before = m.clone();
            let invalid = raw % (join+1);
            prop_assert!(m.mark_exit(&wallet(1), invalid).is_err());
            prop_assert_eq!(m, before);
        }

        #[test]
        fn prop_rejected_earlier_exit_preserves_record(join in 1u64..2_000_000, raw in any::<u64>()) {
            let mut m = ValidatorMeta::joined(join, TS).unwrap();
            m.mark_exit(&wallet(1), join+10).unwrap(); let before = m.clone();
            prop_assert!(m.mark_exit(&wallet(1), raw % (join+1)).is_err());
            prop_assert_eq!(m, before);
        }

        #[test]
        fn prop_later_exit_is_noop(base in 1_000_000u64..2_000_000, extra in 0u64..1000) {
            let mut m = record(base); m.mark_exit(&wallet(1), base+1).unwrap();
            let before = m.clone();
            prop_assert!(!m.mark_exit(&wallet(1), base+1+extra).unwrap());
            prop_assert_eq!(m, before);
        }

        #[test]
        fn prop_valid_earlier_exit_changes_only_exit(base in 1_000_000u64..2_000_000, delta in 1u64..1000) {
            let mut m = record(base); m.mark_exit(&wallet(1), base+1000).unwrap();
            let mut expected = m.clone(); expected.exit_height = Some(base+delta);
            prop_assert!(m.mark_exit(&wallet(1), base+delta).unwrap());
            prop_assert_eq!(m, expected);
        }

        #[test]
        fn prop_malformed_wallet_exit_preserves_map(base in 1_000_000u64..2_000_000, length in 0usize..128) {
            let mut map = state(base); let before = map.clone();
            let invalid = "r".repeat(length);
            prop_assert!(ValidatorLifecycle::apply_exit(&mut map, &invalid, base+1).is_err());
            prop_assert_eq!(map, before);
        }

        #[test]
        fn prop_bad_timestamp_renewal_preserves_active_or_exited(base in 1_000_000u64..2_000_000, exited in any::<bool>(), ts in 0u64..946_684_800) {
            let mut map = state(base); let w = wallet(1);
            if exited { ValidatorLifecycle::apply_exit(&mut map, &w, base+1).unwrap(); }
            let before = map.clone();
            prop_assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &w, base+2, ts).is_err());
            prop_assert_eq!(map, before);
        }

        #[test]
        fn prop_bad_timestamp_cannot_insert(base in 1_000_000u64..2_000_000, ts in 0u64..946_684_800) {
            let mut map = BTreeMap::new();
            prop_assert!(ValidatorLifecycle::apply_register_or_renew(&mut map, &wallet(1), base, ts).is_err());
            prop_assert!(map.is_empty());
        }

        #[test]
        fn prop_corrupt_existing_record_rejected_without_further_change(base in 1_000_000u64..2_000_000, which in 0u8..3) {
            let mut m = record(base);
            match which { 0 => m.exit_height = Some(0), 1 => m.last_renew_height = 0, _ => m.join_timestamp = 0 }
            let before = m.clone();
            prop_assert!(m.renew_or_reactivate(&wallet(1), base+7, timestamp(base+7)).is_err());
            prop_assert_eq!(&m, &before);
            prop_assert!(m.mark_exit(&wallet(1), base+1).is_err());
            prop_assert_eq!(m, before);
        }

        #[test]
        fn prop_duplicate_renewal_is_idempotent(base in 1_000_000u64..2_000_000, delta in 1u64..1000) {
            let mut map = state(base); let w = wallet(1);
            include(&mut map, &w, base+delta); let once = map.clone();
            prop_assert_eq!(include(&mut map, &w, base+delta), RegisterOutcome::NoChange);
            prop_assert_eq!(map, once);
        }

        #[test]
        fn prop_duplicate_exit_is_idempotent(base in 1_000_000u64..2_000_000, delta in 1u64..1000) {
            let mut map = state(base); let w = wallet(1);
            prop_assert!(ValidatorLifecycle::apply_exit(&mut map, &w, base+delta).unwrap());
            let once = map.clone();
            prop_assert!(!ValidatorLifecycle::apply_exit(&mut map, &w, base+delta).unwrap());
            prop_assert_eq!(map, once);
        }

        #[test]
        fn prop_ordinary_renewal_height_and_time_are_monotonic(base in 1_000_000u64..2_000_000, height_offset in 0u64..200, time_offset in 0u64..200) {
            let mut m = record(base); let before = m.clone();
            m.renew_or_reactivate(&wallet(1), base-100+height_offset, timestamp(base-100+time_offset)).unwrap();
            prop_assert!(m.last_renew_height >= before.last_renew_height);
            prop_assert!(m.last_renew_timestamp >= before.last_renew_timestamp);
            prop_assert_eq!(m.join_height, before.join_height);
            prop_assert_eq!(m.join_timestamp, before.join_timestamp);
            prop_assert!(m.validate_invariants(&wallet(1)).is_ok());
        }

        #[test]
        fn prop_timestamp_update_alone_cannot_extend_lease(base in 1_000_000u64..2_000_000, extra in 1u64..10000) {
            let c = cfg(); let mut m = record(base); let expiry = m.lease_expiry_height(c);
            m.renew_or_reactivate(&wallet(1), base, timestamp(base)+extra).unwrap();
            prop_assert_eq!(m.lease_expiry_height(c), expiry);
            prop_assert!(!m.is_proposable_at(expiry+1, c));
        }

        #[test]
        fn prop_renewal_at_last_valid_height_preserves_next_height(base in 1_000_000u64..2_000_000) {
            let _ = cfg(); let w = wallet(1); let mut map = state(base);
            prop_assert!(eligible(&map, &w, base+15));
            include(&mut map, &w, base+15);
            prop_assert!(eligible(&map, &w, base+16));
        }

        #[test]
        fn prop_no_renewal_means_no_implicit_recovery(base in 1_000_000u64..2_000_000, overdue in 16u64..1000) {
            let _ = cfg(); let map = state(base);
            prop_assert!(ValidatorLifecycle::proposable_wallets_at(&map, base+overdue).unwrap().is_empty());
        }

        #[test]
        fn prop_expiry_boundary_for_variable_lease(base in 1_000_000u64..2_000_000, lease in 1u64..1_000_001) {
            let c = ValidatorLifecycleConfig { lease_blocks: lease, activation_delay_blocks: 0, reward_delay_blocks: 0 };
            prop_assert!(c.validate().is_ok()); let m = record(base);
            prop_assert!(m.is_proposable_at(base+lease, c));
            prop_assert!(!m.is_proposable_at(base+lease+1, c));
        }

        #[test]
        fn prop_height_translation_preserves_membership(shift in 1_000_000u64..2_000_000, h in 80u64..130, exited in any::<bool>()) {
            let c = cfg(); let mut a = record(100); a.join_height = 90;
            if exited { a.exit_height = Some(110); }
            let mut b = a.clone(); b.join_height += shift; b.last_renew_height += shift;
            b.exit_height = b.exit_height.map(|x| x+shift);
            prop_assert_eq!(a.is_proposable_at(h,c), b.is_proposable_at(h+shift,c));
        }

        #[test]
        fn prop_increasing_lease_cannot_remove_membership(lease in 1u64..1000, extension in 1u64..1000, age in 0u64..2001) {
            let a = ValidatorLifecycleConfig { lease_blocks: lease, activation_delay_blocks: 0, reward_delay_blocks: 0 };
            let mut b = a; b.lease_blocks += extension;
            let m = record(1_000_000);
            prop_assert!(!m.is_proposable_at(1_000_000+age,a) || m.is_proposable_at(1_000_000+age,b));
        }

        #[test]
        fn prop_rejected_call_sequence_matches_clean_history(base in 1_000_000u64..2_000_000, operations in proptest::collection::vec(0u8..3, 1..9)) {
            let mut noisy = state(base); let mut clean = noisy.clone(); let w = wallet(1);
            for (i,op) in operations.iter().enumerate() {
                let h = base+i as u64+1;
                match op {
                    0 => prop_assert!(ValidatorLifecycle::apply_exit(&mut noisy,&w,0).is_err()),
                    1 => prop_assert!(ValidatorLifecycle::apply_register_or_renew(&mut noisy,&w,h,0).is_err()),
                    _ => prop_assert!(ValidatorLifecycle::apply_exit(&mut noisy,"invalid",h).is_err()),
                }
                prop_assert_eq!(&noisy,&clean);
                include(&mut noisy,&w,h); include(&mut clean,&w,h);
            }
            prop_assert_eq!(noisy,clean);
        }

        #[test]
        fn prop_reactivation_resets_nonfounder_activation(base in 1_000_000u64..2_000_000, wait in 1u64..100) {
            let c=cfg(); let w=wallet(1); let mut map=state(base);
            ValidatorLifecycle::apply_exit(&mut map,&w,base+1).unwrap();
            let h=base+1+wait;
            prop_assert_eq!(include(&mut map,&w,h),RegisterOutcome::Reactivated);
            prop_assert_eq!(map[&w].join_height,h);
            prop_assert_eq!(map[&w].exit_height,None);
            if c.activation_delay_blocks>0 { prop_assert!(!eligible(&map,&w,h)); }
            prop_assert_eq!(eligible(&map,&w,h+c.activation_delay_blocks),c.activation_delay_blocks<=c.lease_blocks);
        }

        #[test]
        fn prop_pre_exit_renewal_cannot_cancel_future_exit(base in 1_000_000u64..2_000_000, before in 0u64..10) {
            let mut map=state(base);let w=wallet(1);
            ValidatorLifecycle::apply_exit(&mut map,&w,base+10).unwrap();let snapshot=map.clone();
            prop_assert_eq!(include(&mut map,&w,base+before),RegisterOutcome::NoChange);
            prop_assert_eq!(map,snapshot);
        }

        #[test]
        fn prop_snapshot_roundtrip_preserves_rejection_atomicity(base in 1_000_000u64..2_000_000, exited in any::<bool>()) {
            let w=wallet(1);let mut original=state(base);
            if exited { ValidatorLifecycle::apply_exit(&mut original,&w,base+5).unwrap(); }
            let bytes=postcard::to_allocvec(&original).unwrap();
            let mut restored:BTreeMap<String,ValidatorMeta>=postcard::from_bytes(&bytes).unwrap();
            prop_assert!(ValidatorLifecycle::apply_exit(&mut restored,&w,0).is_err());
            prop_assert_eq!(&restored,&original);
            prop_assert_eq!(postcard::to_allocvec(&restored).unwrap(),bytes);
        }

        #[test]
        fn prop_independent_renewal_order_commutes(base in 1_000_000u64..2_000_000, first in 1u64..100, second in 1u64..100) {
            let mut a=BTreeMap::from([(wallet(1),record(base)),(wallet(2),record(base))]);let mut b=a.clone();
            include(&mut a,&wallet(1),base+first);include(&mut a,&wallet(2),base+second);
            include(&mut b,&wallet(2),base+second);include(&mut b,&wallet(1),base+first);
            prop_assert_eq!(a,b);
        }

        #[test]
        fn prop_older_registration_cannot_roll_back_current_record(base in 1_000_000u64..2_000_000, behind in 1u64..10000) {
            let mut map=state(base);let before=map.clone();
            prop_assert_eq!(include(&mut map,&wallet(1),base-behind),RegisterOutcome::NoChange);
            prop_assert_eq!(map,before);
        }

        #[test]
        fn prop_expiry_uses_saturation_not_wrapping(last in 1u64..=u64::MAX, lease in 1u64..1_000_001) {
            let c=ValidatorLifecycleConfig{lease_blocks:lease,activation_delay_blocks:0,reward_delay_blocks:0};
            let m=ValidatorMeta{join_height:1,join_timestamp:TS,last_renew_height:last,last_renew_timestamp:TS,exit_height:None};
            // Widened independent arithmetic oracle, not the production helper.
            let expected=(u128::from(last)+u128::from(lease)).min(u128::from(u64::MAX)) as u64;
            prop_assert_eq!(m.lease_expiry_height(c),expected);
            prop_assert!(m.within_lease_at(last,c));
        }

        #[test]
        fn prop_bounded_delivery_faults_preserve_eligible_survivor(base in 1_000_000u64..2_000_000, failures in 0u64..9, delay_raw in 0u64..9) {
            let _=cfg();let w=wallet(1);let mut map=state(base);
            let delay=delay_raw%(9-failures);
            let inclusion=base+FIRST_ATTEMPT_AGE+failures+delay;
            for h in base+1..=base+16 {
                prop_assert!(eligible(&map,&w,h),"base={} failures={} delay={} h={}",base,failures,delay,h);
                if h==inclusion { include(&mut map,&w,h); }
            }
            prop_assert_eq!(map[&w].last_renew_height,inclusion);
            // Scheduled delivery guarantee only: no real mempool/network/crash.
        }
    }
}
