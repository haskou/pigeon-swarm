// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded uniform draw of ADR 0013 rows 32 to 34: the zone arithmetic,
//! the known answers of `tests/vectors/uniform_below.txt` (made by
//! `uniform_below_oracle.py`, Python `hmac` and `hashlib`, outside this
//! crate), the rejection of a try in the zone, the counter per try, the one
//! process state behind the public entry and the aborting path of a broken
//! generator. The planted `R` feeds the real HKDF-SHA-256 path; nothing is
//! mocked.

use std::collections::BTreeSet;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::mothers::doubles::UnknownMemory;
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::kdf::UnlockBudget;
use crate::kdf::cost::test_cost;
use crate::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only_ungated,
};
use crate::password::Password;
use crate::random::HedgeDomain;
use crate::random::tests::{counting, kat, unhex, with_planted_r};

/// The known answers, one `key = value` row each.
const VECTORS: &str = include_str!("../../../tests/vectors/uniform_below.txt");
/// The start time of every vector context (`uniform_below_oracle.py`).
const START_MILLIS: u64 = 1_700_000_000_000;
/// The rows of each use in the vector file, in the order of [`UniformUse::ALL`].
const VECTOR_NAMES: [&str; 4] = [
    "rotation-delay",
    "recheck-interval",
    "recheck-node",
    "outbox-retry-jitter",
];
/// How long a test waits for a draw before it fails. A draw whose loop never
/// accepts (a context repeated under a constant `R`, or a broken zone or
/// rejection test) would otherwise hang the test run; the slowest draw test
/// (T10, with its root key) takes about 0.1 s.
const DRAW_DEADLINE: Duration = Duration::from_secs(5);

impl UniformUse {
    /// Every use, in the order of the ADR 0013 rows. Checked against the enum
    /// by [`UniformUse::position`] and T9.
    const ALL: [Self; 4] = [
        Self::RotationDelay,
        Self::RecheckInterval,
        Self::RecheckNode,
        Self::OutboxRetryJitter,
    ];

    /// The index of this use in [`UniformUse::ALL`]. The `match` has no
    /// catch-all arm, so a new variant does not build until it is given its
    /// place here, next to `ALL`, and T9 fails until `ALL` holds it there.
    const fn position(self) -> usize {
        match self {
            Self::RotationDelay => 0,
            Self::RecheckInterval => 1,
            Self::RecheckNode => 2,
            Self::OutboxRetryJitter => 3,
        }
    }
}

/// The value of row `key` of the vector file.
fn vector(key: &str) -> &'static str {
    let prefix = format!("{key} = ");
    let mut rows = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    value
}

fn vector_u64(key: &str) -> u64 {
    vector(key).parse().expect("a decimal u64")
}

fn bound(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("a non-zero bound")
}

/// `HK` of the root key 20 21 .. 3f, as the oracle derives it.
fn vector_hedge_key() -> hedge::HedgeKey {
    hedge::HedgeKey::from_test_bytes(unhex(vector("hedge-key")))
}

/// `2^64 mod n`, in 128-bit arithmetic.
fn zone_by_u128(n: u64) -> u64 {
    u64::try_from((1_u128 << 64) % u128::from(n)).expect("below n")
}

/// The counter the next value of `purpose` would take in `state`.
fn next_counter(state: &ProcessState, purpose: UniformUse) -> u64 {
    state
        .next_context(purpose.domain(), &clock_at_millis(START_MILLIS))
        .expect("context")
        .parts()
        .1
}

/// Runs `body`, which enters the draw loop, in its own thread and returns its
/// value; fails the test at [`DRAW_DEADLINE`] if the loop never leaves. The
/// planted `R` is per thread, so `body` plants its own. A thread left in its
/// loop ends with the test process (nextest runs one test per process).
fn within_deadline<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _receiver_gone = sender.send(body());
    });
    receiver
        .recv_timeout(DRAW_DEADLINE)
        .expect("the draw returns before the deadline")
}

/// T1: at a bound of `2^k` the zone is empty, so even `u64::MAX` is accepted.
#[test]
fn a_power_of_two_bound_has_an_empty_zone_and_accepts_every_value() {
    for n in [1, 2, 1 << 32, 1 << 63] {
        let zone = rejection_zone(bound(n));
        assert_eq!(zone, 0, "bound {n}");
        assert_eq!(zone, zone_by_u128(n), "bound {n}");
        assert_eq!(
            reduce_or_reject(u64::MAX, bound(n), zone),
            Some(u64::MAX % n),
            "bound {n}"
        );
    }
}

/// T2: at `2^k + 1` and at `u64::MAX` the zone is `2^64 mod n`; the largest
/// accepted value is `u64::MAX - zone`, and the one above it is rejected.
#[test]
fn the_zone_is_two_to_the_64_mod_n_and_its_first_value_is_rejected() {
    for (n, expected_zone) in [
        (3, 1),
        ((1 << 32) + 1, 1),
        ((1 << 63) + 1, (1 << 63) - 1),
        (u64::MAX, 1),
    ] {
        let zone = rejection_zone(bound(n));
        assert_eq!(zone, expected_zone, "bound {n}");
        assert_eq!(zone, zone_by_u128(n), "bound {n}");
        let last_accepted = u64::MAX - zone;
        assert_eq!(
            reduce_or_reject(last_accepted, bound(n), zone),
            Some(last_accepted % n),
            "bound {n}"
        );
        assert_eq!(
            reduce_or_reject(last_accepted + 1, bound(n), zone),
            None,
            "bound {n}"
        );
        assert_eq!(
            reduce_or_reject(u64::MAX, bound(n), zone),
            None,
            "bound {n}"
        );
    }
}

/// T3: bound 1 gives 0 and still draws one try (the counter moves by one).
#[test]
fn bound_one_gives_zero_after_one_try() {
    let (drawn, counter) = within_deadline(|| {
        let state = ProcessState::new();
        let drawn = uniform_below_in(
            &state,
            UniformUse::RecheckNode,
            NonZeroU64::MIN,
            &vector_hedge_key(),
            &clock_at_millis(START_MILLIS),
        );
        (drawn, next_counter(&state, UniformUse::RecheckNode))
    });
    assert_eq!(drawn, Ok(0));
    assert_eq!(counter, 1);
}

/// T4: each use against the oracle: `HK` of the root key 20 21 .. 3f (the
/// same row as `hedge_kat.txt`), `R` = 40 41 .. 5f, start time 1700000000000,
/// counter 0: the 8 output bytes, their big-endian value and the result.
#[test]
fn every_use_matches_its_python_known_answer() {
    let hedge_key = vector_hedge_key();
    assert_eq!(
        hedge_key.test_bytes(),
        &kat::<32>("hedge-key"),
        "one HK in both vector files"
    );
    let clock = clock_at_millis(START_MILLIS);
    for (purpose, name) in UniformUse::ALL.into_iter().zip(VECTOR_NAMES) {
        let okm: [u8; 8] = unhex(vector(&format!("{name}.okm")));
        let expected_x = vector_u64(&format!("{name}.x"));
        assert_eq!(
            expected_x.to_be_bytes(),
            okm,
            "{name}: x is okm read big-endian"
        );
        let x = with_planted_r(counting(0x40), || {
            one_try(&ProcessState::new(), purpose, &hedge_key, &clock)
        });
        assert_eq!(x, Ok(expected_x), "{name}");
        let n = bound(vector_u64(&format!("{name}.bound")));
        let drawn = within_deadline(move || {
            with_planted_r(counting(0x40), || {
                let clock = clock_at_millis(START_MILLIS);
                uniform_below_in(
                    &ProcessState::new(),
                    purpose,
                    n,
                    &vector_hedge_key(),
                    &clock,
                )
            })
        });
        assert_eq!(drawn, Ok(vector_u64(&format!("{name}.result"))), "{name}");
    }
}

/// T5: under a constant `R` whose first try falls in the zone (bound
/// `2^63 + 1`, zone `2^63 - 1`), the result is the reduction of the second
/// try, made with the next counter; the counter moved twice. A draw that
/// repeats its context never leaves its loop and fails at the deadline.
#[test]
fn a_try_in_the_zone_is_rejected_and_the_next_counter_is_drawn() {
    let n = bound(vector_u64("reject.bound"));
    let r: [u8; 32] = unhex(vector("reject.r"));
    let first_x = vector_u64("reject.try0.x");
    assert_eq!(
        reduce_or_reject(first_x, n, rejection_zone(n)),
        None,
        "the first try is in the zone"
    );
    let hedge_key = vector_hedge_key();
    let (drawn, counter) = within_deadline(move || {
        let state = ProcessState::new();
        let clock = clock_at_millis(START_MILLIS);
        let drawn = with_planted_r(r, || {
            uniform_below_in(&state, UniformUse::RotationDelay, n, &hedge_key, &clock)
        });
        (drawn, next_counter(&state, UniformUse::RotationDelay))
    });
    assert_eq!(drawn, Ok(vector_u64("reject.result")));
    assert_eq!(drawn, Ok(vector_u64("reject.try1.x") % n.get()));
    assert_eq!(counter, 2, "two tries, two counter values");
}

/// T6 (ADR 0013 sections 3.6 and 3.7): an all-zero `R` inside a uniform draw
/// aborts the process with the one fixed line; no value and no error return.
#[test]
fn an_all_zero_r_aborts_the_draw() {
    // Its own start: the child must abort, and this crate has no edge to
    // `pigeon-test-support` (ADR 0004 section 9).
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "random::uniform::tests::abort_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_VARIABLE, "zero-r")
        .output()
        .expect("the test binary runs");
    assert!(!output.status.success(), "the process went on");
    assert_ne!(output.status.code(), Some(101), "an abort, not a panic");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the operating-system random generator failed"),
        "{stderr}"
    );
}

/// The child side of T6: does nothing unless the parent set the variable.
const CHILD_VARIABLE: &str = "PIGEON_UNIFORM_ABORT_CHILD";

#[test]
fn abort_child() {
    if std::env::var(CHILD_VARIABLE).as_deref() != Ok("zero-r") {
        return;
    }
    let _drawn = with_planted_r([0; 32], || {
        uniform_below_in(
            &ProcessState::new(),
            UniformUse::RotationDelay,
            bound(7),
            &vector_hedge_key(),
            &clock_at_millis(START_MILLIS),
        )
    });
    // Reaching this line means the process was not stopped.
    std::process::exit(0);
}

/// T7: under a constant `R`, two draws of one use in one process differ (the
/// counter is in the context).
#[test]
fn a_constant_r_still_gives_two_different_draws() {
    let (first, second) = within_deadline(|| {
        let state = ProcessState::new();
        let clock = clock_at_millis(START_MILLIS);
        let hedge_key = vector_hedge_key();
        with_planted_r(counting(0x40), || {
            let n = bound(u64::MAX);
            (
                uniform_below_in(&state, UniformUse::RotationDelay, n, &hedge_key, &clock),
                uniform_below_in(&state, UniformUse::RotationDelay, n, &hedge_key, &clock),
            )
        })
    });
    assert!(first.is_ok() && second.is_ok());
    assert_ne!(first, second);
}

/// T8: the three uses under the same `R`, `HK` and context give three
/// different outputs (the domain separates them).
#[test]
fn the_three_uses_give_three_different_outputs() {
    let clock = clock_at_millis(START_MILLIS);
    let hedge_key = vector_hedge_key();
    let outputs: BTreeSet<u64> = UniformUse::ALL
        .into_iter()
        .map(|purpose| {
            with_planted_r(counting(0x40), || {
                one_try(&ProcessState::new(), purpose, &hedge_key, &clock).expect("try")
            })
        })
        .collect();
    assert_eq!(outputs.len(), UniformUse::ALL.len());
}

/// T9: `ALL` lists every use once, each at the place the exhaustive
/// `position` gives it, and every use has its own registered
/// `pigeon.random.*.v1` domain.
#[test]
fn every_use_has_its_own_random_domain() {
    for purpose in UniformUse::ALL {
        assert_eq!(UniformUse::ALL[purpose.position()], purpose, "{purpose:?}");
    }
    let positions: Vec<usize> = UniformUse::ALL
        .into_iter()
        .map(UniformUse::position)
        .collect();
    assert_eq!(positions, (0..UniformUse::ALL.len()).collect::<Vec<_>>());
    let domains: BTreeSet<HedgeDomain> = UniformUse::ALL
        .into_iter()
        .map(UniformUse::domain)
        .collect();
    assert_eq!(domains.len(), UniformUse::ALL.len());
    // Each use is its own row of the hedged table, none of them `HK` itself.
    let expected: BTreeSet<HedgeDomain> = [
        HedgeDomain::RotationDelay,
        HedgeDomain::RecheckInterval,
        HedgeDomain::RecheckNode,
        HedgeDomain::OutboxRetryJitter,
    ]
    .into();
    assert_eq!(domains, expected);
}

/// A real root key, wrapped at the test cost (16 MiB Argon2id).
fn real_root_key() -> RootKey {
    // A memory port that knows nothing (the test cost ignores it).
    let (probe, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stopped(),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &probe,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: test_cost::policy(),
    };
    let password = Password::for_set("a uniform draw password").expect("a valid test password");
    create_password_only_ungated(&password, &environment)
        .expect("root key")
        .0
}

/// T10: 10 000 real draws through the public entry stay below their bound,
/// at a small bound (where every value shows up) and at the bound with the
/// largest zone.
#[test]
fn ten_thousand_real_draws_stay_below_the_bound() {
    let n = (1 << 63) + 1;
    let (small, large) = within_deadline(move || {
        let root_key = real_root_key();
        let clock = clock_at_millis(START_MILLIS);
        let draws = |purpose, bound_value| -> Vec<u64> {
            (0..10_000)
                .map(|_| {
                    uniform_below(purpose, bound(bound_value), &root_key, &clock).expect("draw")
                })
                .collect()
        };
        (
            draws(UniformUse::RecheckNode, 7),
            draws(UniformUse::RotationDelay, n),
        )
    });
    assert!(small.iter().all(|&drawn| drawn < 7), "a draw at or above 7");
    let seen: BTreeSet<u64> = small.into_iter().collect();
    assert_eq!(seen.len(), 7, "every value below 7 shows up");
    assert!(
        large.iter().all(|&drawn| drawn < n),
        "a draw at or above {n}"
    );
}

/// T11: the public entry draws through the one process state. Under a
/// constant `R`, two calls for one use give two different values, because the
/// second call takes the next counter of the shared domain. A state made per
/// call would start every call at counter 0 and repeat the value, so under a
/// repeating operating system generator (the case the hedge exists for, ADR
/// 0013 section 3.2) every mailbox of a device would get the same rotation
/// delay (spec §4.5.7).
#[test]
fn two_public_draws_under_one_constant_r_differ() {
    let (first, second) = within_deadline(|| {
        let root_key = real_root_key();
        let clock = clock_at_millis(START_MILLIS);
        let n = bound(u64::MAX);
        with_planted_r(counting(0x40), || {
            (
                uniform_below(UniformUse::RotationDelay, n, &root_key, &clock).expect("first draw"),
                uniform_below(UniformUse::RotationDelay, n, &root_key, &clock)
                    .expect("second draw"),
            )
        })
    });
    assert_ne!(first, second);
}

/// T12: known answers of the zone and of the accept test, at fixed bounds and
/// at the values on both sides of the zone edge. Each row is `n`, the zone
/// `2^64 mod n`, the last accepted value `2^64 - 1 - zone` reduced mod `n`,
/// and the result for `u64::MAX`. Derived by hand in modular arithmetic, and
/// checked with Python's unbounded integers (`2**64 % n`):
/// - `2^k` (1, 2, `2^32`, `2^63`) divides `2^64`: zone 0, `u64::MAX` is
///   accepted and gives `2^k - 1`;
/// - 3: `2^64 = 4^32 = 1 (mod 3)`, zone 1, last accepted `2^64 - 2 = 2`;
/// - 7: `2^3 = 1 (mod 7)` and `64 = 3 * 21 + 1`, so `2^64 = 2`, zone 2, last
///   accepted `2^64 - 3 = 6`;
/// - `2^32 + 1`: `2^32 = -1`, so `2^64 = 1`, zone 1, last accepted
///   `2^64 - 2 = -1 = 2^32`;
/// - `2^63 + 1`: `2^64 = 2n - 2`, zone `n - 2 = 2^63 - 1`, last accepted
///   `2^63`, which is below `n` and so its own residue;
/// - `2^64 - 1`: `2^64 = 1`, zone 1, last accepted `2^64 - 2 = n - 1`;
/// - 169 201 (the widest rotation-delay range, in seconds): zone 113 306 and
///   last accepted residue 169 200, from Python.
///
/// Below the edge every value is accepted (0 gives 0, `n - 1` gives itself);
/// from the edge up every value is rejected.
#[test]
fn the_zone_and_the_accept_test_match_their_known_answers() {
    const MAX: u64 = u64::MAX;
    let rows: [(u64, u64, u64, Option<u64>); 10] = [
        (1, 0, 0, Some(0)),
        (2, 0, 1, Some(1)),
        (3, 1, 2, None),
        (7, 2, 6, None),
        (1 << 32, 0, (1 << 32) - 1, Some((1 << 32) - 1)),
        ((1 << 32) + 1, 1, 1 << 32, None),
        (1 << 63, 0, (1 << 63) - 1, Some((1 << 63) - 1)),
        ((1 << 63) + 1, (1 << 63) - 1, 1 << 63, None),
        (MAX, 1, MAX - 1, None),
        (169_201, 113_306, 169_200, None),
    ];
    for (n, zone, last_residue, at_max) in rows {
        let nonzero = bound(n);
        assert_eq!(rejection_zone(nonzero), zone, "zone of {n}");
        let edge = MAX - zone;
        assert_eq!(reduce_or_reject(0, nonzero, zone), Some(0), "0, bound {n}");
        assert_eq!(
            reduce_or_reject(n - 1, nonzero, zone),
            Some(n - 1),
            "n - 1, bound {n}"
        );
        assert_eq!(
            reduce_or_reject(edge, nonzero, zone),
            Some(last_residue),
            "last accepted, bound {n}"
        );
        if zone > 0 {
            assert_eq!(
                reduce_or_reject(edge + 1, nonzero, zone),
                None,
                "edge, bound {n}"
            );
        }
        assert_eq!(
            reduce_or_reject(MAX, nonzero, zone),
            at_max,
            "u64::MAX, bound {n}"
        );
    }
}
