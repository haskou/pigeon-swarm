// SPDX-License-Identifier: AGPL-3.0-only
//! The two settings of the proof exchange (ADR 0034 sections 2.4, 2.7 and 5,
//! V3 and V4): `--accepted-pow-difficulty` (bits, the
//! floor 28 to the ceiling 40, default the floor) and `--proof-deadline-secs`
//! (1 to 30, default 5). Zero, one below and one above each bound are refused
//! at start (`Config::validate`); the accessor gives the typed policy. The
//! bounds and the defaults are constants that a generated mutant does not
//! change.

use std::time::Duration;

use pigeon_crypto::node_pow::PowDifficulty;

use super::test_support::parse;

fn refusal(args: &[&str]) -> Result<(), String> {
    parse(args).validate()
}

#[test]
fn the_defaults_are_the_floor_and_five_seconds() {
    let config = parse(&[]);
    assert_eq!(config.validate(), Ok(()));
    let policy = config.node_proof_policy();
    assert!(policy.is_ok(), "{policy:?}");
    let policy = policy.unwrap();
    assert_eq!(policy.accepted, PowDifficulty::FLOOR);
    assert_eq!(policy.accepted.bits(), 28);
    assert_eq!(policy.deadline, Duration::from_secs(5));
}

#[test]
fn the_accepted_difficulty_is_taken_at_both_bounds() {
    for bits in ["28", "40"] {
        let config = parse(&["--accepted-pow-difficulty", bits]);
        assert_eq!(config.validate(), Ok(()), "{bits}");
        assert_eq!(
            config
                .node_proof_policy()
                .ok()
                .map(|policy| policy.accepted.bits().to_string()),
            Some(bits.to_owned())
        );
    }
}

#[test]
fn the_accepted_difficulty_is_refused_at_zero_one_below_the_floor_and_one_above_the_ceiling() {
    for bits in ["0", "27", "41"] {
        assert_eq!(
            refusal(&["--accepted-pow-difficulty", bits]),
            Err(String::from("--accepted-pow-difficulty must be 28 to 40")),
            "{bits}"
        );
        assert!(
            parse(&["--accepted-pow-difficulty", bits])
                .node_proof_policy()
                .is_err(),
            "{bits}"
        );
    }
}

#[test]
fn the_deadline_is_taken_at_both_bounds() {
    for (secs, expected) in [("1", 1_u64), ("30", 30)] {
        let config = parse(&["--proof-deadline-secs", secs]);
        assert_eq!(config.validate(), Ok(()), "{secs}");
        assert_eq!(
            config
                .node_proof_policy()
                .ok()
                .map(|policy| policy.deadline),
            Some(Duration::from_secs(expected))
        );
    }
}

#[test]
fn the_deadline_is_refused_at_zero_and_one_above_thirty() {
    for secs in ["0", "31"] {
        assert_eq!(
            refusal(&["--proof-deadline-secs", secs]),
            Err(String::from("--proof-deadline-secs must be 1 to 30")),
            "{secs}"
        );
    }
}
