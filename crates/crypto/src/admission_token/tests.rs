// SPDX-License-Identifier: AGPL-3.0-only
//! The admission token (ADR 0021 section 2.3.1, ADR 0013 row 45): the known
//! answer of its stored form, its printed form and its wire form. That the
//! two token types have no `Debug`, `Display`, `Clone`, `PartialEq` or
//! `Serialize` is held by `tests/ui/fail/admission_token_*.rs`.

use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::random::tests::{node_secret_of, with_planted_r};

/// The bytes `0, 1, .., 31` as the printed form writes them.
const COUNTING_PRINTED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// `SHA-256("pigeon.admission-token.v1" || 0x00 0x01 .. 0x1f)`, computed
/// outside this crate: `printf 'pigeon.admission-token.v1'` followed by the 32
/// bytes, piped to `openssl dgst -sha256` (OpenSSL 3), and `hashlib.sha256` of
/// Python 3.
const COUNTING_HASH: &str = "1424ef21b1f1fab05fca0a3682d4ab458c26c97399e7bbe748ab6154b8e1417f";

fn counting_token() -> AdmissionToken {
    AdmissionToken::from_printed(COUNTING_PRINTED).expect("the counting token is well formed")
}

fn hash_text(hash: &AdmissionTokenHash) -> String {
    crate::hex::encode(hash.as_bytes())
}

#[test]
fn the_admission_token_hash_matches_its_known_answer_vector() {
    assert_eq!(hash_text(&counting_token().hash()), COUNTING_HASH);
}

#[test]
fn the_admission_token_hash_is_not_the_hash_of_the_token_alone() {
    // `SHA-256` of the 32 bytes without the prefix, computed outside the crate.
    let without_prefix = "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd";
    assert_ne!(hash_text(&counting_token().hash()), without_prefix);
}

#[test]
fn a_printed_token_round_trips_and_other_forms_are_refused() {
    let token = counting_token();
    assert_eq!(token.to_printed().as_str(), COUNTING_PRINTED);
    let upper = COUNTING_PRINTED.to_uppercase();
    let cases = [
        (&COUNTING_PRINTED[..63], AdmissionTokenError::PrintedLength),
        (
            &format!("{COUNTING_PRINTED}0"),
            AdmissionTokenError::PrintedLength,
        ),
        ("", AdmissionTokenError::PrintedLength),
        (&upper, AdmissionTokenError::PrintedDigit),
        (
            &format!("g{}", &COUNTING_PRINTED[1..]),
            AdmissionTokenError::PrintedDigit,
        ),
        (
            &format!("{} ", &COUNTING_PRINTED[..63]),
            AdmissionTokenError::PrintedDigit,
        ),
    ];
    for (text, error) in cases {
        assert_eq!(
            AdmissionToken::from_printed(text).err(),
            Some(error),
            "{text}"
        );
    }
}

#[test]
fn a_token_round_trips_through_its_wire_type() {
    let wire = counting_token().to_wire();
    assert_eq!(
        wire.as_wire_bytes().as_slice(),
        (0..32).collect::<Vec<u8>>().as_slice()
    );
    let back = AdmissionToken::from_wire(&wire);
    assert_eq!(back.to_printed().as_str(), COUNTING_PRINTED);
}

#[test]
fn a_stored_hash_is_exactly_32_bytes() {
    let hash = counting_token().hash();
    assert_eq!(AdmissionTokenHash::from_stored(hash.as_bytes()), Ok(hash));
    for length in [0, 31, 33] {
        assert_eq!(
            AdmissionTokenHash::from_stored(&vec![1; length]),
            Err(AdmissionTokenError::HashLength)
        );
    }
}

#[test]
fn the_debug_of_a_hash_names_no_byte() {
    let shown = format!("{:?}", counting_token().hash());
    assert!(!shown.contains("1424"), "{shown}");
    assert!(!shown.contains("20"), "{shown}");
}

/// The process context of a value of row 45: `u64` BE start time ‖ `u64` BE
/// counter, written here from the two integers, not by the code under test.
fn context(start_millis: u64, counter: u64) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&start_millis.to_be_bytes());
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

/// The token a constant `R` gives a node secret at the start time and counter,
/// by the process state `state` and the clock reading `now_millis`.
fn token_under(
    state: &ProcessState,
    secret: &NodeSecret,
    now_millis: u64,
) -> Result<AdmissionToken, CryptoError> {
    with_planted_r([5; 32], || {
        AdmissionToken::draw_in(
            state,
            &NodeCharter::mint(),
            secret,
            &clock_at_millis(now_millis),
        )
    })
}

#[test]
fn two_drawn_tokens_differ_and_are_not_zero() {
    let charter = NodeCharter::mint();
    let secret = node_secret_of(0x40);
    let clock = clock_at_millis(1_792_800_000_123);
    let first = AdmissionToken::draw(&charter, &secret, &clock).expect("a token");
    let second = AdmissionToken::draw(&charter, &secret, &clock).expect("a token");
    assert_ne!(first.to_printed().as_str(), second.to_printed().as_str());
    for token in [first, second] {
        assert_ne!(token.to_printed().as_str(), "0".repeat(64));
    }
}

/// ADR 0013 rule 3.8.2 for row 45: a constant `R` still gives four different
/// tokens for two draws in one process and two draws under two start times.
#[test]
fn a_constant_r_gives_four_different_tokens_for_two_draws_and_two_start_times() {
    let secret = node_secret_of(0x40);
    let (first_process, second_process) = (ProcessState::new(), ProcessState::new());
    let printed: Vec<String> = [
        token_under(&first_process, &secret, 1_000),
        token_under(&first_process, &secret, 1_000),
        token_under(&second_process, &secret, 2_000),
        token_under(&second_process, &secret, 2_000),
    ]
    .into_iter()
    .map(|token| token.expect("a token").to_printed().as_str().to_owned())
    .collect();
    for (index, token) in printed.iter().enumerate() {
        for other in &printed[index + 1..] {
            assert_ne!(token, other);
        }
    }
}

/// The control of the test above: the same `R`, start time and counter give
/// one token, so a difference comes from the context, not from a draw that
/// escaped the planted `R`; and another node secret gives another token.
#[test]
fn a_constant_r_gives_one_token_for_one_context_and_one_secret() {
    let secret = node_secret_of(0x40);
    let make = |secret: &NodeSecret| {
        token_under(&ProcessState::new(), secret, 1_000)
            .expect("a token")
            .to_printed()
            .as_str()
            .to_owned()
    };
    assert_eq!(make(&secret), make(&secret));
    assert_ne!(make(&secret), make(&node_secret_of(0x41)));
}

/// The context of a token is the start time of the process, read once, then a
/// counter of the row that starts at 0 (row 45), under the node hedge key of
/// the node secret.
#[test]
fn the_context_of_a_token_is_the_start_time_then_the_counter() {
    let secret = node_secret_of(0x40);
    let hedge_key = NodeHedgeKey::derive(&NodeCharter::mint(), &secret);
    let state = ProcessState::new();
    for (counter, now_millis) in [(0, 1_792_800_000_123), (1, 1_792_800_009_999)] {
        let token = token_under(&state, &secret, now_millis).expect("a token");
        let mut expected = [0_u8; 32];
        with_planted_r([5; 32], || {
            hedge_key.admission_token_into(&context(1_792_800_000_123, counter), &mut expected);
        });
        let from_expected = AdmissionToken::from_printed(&crate::hex::encode(&expected))
            .expect("32 bytes print as a token");
        assert_eq!(token.hash(), from_expected.hash(), "counter {counter}");
    }
}

/// A clock before 1970 (or a start time beyond 64 bits) on the first value of
/// the process gives a typed error and no token; the next draw under a good
/// clock starts at counter 0, so nothing was consumed.
#[test]
fn a_failing_clock_gives_a_typed_error_and_no_token() {
    let secret = node_secret_of(0x40);
    let charter = NodeCharter::mint();
    let state = ProcessState::new();
    let before = FixedClock(UNIX_EPOCH - Duration::from_millis(1));
    assert_eq!(
        AdmissionToken::draw_in(&state, &charter, &secret, &before).err(),
        Some(CryptoError::ClockBeforeEpoch)
    );
    let far = UNIX_EPOCH
        .checked_add(Duration::from_secs(1 << 60))
        .expect("a time this system can hold");
    assert_eq!(
        AdmissionToken::draw_in(&state, &charter, &secret, &FixedClock(far)).err(),
        Some(CryptoError::Internal)
    );
    let hedge_key = NodeHedgeKey::derive(&charter, &secret);
    let after = token_under(&state, &secret, 1_000).expect("a token");
    let mut expected = [0_u8; 32];
    with_planted_r([5; 32], || {
        hedge_key.admission_token_into(&context(1_000, 0), &mut expected);
    });
    let from_expected = AdmissionToken::from_printed(&crate::hex::encode(&expected))
        .expect("32 bytes print as a token");
    assert_eq!(after.hash(), from_expected.hash());
}

#[test]
fn hashing_a_token_counts_its_prefix_and_its_32_bytes() {
    let token = counting_token();
    crate::work_count::reset();
    let _ = token.hash();
    let counts = crate::work_count::take();
    assert_eq!(
        counts.hashed_bytes,
        ADMISSION_TOKEN_PREFIX.len() + ADMISSION_TOKEN_BYTES
    );
    assert_eq!(counts.hashed_bytes, 57);
}

#[test]
fn a_hash_shows_no_byte_of_itself_in_debug() {
    let hash = counting_token().hash();
    let shown = format!("{hash:?}");
    assert_eq!(shown, "AdmissionTokenHash { .. }");
    assert!(!shown.contains(&hash_text(&hash)[..8]));
}
