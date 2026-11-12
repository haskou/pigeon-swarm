// SPDX-License-Identifier: AGPL-3.0-only
//! The typed-seed normalizer of ADR 0001 section 2.2, through the public entry
//! point `Seed::parse_typed` only, with the real identity derivation as the
//! witness of what was kept (there is no public accessor for the seed bytes).
//!
//! `normalizer_classification_is_pinned` is the frozen-format test of the
//! amendments [A1] and [A2]: the four classes are literals in this file, and
//! the only allowed edit is moving a scalar from REJECTED to SKIPPED, always
//! together with an ADR 0001 addendum.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::HashSet;

use std::str::FromStr as _;

use libsignal_account_keys::AccountEntropyPool;
use pigeon_crypto::error::SeedError;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::seed::Seed;
use proptest::prelude::*;
use support::{SEED_V1, SEED_V2, SEED_V3};

/// KEPT (36): kept as they are.
const KEPT: &str = "0123456789abcdefghijklmnopqrstuvwxyz";

/// KEPT-LOWERCASED (26): each upper-case letter with the letter it becomes.
/// Listed, not computed, so a wrong mapping cannot cancel itself.
const KEPT_LOWERCASED: [(char, char); 26] = [
    ('A', 'a'),
    ('B', 'b'),
    ('C', 'c'),
    ('D', 'd'),
    ('E', 'e'),
    ('F', 'f'),
    ('G', 'g'),
    ('H', 'h'),
    ('I', 'i'),
    ('J', 'j'),
    ('K', 'k'),
    ('L', 'l'),
    ('M', 'm'),
    ('N', 'n'),
    ('O', 'o'),
    ('P', 'p'),
    ('Q', 'q'),
    ('R', 'r'),
    ('S', 's'),
    ('T', 't'),
    ('U', 'u'),
    ('V', 'v'),
    ('W', 'w'),
    ('X', 'x'),
    ('Y', 'y'),
    ('Z', 'z'),
];

/// SKIPPED (12): the pinned separator list of ADR 0001 section 2.2 [A1].
/// This list is only ever extended, never edited to remove an entry.
const SKIPPED: [char; 12] = [
    '\u{0020}', '\u{0009}', '\u{000A}', '\u{000D}', '\u{00A0}', '\u{002D}', '\u{2010}', '\u{2011}',
    '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}',
];

/// Every Unicode scalar value: U+0000 to U+10FFFF without the surrogates.
const SCALAR_COUNT: usize = 1_112_064;
/// REJECTED is every other scalar: 1,112,064 - 36 - 26 - 12.
const REJECTED_COUNT: usize = 1_111_990;

fn canonical(seed: &[u8; 64]) -> &str {
    std::str::from_utf8(seed).expect("test seeds are ASCII")
}

/// The identity public key of a seed: equal keys mean equal seeds (the
/// derivation is a deterministic function of the 64 bytes, section 2.3).
fn public_of(seed: &Seed) -> IdentityPublicKey {
    seed.identity()
        .expect("identity derivation")
        .public_key()
        .expect("public key")
}

fn public_of_canonical(canonical_text: &str) -> IdentityPublicKey {
    public_of(&Seed::from_provisioning(canonical_text.as_bytes()).expect("canonical seed"))
}

fn all_scalars() -> impl Iterator<Item = char> {
    (0..=0x0010_FFFF_u32).filter_map(char::from_u32)
}

/// What a scalar must do according to the literals of this file.
enum Expected {
    Kept(char),
    Skipped,
    Rejected,
}

/// Looks the scalar up in the three listed classes and fails if it is in
/// more than one, so the classes are disjoint by test, not by construction.
fn expected_class(scalar: char) -> Expected {
    let in_kept = KEPT.contains(scalar);
    let lowercased = KEPT_LOWERCASED
        .iter()
        .find(|(upper, _)| *upper == scalar)
        .map(|(_, lower)| *lower);
    let in_skipped = SKIPPED.contains(&scalar);
    let memberships =
        usize::from(in_kept) + usize::from(lowercased.is_some()) + usize::from(in_skipped);
    assert!(
        memberships <= 1,
        "U+{:04X} is in two classes",
        u32::from(scalar)
    );
    match (in_kept, lowercased, in_skipped) {
        (true, _, _) => Expected::Kept(scalar),
        (_, Some(lower), _) => Expected::Kept(lower),
        (_, _, true) => Expected::Skipped,
        _ => Expected::Rejected,
    }
}

/// `probe(c) = parse_typed(first 63 characters of vector 1 + c)` (section 2.2 [A2]).
fn probe(prefix: &str, scalar: char) -> Result<Seed, SeedError> {
    let mut typed = String::with_capacity(prefix.len() + 4);
    typed.push_str(prefix);
    typed.push(scalar);
    Seed::parse_typed(&typed)
}

#[test]
fn normalizer_classification_is_pinned() {
    assert_eq!(KEPT.chars().count(), 36);
    assert_eq!(KEPT_LOWERCASED.len(), 26);
    assert_eq!(SKIPPED.len(), 12);
    assert_eq!(
        KEPT_LOWERCASED
            .iter()
            .map(|(upper, _)| upper)
            .collect::<HashSet<_>>()
            .len(),
        26,
        "no upper-case letter listed twice"
    );
    assert_eq!(
        SKIPPED.iter().collect::<HashSet<_>>().len(),
        12,
        "no separator listed twice"
    );

    let prefix = &canonical(SEED_V1)[..63];
    let (mut kept, mut skipped, mut rejected, mut total) = (0_usize, 0_usize, 0_usize, 0_usize);
    for scalar in all_scalars() {
        total += 1;
        let code = u32::from(scalar);
        match (expected_class(scalar), probe(prefix, scalar)) {
            (Expected::Kept(expected), Ok(seed)) => {
                let mut expected_seed = prefix.to_owned();
                expected_seed.push(expected);
                assert_eq!(
                    public_of(&seed),
                    public_of_canonical(&expected_seed),
                    "U+{code:04X}"
                );
                kept += 1;
            }
            (Expected::Skipped, Err(SeedError::TooShort)) => skipped += 1,
            (Expected::Rejected, Err(SeedError::InvalidCharacter { index: 63 })) => rejected += 1,
            (_, outcome) => panic!(
                "U+{code:04X} left its pinned class: got {:?}",
                outcome.err()
            ),
        }
    }
    assert_eq!(total, SCALAR_COUNT);
    assert_eq!(kept, 36 + 26);
    assert_eq!(skipped, 12);
    assert_eq!(rejected, REJECTED_COUNT);
    assert_eq!(
        kept + skipped + rejected,
        SCALAR_COUNT,
        "every scalar is in exactly one class"
    );
}

/// Assertion (a) of the [A1] compatibility rule: every pinned separator is
/// skipped and not counted, wherever it appears (before, inside, after the
/// seed, and repeated).
#[test]
fn separator_set_is_pinned() {
    let seed_text = canonical(SEED_V1);
    let expected = public_of_canonical(seed_text);
    for separator in SKIPPED {
        let code = u32::from(separator);
        let mut typed = String::new();
        typed.push(separator);
        for (position, character) in seed_text.chars().enumerate() {
            typed.push(character);
            if position % 4 == 3 {
                typed.push(separator);
                typed.push(separator);
            }
        }
        let seed =
            Seed::parse_typed(&typed).unwrap_or_else(|error| panic!("U+{code:04X}: {error:?}"));
        assert_eq!(public_of(&seed), expected, "U+{code:04X}");
    }
}

#[test]
fn canonical_seeds_normalize_to_themselves() {
    for seed in [SEED_V1, SEED_V2, SEED_V3] {
        let typed = Seed::parse_typed(canonical(seed)).expect("canonical seed");
        assert_eq!(public_of(&typed), public_of_canonical(canonical(seed)));
    }
}

#[test]
fn typed_errors_never_contain_the_input() {
    let typed = format!("{}\u{212A}", &canonical(SEED_V2)[..10]);
    let error = Seed::parse_typed(&typed)
        .err()
        .expect("Kelvin sign is refused");
    assert_eq!(error, SeedError::InvalidCharacter { index: 10 });
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains('\u{212A}'), "{text}");
        assert!(!text.contains(&canonical(SEED_V2)[..10]), "{text}");
    }
}

/// One element of a human rendering of a seed character: the character in
/// either case, optionally followed by separators.
fn rendered(byte: u8, upper: bool, separators: Vec<char>) -> String {
    let mut text = String::new();
    text.push(if upper {
        char::from(byte.to_ascii_uppercase())
    } else {
        char::from(byte)
    });
    text.extend(separators);
    text
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Every accepted rendering (any case, any grouping with the pinned
    /// separators) yields exactly the canonical seed it was rendered from,
    /// and normalizing is idempotent: the result parses to itself again.
    #[test]
    fn every_rendering_yields_its_one_canonical_seed(
        seed in proptest::collection::vec(proptest::sample::select(KEPT.as_bytes().to_vec()), 64),
        upper in proptest::collection::vec(any::<bool>(), 64),
        separators in proptest::collection::vec(
            proptest::collection::vec(proptest::sample::select(SKIPPED.to_vec()), 0..3),
            64,
        ),
    ) {
        let canonical_text = String::from_utf8(seed.clone()).expect("ascii");
        let typed: String = seed
            .iter()
            .zip(upper)
            .zip(separators)
            .map(|((byte, upper), separators)| rendered(*byte, upper, separators))
            .collect();
        let parsed = Seed::parse_typed(&typed).expect("a rendering of a seed is accepted");
        let expected = public_of_canonical(&canonical_text);
        prop_assert_eq!(public_of(&parsed), expected);
        let again = Seed::parse_typed(&canonical_text).expect("canonical seed");
        prop_assert_eq!(public_of(&again), expected);
    }
}

/// Whether our parsers accept `text` as a **canonical** seed: the strict
/// parser accepts it, and the typed parser accepts it and yields that same
/// seed (so the normalizer changed nothing).
fn accepted_as_canonical(text: &str) -> bool {
    let Ok(strict) = Seed::from_provisioning(text.as_bytes()) else {
        return false;
    };
    Seed::parse_typed(text).is_ok_and(|typed| public_of(&typed) == public_of(&strict))
}

/// ADR 0001 section 2.2: the set of canonical strings we accept equals the
/// set libsignal's `AccountEntropyPool::from_str` accepts. Probed with all 256
/// values of one slot (the byte itself when ASCII, else the Latin-1 scalar of
/// that value) and the lengths 0, 1, 63, 65 and 128.
#[test]
fn normalizer_and_libsignal_agree_on_canonical_strings() {
    let base = canonical(SEED_V1);
    let mut accepted = 0;
    for value in 0..=u8::MAX {
        let mut text: String = base[..10].to_owned();
        text.push(char::from(value));
        text.push_str(&base[11..]);
        let upstream = AccountEntropyPool::from_str(&text).is_ok();
        assert_eq!(
            accepted_as_canonical(&text),
            upstream,
            "slot value 0x{value:02X}"
        );
        accepted += usize::from(upstream);
    }
    assert_eq!(accepted, 36, "exactly the 36 symbols of the alphabet");
    for length in [0, 1, 63, 65, 128] {
        let text = "a".repeat(length);
        assert_eq!(
            accepted_as_canonical(&text),
            AccountEntropyPool::from_str(&text).is_ok(),
            "length {length}"
        );
        assert!(!accepted_as_canonical(&text), "length {length} is refused");
    }
}
