// SPDX-License-Identifier: AGPL-3.0-only
//! The typed-seed normalizer of ADR 0001 section 2.2, through the public entry
//! point `Seed::parse_typed` only, with the real identity derivation as the
//! witness of what was kept (there is no public accessor for the seed bytes).
//!
//! `normalizer_classification_is_pinned` is the frozen-format test of the
//! amendments [A1] and [A2]: the four classes are literals in this file, and
//! the only allowed edit is moving a scalar from REJECTED to SKIPPED, always
//! together with an ADR 0001 addendum.
//!
//! The second half pins the two typed forms of spec §3.13.1: 64 characters,
//! or 80 with one check letter after each group of 4
//! (`tests/vectors/seed_check_letters.txt`, checked by its own oracle).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::HashSet;

use std::str::FromStr as _;

use libsignal_account_keys::AccountEntropyPool;
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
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

/// Characters of a group in the checked form: 4, then the check letter.
const CHECKED_GROUP_LEN: usize = 5;

/// One case of `seed_check_letters.txt`: a 64-character seed and its
/// 80-character checked form.
struct CheckedCase {
    name: String,
    seed: String,
    checked: String,
}

/// The `v1` to `v3` cases of the frozen vector file.
fn checked_cases() -> Vec<CheckedCase> {
    let field = |case: &str, name: &str| {
        let key = format!("{case}.{name}=");
        crate::vector_files::SEED_CHECK_LETTERS
            .lines()
            .find_map(|line| line.strip_prefix(key.as_str()))
            .unwrap_or_else(|| panic!("{key} is in the vector file"))
            .to_owned()
    };
    ["v1", "v2", "v3"]
        .into_iter()
        .map(|name| CheckedCase {
            name: name.to_owned(),
            seed: field(name, "seed"),
            checked: field(name, "checked"),
        })
        .collect()
}

fn checked_of(seed: &[u8; 64]) -> String {
    let case = checked_cases()
        .into_iter()
        .find(|case| case.seed.as_bytes() == seed)
        .expect("a vector seed");
    case.checked
}

/// Every public value a seed derives: the identity key, the ML-DSA-87 key and
/// the `AccountId`. Equal triples mean the derivations read equal bytes.
fn derived_of(seed: &Seed) -> (IdentityPublicKey, Vec<u8>, AccountId) {
    let identity = public_of(seed);
    let pq_key = seed
        .identity_pq()
        .expect("pq identity")
        .public_key()
        .expect("pq public key");
    let account = AccountId::of(&identity, &IdentityPqKeyHash::of(&pq_key));
    (identity, pq_key.as_bytes().to_vec(), account)
}

/// The `CheckMismatch` groups of a refused typed seed.
fn failing_groups(typed: &str) -> Vec<usize> {
    match Seed::parse_typed(typed).err() {
        Some(SeedError::CheckMismatch { groups }) => groups.indexes().collect(),
        other => panic!("expected a check mismatch, got {other:?}"),
    }
}

/// `text` with the character at `position` replaced by `replacement`.
fn replaced_at(text: &str, position: usize, replacement: char) -> String {
    text.chars()
        .enumerate()
        .map(|(index, character)| {
            if index == position {
                replacement
            } else {
                character
            }
        })
        .collect()
}

/// T2: the 64 and the 80 form of a seed are one seed: same identity key, same
/// ML-DSA key, same `AccountId` (the canonical seed and the HKDF input are
/// unchanged by the letters).
#[test]
fn both_typed_forms_of_each_vector_give_the_same_seed_keys_and_account_id() {
    for case in checked_cases() {
        let plain = Seed::parse_typed(&case.seed).expect("64-character form");
        let checked = Seed::parse_typed(&case.checked).expect("80-character form");
        let strict = Seed::from_provisioning(case.seed.as_bytes()).expect("canonical");
        assert_eq!(derived_of(&plain), derived_of(&checked), "{}", case.name);
        assert_eq!(derived_of(&strict), derived_of(&checked), "{}", case.name);
    }
}

/// T3: the frozen 80-character vectors parse to their 64-character seeds, also
/// upper-cased and grouped with separators.
#[test]
fn the_80_character_vectors_parse_to_their_64_character_seeds() {
    let cases = checked_cases();
    assert_eq!(cases.len(), 3);
    for case in cases {
        assert_eq!(case.seed.len(), 64);
        assert_eq!(case.checked.len(), 80);
        let expected = public_of_canonical(&case.seed);
        let parsed = Seed::parse_typed(&case.checked).expect("checked vector");
        assert_eq!(public_of(&parsed), expected, "{}", case.name);
        let grouped: Vec<String> = case
            .checked
            .to_ascii_uppercase()
            .as_bytes()
            .chunks(CHECKED_GROUP_LEN)
            .map(|group| String::from_utf8(group.to_vec()).expect("ascii"))
            .collect();
        let parsed = Seed::parse_typed(&grouped.join(" - ")).expect("grouped checked vector");
        assert_eq!(public_of(&parsed), expected, "{} grouped", case.name);
    }
}

/// T4: a wrong letter is refused and its group, alone, is named.
#[test]
fn a_wrong_check_letter_is_refused_with_its_group_index() {
    let checked = checked_of(SEED_V1);
    for group in 0..16 {
        let position = group * CHECKED_GROUP_LEN + 4;
        let right = checked.as_bytes()[position];
        for letter in KEPT.bytes().filter(|letter| *letter != right) {
            let typed = replaced_at(&checked, position, char::from(letter));
            assert_eq!(failing_groups(&typed), [group], "group {group}");
        }
    }
}

/// T4: every single substitution in any of the 5 characters of any group
/// (35 other symbols each) is refused and names exactly that group.
#[test]
fn every_single_substitution_in_a_group_or_its_letter_is_refused() {
    for case in checked_cases() {
        for position in 0..80 {
            let right = case.checked.as_bytes()[position];
            for symbol in KEPT.bytes().filter(|symbol| *symbol != right) {
                let typed = replaced_at(&case.checked, position, char::from(symbol));
                assert_eq!(
                    failing_groups(&typed),
                    [position / CHECKED_GROUP_LEN],
                    "{} position {position}",
                    case.name
                );
            }
        }
    }
}

/// T8: a group written in another slot, with its own letter, fails through
/// the group index fed into its letter, in both slots.
#[test]
fn a_group_written_in_another_slot_fails_its_check() {
    let mut swaps = 0;
    for case in checked_cases() {
        let groups: Vec<&str> = (0..16)
            .map(|group| &case.checked[group * CHECKED_GROUP_LEN..][..CHECKED_GROUP_LEN])
            .collect();
        for first in 0..16 {
            for second in first + 1..16 {
                if groups[first][..4] == groups[second][..4] {
                    continue; // equal data: the swap changes nothing
                }
                let mut swapped = groups.clone();
                swapped.swap(first, second);
                assert_eq!(
                    failing_groups(&swapped.concat()),
                    [first, second],
                    "{} groups {first} and {second}",
                    case.name
                );
                swaps += 1;
            }
        }
    }
    assert!(
        swaps > 200,
        "the vectors have distinct groups to swap: {swaps}"
    );
}

/// T7: the 64-character form without letters is a seed.
#[test]
fn a_64_character_seed_without_letters_is_accepted() {
    for case in checked_cases() {
        let parsed = Seed::parse_typed(&case.seed).expect("64 characters");
        assert_eq!(public_of(&parsed), public_of_canonical(&case.seed));
    }
}

/// T7: the 80-character form with letters is a seed.
#[test]
fn an_80_character_seed_with_letters_is_accepted() {
    for case in checked_cases() {
        let parsed = Seed::parse_typed(&case.checked).expect("80 characters");
        assert_eq!(public_of(&parsed), public_of_canonical(&case.seed));
    }
}

/// T7: 65 to 79 kept characters are neither form: refused with the
/// between-forms error, never read as a truncated seed. Both a 64 form with
/// extra characters and a cut 80 form.
#[test]
fn every_count_between_64_and_80_is_refused() {
    let case = &checked_cases()[0];
    for count in 65..80 {
        let longer = format!("{}{}", case.seed, &KEPT[..count - 64]);
        let cut = &case.checked[..count];
        for typed in [longer.as_str(), cut] {
            assert_eq!(
                Seed::parse_typed(typed).err(),
                Some(SeedError::BetweenForms),
                "{count} characters"
            );
        }
    }
}

/// T7: the boundaries 63, 64, 80 and 81 kept characters.
#[test]
fn the_counts_63_64_80_and_81_are_pinned() {
    let case = &checked_cases()[0];
    assert_eq!(
        Seed::parse_typed(&case.seed[..63]).err(),
        Some(SeedError::TooShort)
    );
    assert!(Seed::parse_typed(&case.seed).is_ok());
    assert!(Seed::parse_typed(&case.checked).is_ok());
    assert_eq!(
        Seed::parse_typed(&format!("{}0", case.checked)).err(),
        Some(SeedError::TooLong)
    );
}

/// T6: a check mismatch names group numbers in a fixed template and carries
/// no character of the input and no letter.
#[test]
fn a_check_mismatch_carries_group_numbers_only() {
    let checked = checked_of(SEED_V2);
    // Wrong letters in groups 0 and 9 (0-based): `a` to `9`, `n` to `z`.
    assert_eq!(&checked[4..5], "a");
    assert_eq!(&checked[49..50], "n");
    let typed = replaced_at(&replaced_at(&checked, 4, '9'), 49, 'z');
    let error = Seed::parse_typed(&typed).err().expect("refused");
    assert_eq!(
        error.to_string(),
        "the check letter does not match in the seed groups 1, 10 (counted from 1)"
    );
    let debug = format!("{error:?}");
    for group in typed.as_bytes().chunks(CHECKED_GROUP_LEN) {
        let group = std::str::from_utf8(group).expect("ascii");
        assert!(!debug.contains(group), "{debug}");
        assert!(!error.to_string().contains(&group[..4]), "{error}");
    }
}
