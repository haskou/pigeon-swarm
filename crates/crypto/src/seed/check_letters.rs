// SPDX-License-Identifier: AGPL-3.0-only
//! The check letters of a seed (spec §3.13.1, ADR 0001 section 2.2): one check
//! character per display group of 4, so a typing error is caught on the typed
//! text alone, before any derivation, and is named by its group.
//!
//! The letter of group `g` (0-based) with characters `c1 c2 c3 c4` is the
//! ISO/IEC 7064 MOD 37,36 hybrid check character of the 5-symbol string
//! `alphabet[g] c1 c2 c3 c4`: a plain ISO 7064 call, so any implementation of
//! the standard is an oracle (`tests/vectors/seed_check_letters_oracle.py`).
//! Feeding the index binds a letter to its slot, so a group copied into the
//! wrong slot fails too. The letters are a public function of the seed, but
//! they are seed material all the same: they leave the crate only through the
//! one-time display (spec §3.13.3) and are never stored, hashed or signed.

use super::SEED_LEN;
use super::SeedGroups;
use crate::creation::{GROUP_COUNT, GROUP_LEN};
use crate::error::SeedError;
use crate::secret::Secret;

/// Kept characters of a group in the checked form: its 4 characters, then its
/// letter (spec §3.13.1).
pub(crate) const CHECKED_GROUP_LEN: usize = 5;

/// Kept characters of a seed in the checked form (spec §3.13.1): 16 groups of 5.
pub(crate) const CHECKED_SEED_LEN: usize = 80;

/// The ISO 7064 MOD 37,36 alphabet in value order, lower case: the seed
/// alphabet of spec §3.13.1 (`0-9` are 0 to 9, `a-z` are 10 to 35).
const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// `M` of ISO 7064 MOD 37,36: the number of symbols.
const MODULUS: u8 = 36;

/// `M + 1` of ISO 7064 MOD 37,36, a prime: the second modulus of the hybrid system.
const PRIME_MODULUS: u8 = 37;

// The checked form is the display groups with one letter each, and the two
// moduli are those of MOD 37,36: a change of any of them fails the build.
const _: () = assert!(CHECKED_GROUP_LEN == GROUP_LEN + 1);
const _: () = assert!(CHECKED_SEED_LEN == GROUP_COUNT * CHECKED_GROUP_LEN);
const _: () = assert!(PRIME_MODULUS == MODULUS + 1 && ALPHABET.len() == MODULUS as usize);
// The group index is fed as one symbol, so every group needs a value of its own.
const _: () = assert!(GROUP_COUNT <= ALPHABET.len());

/// The ISO 7064 MOD 37,36 hybrid check value (`0..36`) of `symbols`, each a
/// value in `0..36`. With `P = 36` at the start, every symbol `v` gives
/// `S = (P + v) mod 36`, read as 36 when it is 0, and `P = 2 S mod 37`; the
/// check value is `(37 - P) mod 36`, the one that makes the final `S` equal 1.
fn iso7064_mod_37_36(symbols: impl IntoIterator<Item = u8>) -> u8 {
    let mut product = MODULUS;
    for value in symbols {
        let mut sum = (product + value) % MODULUS;
        if sum == 0 {
            sum = MODULUS;
        }
        product = (2 * sum) % PRIME_MODULUS;
    }
    (PRIME_MODULUS - product) % MODULUS
}

/// The value of one canonical seed byte. Every caller passes bytes of
/// `[0-9a-z]` (the normalizer keeps nothing else, and the seed block holds
/// only canonical bytes); any other byte maps to 0 rather than panic.
fn symbol_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'z' => byte - b'a' + 10,
        _ => 0,
    }
}

/// The check letter of group `group` with the 4 characters `data`. A
/// borrowed slice, not a copied array: no stack copy of seed characters.
fn check_letter(group: u8, data: &[u8]) -> u8 {
    let symbols = core::iter::once(group).chain(data.iter().map(|byte| symbol_value(*byte)));
    ALPHABET[usize::from(iso7064_mod_37_36(symbols))]
}

/// Writes group `group` in its checked form into `out` (5 bytes): the 4
/// characters `data`, then their letter.
fn write_checked_group(group: u8, data: &[u8], out: &mut [u8; CHECKED_GROUP_LEN]) {
    out[..GROUP_LEN].copy_from_slice(data);
    out[GROUP_LEN] = check_letter(group, data);
}

/// The checked text of a seed (spec §3.13.3): per group its 4 characters,
/// then its letter, no separators. A zeroizing buffer: it is the display text.
pub(crate) fn checked_text(seed: &[u8; SEED_LEN]) -> Secret<[u8; CHECKED_SEED_LEN]> {
    let mut text = Secret::<[u8; CHECKED_SEED_LEN]>::zeroed();
    // Both splits are exact: 16 groups of 4 and 16 groups of 5.
    let (data_groups, _) = seed.as_chunks::<GROUP_LEN>();
    let (checked_groups, _) = text.fill_in_place().as_chunks_mut::<CHECKED_GROUP_LEN>();
    for (group, (data, out)) in (0_u8..).zip(data_groups.iter().zip(checked_groups)) {
        write_checked_group(group, data, out);
    }
    text
}

/// Group `group` of a seed in its checked form (the confirmation, ADR 0001
/// section 2.14, row "Seed confirmation"), or `None` for an index outside
/// `0..16`.
pub(crate) fn checked_group(
    seed: &[u8; SEED_LEN],
    group: usize,
) -> Option<Secret<[u8; CHECKED_GROUP_LEN]>> {
    let data = seed.as_chunks::<GROUP_LEN>().0.get(group)?;
    let mut checked = Secret::<[u8; CHECKED_GROUP_LEN]>::zeroed();
    write_checked_group(u8::try_from(group).ok()?, data, checked.fill_in_place());
    Some(checked)
}

/// Reads an 80-character checked text into the 64 characters of `seed`,
/// verifying the letter of every group, all 16 without an early exit.
///
/// # Errors
///
/// [`SeedError::CheckMismatch`] with every group whose letter fails; the
/// caller's block, partly written then, is wiped by its drop. A wrong letter
/// is refused, never corrected.
pub(crate) fn read_checked(
    text: &[u8; CHECKED_SEED_LEN],
    seed: &mut [u8; SEED_LEN],
) -> Result<(), SeedError> {
    let mut failing = SeedGroups::EMPTY;
    // Both splits are exact: 16 groups of 5 and 16 groups of 4.
    let (checked_groups, _) = text.as_chunks::<CHECKED_GROUP_LEN>();
    let (data_groups, _) = seed.as_chunks_mut::<GROUP_LEN>();
    for (group, (checked, data)) in (0_u8..).zip(checked_groups.iter().zip(data_groups)) {
        data.copy_from_slice(&checked[..GROUP_LEN]);
        if checked[GROUP_LEN] != check_letter(group, data) {
            failing.insert(group);
        }
    }
    if failing == SeedGroups::EMPTY {
        Ok(())
    } else {
        Err(SeedError::CheckMismatch { groups: failing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_ONE: &[u8; SEED_LEN] =
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const VECTOR_ONE_CHECKED: &[u8; CHECKED_SEED_LEN] =
        b"abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012";

    /// The check letter of a whole string, through the module's own steps.
    fn check_of(text: &str) -> char {
        let symbols = text
            .bytes()
            .map(|byte| symbol_value(byte.to_ascii_lowercase()));
        char::from(ALPHABET[usize::from(iso7064_mod_37_36(symbols))])
    }

    /// T1: the IFPI `GRid` Standard v2.1 example `A1-2425G-ABC1234002-M`.
    #[test]
    fn iso7064_mod_37_36_gives_m_for_the_grid_standard_example() {
        assert_eq!(check_of("A12425GABC1234002"), 'm');
    }

    /// ISO 7064 property: a string followed by its check character ends with
    /// the running sum `S = 1` (so `P = 2`), for every prefix of the `GRid`
    /// example.
    #[test]
    fn a_string_with_its_check_character_ends_with_the_sum_one() {
        let data = "a12425gabc1234002";
        for end in 1..=data.len() {
            let prefix = &data[..end];
            let check = check_of(prefix);
            let mut product = MODULUS;
            for byte in prefix.bytes().chain([u8::try_from(check).expect("ascii")]) {
                let sum = (product + symbol_value(byte)) % MODULUS;
                let sum = if sum == 0 { MODULUS } else { sum };
                product = (2 * sum) % PRIME_MODULUS;
            }
            // The final S is 1 exactly when the final P is 2.
            assert_eq!(product, 2, "prefix {prefix}");
        }
    }

    /// T5: for every state `P` the step `v -> P'` is injective over the 36
    /// values, so a single substitution in a group always changes the letter.
    #[test]
    fn the_recurrence_step_is_a_bijection_in_every_state() {
        for start in 1..=MODULUS {
            let mut seen = [false; 37];
            for value in 0..MODULUS {
                let mut sum = (start + value) % MODULUS;
                if sum == 0 {
                    sum = MODULUS;
                }
                let next = usize::from((2 * sum) % PRIME_MODULUS);
                assert!(!seen[next], "state {start}: two values give {next}");
                seen[next] = true;
            }
        }
    }

    #[test]
    fn the_checked_text_of_vector_one_is_the_frozen_vector() {
        assert_eq!(checked_text(VECTOR_ONE).expose(), VECTOR_ONE_CHECKED);
    }

    /// Every case of the frozen vector file, computed by its own oracle: the
    /// `GRid` check and the checked text of each seed.
    #[test]
    fn every_case_of_the_vector_file_is_reproduced() {
        let file = include_str!("../../tests/vectors/seed_check_letters.txt");
        let value = |key: &str| {
            file.lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap_or_else(|| panic!("{key} is in the vector file"))
        };
        let grid = value("grid.check=").chars().next().expect("one letter");
        assert_eq!(check_of(value("grid.data=")), grid);
        for case in ["v1", "v2", "v3"] {
            let seed: &[u8; SEED_LEN] = value(&format!("{case}.seed="))
                .as_bytes()
                .try_into()
                .expect("64 characters");
            let checked = value(&format!("{case}.checked=")).as_bytes();
            assert_eq!(checked_text(seed).expose().as_slice(), checked, "{case}");
        }
    }

    #[test]
    fn every_checked_group_is_its_slice_of_the_checked_text() {
        // The group buffer is a zeroizing `Secret` by type.
        type CheckedGroup = Secret<[u8; CHECKED_GROUP_LEN]>;
        const _: fn(&[u8; SEED_LEN], usize) -> Option<CheckedGroup> = checked_group;
        for group in 0..GROUP_COUNT {
            let checked = checked_group(VECTOR_ONE, group).expect("group in range");
            let start = group * CHECKED_GROUP_LEN;
            assert_eq!(
                checked.expose(),
                &VECTOR_ONE_CHECKED[start..start + CHECKED_GROUP_LEN],
                "group {group}"
            );
        }
        assert!(checked_group(VECTOR_ONE, GROUP_COUNT).is_none());
    }

    #[test]
    fn the_checked_text_reads_back_to_its_seed() {
        let mut seed = [0_u8; SEED_LEN];
        assert_eq!(read_checked(VECTOR_ONE_CHECKED, &mut seed), Ok(()));
        assert_eq!(&seed, VECTOR_ONE);
    }

    #[test]
    fn every_failing_group_is_named_and_no_other() {
        let mut text = *VECTOR_ONE_CHECKED;
        // Wrong letters in groups 0, 9 and 15 (each replaced by another symbol).
        for group in [0, 9, 15] {
            let letter = &mut text[group * CHECKED_GROUP_LEN + GROUP_LEN];
            *letter = if *letter == b'0' { b'1' } else { b'0' };
        }
        let mut seed = [0_u8; SEED_LEN];
        let Err(SeedError::CheckMismatch { groups }) = read_checked(&text, &mut seed) else {
            panic!("wrong letters are refused");
        };
        assert_eq!(groups.indexes().collect::<Vec<_>>(), [0, 9, 15]);
    }
}
