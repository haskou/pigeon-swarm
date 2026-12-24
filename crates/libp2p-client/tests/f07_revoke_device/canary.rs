// SPDX-License-Identifier: AGPL-3.0-only
//! The canary scan of spec section 7.3, in the spellings of
//! `e2e/harness/canary.sh` (`canary_variants`): the raw bytes, lower- and
//! upper-case hexadecimal, the Rust `Debug` decimal and hexadecimal lists, and
//! base64 at each of the three alignments, with the characters that depend on
//! the neighbouring bytes cut off.
//!
//! Handling of the secrets: every
//! secret and every spelling of it lives in `Zeroizing` storage; nothing here
//! puts a byte of a secret in a message, a panic, a log or a file name; the
//! scan result holds `Plant`s (which secret, in which place, in which spelling)
//! and never a byte. The planted copies go into the in-memory copy of a place
//! that the scan searches, never into a live file of the product.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use super::{CanaryScan, Form, Place, Plant, Secret};

/// The alphabet of base64 (RFC 4648, standard).
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// The filler byte of the alignments (`x` in `canary.sh`).
const FILLER: u8 = b'x';
/// The shortest secret the scan accepts (`CANARY_MIN_BYTES` of `canary.sh`): a
/// shorter pattern matches by accident.
const MIN_SECRET_BYTES: usize = 16;

/// The values of every secret of the flow, each a list: a secret may have one
/// value per account or per device.
#[derive(Default)]
pub struct SecretValues(BTreeMap<Secret, Vec<Zeroizing<Vec<u8>>>>);

impl SecretValues {
    /// Adds one value of `secret`.
    pub fn add(&mut self, secret: Secret, value: Zeroizing<Vec<u8>>) {
        assert!(
            value.len() >= MIN_SECRET_BYTES,
            "a canary has at least {MIN_SECRET_BYTES} bytes"
        );
        self.0.entry(secret).or_default().push(value);
    }

    fn of(&self, secret: Secret) -> &[Zeroizing<Vec<u8>>] {
        self.0.get(&secret).map_or(&[], Vec::as_slice)
    }
}

/// The bytes of every place the scan reads, and how many of them the sources
/// gave (the separators and the planted copies are not counted).
pub struct Places {
    copies: BTreeMap<Place, Zeroizing<Vec<u8>>>,
    read: BTreeMap<Place, usize>,
}

impl Places {
    /// An empty set of places.
    pub fn new() -> Self {
        Self {
            copies: BTreeMap::new(),
            read: BTreeMap::new(),
        }
    }

    /// Adds the bytes `source` gave to the copy of `place`, after a separator so
    /// that no match runs from one file into the next. An empty source adds
    /// nothing, not even a separator, so it cannot make a place look read.
    pub fn append(&mut self, place: Place, source: &[u8]) {
        if source.is_empty() {
            return;
        }
        *self.read.entry(place).or_default() += source.len();
        self.add(place, source);
    }

    /// Adds a planted copy to the copy of `place`; it is not a byte a source gave.
    fn plant(&mut self, place: Place, copy: &[u8]) {
        self.add(place, copy);
    }

    fn add(&mut self, place: Place, bytes: &[u8]) {
        let copy = self.copies.entry(place).or_default();
        copy.extend_from_slice(bytes);
        copy.push(b'\n');
    }
}

fn push_decimal(out: &mut Vec<u8>, byte: u8) {
    if byte >= 100 {
        out.push(b'0' + byte / 100);
    }
    if byte >= 10 {
        out.push(b'0' + (byte / 10) % 10);
    }
    out.push(b'0' + byte % 10);
}

fn push_hex(out: &mut Vec<u8>, byte: u8, upper: bool, padded: bool) {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let (high, low) = (usize::from(byte >> 4), usize::from(byte & 0x0f));
    if padded || high != 0 {
        out.push(digits[high]);
    }
    out.push(digits[low]);
}

/// Base64 of `bytes` without the `=` padding.
fn base64_unpadded(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 4 / 3 + 4));
    for chunk in bytes.chunks(3) {
        let mut group = Zeroizing::new([0_u8; 3]);
        group[..chunk.len()].copy_from_slice(chunk);
        let value = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        let characters = chunk.len() + 1;
        for index in 0..characters {
            let sextet = usize::try_from((value >> (18 - 6 * index)) & 0x3f).unwrap();
            out.push(BASE64[sextet]);
        }
    }
    out
}

/// The bytes of `secret` spelled as `form`.
pub fn spell(secret: &[u8], form: Form) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(secret.len() * 5));
    match form {
        Form::Raw => out.extend_from_slice(secret),
        Form::LowerHex | Form::UpperHex => {
            let upper = form == Form::UpperHex;
            for byte in secret {
                push_hex(&mut out, *byte, upper, true);
            }
        }
        Form::DebugDecimalList | Form::DebugHexList => {
            for (index, byte) in secret.iter().enumerate() {
                if index > 0 {
                    out.extend_from_slice(b", ");
                }
                if form == Form::DebugDecimalList {
                    push_decimal(&mut out, *byte);
                } else {
                    push_hex(&mut out, *byte, false, false);
                }
            }
        }
        Form::Base64 { alignment } => return spell_base64(secret, alignment),
    }
    out
}

/// Base64 at `alignment` filler bytes in front: the first 0, 2 or 3 characters
/// carry filler bits, and the last one is cut when the secret does not end on a
/// 3-byte boundary (`canary_variants` of `canary.sh`).
fn spell_base64(secret: &[u8], alignment: u8) -> Zeroizing<Vec<u8>> {
    assert!(alignment <= 2, "base64 has three alignments");
    let mut input = Zeroizing::new(vec![FILLER; usize::from(alignment)]);
    input.extend_from_slice(secret);
    let encoded = base64_unpadded(&input);
    let skip = [0, 2, 3][usize::from(alignment)];
    let cut = usize::from(input.len() % 3 != 0);
    Zeroizing::new(encoded[skip..encoded.len() - cut].to_vec())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    haystack
        .windows(needle.len())
        .enumerate()
        .any(|(start, window)| haystack[start] == first && window == needle)
}

/// Whether the scan takes a copy of one of the two secrets for a copy of the
/// other: in a form it searches, the spelling of one holds the spelling of the
/// other. A list form has no closing bracket, so a last byte `7` is found in a
/// last byte `71`.
pub fn is_mistaken_for(one: &[u8], other: &[u8]) -> bool {
    Form::ALL.into_iter().any(|form| {
        let (one, other) = (spell(one, form), spell(other, form));
        contains(&one, &other) || contains(&other, &one)
    })
}

/// Searches every place for every spelling of every secret, after `plants` were
/// written into their places. A planted copy is the first value of its secret in
/// the spelling it names.
pub fn scan(values: &SecretValues, mut places: Places, plants: &[Plant]) -> CanaryScan {
    for plant in plants {
        let value = values
            .of(plant.secret)
            .first()
            .expect("a planted secret has a value");
        let copy = spell(value, plant.form);
        places.plant(plant.place, &copy);
    }
    let mut hits = BTreeSet::new();
    for place in Place::ALL {
        let bytes = places
            .copies
            .get(&place)
            .map_or(&[][..], |copy| copy.as_slice());
        for secret in Secret::ALL {
            for value in values.of(secret) {
                for form in Form::ALL {
                    if contains(bytes, &spell(value, form)) {
                        hits.insert(Plant {
                            secret,
                            place,
                            form,
                        });
                    }
                }
            }
        }
    }
    CanaryScan {
        secrets_searched: Secret::ALL.to_vec(),
        forms_searched: Form::ALL.to_vec(),
        bytes_scanned: Place::ALL
            .iter()
            .map(|place| (*place, places.read.get(place).copied().unwrap_or(0)))
            .collect(),
        hits: hits.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected spellings of `0123456789abcdef` come from running
    /// `canary_variants` of `e2e/harness/canary.sh` on it, so the Rust forms and
    /// the shell forms are one set (a known answer from outside this file).
    #[test]
    fn the_spellings_of_a_known_value_are_the_ones_of_the_shell_harness() {
        let secret = b"0123456789abcdef";
        let expected: [(Form, &[u8]); 8] = [
            (Form::Raw, b"0123456789abcdef"),
            (Form::LowerHex, b"30313233343536373839616263646566"),
            (Form::UpperHex, b"30313233343536373839616263646566"),
            (
                Form::DebugDecimalList,
                b"48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102",
            ),
            (
                Form::DebugHexList,
                b"30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 61, 62, 63, 64, 65, 66",
            ),
            (Form::Base64 { alignment: 0 }, b"MDEyMzQ1Njc4OWFiY2RlZ"),
            (Form::Base64 { alignment: 1 }, b"AxMjM0NTY3ODlhYmNkZW"),
            (Form::Base64 { alignment: 2 }, b"wMTIzNDU2Nzg5YWJjZGVm"),
        ];
        for (form, bytes) in expected {
            assert_eq!(spell(secret, form).as_slice(), bytes, "{form:?}");
        }
    }

    /// A secret of 32 bytes that ends with `last`.
    fn ending_with(last: u8) -> Vec<u8> {
        let mut secret: Vec<u8> = (100..132).collect();
        secret[31] = last;
        secret
    }

    #[test]
    fn two_secrets_are_mistaken_when_one_spelling_holds_the_other() {
        let pairs = [
            ("decimal 7 and 71", 7, 71, Form::DebugDecimalList),
            ("hexadecimal 4 and 44", 0x04, 0x44, Form::DebugHexList),
        ];
        for (name, short, long, only_form) in pairs {
            let (short, long) = (ending_with(short), ending_with(long));
            let holding: Vec<Form> = Form::ALL
                .into_iter()
                .filter(|form| contains(&spell(&long, *form), &spell(&short, *form)))
                .collect();
            assert_eq!(holding, vec![only_form], "{name}");
            assert!(is_mistaken_for(&short, &long), "{name}");
            assert!(is_mistaken_for(&long, &short), "{name}, the other way");
        }
        let secret = ending_with(5);
        assert!(is_mistaken_for(&secret, &secret), "one value");
    }

    #[test]
    fn two_secrets_with_no_spelling_in_common_are_kept_apart() {
        // 5 and 69 in decimal, 5 and 45 in hexadecimal.
        assert!(!is_mistaken_for(&ending_with(0x05), &ending_with(0x45)));
    }

    #[test]
    fn a_planted_copy_is_found_and_a_clean_place_is_not() {
        let mut values = SecretValues::default();
        values.add(Secret::Seed, Zeroizing::new(b"0123456789abcdef".to_vec()));
        let mut places = Places::new();
        places.append(Place::Logs, b"nothing to see here, nothing at all");
        let plant = Plant {
            secret: Secret::Seed,
            place: Place::Logs,
            form: Form::Base64 { alignment: 1 },
        };
        let clean = scan(&values, Places::new(), &[]);
        assert_eq!(clean.hits, Vec::new());
        let found = scan(&values, places, &[plant]);
        assert_eq!(found.hits, vec![plant]);
    }

    #[test]
    fn an_empty_source_reads_no_byte_and_a_plant_is_no_byte_read() {
        let mut places = Places::new();
        places.append(Place::Traffic, b"");
        places.append(Place::Logs, b"");
        let mut values = SecretValues::default();
        values.add(Secret::Seed, Zeroizing::new(b"0123456789abcdef".to_vec()));
        let plant = Plant {
            secret: Secret::Seed,
            place: Place::Logs,
            form: Form::Raw,
        };
        let scan = scan(&values, places, &[plant]);
        assert!(scan.bytes_scanned.contains(&(Place::Traffic, 0)));
        assert!(scan.bytes_scanned.contains(&(Place::Logs, 0)));
        assert_eq!(scan.hits, vec![plant]);
    }
}
