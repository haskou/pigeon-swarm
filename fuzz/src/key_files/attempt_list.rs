// SPDX-License-Identifier: AGPL-3.0-only
//! The attempt-list decoders of the `key_files` family: the pure `AttemptList::decode` (selector 2)
//! and the clean-up `retire_attempts` (selector 3), which reads and decodes the list itself under the
//! profile lock and rewrites it.
//!
//! The clean-up input is a mask byte, then the list: bit `i` names entry `i` (bits past the count name
//! nothing), and the name no list holds ([`UNLISTED`]) is always named too. After the clean-up the
//! folder must hold exactly what [`expected_after_retire`] says (oracle C6): a refused list byte for
//! byte; an accepted list with exactly the entries not named, in order, by the layout of
//! [`attempt_list_layout`] (so the product's own encoder checks the harness layout), no file when
//! none is left, and the same file, not rewritten, when nothing listed is named.

use std::io;

use pigeon_platform::key_files::{
    ATTEMPT_LIST_MAX_LEN, AttemptList, AttemptOrigin, MAX_ATTEMPTS, SiblingFile,
};
use pigeon_platform::keystore::KeyLocator;

use super::fixture::{Files, Fixture};
use super::{VERSION, check_files, length, length_of};
use crate::breach::harness_fault;
use crate::decoders::{breach, check_agreement, check_read_bound, same_bytes};

/// Origin byte and the two length bytes before the name of an entry.
const ENTRY_HEADER_LEN: usize = 3;

/// The longest name of an entry, from the cap of the list: version, count and [`MAX_ATTEMPTS`]
/// entries of the longest name.
pub const NAME_MAX_LEN: usize = (ATTEMPT_LIST_MAX_LEN - 2) / MAX_ATTEMPTS - ENTRY_HEADER_LEN;
const _: () = assert!(NAME_MAX_LEN == 4096);

/// The name every clean-up is also asked to drop: no list holds it.
pub const UNLISTED: &[u8] = b"pigeon-fuzz key_files unlisted name";

/// The input through the pure decoder (C1, C2); the list when it is accepted.
#[must_use]
pub fn decode(decoder: &'static str, input: &[u8]) -> Option<AttemptList> {
    let list = AttemptList::decode(input).ok()?;
    check_attempt_list(decoder, &list, input);
    Some(list)
}

/// Oracles C1 and C2 over a list decoded from `input`.
///
/// # Panics
///
/// With a HIGH breach when one of them does not hold.
pub fn check_attempt_list(decoder: &'static str, list: &AttemptList, input: &[u8]) {
    check_read_bound(decoder, length(input), length_of(ATTEMPT_LIST_MAX_LEN));
    let Some(layout) = attempt_list_layout(&entries_of(list)) else {
        breach(
            "C1",
            decoder,
            &format!(
                "a list of {} entries outside its one layout was accepted",
                list.entries().len()
            ),
        );
    };
    same_bytes(decoder, &layout, input);
}

/// The clean-up over the input (mask byte, then the list), judged by C1, C2, C4 and C6.
pub fn retire(decoder: &'static str, fixture: &mut Fixture, input: &[u8]) -> bool {
    let Some((&mask, bytes)) = input.split_first() else {
        return false;
    };
    let list = decode(decoder, bytes);
    let named = names_to_drop(list.as_ref(), mask);
    let suffix = SiblingFile::AttemptList.suffix();
    let placed = fixture.place(&Files::from([(suffix.clone(), bytes.to_vec())]));
    let placed_file = fixture.file_id(&suffix);
    let result = fixture.retire(&named);
    let after = fixture.snapshot();
    let Some(list) = list else {
        check_agreement(
            decoder,
            result
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "the clean-up did not refuse a list the decoder refuses",
        );
        check_files(decoder, &placed, &after);
        return false;
    };
    if let Err(error) = result {
        check_agreement(
            decoder,
            error.kind() != io::ErrorKind::InvalidData,
            "the clean-up refused a list the decoder accepts",
        );
        harness_fault("a clean-up of the tmpfs profile failed");
    }
    check_files(
        decoder,
        &expected_after_retire(&placed, &list, mask),
        &after,
    );
    if !names_a_listed_entry(&list, mask) {
        check_not_rewritten(decoder, placed_file, fixture.file_id(&suffix));
    }
    true
}

/// Whether bit `index` of `mask` names entry `index`.
const fn is_named(index: usize, mask: u8) -> bool {
    index < u8::BITS as usize && mask & (1 << index) != 0
}

fn names_a_listed_entry(list: &AttemptList, mask: u8) -> bool {
    (0..list.entries().len()).any(|index| is_named(index, mask))
}

/// The names the clean-up is asked to drop: the entries of `list` that `mask` names, then
/// [`UNLISTED`].
#[must_use]
pub fn names_to_drop(list: Option<&AttemptList>, mask: u8) -> Vec<KeyLocator> {
    let mut names: Vec<KeyLocator> = list
        .map(|list| {
            list.entries()
                .iter()
                .enumerate()
                .filter(|(index, _)| is_named(*index, mask))
                .map(|(_, entry)| entry.name().clone())
                .collect()
        })
        .unwrap_or_default();
    names.push(KeyLocator::new(UNLISTED.to_vec()));
    names
}

/// The folder after a clean-up of the accepted `list`, placed as `placed`, with the names `mask`
/// picks: the entries not named, in order, by their layout, or no list file when none is left.
#[must_use]
pub fn expected_after_retire(placed: &Files, list: &AttemptList, mask: u8) -> Files {
    let suffix = SiblingFile::AttemptList.suffix();
    let kept: Vec<(AttemptOrigin, &[u8])> = entries_of(list)
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !is_named(*index, mask))
        .map(|(_, entry)| entry)
        .collect();
    let mut expected = placed.clone();
    if kept.is_empty() {
        expected.remove(&suffix);
    } else {
        let Some(layout) = attempt_list_layout(&kept) else {
            harness_fault("the kept entries of an accepted list have no layout");
        };
        expected.insert(suffix, layout);
    }
    expected
}

/// Oracle C6 for a clean-up that names nothing listed: the list file is the one placed, not a
/// rewrite of the same bytes (`before` and `after` are its device and inode numbers).
///
/// # Panics
///
/// With a HIGH breach when the file was replaced.
pub fn check_not_rewritten(
    decoder: &'static str,
    before: Option<(u64, u64)>,
    after: Option<(u64, u64)>,
) {
    if before.is_none() || before != after {
        breach(
            "C6",
            decoder,
            "the attempt list was rewritten although no listed name was named",
        );
    }
}

/// The one encoding of a list of `entries` (origin and name, oldest first), or `None` for entries
/// no list may hold: a count outside 1 to [`MAX_ATTEMPTS`], a name of 0 or more than
/// [`NAME_MAX_LEN`] bytes, a name listed twice.
#[must_use]
pub fn attempt_list_layout(entries: &[(AttemptOrigin, &[u8])]) -> Option<Vec<u8>> {
    if !(1..=MAX_ATTEMPTS).contains(&entries.len()) {
        return None;
    }
    let mut bytes = vec![VERSION, u8::try_from(entries.len()).ok()?];
    for (index, (origin, name)) in entries.iter().enumerate() {
        let repeated = entries[..index].iter().any(|(_, earlier)| earlier == name);
        if name.is_empty() || name.len() > NAME_MAX_LEN || repeated {
            return None;
        }
        bytes.push(origin_byte(*origin));
        bytes.extend_from_slice(&u16::try_from(name.len()).ok()?.to_be_bytes());
        bytes.extend_from_slice(name);
    }
    Some(bytes)
}

const fn origin_byte(origin: AttemptOrigin) -> u8 {
    match origin {
        AttemptOrigin::Attempt => 0x01,
        AttemptOrigin::SupersededLiveName => 0x02,
    }
}

fn entries_of(list: &AttemptList) -> Vec<(AttemptOrigin, &[u8])> {
    list.entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes()))
        .collect()
}

/// The masks every list seed of the clean-up carries: none named, the first, one in the middle, all.
const SEED_MASKS: [u8; 4] = [0x00, 0x01, 0x04, 0xFF];

/// The list seeds: one, two and [`MAX_ATTEMPTS`] short entries, one entry of the longest name, the
/// largest list ([`MAX_ATTEMPTS`] entries of the longest name, [`ATTEMPT_LIST_MAX_LEN`] bytes) and
/// that list with one byte more, which only the cap refuses. Each goes to the decoder bare and to the
/// clean-up under every mask of [`SEED_MASKS`].
#[must_use]
pub fn seed_lists() -> Vec<Vec<u8>> {
    let short: Vec<Vec<u8>> = (0..MAX_ATTEMPTS)
        .map(|index| format!("pigeon-fuzz key_files attempt {index}").into_bytes())
        .collect();
    let longest: Vec<Vec<u8>> = (0..MAX_ATTEMPTS)
        .map(|index| vec![b'a' + u8::try_from(index).unwrap_or(0); NAME_MAX_LEN])
        .collect();
    let lists = [
        entries(&short[..1]),
        entries(&short[..2]),
        entries(&short),
        entries(&longest[..1]),
        entries(&longest),
    ];
    let mut layouts: Vec<Vec<u8>> = lists
        .iter()
        .map(|list| {
            attempt_list_layout(list)
                .unwrap_or_else(|| harness_fault("an attempt-list seed has no layout"))
        })
        .collect();
    let Some(largest) = layouts.last() else {
        harness_fault("no attempt-list seed");
    };
    if largest.len() != ATTEMPT_LIST_MAX_LEN {
        harness_fault("the largest attempt-list seed is not the cap");
    }
    let over_cap = [largest.as_slice(), &[0x00]].concat();
    layouts.push(over_cap);
    layouts
}

/// The clean-up inputs of `list`: one per mask of [`SEED_MASKS`].
#[must_use]
pub fn masked(list: &[u8]) -> Vec<Vec<u8>> {
    SEED_MASKS
        .iter()
        .map(|mask| [&[*mask][..], list].concat())
        .collect()
}

/// Entries of alternating origins, oldest first, named `names`.
fn entries(names: &[Vec<u8>]) -> Vec<(AttemptOrigin, &[u8])> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let origin = if index.is_multiple_of(2) {
                AttemptOrigin::Attempt
            } else {
                AttemptOrigin::SupersededLiveName
            };
            (origin, name.as_slice())
        })
        .collect()
}
