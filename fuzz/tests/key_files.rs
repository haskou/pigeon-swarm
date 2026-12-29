// SPDX-License-Identifier: AGPL-3.0-only
//! The oracles of the `key_files` family (`docs/security/fuzzing.md`, "Decoder targets", F11) on
//! planned inputs: each oracle has a control that shows a planted defect stops the run, and a twin
//! that shows it passes what it must. The short run over the seeds and their mutations is the
//! family's row in `fuzz/tests/decoders.rs`.

use pigeon_fuzz::decoders;
use pigeon_fuzz::key_files::attempt_list::{
    self, attempt_list_layout, check_attempt_list, check_not_rewritten, expected_after_retire,
    names_to_drop,
};
use pigeon_fuzz::key_files::fixture::{self, Files};
use pigeon_fuzz::key_files::{self, DECODERS};
use pigeon_platform::key_files::{
    ATTEMPT_LIST_MAX_LEN, AttemptList, AttemptOrigin, MAX_ATTEMPTS, SiblingFile,
};
use pigeon_platform::keystore::{FactorKind, KeyLocator};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFile, Locator, locator_max_len};

/// Selectors of the family, in the order of [`DECODERS`].
const KEY_FILE: usize = 0;
const LOCATOR: usize = 1;
const DECODE: usize = 2;
const RETIRE: usize = 3;
const HYBRID_LOCATOR: usize = 4;

/// The first T0 kind, `windows-tpm`.
const T0: u8 = 0x02;
/// The hybrid kind, `macos-se-hybrid`: its locator file may be twice as long.
const HYBRID: u8 = 0x05;

fn t1() -> u8 {
    FactorKind::OsKeychain.id()
}

fn run(decoder: usize, body: &[u8]) -> bool {
    let verdict = key_files::run(&decoders::seed(decoder, body))
        .unwrap_or_else(|| panic!("no verdict for decoder {decoder}"));
    assert_eq!(verdict.decoder, DECODERS[decoder]);
    verdict.accepted
}

/// The key file and the locator of the factor kind `kind` of the fixture.
fn factor_files(kind: u8) -> Files {
    fixture::with(|fixture| {
        let files = fixture
            .factor()
            .iter()
            .find(|files| files.kind == kind)
            .unwrap_or_else(|| panic!("no files of kind {kind:#04x}"));
        Files::from([
            (SiblingFile::KeyFile.suffix(), files.key_file.clone()),
            (
                SiblingFile::Locator(files.kind).suffix(),
                files.locator.clone(),
            ),
        ])
    })
}

/// What the product reader of an unlock answers over `files`, placed in the fixture's folder.
fn try_read(files: &Files) -> Result<(KeyFile, Option<Locator>), StoreError> {
    fixture::with(|fixture| {
        fixture.place(files);
        fixture.read_for_unlock()
    })
}

fn read(files: &Files) -> (KeyFile, Option<Locator>) {
    try_read(files).unwrap_or_else(|error| panic!("the files do not read: {error}"))
}

fn list(entries: &[(AttemptOrigin, &[u8])]) -> Vec<u8> {
    attempt_list_layout(entries)
        .unwrap_or_else(|| panic!("no layout for {} entries", entries.len()))
}

#[test]
fn the_fixture_has_the_files_of_each_t0_kind_and_of_t1() {
    // The factor kinds of ADR 0008 section 2.8: `windows-tpm`, `windows-tpm-rsa`, `linux-tpm`,
    // `macos-se-hybrid`, then `os-keychain` (T1).
    let kinds: Vec<u8> =
        fixture::with(|fixture| fixture.factor().iter().map(|files| files.kind).collect());
    assert_eq!(kinds, [0x02, 0x03, 0x04, HYBRID, 0x10]);
}

#[test]
fn the_unlock_reader_reads_the_t1_key_file_beside_its_locator() {
    let files = factor_files(t1());
    let (key_file, locator) = read(&files);
    assert_eq!(key_file.factor_kind(), t1());
    assert_eq!(locator.map(|locator| locator.kind()), Some(t1()));
    let key_file = files[&SiblingFile::KeyFile.suffix()].clone();
    assert!(
        run(KEY_FILE, &key_file),
        "beside every locator of the fixture"
    );
    let index = fixture::with(|fixture| fixture.factor().len() - 1);
    let locator = files[&SiblingFile::Locator(t1()).suffix()].clone();
    let selector = u8::try_from(index).expect("few kinds");
    assert!(
        run(LOCATOR, &[&[selector][..], &locator].concat()),
        "the T1 locator beside its key file"
    );
}

#[test]
fn a_key_file_whose_kind_has_no_locator_file_beside_it_is_key_loss() {
    let mut files = factor_files(T0);
    files.remove(&SiblingFile::Locator(T0).suffix());
    assert!(matches!(
        try_read(&files).err(),
        Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    ));
    assert!(
        try_read(&factor_files(T0)).is_ok(),
        "with its locator it reads"
    );
}

#[test]
fn the_password_only_key_file_reads_with_no_locator() {
    let key_file = fixture::with(|fixture| fixture.password_only().to_vec());
    let (read, locator) = read(&Files::from([(SiblingFile::KeyFile.suffix(), key_file)]));
    assert!(locator.is_none());
    assert_eq!(read.factor_kind(), FactorKind::None.id());
}

#[test]
fn a_locator_of_the_cap_reads_and_one_byte_more_is_key_loss() {
    for (kind, cap) in [(T0, 4096), (HYBRID, 8192)] {
        let mut files = factor_files(kind);
        let suffix = SiblingFile::Locator(kind).suffix();
        let largest = [&[0x01, kind][..], &vec![0x6C; cap - 2]].concat();
        files.insert(suffix.clone(), largest.clone());
        assert!(try_read(&files).is_ok(), "{kind:#04x}");
        files.insert(suffix, [&largest[..], &[0x6C]].concat());
        assert!(
            matches!(
                try_read(&files).err(),
                Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
            ),
            "{kind:#04x}"
        );
    }
}

/// The seeds of the hybrid payload are read but for the last, which has a byte after the end; the
/// oracle of the decoder ran on each.
#[test]
fn the_hybrid_payload_seeds_read_up_to_the_byte_after_the_end() {
    let [shortest, real_size, longest, too_long] = key_files::hybrid_payloads();
    for payload in [&shortest, &real_size, &longest] {
        assert!(run(HYBRID_LOCATOR, payload), "{} bytes", payload.len());
        assert!(!run(HYBRID_LOCATOR, &payload[..payload.len() - 1]));
        let mut damaged = payload.clone();
        damaged[0] ^= 1;
        assert!(!run(HYBRID_LOCATOR, &damaged), "a wrong check");
    }
    assert!(!run(HYBRID_LOCATOR, &too_long));
    assert!(!run(HYBRID_LOCATOR, &[]));
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_key_file_re_encode_raises_on_a_byte_the_read_did_not_hand_out() {
    let mut files = factor_files(T0);
    let (key_file, locator) = read(&files);
    let bytes = files
        .get_mut(&SiblingFile::KeyFile.suffix())
        .expect("the key file");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    key_files::check_unlock_read("control", &key_file, locator.as_ref(), &files);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_locator_re_encode_raises_on_a_payload_byte_the_read_did_not_hand_out() {
    let mut files = factor_files(T0);
    let (key_file, locator) = read(&files);
    let bytes = files
        .get_mut(&SiblingFile::Locator(T0).suffix())
        .expect("the locator");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    key_files::check_unlock_read("control", &key_file, locator.as_ref(), &files);
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_kind_oracle_raises_when_no_locator_is_handed_out_for_a_factor_key_file() {
    let files = factor_files(T0);
    let (key_file, _locator) = read(&files);
    key_files::check_unlock_read("control", &key_file, None, &files);
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_kind_oracle_raises_on_a_locator_of_another_kind() {
    let files = factor_files(T0);
    let (key_file, _locator) = read(&files);
    let other = Locator::new(0x03, b"pigeon-fuzz key_files locator".to_vec()).expect("a locator");
    key_files::check_unlock_read("control", &key_file, Some(&other), &files);
}

#[test]
fn the_unlock_read_oracles_pass_the_files_of_every_factor_kind() {
    for kind in [T0, 0x03, 0x04, HYBRID, t1()] {
        let files = factor_files(kind);
        let (key_file, locator) = read(&files);
        key_files::check_unlock_read("control", &key_file, locator.as_ref(), &files);
    }
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_attempt_list_re_encode_raises_on_another_encoding() {
    let first = list(&[(AttemptOrigin::Attempt, b"one")]);
    let decoded = AttemptList::decode(&first).expect("a list");
    let other = list(&[(AttemptOrigin::SupersededLiveName, b"one")]);
    check_attempt_list("control", &decoded, &other);
}

#[test]
fn the_attempt_list_re_encode_passes_its_own_bytes() {
    let bytes = list(&[
        (AttemptOrigin::Attempt, b"one"),
        (AttemptOrigin::SupersededLiveName, b"two"),
    ]);
    let decoded = AttemptList::decode(&bytes).expect("a list");
    check_attempt_list("control", &decoded, &bytes);
}

#[test]
fn the_attempt_list_layout_refuses_what_no_list_may_hold() {
    let name: &[u8] = b"name";
    let longest = vec![0x6E; attempt_list::NAME_MAX_LEN];
    let too_long = vec![0x6E; attempt_list::NAME_MAX_LEN + 1];
    let numbered: Vec<Vec<u8>> = (0..=MAX_ATTEMPTS)
        .map(|index| vec![b'a', u8::try_from(index).expect("small")])
        .collect();
    let entries = |count: usize| -> Vec<(AttemptOrigin, &[u8])> {
        numbered[..count]
            .iter()
            .map(|name| (AttemptOrigin::Attempt, name.as_slice()))
            .collect()
    };
    for refused in [
        entries(0),
        entries(MAX_ATTEMPTS + 1),
        vec![(AttemptOrigin::Attempt, &[][..])],
        vec![(AttemptOrigin::Attempt, too_long.as_slice())],
        vec![
            (AttemptOrigin::Attempt, name),
            (AttemptOrigin::SupersededLiveName, name),
        ],
    ] {
        assert!(
            attempt_list_layout(&refused).is_none(),
            "{} entries",
            refused.len()
        );
    }
    for accepted in [
        entries(1),
        entries(MAX_ATTEMPTS),
        vec![(AttemptOrigin::Attempt, longest.as_slice())],
    ] {
        assert!(AttemptList::decode(&list(&accepted)).is_ok());
    }
}

/// A list of three entries, oldest first: `one`, `two`, `three`.
fn three() -> Vec<u8> {
    list(&[
        (AttemptOrigin::Attempt, b"one"),
        (AttemptOrigin::SupersededLiveName, b"two"),
        (AttemptOrigin::Attempt, b"three"),
    ])
}

/// A folder of the lock file and the list `bytes`.
fn placed(bytes: &[u8]) -> Files {
    Files::from([
        (SiblingFile::AttemptList.suffix(), bytes.to_vec()),
        (".lock".to_owned(), Vec::new()),
    ])
}

#[test]
fn the_names_to_drop_are_the_masked_entries_and_the_unlisted_name() {
    let decoded = AttemptList::decode(&three()).expect("a list");
    let names = |mask: u8| -> Vec<Vec<u8>> {
        names_to_drop(Some(&decoded), mask)
            .iter()
            .map(|name| name.bytes().to_vec())
            .collect()
    };
    let unlisted = attempt_list::UNLISTED.to_vec();
    assert_eq!(names(0x00), std::slice::from_ref(&unlisted));
    assert_eq!(names(0x02), [b"two".to_vec(), unlisted.clone()]);
    assert_eq!(
        names(0xFF),
        [
            b"one".to_vec(),
            b"two".to_vec(),
            b"three".to_vec(),
            unlisted.clone()
        ]
    );
    assert!(names_to_drop(None, 0xFF) == [KeyLocator::new(unlisted)]);
}

#[test]
#[should_panic(expected = "HIGH oracle C6 breached")]
fn the_clean_up_oracle_raises_when_a_named_entry_is_kept() {
    let bytes = three();
    let decoded = AttemptList::decode(&bytes).expect("a list");
    // Mask 0x02 names `two`; a clean-up that kept it leaves the list unchanged.
    let expected = expected_after_retire(&placed(&bytes), &decoded, 0x02);
    key_files::check_files("control", &expected, &placed(&bytes));
}

#[test]
#[should_panic(expected = "HIGH oracle C6 breached")]
fn the_clean_up_oracle_raises_when_an_unnamed_middle_entry_is_dropped() {
    let bytes = three();
    let decoded = AttemptList::decode(&bytes).expect("a list");
    // Mask 0x01 names `one` only; a clean-up that also dropped `two` leaves `three` alone.
    let expected = expected_after_retire(&placed(&bytes), &decoded, 0x01);
    let wrong = placed(&list(&[(AttemptOrigin::Attempt, b"three")]));
    key_files::check_files("control", &expected, &wrong);
}

#[test]
fn the_clean_up_oracle_passes_exactly_the_entries_not_named() {
    let bytes = three();
    let decoded = AttemptList::decode(&bytes).expect("a list");
    let two_and_three = placed(&list(&[
        (AttemptOrigin::SupersededLiveName, b"two"),
        (AttemptOrigin::Attempt, b"three"),
    ]));
    let one_and_three = placed(&list(&[
        (AttemptOrigin::Attempt, b"one"),
        (AttemptOrigin::Attempt, b"three"),
    ]));
    let mut none_left = placed(&bytes);
    none_left.remove(&SiblingFile::AttemptList.suffix());
    for (mask, after) in [
        (0x01, two_and_three),
        (0x02, one_and_three),
        (0x00, placed(&bytes)),
        (0xFF, none_left.clone()),
        (0x07, none_left),
    ] {
        let expected = expected_after_retire(&placed(&bytes), &decoded, mask);
        key_files::check_files("control", &expected, &after);
    }
}

#[test]
fn the_clean_up_drops_the_masked_entries_through_the_product() {
    for mask in [0x00, 0x01, 0x02, 0x04, 0x05, 0xFF] {
        assert!(
            run(RETIRE, &[&[mask][..], &three()].concat()),
            "mask {mask:#04x}"
        );
    }
    assert!(run(DECODE, &three()));
}

#[test]
fn the_clean_up_keeps_a_refused_list_byte_for_byte() {
    let mut duplicate = list(&[
        (AttemptOrigin::Attempt, b"one"),
        (AttemptOrigin::SupersededLiveName, b"two"),
    ]);
    // The second name made equal to the first: the decoder refuses, and C6 checks the file kept.
    let second = duplicate.len() - 3;
    duplicate[second..].copy_from_slice(b"one");
    assert!(!run(DECODE, &duplicate));
    assert!(!run(RETIRE, &[&[0xFF][..], &duplicate].concat()));
    assert!(!run(RETIRE, &[]), "no mask byte");
}

#[test]
#[should_panic(expected = "HIGH oracle C6 breached")]
fn the_rewrite_oracle_raises_on_a_replaced_file() {
    check_not_rewritten("control", Some((1, 7)), Some((1, 8)));
}

#[test]
fn the_rewrite_oracle_passes_the_same_file() {
    check_not_rewritten("control", Some((1, 7)), Some((1, 7)));
}

/// The body of the seed of `selector` that is `length` bytes long, selector included.
fn seed_body(seeds: &[Vec<u8>], selector: usize, length: usize) -> Option<Vec<u8>> {
    let selector = u8::try_from(selector).ok()?;
    seeds
        .iter()
        .find(|seed| seed[0] == selector && seed.len() == length)
        .map(|seed| seed[1..].to_vec())
}

#[test]
fn the_seeds_reach_one_byte_past_every_cap_of_the_family() {
    let seeds = key_files::seeds();
    let longest = seeds.iter().map(Vec::len).max().unwrap_or(0);
    // Selector, mask and one byte past the cap of the attempt list.
    assert!(longest > 2 + ATTEMPT_LIST_MAX_LEN, "longest seed {longest}");
    let largest = seed_body(&seeds, DECODE, 1 + ATTEMPT_LIST_MAX_LEN).expect("the largest list");
    assert!(run(DECODE, &largest));
    let over = seed_body(&seeds, DECODE, 2 + ATTEMPT_LIST_MAX_LEN).expect("a list past the cap");
    assert!(!run(DECODE, &over));
    assert!(seed_body(&seeds, RETIRE, 2 + ATTEMPT_LIST_MAX_LEN).is_some());
    assert!(seed_body(&seeds, RETIRE, 3 + ATTEMPT_LIST_MAX_LEN).is_some());
    for cap in [locator_max_len(T0), 8192] {
        let locator = seed_body(&seeds, LOCATOR, 2 + cap).expect("the largest locator");
        assert!(run(LOCATOR, &locator), "{cap}");
        let over = seed_body(&seeds, LOCATOR, 3 + cap).expect("a locator past the cap");
        assert!(!run(LOCATOR, &over), "{cap}");
    }
}

#[test]
#[should_panic(expected = "HIGH oracle C6 breached")]
fn the_files_oracle_raises_on_a_file_a_decoder_wrote() {
    let before = Files::from([(".rootkey".to_owned(), vec![1, 2])]);
    let mut after = before.clone();
    after.insert(".t1-attempts".to_owned(), vec![1]);
    key_files::check_files("control", &before, &after);
}

#[test]
#[should_panic(expected = "HIGH oracle C6 breached")]
fn the_files_oracle_raises_on_a_changed_byte() {
    let before = Files::from([(".rootkey".to_owned(), vec![1, 2])]);
    let after = Files::from([(".rootkey".to_owned(), vec![1, 3])]);
    key_files::check_files("control", &before, &after);
}

#[test]
fn the_files_oracle_passes_an_unchanged_folder() {
    let files = Files::from([
        (".rootkey".to_owned(), vec![1, 2]),
        (".lock".to_owned(), vec![]),
    ]);
    key_files::check_files("control", &files, &files.clone());
}

#[test]
fn a_read_of_a_refused_key_file_leaves_the_folder_as_it_was() {
    // Decoder 0 judges C6 on every input; a malformed key file goes through it and is refused.
    assert!(!run(KEY_FILE, &[0x01, 0x01]));
    assert!(!run(KEY_FILE, &[0x02]));
}
