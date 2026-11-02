// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed seed (PS-826): it opens only under its own root key and account,
//! every edit is refused, and the post-tag account check refuses a record whose
//! AAD names another account than its seed derives.

use super::*;
use crate::random::tests::{counting, derive_with, kat, with_planted_r};

/// A canonical seed (64 bytes of `[0-9a-z]`), the seed input of
/// `tests/vectors/hedge_kat_openssl.sh`. A test value, not the seed of any
/// account.
const SEED_TEXT: &[u8; SEED_LEN] =
    b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
/// Another canonical seed.
const OTHER_SEED_TEXT: &[u8; SEED_LEN] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

fn seed(text: &[u8; SEED_LEN]) -> Seed {
    Seed::from_provisioning(text).expect("canonical")
}

fn account(text: &[u8; SEED_LEN]) -> AccountId {
    account_of(&seed(text)).expect("identity")
}

fn sealed_under(root_key: &RootKey) -> SealedSeed {
    SealedSeed::seal(&seed(SEED_TEXT), root_key).expect("seal")
}

#[test]
fn a_sealed_seed_reopens_to_a_seed_of_the_same_account() {
    let root_key = RootKey::generate(None);
    let sealed = sealed_under(&root_key);
    let reread = SealedSeed::from_bytes(&sealed.to_bytes()).expect("round trip");
    let opened = reread
        .open(&root_key, account(SEED_TEXT).as_bytes())
        .expect("open");
    assert_eq!(account_of(&opened).expect("identity"), account(SEED_TEXT));
    assert_eq!(
        opened.identity().expect("identity").public_key().ok(),
        seed(SEED_TEXT)
            .identity()
            .expect("identity")
            .public_key()
            .ok()
    );
}

#[test]
fn the_stored_form_is_93_bytes_holds_no_seed_byte_run_and_differs_per_seal() {
    let root_key = RootKey::generate(None);
    let first = sealed_under(&root_key).to_bytes();
    let second = sealed_under(&root_key).to_bytes();
    assert_eq!(first.len(), 93);
    assert_ne!(first, second, "a fresh nonce per seal");
    for window in SEED_TEXT.windows(8) {
        assert!(
            !first.windows(window.len()).any(|stored| stored == window),
            "a run of seed bytes is in the stored form"
        );
    }
}

#[test]
fn another_root_key_does_not_open_it() {
    let sealed = sealed_under(&RootKey::generate(None));
    assert_eq!(
        sealed
            .open(&RootKey::generate(None), account(SEED_TEXT).as_bytes())
            .err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

#[test]
fn another_account_id_does_not_open_it() {
    let root_key = RootKey::generate(None);
    let sealed = sealed_under(&root_key);
    assert_eq!(
        sealed
            .open(&root_key, account(OTHER_SEED_TEXT).as_bytes())
            .err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

#[test]
fn an_edit_of_any_byte_is_refused() {
    let root_key = RootKey::generate(None);
    let sealed = sealed_under(&root_key);
    for index in 0..SealedSeed::LEN {
        let mut edited = sealed.to_bytes();
        edited[index] ^= 0x01;
        let result = SealedSeed::from_bytes(&edited)
            .and_then(|edited| edited.open(&root_key, account(SEED_TEXT).as_bytes()));
        assert!(result.is_err(), "edit at byte {index}");
    }
}

/// The post-tag check (mutation control M1 of PS-826): a record whose AAD
/// names account B but whose plaintext is the seed of account A passes the
/// tag when opened for B, and only the account check refuses it.
#[test]
fn a_seed_sealed_under_another_accounts_aad_is_refused_after_the_tag() {
    let root_key = RootKey::generate(None);
    let other = account(OTHER_SEED_TEXT);
    let mislabelled = seal_bytes(&root_key, other.as_bytes(), SEED_TEXT).expect("seal");
    assert_eq!(
        mislabelled.open(&root_key, other.as_bytes()).err(),
        Some(LocalProtectionError::Malformed)
    );
}

#[test]
fn a_plaintext_that_is_not_a_canonical_seed_is_refused() {
    let root_key = RootKey::generate(None);
    let id = account(SEED_TEXT);
    let mut upper = *SEED_TEXT;
    upper[10] = b'A';
    for plaintext in [upper, [0_u8; SEED_LEN], [b' '; SEED_LEN]] {
        let sealed = seal_bytes(&root_key, id.as_bytes(), &plaintext).expect("seal");
        assert_eq!(
            sealed.open(&root_key, id.as_bytes()).err(),
            Some(LocalProtectionError::Malformed)
        );
    }
}

#[test]
fn the_version_is_checked_before_the_length() {
    let sealed = sealed_under(&RootKey::generate(None));
    assert_eq!(
        SealedSeed::from_bytes(&[]).err(),
        Some(LocalProtectionError::Malformed)
    );
    assert_eq!(
        SealedSeed::from_bytes(&[0, 1, 2]).err(),
        Some(LocalProtectionError::FormatVersionBelowFloor)
    );
    assert_eq!(
        SealedSeed::from_bytes(&[2, 1, 2]).err(),
        Some(LocalProtectionError::FormatVersionUnknown)
    );
    let bytes = sealed.to_bytes();
    assert_eq!(
        SealedSeed::from_bytes(&bytes[..92]).err(),
        Some(LocalProtectionError::Malformed)
    );
    let longer = [bytes.as_slice(), &[0]].concat();
    assert_eq!(
        SealedSeed::from_bytes(&longer).err(),
        Some(LocalProtectionError::Malformed)
    );
}

#[test]
fn no_error_text_holds_a_seed_byte_run() {
    let root_key = RootKey::generate(None);
    let other = account(OTHER_SEED_TEXT);
    let mislabelled = seal_bytes(&root_key, other.as_bytes(), SEED_TEXT).expect("seal");
    let errors = [
        mislabelled.open(&root_key, other.as_bytes()).err(),
        sealed_under(&root_key)
            .open(&RootKey::generate(None), other.as_bytes())
            .err(),
    ];
    let seed_text = std::str::from_utf8(SEED_TEXT).expect("ascii");
    for error in errors.into_iter().flatten() {
        for text in [error.to_string(), format!("{error:?}")] {
            for window in seed_text.as_bytes().windows(8) {
                let run = std::str::from_utf8(window).expect("ascii");
                assert!(!text.contains(run), "{text}");
            }
        }
    }
}

/// The opener builds the AAD with the version byte of the record, not with the
/// constant of the writer. A record of the next version can only be sealed here,
/// because the writer only writes the current one, and it reads back through the
/// path `open` takes after the version check.
#[test]
fn the_seed_opener_builds_the_aad_with_the_version_byte_of_the_record() {
    let root_key = RootKey::generate(None);
    let id = account(SEED_TEXT);
    let next_version = FORMAT_VERSION + 1;
    let nonce = [0x41_u8; NONCE_LEN];
    let sealed = seal_seed(
        SeedUse(()),
        &root_key,
        next_version,
        id.as_bytes(),
        SEED_TEXT,
        &nonce,
    )
    .expect("seal");
    let mut record = [0_u8; SealedSeed::LEN];
    record[0] = next_version;
    record[1..HEADER_LEN].copy_from_slice(&nonce);
    record[HEADER_LEN..].copy_from_slice(&sealed);
    let opened = SealedSeed(record)
        .decrypt(&root_key, id.as_bytes())
        .expect("the tag verifies under the version of the record");
    assert_eq!(&*opened, SEED_TEXT);
}

#[test]
fn the_aad_is_purpose_then_version_then_the_account_id() {
    let id = counting::<32>(0xe0);
    let mut expected = b"pigeon.store.seed.v1".to_vec();
    expected.push(1);
    expected.extend_from_slice(&id);
    assert_eq!(seed_aad(1, &id).as_slice(), expected.as_slice());
}

fn nonce_context(associated_data: &[u8]) -> Vec<u8> {
    [
        random::length_prefix(associated_data)
            .expect("short")
            .as_slice(),
        associated_data,
    ]
    .concat()
}

fn nonce_of(sealed: &SealedSeed) -> [u8; NONCE_LEN] {
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed.to_bytes()[1..HEADER_LEN]);
    nonce
}

/// ADR 0013 rule 3.8.2: the row 29 derivation against the OpenSSL known
/// answer (`tests/vectors/hedge_kat_openssl.sh`, `R` = a0.., `HK` = 60..,
/// `X` = the 64 seed bytes, AAD for the account id e0..).
#[test]
fn the_nonce_derivation_matches_its_openssl_known_answer() {
    let nonce: [u8; NONCE_LEN] = derive_with(
        &counting::<32>(0xa0),
        random::SEED_NONCE_DOMAIN,
        &counting::<32>(0x60),
        SEED_TEXT,
        &[&nonce_context(&seed_aad(1, &counting::<32>(0xe0)))],
    );
    assert_eq!(nonce, kat::<NONCE_LEN>("seed-nonce"));
}

/// Wiring: the nonce in a record is the hedged derivation of the root key's
/// `HK`, the sealed seed and the record's AAD.
#[test]
fn the_nonce_of_a_record_is_the_hedged_derivation_of_its_seed_and_aad() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let r = [0x3a_u8; 32];
    let sealed = with_planted_r(r, || sealed_under(&root_key));
    let expected: [u8; NONCE_LEN] = derive_with(
        &r,
        random::SEED_NONCE_DOMAIN,
        hedge_key.expose(),
        SEED_TEXT,
        &[&nonce_context(&seed_aad(
            FORMAT_VERSION,
            account(SEED_TEXT).as_bytes(),
        ))],
    );
    assert_eq!(nonce_of(&sealed), expected);
}

/// ADR 0013 section 3.2 at the record level: a generator stuck on one `R`
/// repeats a nonce only for the same seed and root key (then the whole
/// record is the same, which leaks nothing).
#[test]
fn a_constant_generator_repeats_a_nonce_only_for_the_same_input() {
    let root_key = RootKey::generate(None);
    let other_root = RootKey::generate(None);
    let (same_1, same_2, another_seed, another_root) = with_planted_r([0x77; 32], || {
        (
            sealed_under(&root_key),
            sealed_under(&root_key),
            SealedSeed::seal(&seed(OTHER_SEED_TEXT), &root_key).expect("seal"),
            sealed_under(&other_root),
        )
    });
    assert_eq!(
        same_1.to_bytes(),
        same_2.to_bytes(),
        "same input, same record"
    );
    assert_ne!(nonce_of(&same_1), nonce_of(&another_seed), "another seed");
    assert_ne!(
        nonce_of(&same_1),
        nonce_of(&another_root),
        "another root key"
    );
}
