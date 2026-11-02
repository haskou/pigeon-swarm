// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-510: the mailbox key and the mailbox write key sealed under the
//! root key. Real AES-256-GCM, real `XEdDSA` keys, no stand-ins. The frozen
//! records come from `tests/vectors/mailbox_key_wrap_oracle.mjs` (Node's
//! OpenSSL), not from this crate.

use super::received::{RECEIVED_WRITE_KEY, WrappedReceivedWriteKey};
use super::*;
use crate::clock::tests::clock_at_millis;
use crate::device_auth::DeviceAuthKey;
use crate::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use crate::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use crate::local_protection::seal::scalar::{seal_received_write_key, seal_scalar_for_tests};
use crate::mailbox_key::MailboxPublicKey;
use crate::mailbox_write_key::MailboxWritePublicKey;
use crate::random::tests::{counting, derive_with, kat, with_planted_r};
use crate::received_write_key::ReceivedWriteKey;
use crate::registration_id::RegistrationId;
use crate::secret_payload::SecretPayload;
use crate::write_grant::{ReceivedWriteGrant, WriteGrant};

/// A record of `kind` with the hedged nonce `wrap` would draw, for any pair of
/// mailbox id and public half and any scalar: what a writer with a bug could have
/// stored. The label and the AAD are built in `seal::scalar`.
fn sealed_as(
    root_key: &RootKey,
    kind: &Kind,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
    scalar: &CurveScalar,
) -> Result<Record, LocalProtectionError> {
    let nonce = hedged_nonce(root_key, kind, mailbox_id, public_key, scalar)?;
    let sealed =
        seal_scalar_for_tests(root_key, kind.label, mailbox_id, public_key, scalar, &nonce)?;
    Ok(Record::assemble(&nonce, &sealed))
}

const VECTORS: &str = include_str!("../../../tests/vectors/mailbox_key_wrap.txt");

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("key")
}

fn write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate_for_tests().expect("key")
}

fn other_mailbox_id() -> MailboxId {
    MailboxId::new([0x77; 32])
}

fn write_public_of(key: &MailboxKey) -> MailboxWritePublicKey {
    MailboxWritePublicKey::from_serialized(&key.public_key().expect("public").serialize())
        .expect("same form")
}

const WRONG: Option<LocalProtectionError> = Some(LocalProtectionError::WrongPasswordOrFactor);

/// PS-741: the product constructors take the root key of the unlocked profile
/// (ADR 0013 rows 26 and 27); the keys they make seal under that root key and
/// open again through `open_sealed`, which decrypts inside
/// `mailbox_scalar.rs`. Two keys of one kind are distinct.
#[test]
fn hedged_keys_seal_and_open_under_the_root_key_they_were_made_with() {
    let root_key = RootKey::generate(None);
    let clock = clock_at_millis(1_000);
    let key = MailboxKey::generate(&root_key, &clock).expect("hedged key");
    let other = MailboxKey::generate(&root_key, &clock).expect("hedged key");
    let public = key.public_key().expect("public");
    assert_ne!(public, other.public_key().expect("public"));
    let wrapped = key.wrap(&root_key).expect("wrap");
    let opened = MailboxKey::open_sealed(&root_key, &wrapped, &public).expect("open");
    assert_eq!(opened.scalar().expose(), key.scalar().expose());

    let write_key = MailboxWriteKey::generate(&root_key, &clock).expect("hedged key");
    let other_write = MailboxWriteKey::generate(&root_key, &clock).expect("hedged key");
    let write_public = write_key.public_key().expect("public");
    assert_ne!(write_public, other_write.public_key().expect("public"));
    let mailbox_id = public.mailbox_id();
    let wrapped = write_key.wrap(&root_key, &mailbox_id).expect("wrap");
    let opened = MailboxWriteKey::open_sealed(&root_key, &wrapped, &mailbox_id, &write_public)
        .expect("open");
    assert_eq!(opened.scalar().expose(), write_key.scalar().expose());
}

#[test]
fn a_sealed_mailbox_key_opens_with_its_root_key_and_signs_as_before() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let wrapped = key.wrap(&root_key).expect("wrap");
    let reread = WrappedMailboxKey::from_bytes(&wrapped.to_bytes()).expect("round trip");
    let opened = MailboxKey::open_sealed(&root_key, &reread, &public).expect("open");
    assert_eq!(opened.public_key().expect("public"), public);
    let signature = opened.sign(b"after a restart").expect("sign");
    assert_eq!(public.verify(b"after a restart", &signature), Ok(()));
}

#[test]
fn a_sealed_write_key_opens_with_its_root_key_and_signs_as_before() {
    let root_key = RootKey::generate(None);
    let key = write_key();
    let public = key.public_key().expect("public");
    let mailbox_id = other_mailbox_id();
    let wrapped = key.wrap(&root_key, &mailbox_id).expect("wrap");
    let reread = WrappedMailboxWriteKey::from_bytes(&wrapped.to_bytes()).expect("round trip");
    let opened =
        MailboxWriteKey::open_sealed(&root_key, &reread, &mailbox_id, &public).expect("open");
    assert_eq!(opened.public_key().expect("public"), public);
    let signature = opened.sign(b"after a restart").expect("sign");
    assert_eq!(public.verify(b"after a restart", &signature), Ok(()));
}

#[test]
fn another_root_key_does_not_open_a_sealed_mailbox_key_or_write_key() {
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let wrapped = key.wrap(&RootKey::generate(None)).expect("wrap");
    assert_eq!(
        MailboxKey::open_sealed(&RootKey::generate(None), &wrapped, &public).err(),
        WRONG
    );

    let write = write_key();
    let write_public = write.public_key().expect("public");
    let wrapped = write
        .wrap(&RootKey::generate(None), &other_mailbox_id())
        .expect("wrap");
    assert_eq!(
        MailboxWriteKey::open_sealed(
            &RootKey::generate(None),
            &wrapped,
            &other_mailbox_id(),
            &write_public
        )
        .err(),
        WRONG
    );
}

/// The kind alone: both kinds sealed for the same mailbox id and the same
/// public half, so the label is the only difference between the two AADs.
#[test]
fn the_label_alone_separates_the_two_kinds() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let mailbox_id = public.mailbox_id();
    let as_write_record = sealed_as(
        &root_key,
        &MAILBOX_WRITE_KEY,
        &mailbox_id,
        &public.serialize(),
        key.scalar(),
    )
    .expect("seal");
    let as_mailbox_record = sealed_as(
        &root_key,
        &MAILBOX_KEY,
        &mailbox_id,
        &public.serialize(),
        key.scalar(),
    )
    .expect("seal");
    let write_wrapped = WrappedMailboxWriteKey(as_write_record);
    let mailbox_wrapped = WrappedMailboxKey(as_mailbox_record);
    assert!(
        MailboxWriteKey::open_sealed(
            &root_key,
            &write_wrapped,
            &mailbox_id,
            &write_public_of(&key)
        )
        .is_ok()
    );
    assert!(MailboxKey::open_sealed(&root_key, &mailbox_wrapped, &public).is_ok());
    // Swap the stored bytes between the two kinds.
    let swapped_to_mailbox = WrappedMailboxKey(write_wrapped.0.clone());
    let swapped_to_write = WrappedMailboxWriteKey(mailbox_wrapped.0.clone());
    assert_eq!(
        MailboxKey::open_sealed(&root_key, &swapped_to_mailbox, &public).err(),
        WRONG
    );
    assert_eq!(
        MailboxWriteKey::open_sealed(
            &root_key,
            &swapped_to_write,
            &mailbox_id,
            &write_public_of(&key)
        )
        .err(),
        WRONG
    );
}

#[test]
fn another_public_half_or_mailbox_id_does_not_open_a_sealed_key() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let wrapped = key.wrap(&root_key).expect("wrap");
    let other = mailbox_key().public_key().expect("public");
    assert_eq!(
        MailboxKey::open_sealed(&root_key, &wrapped, &other).err(),
        WRONG
    );

    let write = write_key();
    let public = write.public_key().expect("public");
    let wrapped = write.wrap(&root_key, &other_mailbox_id()).expect("wrap");
    let other_public = write_key().public_key().expect("public");
    assert_eq!(
        MailboxWriteKey::open_sealed(&root_key, &wrapped, &other_mailbox_id(), &other_public).err(),
        WRONG,
        "another registration version's public half"
    );
    assert_eq!(
        MailboxWriteKey::open_sealed(&root_key, &wrapped, &MailboxId::new([0x78; 32]), &public)
            .err(),
        WRONG,
        "another mailbox"
    );
}

#[test]
fn an_edit_of_any_byte_of_either_record_is_refused() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let wrapped = key.wrap(&root_key).expect("wrap");
    let write = write_key();
    let write_public = write.public_key().expect("public");
    let mailbox_id = other_mailbox_id();
    let write_wrapped = write.wrap(&root_key, &mailbox_id).expect("wrap");
    for index in 0..RECORD_LEN {
        let mut edited = wrapped.to_bytes();
        edited[index] ^= 0x01;
        let result = WrappedMailboxKey::from_bytes(&edited)
            .and_then(|edited| MailboxKey::open_sealed(&root_key, &edited, &public));
        assert!(result.is_err(), "mailbox key, edit at byte {index}");

        let mut edited = write_wrapped.to_bytes();
        edited[index] ^= 0x01;
        let result = WrappedMailboxWriteKey::from_bytes(&edited).and_then(|edited| {
            MailboxWriteKey::open_sealed(&root_key, &edited, &mailbox_id, &write_public)
        });
        assert!(result.is_err(), "write key, edit at byte {index}");
    }
}

#[test]
fn the_stored_form_does_not_contain_the_scalar_and_differs_per_seal() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let first = key.wrap(&root_key).expect("wrap");
    let second = key.wrap(&root_key).expect("wrap");
    assert_ne!(
        first.to_bytes(),
        second.to_bytes(),
        "a fresh nonce per seal"
    );
    let secret = *key.scalar().expose();
    assert!(
        !first
            .to_bytes()
            .windows(secret.len())
            .any(|window| window == secret)
    );
    let write = write_key();
    let wrapped = write.wrap(&root_key, &other_mailbox_id()).expect("wrap");
    let secret = *write.scalar().expose();
    assert!(
        !wrapped
            .to_bytes()
            .windows(secret.len())
            .any(|window| window == secret)
    );
}

#[test]
fn the_version_is_checked_before_the_length() {
    let wrapped = mailbox_key().wrap(&RootKey::generate(None)).expect("wrap");
    assert_eq!(
        WrappedMailboxKey::from_bytes(&[]).err(),
        Some(LocalProtectionError::Malformed)
    );
    assert_eq!(
        WrappedMailboxKey::from_bytes(&[0, 1, 2]).err(),
        Some(LocalProtectionError::FormatVersionBelowFloor)
    );
    assert_eq!(
        WrappedMailboxWriteKey::from_bytes(&[2, 1, 2]).err(),
        Some(LocalProtectionError::FormatVersionUnknown)
    );
    let mut longer = wrapped.to_bytes().to_vec();
    longer.push(0);
    for refused in [&wrapped.to_bytes()[..60], longer.as_slice()] {
        assert_eq!(
            WrappedMailboxKey::from_bytes(refused).err(),
            Some(LocalProtectionError::Malformed)
        );
        assert_eq!(
            WrappedMailboxWriteKey::from_bytes(refused).err(),
            Some(LocalProtectionError::Malformed)
        );
    }
}

/// The tag verifies (a writer with a bug sealed a scalar for another public
/// half), but the scalar is not the key of the public half the store holds:
/// refused as malformed, nothing returned.
#[test]
fn a_tag_valid_record_of_another_scalar_is_refused_as_malformed() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let claimed = mailbox_key().public_key().expect("public");
    let record = sealed_as(
        &root_key,
        &MAILBOX_KEY,
        &claimed.mailbox_id(),
        &claimed.serialize(),
        key.scalar(),
    )
    .expect("seal");
    assert_eq!(
        MailboxKey::open_sealed(&root_key, &WrappedMailboxKey(record), &claimed).err(),
        Some(LocalProtectionError::Malformed)
    );
    let write = write_key();
    let claimed = write_key().public_key().expect("public");
    let record = sealed_as(
        &root_key,
        &MAILBOX_WRITE_KEY,
        &other_mailbox_id(),
        &claimed.serialize(),
        write.scalar(),
    )
    .expect("seal");
    assert_eq!(
        MailboxWriteKey::open_sealed(
            &root_key,
            &WrappedMailboxWriteKey(record),
            &other_mailbox_id(),
            &claimed
        )
        .err(),
        Some(LocalProtectionError::Malformed)
    );
}

/// The purpose strings are in the AAD, so a sealed mailbox key is not a sealed
/// database key or device key (same root key, same version byte, same layout).
#[test]
fn a_sealed_mailbox_key_is_not_a_database_key_or_a_device_key() {
    let root_key = RootKey::generate(None);
    for bytes in [
        mailbox_key().wrap(&root_key).expect("wrap").to_bytes(),
        write_key()
            .wrap(&root_key, &other_mailbox_id())
            .expect("wrap")
            .to_bytes(),
    ] {
        let as_database_key = WrappedDatabaseKey::from_bytes(&bytes).expect("same layout");
        assert_eq!(open_database_key(&root_key, &as_database_key).err(), WRONG);
        let as_device_key = WrappedDeviceAuthKey::from_bytes(&bytes).expect("same layout");
        let registration_id = RegistrationId::new(4242).expect("valid");
        assert_eq!(
            DeviceAuthKey::open_sealed(&root_key, &as_device_key, registration_id).err(),
            WRONG
        );
    }
}

#[test]
fn the_aad_is_label_then_version_then_mailbox_id_then_public_half() {
    let public = [0x05; PUBLIC_KEY_LEN];
    let mailbox_id = MailboxId::new([0x11; 32]);
    let mut expected = b"pigeon.store.mailbox-key.v1".to_vec();
    expected.push(1);
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&public);
    assert_eq!(
        scalar_aad(ScalarKind::Mailbox, 1, &mailbox_id, &public),
        expected
    );
    assert_eq!(
        scalar_aad(ScalarKind::MailboxWrite, 1, &mailbox_id, &public)[..33],
        *b"pigeon.store.mailbox-write-key.v1"
    );
}

#[test]
fn the_labels_are_not_prefixes_of_each_other() {
    let mailbox_label = ScalarKind::Mailbox.label();
    let write_label = ScalarKind::MailboxWrite.label();
    assert!(!mailbox_label.starts_with(write_label));
    assert!(!write_label.starts_with(mailbox_label));
}

// Frozen vectors: made by the independent oracle, not by this crate.

fn row<const N: usize>(key: &str) -> [u8; N] {
    let prefix = format!("{key} = ");
    let mut rows = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    let bytes: Vec<u8> = (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("row length")
}

fn vector_root_key() -> RootKey {
    RootKey::from_test_bytes(row("root-key"))
}

#[test]
fn the_frozen_records_open_to_the_keys_the_oracle_derived() {
    let root_key = vector_root_key();
    let mk_public = MailboxPublicKey::from_serialized(&row::<33>("mk-public")).expect("canonical");
    assert_eq!(
        mk_public.mailbox_id().as_bytes(),
        &row::<32>("mailbox-id"),
        "the oracle's SHA-256 mailbox id"
    );
    let wrapped = WrappedMailboxKey::from_bytes(&row::<RECORD_LEN>("mk-record")).expect("record");
    let opened = MailboxKey::open_sealed(&root_key, &wrapped, &mk_public).expect("open");
    assert_eq!(opened.scalar().expose(), &row::<32>("mk-scalar"));
    assert_eq!(opened.public_key().expect("public"), mk_public);

    let wk_public =
        MailboxWritePublicKey::from_serialized(&row::<33>("wk-public")).expect("canonical");
    let mailbox_id = MailboxId::new(row("mailbox-id"));
    let wrapped =
        WrappedMailboxWriteKey::from_bytes(&row::<RECORD_LEN>("wk-record")).expect("record");
    let opened =
        MailboxWriteKey::open_sealed(&root_key, &wrapped, &mailbox_id, &wk_public).expect("open");
    assert_eq!(opened.scalar().expose(), &row::<32>("wk-scalar"));
    assert_eq!(opened.public_key().expect("public"), wk_public);
}

/// The writer side: this crate's typed sealers, with the oracle's nonce, produce
/// the oracle's bytes. (`wrap` draws its own nonce, so the test calls the same
/// sealers `wrap` calls.)
#[test]
fn the_writer_produces_the_frozen_records_for_the_same_nonce() {
    let root_key = vector_root_key();
    let mailbox_id = MailboxId::new(row("mailbox-id"));
    let own_nonce = row::<NONCE_LEN>("mk-nonce");
    let sealed = seal_mailbox_key(
        &root_key,
        &MailboxKey::from_test_bytes(&row("mk-scalar")),
        &own_nonce,
    )
    .expect("seal");
    assert_eq!(
        Record::assemble(&own_nonce, &sealed).0,
        row::<RECORD_LEN>("mk-record")
    );
    let write_nonce = row::<NONCE_LEN>("wk-nonce");
    let sealed = seal_mailbox_write_key(
        &root_key,
        &MailboxWriteKey::from_test_bytes(&row("wk-scalar")),
        &mailbox_id,
        &write_nonce,
    )
    .expect("seal");
    assert_eq!(
        Record::assemble(&write_nonce, &sealed).0,
        row::<RECORD_LEN>("wk-record")
    );
    let received_nonce = row::<NONCE_LEN>("received-nonce");
    let sealed = seal_received_write_key(
        &root_key,
        &ReceivedWriteKey::from_grant_bytes(&row("wk-scalar")),
        &mailbox_id,
        &received_nonce,
    )
    .expect("seal");
    assert_eq!(
        Record::assemble(&received_nonce, &sealed).0,
        row::<RECORD_LEN>("received-record")
    );
}

/// Negative control for the vector test above: a record with another label
/// in its AAD does not match, so the comparison is sensitive to the AAD. The
/// frozen `MK` record, read as a sealed `WK` for the same mailbox and public
/// half, differs from the opened one only in its label.
#[test]
fn the_frozen_mailbox_record_does_not_open_under_the_write_key_label() {
    let root_key = vector_root_key();
    let mailbox_id = MailboxId::new(row("mailbox-id"));
    let record = row::<RECORD_LEN>("mk-record");
    let mk_public = MailboxPublicKey::from_serialized(&row::<33>("mk-public")).expect("canonical");
    let as_write_public =
        MailboxWritePublicKey::from_serialized(&row::<33>("mk-public")).expect("canonical");
    let as_write_record = WrappedMailboxWriteKey::from_bytes(&record).expect("record");
    assert_eq!(
        MailboxWriteKey::open_sealed(&root_key, &as_write_record, &mailbox_id, &as_write_public)
            .err(),
        WRONG
    );
    let as_mailbox_record = WrappedMailboxKey::from_bytes(&record).expect("record");
    assert!(MailboxKey::open_sealed(&root_key, &as_mailbox_record, &mk_public).is_ok());
}

// The hedged nonce (ADR 0013 row 28).

/// The scalars and the AAD of the known answers are those of the frozen
/// vector file, so the nonce rows are computed over the same records.
fn vector_aad(label: ScalarKind, public: &str) -> Vec<u8> {
    scalar_aad(
        label,
        FORMAT_VERSION,
        &MailboxId::new(row("mailbox-id")),
        &row(public),
    )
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

/// ADR 0013 rule 3.8.2: each nonce domain against the OpenSSL known answer
/// (`tests/vectors/hedge_kat_openssl.sh`), with `R` = a0.., `HK` = 60.. and
/// `X` = the scalar of the frozen record.
#[test]
fn the_nonce_domains_match_their_openssl_known_answers() {
    let r = counting::<32>(0xa0);
    let hedge_key = counting::<32>(0x60);
    for (domain, scalar, label, public, answer) in [
        (
            random::MAILBOX_KEY_NONCE_DOMAIN,
            "mk-scalar",
            ScalarKind::Mailbox,
            "mk-public",
            "mailbox-key-nonce",
        ),
        (
            random::MAILBOX_WRITE_KEY_NONCE_DOMAIN,
            "wk-scalar",
            ScalarKind::MailboxWrite,
            "wk-public",
            "mailbox-write-key-nonce",
        ),
        // Through the kind the sealer uses, so a sealer with another domain
        // fails here even though `random.rs` still holds the right string.
        (
            RECEIVED_WRITE_KEY.nonce_domain,
            "wk-scalar",
            RECEIVED_WRITE_KEY.label,
            "wk-public",
            "received-write-key-nonce",
        ),
    ] {
        let context = nonce_context(&vector_aad(label, public));
        let nonce: [u8; NONCE_LEN] =
            derive_with(&r, domain, &hedge_key, &row::<32>(scalar), &[&context]);
        assert_eq!(nonce, kat::<NONCE_LEN>(answer), "{answer}");
    }
}

/// Wiring: the nonce in a record is the hedged derivation of the root key's
/// `HK`, the scalar and the AAD, for each kind.
#[test]
fn the_nonce_of_a_record_is_the_hedged_derivation_of_its_scalar_and_aad() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let r = [0x3a_u8; 32];
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let wrapped = with_planted_r(r, || key.wrap(&root_key)).expect("wrap");
    let expected: [u8; NONCE_LEN] = derive_with(
        &r,
        random::MAILBOX_KEY_NONCE_DOMAIN,
        hedge_key.expose(),
        key.scalar().expose(),
        &[&nonce_context(&scalar_aad(
            ScalarKind::Mailbox,
            FORMAT_VERSION,
            &public.mailbox_id(),
            &public.serialize(),
        ))],
    );
    assert_eq!(wrapped.to_bytes()[1..=NONCE_LEN], expected);

    let write = write_key();
    let write_public = write.public_key().expect("public");
    let mailbox_id = other_mailbox_id();
    let wrapped = with_planted_r(r, || write.wrap(&root_key, &mailbox_id)).expect("wrap");
    let expected: [u8; NONCE_LEN] = derive_with(
        &r,
        random::MAILBOX_WRITE_KEY_NONCE_DOMAIN,
        hedge_key.expose(),
        write.scalar().expose(),
        &[&nonce_context(&scalar_aad(
            ScalarKind::MailboxWrite,
            FORMAT_VERSION,
            &mailbox_id,
            &write_public.serialize(),
        ))],
    );
    assert_eq!(wrapped.to_bytes()[1..=NONCE_LEN], expected);
}

/// ADR 0013 section 3.2 at the record level: a generator stuck on one `R`
/// repeats a nonce only for the same key, mailbox and root key (then the whole
/// record is the same, which leaks nothing); a different scalar, a different
/// mailbox id for a write key or the other kind gets a different nonce.
#[test]
fn a_constant_generator_repeats_a_nonce_only_for_the_same_input() {
    let root_key = RootKey::generate(None);
    let nonce_of = |wrapped: [u8; WrappedMailboxKey::LEN]| -> [u8; NONCE_LEN] {
        wrapped[1..=NONCE_LEN].try_into().expect("nonce")
    };
    let key = mailbox_key();
    let other = mailbox_key();
    let write = write_key();
    let (same_1, same_2, other_key, write_key_record, write_elsewhere) =
        with_planted_r([0x77; 32], || {
            (
                key.wrap(&root_key).expect("wrap").to_bytes(),
                key.wrap(&root_key).expect("wrap").to_bytes(),
                other.wrap(&root_key).expect("wrap").to_bytes(),
                write
                    .wrap(&root_key, &other_mailbox_id())
                    .expect("wrap")
                    .to_bytes(),
                write
                    .wrap(&root_key, &MailboxId::new([0x88; 32]))
                    .expect("wrap")
                    .to_bytes(),
            )
        });
    assert_eq!(same_1, same_2, "same input, same record");
    assert_ne!(nonce_of(same_1), nonce_of(other_key), "another scalar");
    assert_ne!(
        nonce_of(write_key_record),
        nonce_of(write_elsewhere),
        "another mailbox id"
    );
    assert_ne!(nonce_of(same_1), nonce_of(write_key_record), "another kind");
    let other_root = RootKey::generate(None);
    let under_other_root = with_planted_r([0x77; 32], || key.wrap(&other_root))
        .expect("wrap")
        .to_bytes();
    assert_ne!(
        nonce_of(same_1),
        nonce_of(under_other_root),
        "another root key"
    );
}

/// The write check reports a fault of the seal as `Internal`, whatever the
/// reopening says: a wrong password or a malformed record would send the
/// caller to re-prompt or discard the profile for a bug that is not theirs.
#[test]
fn a_failed_write_check_is_internal_whatever_the_reopening_says() {
    let root_key = RootKey::generate(None);
    let key = mailbox_key();
    let public = key.public_key().expect("public");
    let wrapped = key.wrap(&root_key).expect("wrap");
    let wrong_root = MailboxKey::open_sealed(&RootKey::generate(None), &wrapped, &public);
    assert_eq!(wrong_root.as_ref().err(), WRONG.as_ref());
    assert_eq!(
        confirm_written(wrong_root),
        Err(LocalProtectionError::Internal)
    );
    let other_public = mailbox_key().public_key().expect("public");
    let record = sealed_as(
        &root_key,
        &MAILBOX_KEY,
        &other_public.mailbox_id(),
        &other_public.serialize(),
        key.scalar(),
    )
    .expect("seal");
    let malformed = MailboxKey::open_sealed(&root_key, &WrappedMailboxKey(record), &other_public);
    assert_eq!(
        malformed.as_ref().err(),
        Some(&LocalProtectionError::Malformed)
    );
    assert_eq!(
        confirm_written(malformed),
        Err(LocalProtectionError::Internal)
    );
    assert_eq!(
        confirm_written(MailboxKey::open_sealed(&root_key, &wrapped, &public)),
        Ok(())
    );
}

// The received write key (card PS-864, SL-HOLD863 option A, ADR 0013 row 30).

/// The bytes of a grant record, as a test value of the two kinds below.
const SHARED_SCALAR: [u8; 32] = [0x42; 32];

fn received_key() -> ReceivedWriteKey {
    ReceivedWriteKey::from_grant_bytes(&SHARED_SCALAR)
}

fn received_public() -> MailboxWritePublicKey {
    received_key().public_key().expect("public")
}

#[test]
fn a_received_key_opens_from_the_record_it_was_sealed_to() {
    let root_key = RootKey::generate(None);
    let key = received_key();
    let wrapped = key.wrap(&root_key, &other_mailbox_id()).expect("wrap");
    let opened =
        ReceivedWriteKey::open_sealed(&root_key, &wrapped, &other_mailbox_id(), &received_public())
            .expect("open");
    assert_eq!(opened.scalar().expose(), &SHARED_SCALAR);
}

/// The label alone: the same scalar, mailbox id, public half, nonce rule and
/// root key, so the label is the only difference between the two AADs.
#[test]
fn a_received_key_record_does_not_open_as_an_own_write_key() {
    let root_key = RootKey::generate(None);
    let wrapped = received_key()
        .wrap(&root_key, &other_mailbox_id())
        .expect("wrap");
    let as_own = WrappedMailboxWriteKey::from_bytes(&wrapped.to_bytes()).expect("record");
    assert_eq!(
        MailboxWriteKey::open_sealed(&root_key, &as_own, &other_mailbox_id(), &received_public())
            .err(),
        WRONG
    );
}

#[test]
fn an_own_write_key_record_does_not_open_as_a_received_key() {
    let root_key = RootKey::generate(None);
    let scalar = CurveScalar::from_private_bytes(&SHARED_SCALAR);
    let own = sealed_as(
        &root_key,
        &MAILBOX_WRITE_KEY,
        &other_mailbox_id(),
        &received_public().serialize(),
        &scalar,
    )
    .expect("seal");
    let as_received = WrappedReceivedWriteKey::from_bytes(&own.0).expect("record");
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &root_key,
            &as_received,
            &other_mailbox_id(),
            &received_public()
        )
        .err(),
        WRONG
    );
}

/// A generated own key, sealed by its public `wrap`, is the same refusal.
#[test]
fn a_generated_write_key_sealed_by_wrap_does_not_open_as_a_received_key() {
    let root_key = RootKey::generate(None);
    let write = write_key();
    let wrapped = write.wrap(&root_key, &other_mailbox_id()).expect("wrap");
    let as_received = WrappedReceivedWriteKey::from_bytes(&wrapped.to_bytes()).expect("record");
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &root_key,
            &as_received,
            &other_mailbox_id(),
            &write.public_key().expect("public")
        )
        .err(),
        WRONG
    );
}

#[test]
fn a_received_key_record_does_not_open_as_a_mailbox_key() {
    let root_key = RootKey::generate(None);
    let mailbox = mailbox_key();
    let public = mailbox.public_key().expect("public");
    let received = ReceivedWriteKey::from_grant_bytes(mailbox.scalar().expose());
    let wrapped = received
        .wrap(&root_key, &public.mailbox_id())
        .expect("wrap");
    let as_mailbox = WrappedMailboxKey::from_bytes(&wrapped.to_bytes()).expect("record");
    assert_eq!(
        MailboxKey::open_sealed(&root_key, &as_mailbox, &public).err(),
        WRONG
    );
}

#[test]
fn another_root_key_mailbox_id_or_public_half_does_not_open_a_received_key() {
    let root_key = RootKey::generate(None);
    let wrapped = received_key()
        .wrap(&root_key, &other_mailbox_id())
        .expect("wrap");
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &RootKey::generate(None),
            &wrapped,
            &other_mailbox_id(),
            &received_public()
        )
        .err(),
        WRONG
    );
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &root_key,
            &wrapped,
            &MailboxId::new([0x88; 32]),
            &received_public()
        )
        .err(),
        WRONG
    );
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &root_key,
            &wrapped,
            &other_mailbox_id(),
            &write_key().public_key().expect("public")
        )
        .err(),
        WRONG
    );
}

#[test]
fn an_edit_of_any_byte_of_a_received_record_is_refused() {
    let root_key = RootKey::generate(None);
    let stored = received_key()
        .wrap(&root_key, &other_mailbox_id())
        .expect("wrap")
        .to_bytes();
    // The first byte is the version: `from_bytes` refuses any other value.
    for index in 1..stored.len() {
        let mut edited = stored;
        edited[index] ^= 0x01;
        let wrapped = WrappedReceivedWriteKey::from_bytes(&edited).expect("same shape");
        assert_eq!(
            ReceivedWriteKey::open_sealed(
                &root_key,
                &wrapped,
                &other_mailbox_id(),
                &received_public()
            )
            .err(),
            WRONG,
            "byte {index}"
        );
    }
}

#[test]
fn the_version_of_a_received_record_is_checked_before_the_length() {
    assert_eq!(
        WrappedReceivedWriteKey::from_bytes(&[0; 3]).err(),
        Some(LocalProtectionError::FormatVersionBelowFloor)
    );
    assert_eq!(
        WrappedReceivedWriteKey::from_bytes(&[2; 3]).err(),
        Some(LocalProtectionError::FormatVersionUnknown)
    );
    assert_eq!(
        WrappedReceivedWriteKey::from_bytes(&[1; 3]).err(),
        Some(LocalProtectionError::Malformed)
    );
    assert_eq!(
        WrappedReceivedWriteKey::from_bytes(&[]).err(),
        Some(LocalProtectionError::Malformed)
    );
    assert_eq!(WrappedReceivedWriteKey::LEN, 61);
}

/// A tag-valid record of another scalar: the opener derives the public half and
/// refuses, so what the store holds is a key that signs for the registration.
#[test]
fn a_tag_valid_received_record_of_another_scalar_is_refused_as_malformed() {
    let root_key = RootKey::generate(None);
    let other = ReceivedWriteKey::from_grant_bytes(&[0x43; 32]);
    let record = sealed_as(
        &root_key,
        &RECEIVED_WRITE_KEY,
        &other_mailbox_id(),
        &received_public().serialize(),
        other.scalar(),
    )
    .expect("seal");
    let wrapped = WrappedReceivedWriteKey::from_bytes(&record.0).expect("record");
    assert_eq!(
        ReceivedWriteKey::open_sealed(&root_key, &wrapped, &other_mailbox_id(), &received_public())
            .err(),
        Some(LocalProtectionError::Malformed)
    );
}

#[test]
fn the_aad_of_a_received_key_is_its_label_the_version_the_mailbox_id_and_the_public_half() {
    let associated_data = vector_aad(RECEIVED_WRITE_KEY.label, "wk-public");
    assert_eq!(associated_data.len(), 100);
    assert_eq!(
        &associated_data[..34],
        b"pigeon.store.received-write-key.v1"
    );
    assert_eq!(associated_data[34], 1);
    assert_eq!(associated_data[35..67], row::<32>("mailbox-id"));
    assert_eq!(associated_data[67..], row::<33>("wk-public"));
}

#[test]
fn the_received_label_is_no_prefix_of_another_label_nor_the_other_way_round() {
    let received_label = ScalarKind::ReceivedWrite.label();
    for other in [
        ScalarKind::Mailbox.label(),
        ScalarKind::MailboxWrite.label(),
    ] {
        assert!(!received_label.starts_with(other));
        assert!(!other.starts_with(received_label));
    }
}

#[test]
fn the_frozen_received_record_opens_to_the_key_the_oracle_derived() {
    let root_key = vector_root_key();
    let public =
        MailboxWritePublicKey::from_serialized(&row::<33>("wk-public")).expect("canonical");
    let wrapped =
        WrappedReceivedWriteKey::from_bytes(&row::<RECORD_LEN>("received-record")).expect("record");
    let opened = ReceivedWriteKey::open_sealed(
        &root_key,
        &wrapped,
        &MailboxId::new(row("mailbox-id")),
        &public,
    )
    .expect("open");
    assert_eq!(opened.scalar().expose(), &row::<32>("wk-scalar"));
    assert_eq!(opened.public_key().expect("public"), public);
}

#[test]
fn the_frozen_write_key_record_does_not_open_as_a_received_key() {
    let root_key = vector_root_key();
    let public =
        MailboxWritePublicKey::from_serialized(&row::<33>("wk-public")).expect("canonical");
    let as_received =
        WrappedReceivedWriteKey::from_bytes(&row::<RECORD_LEN>("wk-record")).expect("record");
    assert_eq!(
        ReceivedWriteKey::open_sealed(
            &root_key,
            &as_received,
            &MailboxId::new(row("mailbox-id")),
            &public
        )
        .err(),
        WRONG
    );
}

/// ADR 0013 row 30 at the record level, with a planted `R`.
#[test]
fn the_nonce_of_a_received_record_is_the_hedged_derivation_of_its_scalar_and_aad() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let r = [0x3a_u8; 32];
    let key = received_key();
    let mailbox_id = other_mailbox_id();
    let wrapped = with_planted_r(r, || key.wrap(&root_key, &mailbox_id)).expect("wrap");
    let expected: [u8; NONCE_LEN] = derive_with(
        &r,
        random::RECEIVED_WRITE_KEY_NONCE_DOMAIN,
        hedge_key.expose(),
        &SHARED_SCALAR,
        &[&nonce_context(&scalar_aad(
            ScalarKind::ReceivedWrite,
            FORMAT_VERSION,
            &mailbox_id,
            &received_public().serialize(),
        ))],
    );
    assert_eq!(wrapped.to_bytes()[1..=NONCE_LEN], expected);
}

/// The reason for the hedge (ADR 0013 rows 28 and 30): a generator stuck on one
/// `R` gives another scalar, another mailbox id or the other kind another nonce.
#[test]
fn a_constant_generator_repeats_a_received_nonce_only_for_the_same_input() {
    let root_key = RootKey::generate(None);
    let nonce_of = |wrapped: [u8; WrappedReceivedWriteKey::LEN]| -> [u8; NONCE_LEN] {
        wrapped[1..=NONCE_LEN].try_into().expect("nonce")
    };
    let key = received_key();
    let other = ReceivedWriteKey::from_grant_bytes(&[0x43; 32]);
    let (same_1, same_2, other_key, elsewhere, own_kind) = with_planted_r([0x77; 32], || {
        (
            key.wrap(&root_key, &other_mailbox_id())
                .expect("wrap")
                .to_bytes(),
            key.wrap(&root_key, &other_mailbox_id())
                .expect("wrap")
                .to_bytes(),
            other
                .wrap(&root_key, &other_mailbox_id())
                .expect("wrap")
                .to_bytes(),
            key.wrap(&root_key, &MailboxId::new([0x88; 32]))
                .expect("wrap")
                .to_bytes(),
            sealed_as(
                &root_key,
                &MAILBOX_WRITE_KEY,
                &other_mailbox_id(),
                &received_public().serialize(),
                key.scalar(),
            )
            .expect("seal")
            .0,
        )
    });
    assert_eq!(same_1, same_2, "same input, same record");
    assert_ne!(nonce_of(same_1), nonce_of(other_key), "another scalar");
    assert_ne!(nonce_of(same_1), nonce_of(elsewhere), "another mailbox id");
    assert_ne!(nonce_of(same_1), nonce_of(own_kind), "the other kind");
}

/// SL-ACCEPT864 A1, the pass control at the crypto level: a key read from its
/// sealed record, as the store loads it, goes back into a payload and parses
/// back to the same bytes.
#[test]
fn a_received_key_opened_from_its_sealed_record_is_carried_on_as_the_same_record() {
    let root_key = RootKey::generate(None);
    let mut record = vec![1, 6];
    record.extend_from_slice(b"family");
    record.extend_from_slice(other_mailbox_id().as_bytes());
    record.extend_from_slice(&SHARED_SCALAR);
    record.extend_from_slice(&9_u64.to_be_bytes());
    let parsed = WriteGrant::parse(&record).expect("parses");
    let stored = parsed
        .write_key()
        .wrap(&root_key, parsed.mailbox_id())
        .expect("wrap")
        .to_bytes();
    let opened = ReceivedWriteKey::open_sealed(
        &root_key,
        &WrappedReceivedWriteKey::from_bytes(&stored).expect("record"),
        parsed.mailbox_id(),
        &received_public(),
    )
    .expect("opens");
    let carried = ReceivedWriteGrant::new(
        parsed.network_id().clone(),
        *parsed.mailbox_id(),
        &opened,
        parsed.registration_version(),
    );
    let mut payload = SecretPayload::with_capacity(carried.encoded_len()).expect("payload");
    carried.append_to(&mut payload).expect("fits");
    assert_eq!(payload.plaintext_for_tests(), record.as_slice());
    let read_back = WriteGrant::parse(payload.plaintext_for_tests()).expect("parses");
    assert_eq!(
        read_back.write_key().scalar().expose(),
        &SHARED_SCALAR,
        "the same private bytes"
    );
}
