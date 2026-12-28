// SPDX-License-Identifier: AGPL-3.0-only
//! The only sealer and opener under the root key. Real AES-256-GCM.
//!
//! This child module is the one place in any build that can name the private
//! block functions; every other test seals through a typed function.

use zeroize::Zeroizing;

use super::prekeys::{
    PRIVATE_PREKEYS_AAD, open_prekey_plaintext, prekeys_aad, seal_prekey_plaintext,
};
use super::scalar::{ScalarKind, seal_scalar};
use super::seed::SEED_AAD;
use super::*;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthKey;
use crate::factor::Factor;
use crate::kdf::header::{KdfHeader, SALT_LEN};
use crate::kdf::{RamPolicy, combine, derivation};
use crate::local_protection::database_key::{self, WrappedDatabaseKey};
use crate::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use crate::local_protection::format::{KeySource, Wrap};
use crate::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use crate::local_protection::mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey};
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::mailbox_key::MailboxKey;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::password::Password;
use crate::prekeys::FIXED_PLAINTEXT_LEN;
use crate::received_write_key::ReceivedWriteKey;
use crate::test_support::exclusive_memory_lock;

const KEY: [u8; ROOT_KEY_LEN] = [0x11; ROOT_KEY_LEN];

/// The AES-256-GCM key of the 32 bytes `key`: the key of a root key of those
/// bytes, made in the primitive layer (the one place that builds a wrap key).
fn aead_key(key: &[u8; ROOT_KEY_LEN]) -> AeadWrapKey {
    PrimitiveRootKey::from_test_bytes(*key).aead_key()
}
const NONCE: [u8; NONCE_LEN] = [0x22; NONCE_LEN];
/// A version the readers do not accept yet: a record of it can only exist
/// through the test constructors, and it opens only if the opener builds the
/// AAD with the byte of the record.
const NEXT_VERSION: u8 = 2;

fn record_of<const N: usize>(version: u8, sealed: &[u8; SEALED_LEN]) -> [u8; N] {
    let mut record = [0_u8; N];
    record[0] = version;
    record[1..=NONCE_LEN].copy_from_slice(&NONCE);
    record[1 + NONCE_LEN..].copy_from_slice(sealed);
    record
}

fn registration_id() -> RegistrationId {
    RegistrationId::new(4242).expect("valid")
}

fn no_password_wrap() -> Wrap {
    Wrap {
        mode: Mode::NoPassword,
        kind: FactorKindId::from_byte(0x02).expect("windows-tpm"),
        pinned: false,
        key_source: KeySource::NoPassword([0x33; SALT_LEN]),
        nonce: NONCE,
        sealed: [0; SEALED_LEN],
    }
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("length")
}

#[test]
fn a_sealed_block_opens_only_with_the_same_key_nonce_and_aad() {
    let plaintext = [0x44_u8; ROOT_KEY_LEN];
    let sealed = seal_block(&aead_key(&KEY), &NONCE, b"aad", &plaintext).expect("seal");
    assert_ne!(&sealed[..ROOT_KEY_LEN], &plaintext, "the body is encrypted");
    let open = |key: &[u8; ROOT_KEY_LEN],
                nonce: &[u8; NONCE_LEN],
                aad: &[u8],
                sealed: &[u8; SEALED_LEN]| {
        let mut out = [0_u8; ROOT_KEY_LEN];
        open_block_into(&aead_key(key), nonce, aad, sealed, &mut out).map(|()| out)
    };
    assert_eq!(open(&KEY, &NONCE, b"aad", &sealed), Ok(plaintext));

    let wrong = Err(LocalProtectionError::WrongPasswordOrFactor);
    let mut other_key = KEY;
    other_key[0] ^= 1;
    assert_eq!(open(&other_key, &NONCE, b"aad", &sealed), wrong);
    let mut other_nonce = NONCE;
    other_nonce[11] ^= 1;
    assert_eq!(open(&KEY, &other_nonce, b"aad", &sealed), wrong);
    assert_eq!(open(&KEY, &NONCE, b"aaD", &sealed), wrong);
    for index in [0, ROOT_KEY_LEN - 1, ROOT_KEY_LEN, SEALED_LEN - 1] {
        let mut edited = sealed;
        edited[index] ^= 0x80;
        assert_eq!(open(&KEY, &NONCE, b"aad", &edited), wrong, "{index}");
    }
}

/// NIST CAVP `gcmDecrypt256.rsp`, the first entry with a 256-bit plaintext,
/// a 96-bit IV and a non-empty AAD (as transcribed by `BoringSSL` in
/// `crypto/cipher/test/nist_cavp/aes_256_gcm.txt`, commit 8e5174b1): an
/// oracle outside libsignal for the exact call shape of the wrap.
#[test]
fn seal_and_open_match_the_nist_cavp_aes_256_gcm_vector() {
    let key = unhex::<32>("f0eaf7b41b42f4500635bc05d9cede11a5363d59a6288870f527bcffeb4d6e04");
    let nonce = unhex::<12>("18f316781077a595c72d4c07");
    let aad = unhex::<16>("42cade3a19204b7d4843628c425c2375");
    let plaintext = unhex::<32>("400fb5ef32083b3abea957c4f068abad50c8d86bbf9351fa72e7da5171df38f9");
    let expected = unhex::<48>(
        "7a1b61009dce6b7cd4d1ea0203b179f1219dd5ce7407e12ea0a4c56c71bb791b\
         4419180b0b963b7289a4fa3f45c535a3",
    );
    assert_eq!(
        seal_block(&aead_key(&key), &nonce, &aad, &plaintext).expect("seal"),
        expected
    );
    let mut out = [0_u8; ROOT_KEY_LEN];
    open_block_into(&aead_key(&key), &nonce, &aad, &expected, &mut out).expect("open");
    assert_eq!(out, plaintext);
}

/// The same NIST CAVP file (`aes_256_gcm.txt`), the first entry with a
/// 256-bit plaintext, a 96-bit IV and a 20-byte AAD: an AAD that is not a
/// multiple of the 16-byte GHASH block, like the 34- and 20-byte AADs of
/// the wraps and the 26-byte AAD of the database key.
#[test]
fn seal_and_open_match_a_cavp_vector_with_a_partial_aad_block() {
    let key = unhex::<32>("c70fcbba915478f66315a15ffc3b11d92c24cbf213cc858f8740713ed9493182");
    let nonce = unhex::<12>("5b413f5dbfccc6a7c65ff5c4");
    let aad = unhex::<20>("ee7b3521f1363c1fcbbb24c2c65f7ecee99d457c");
    let plaintext = unhex::<32>("f135e924c57ca538f72c700fb0c9c103a70fc1935797cfe08024397f1c1a8277");
    let expected = unhex::<48>(
        "2ab2d676861b2281d3f740f637c997e25569ec7352e1767ce4c4c9ed5a6ab15a\
         9a4a3febec6413d461f26364b51237f3",
    );
    assert_eq!(
        seal_block(&aead_key(&key), &nonce, &aad, &plaintext).expect("seal"),
        expected
    );
    let mut out = [0_u8; ROOT_KEY_LEN];
    open_block_into(&aead_key(&key), &nonce, &aad, &expected, &mut out).expect("open");
    assert_eq!(out, plaintext);
}

/// INFO1: the wrap builds its own AAD, so an edit of any field it covers fails
/// the tag, and the wrap key is typed.
#[test]
fn a_sealed_root_key_opens_only_under_its_wrap_key_and_its_own_wrap_fields() {
    let root_key = RootKey::from_test_bytes([0x5a; ROOT_KEY_LEN]);
    let wrap_key = WrapKey::from_adapter_key(aead_key(&KEY));
    let mut wrap = no_password_wrap();
    wrap.sealed = seal_root_key(&wrap_key, &wrap, &root_key).expect("seal");
    assert!(
        open_root_key(&wrap_key, &wrap)
            .expect("open")
            .same_as(&root_key)
    );
    let wrong = Some(LocalProtectionError::WrongPasswordOrFactor);
    let other_key = WrapKey::from_adapter_key(aead_key(&[0x12; ROOT_KEY_LEN]));
    assert_eq!(open_root_key(&other_key, &wrap).err(), wrong);
    let mut other_kind = wrap;
    other_kind.kind = FactorKindId::from_byte(0x04).expect("linux-tpm");
    assert_eq!(open_root_key(&wrap_key, &other_kind).err(), wrong);
    let mut other_salt = wrap;
    other_salt.key_source = KeySource::NoPassword([0x34; SALT_LEN]);
    assert_eq!(open_root_key(&wrap_key, &other_salt).err(), wrong);
}

/// R3: the sealer takes the device key itself and builds the label and the AAD,
/// and the opener rebuilds them from the record and the registration id.
#[test]
fn a_device_key_record_opens_for_its_registration_id_only() {
    let root_key = RootKey::generate(None);
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let sealed = seal_device_key(&root_key, &key, registration_id(), &NONCE).expect("seal");
    let wrapped = WrappedDeviceAuthKey::from_test_record(record_of(1, &sealed));
    assert!(DeviceAuthKey::open_sealed(&root_key, &wrapped, registration_id()).is_ok());
    let other = RegistrationId::new(4243).expect("valid");
    assert_eq!(
        DeviceAuthKey::open_sealed(&root_key, &wrapped, other).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// ADR 0012 AG3: a later reader still opens an older record, because the opener
/// takes the version from the record. Each kind in turn.
#[test]
fn the_device_opener_builds_the_aad_with_the_version_byte_of_the_record() {
    let root_key = RootKey::generate(None);
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let sealed =
        seal_device_key_at(&root_key, &key, registration_id(), NEXT_VERSION, &NONCE).expect("seal");
    let wrapped = WrappedDeviceAuthKey::from_test_record(record_of(NEXT_VERSION, &sealed));
    assert!(DeviceAuthKey::open_sealed(&root_key, &wrapped, registration_id()).is_ok());
}

#[test]
fn the_database_opener_builds_the_aad_with_the_version_byte_of_the_record() {
    let root_key = RootKey::generate(None);
    let (key, _) = database_key::create_database_key(&root_key).expect("create");
    let sealed = seal_database_key_at(&root_key, &key, NEXT_VERSION, &NONCE).expect("seal");
    let wrapped = WrappedDatabaseKey::from_test_record(record_of(NEXT_VERSION, &sealed));
    assert!(database_key::open_database_key(&root_key, &wrapped).is_ok());
}

#[test]
fn the_scalar_opener_builds_the_aad_with_the_version_byte_of_the_record_for_each_kind() {
    let root_key = RootKey::generate(None);

    let mailbox = MailboxKey::generate_for_tests().expect("key");
    let public = mailbox.public_key().expect("public");
    let sealed = seal_scalar(
        &root_key,
        ScalarKind::Mailbox,
        NEXT_VERSION,
        &public.mailbox_id(),
        &public.serialize(),
        mailbox.scalar(),
        &NONCE,
    )
    .expect("seal");
    let wrapped = WrappedMailboxKey::from_test_record(record_of(NEXT_VERSION, &sealed));
    assert!(MailboxKey::open_sealed(&root_key, &wrapped, &public).is_ok());

    let mailbox_id = public.mailbox_id();
    let write = MailboxWriteKey::generate_for_tests().expect("key");
    let write_public = write.public_key().expect("public");
    let sealed = seal_scalar(
        &root_key,
        ScalarKind::MailboxWrite,
        NEXT_VERSION,
        &mailbox_id,
        &write_public.serialize(),
        write.scalar(),
        &NONCE,
    )
    .expect("seal");
    let wrapped = WrappedMailboxWriteKey::from_test_record(record_of(NEXT_VERSION, &sealed));
    assert!(MailboxWriteKey::open_sealed(&root_key, &wrapped, &mailbox_id, &write_public).is_ok());

    let received = ReceivedWriteKey::from_grant_bytes(&[0x42; 32]);
    let received_public = received.public_key().expect("public");
    let sealed = seal_scalar(
        &root_key,
        ScalarKind::ReceivedWrite,
        NEXT_VERSION,
        &mailbox_id,
        &received_public.serialize(),
        received.scalar(),
        &NONCE,
    )
    .expect("seal");
    let wrapped = WrappedReceivedWriteKey::from_test_record(record_of(NEXT_VERSION, &sealed));
    assert!(
        ReceivedWriteKey::open_sealed(&root_key, &wrapped, &mailbox_id, &received_public).is_ok()
    );
}

/// The prekey opener at the level of its AAD: `PrivatePrekeys::open` refuses a
/// version outside the window before it reaches here.
#[test]
fn the_prekey_opener_builds_the_aad_with_the_version_byte_it_is_given() {
    let root_key = RootKey::generate(None);
    let plaintext = vec![0_u8; FIXED_PLAINTEXT_LEN];
    let device = DeviceId::new(2).expect("device");
    let record = seal_prekey_plaintext(
        &root_key,
        NEXT_VERSION,
        registration_id(),
        device,
        &NONCE,
        &plaintext,
    )
    .expect("seal");
    let (body, tag) = record[1 + NONCE_LEN..].split_at(plaintext.len());
    let opened = open_prekey_plaintext(
        &root_key,
        NEXT_VERSION,
        registration_id(),
        device,
        &NONCE,
        body,
        tag,
    )
    .expect("open");
    assert_eq!(opened.as_slice(), plaintext.as_slice());
    assert_eq!(
        open_prekey_plaintext(&root_key, 1, registration_id(), device, &NONCE, body, tag).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// The purpose string is in the AAD: a record sealed with the device key's
/// label (same root key, version and ids) is not a set of private prekeys.
#[test]
fn a_prekey_record_under_another_purpose_label_does_not_open() {
    let root_key = RootKey::generate(None);
    let device = DeviceId::new(2).expect("device");
    let mut other = prekeys_aad(1, registration_id(), device);
    other[..PRIVATE_PREKEYS_AAD.len()].copy_from_slice(b"pigeon.store.device-auth-key.v1");
    let mut body = vec![0_u8; FIXED_PLAINTEXT_LEN];
    let tag = encrypt_in_place(
        &root_key.aead_key(RootKeyUse::Seal(SealUse(()))),
        &NONCE,
        &other,
        &mut body,
    )
    .expect("seal");
    assert_eq!(
        open_prekey_plaintext(&root_key, 1, registration_id(), device, &NONCE, &body, &tag).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// The wiped-buffer promise is in the type: the decrypted copy is `Zeroizing`.
#[test]
fn the_decrypted_prekey_plaintext_is_a_zeroizing_buffer() {
    type OpenPlaintext = fn(
        &RootKey,
        u8,
        RegistrationId,
        DeviceId,
        &[u8],
        &[u8],
        &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LocalProtectionError>;
    const _: OpenPlaintext = open_prekey_plaintext;
}

/// Each kind has its own label, and no label is a prefix of another, so one
/// record of one kind has one reading.
#[test]
fn no_label_is_a_prefix_of_another() {
    let labels = [
        DEVICE_KEY_AAD,
        DATABASE_KEY_AAD,
        PRIVATE_PREKEYS_AAD,
        SEED_AAD,
        ScalarKind::Mailbox.label(),
        ScalarKind::MailboxWrite.label(),
        ScalarKind::ReceivedWrite.label(),
    ];
    for (at, label) in labels.iter().enumerate() {
        for (other_at, other) in labels.iter().enumerate() {
            assert!(
                at == other_at || !other.starts_with(label),
                "{at} {other_at}"
            );
        }
    }
}

/// ADR 0002 section 2.9 vector B (compatibility forms, folded by NFKC) at the
/// floor, with the vector factor `20 21 .. 3f` and `salt = 00 01 .. 0f`: the
/// wrap key from the typed password seals a root key to the bytes that the
/// vector's wrap key seals it to. The wrap key has no byte exit, so equality
/// is read through the AEAD; the bytes of `pw_key` and of the wrap key are
/// checked in `pigeon-crypto-primitives` (`unlock::tests`).
#[test]
fn the_wrap_key_of_the_typed_password_b_at_the_floor_is_the_known_answer() {
    let _lock = exclusive_memory_lock();
    let password = Password::for_unlock(
        "P\u{FF41}ss\u{2460} \u{FB01} e\u{301} \u{212B} \u{1112}\u{1161}\u{11AB}",
    )
    .expect("valid");
    let salt: [u8; SALT_LEN] = std::array::from_fn(|index| u8::try_from(index).expect("small"));
    let header = KdfHeader::with_memory(262_144, salt).expect("the floor");
    let pw_key = derivation::pw_key(&password, &header, None, RamPolicy::Checked).expect("argon2");
    let factor = Factor::from_test_bytes(std::array::from_fn(|index| {
        0x20 + u8::try_from(index).expect("small")
    }));
    let wrap_key = combine::password_and_factor(&pw_key, &factor).expect("hkdf");
    let known = WrapKey::from_adapter_key(aead_key(&unhex(
        "20890d0f45c5eb000c45aefe3ca2a5108a5a5cd7e3b2fe032a9585f7421db520",
    )));
    let root_key = RootKey::from_test_bytes([0x5a; ROOT_KEY_LEN]);
    let wrap = no_password_wrap();
    assert_eq!(
        seal_root_key(&wrap_key, &wrap, &root_key),
        seal_root_key(&known, &wrap, &root_key)
    );
}
