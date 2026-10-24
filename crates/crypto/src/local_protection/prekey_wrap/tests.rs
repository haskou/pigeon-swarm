// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-420: the private prekeys sealed under the root key. Real
//! AES-256-GCM, real libsignal prekeys, no stand-ins.

use std::sync::Arc;

use libsignal_protocol::{KeyPair, kem};

use super::*;
use crate::account::AccountId;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::identity::IdentityPrivateKey;
use crate::prekey_batch::generate_one_time_prekeys;
use crate::prekeys::{
    MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID, PublicBundle, generate_prekeys_with_registration_id,
};
use crate::random::AbortingRng;
use crate::seed::Seed;
use crate::session::Session;

/// A named edit: the plaintext offset and what to do to the byte there.
type Edit = (&'static str, usize, fn(u8) -> u8);

const SIGNED_PRIVATE_AT: usize = 109;
const KYBER_AT: usize = 141;
const KYBER_PUBLIC_AT: usize = KYBER_AT + 12;
const KYBER_SECRET_AT: usize = KYBER_AT + 12 + 1569 + 64;
const COUNT_AT: usize = 4955;
const FIRST_ONE_TIME_AT: usize = 4956;

fn identity() -> IdentityPrivateKey {
    Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
        .expect("seed")
        .identity()
        .expect("identity")
}

fn registration_id() -> RegistrationId {
    RegistrationId::new(4242).expect("valid")
}

fn device() -> DeviceId {
    DeviceId::new(2).expect("valid")
}

fn clock() -> Arc<FixedClock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// Real prekeys for device 2 holding `one_time` one-time prekeys (at least
/// one: the generator makes one).
fn prekeys_holding(one_time: usize) -> (PublicBundle, PrivatePrekeys) {
    let (public, mut private) =
        generate_prekeys_with_registration_id(&identity(), device(), registration_id(), &*clock())
            .expect("prekeys");
    let held = private.one_time_prekey_ids();
    let (_, more) =
        generate_one_time_prekeys(one_time - 1, &|id| held.contains(&id)).expect("batch");
    private.add_one_time_prekeys(more);
    (public, private)
}

fn plaintext_of(prekeys: &PrivatePrekeys) -> Vec<u8> {
    prekeys.encode().expect("encodes").to_vec()
}

fn seal_it(root_key: &RootKey, prekeys: &PrivatePrekeys) -> Vec<u8> {
    prekeys.seal(root_key).expect("seal")
}

fn open_it(root_key: &RootKey, sealed: &[u8]) -> Result<PrivatePrekeys, LocalProtectionError> {
    PrivatePrekeys::open(root_key, sealed, registration_id(), device())
}

/// A record in the real wire layout around an arbitrary plaintext, sealed
/// with the real AEAD under the right key and AAD: what a writer with a bug
/// (or a newer one) could have stored. Only the plaintext is the test's.
fn sealed_around(root_key: &RootKey, plaintext: &[u8]) -> Vec<u8> {
    seal_plaintext(
        root_key,
        &[7_u8; NONCE_LEN],
        &aad(FORMAT_VERSION, registration_id(), device()),
        plaintext,
    )
    .expect("seal")
}

#[test]
fn sealed_prekeys_open_with_their_root_key_to_the_same_prekeys() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(3);
    let opened = open_it(&root_key, &seal_it(&root_key, &prekeys)).expect("open");
    assert_eq!(plaintext_of(&opened), plaintext_of(&prekeys));
    assert_eq!(opened.registration_id, 4242);
    assert_eq!(opened.device_id, device());
    assert_eq!(opened.one_time_prekey_ids(), prekeys.one_time_prekey_ids());
    let (original, reread) = (prekeys.kyber.to_record(), opened.kyber.to_record());
    assert_eq!(
        original
            .expect("record")
            .secret_key()
            .expect("key")
            .serialize(),
        reread
            .expect("record")
            .secret_key()
            .expect("key")
            .serialize()
    );
}

/// The proof that the opened keys are the working ones: the peer starts a
/// PQXDH session from the public bundle, and the device accepts it with the
/// prekeys it read back from the store, signed, Kyber and one-time.
#[test]
fn prekeys_read_back_from_the_store_accept_a_real_session() {
    let root_key = RootKey::generate(None);
    let (public, prekeys) = prekeys_holding(2);
    let opened = open_it(&root_key, &seal_it(&root_key, &prekeys)).expect("open");
    let alice = Seed::from_provisioning(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
    )
    .expect("seed")
    .identity()
    .expect("identity");
    let account_of =
        |identity: &IdentityPrivateKey| AccountId::of(&identity.public_key().expect("public key"));
    let mut initiator = Session::initiate_with_registration_id(
        &alice,
        DeviceId::new(1).expect("valid"),
        RegistrationId::generate(),
        &account_of(&identity()),
        &public,
        clock(),
    )
    .expect("initiate");
    let mut acceptor = Session::accept(
        &identity(),
        &opened,
        &account_of(&alice),
        DeviceId::new(1).expect("valid"),
        clock(),
    )
    .expect("accept");
    let first = initiator.encrypt(b"after a restart").expect("encrypt");
    assert_eq!(
        &*acceptor.decrypt(&first).expect("decrypt"),
        b"after a restart"
    );
}

#[test]
fn another_root_key_does_not_open_them() {
    let (_, prekeys) = prekeys_holding(1);
    let sealed = seal_it(&RootKey::generate(None), &prekeys);
    assert_eq!(
        open_it(&RootKey::generate(None), &sealed).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

#[test]
fn another_registration_id_or_device_id_does_not_open_them() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let sealed = seal_it(&root_key, &prekeys);
    let wrong = Some(LocalProtectionError::WrongPasswordOrFactor);
    let other_registration = RegistrationId::new(4243).expect("valid");
    assert_eq!(
        PrivatePrekeys::open(&root_key, &sealed, other_registration, device()).err(),
        wrong
    );
    let other_device = DeviceId::new(3).expect("valid");
    assert_eq!(
        PrivatePrekeys::open(&root_key, &sealed, registration_id(), other_device).err(),
        wrong
    );
}

#[test]
fn an_edit_of_any_byte_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(2);
    let sealed = seal_it(&root_key, &prekeys);
    for index in 0..sealed.len() {
        let mut edited = sealed.clone();
        edited[index] ^= 0x01;
        assert!(open_it(&root_key, &edited).is_err(), "edit at byte {index}");
    }
}

#[test]
fn the_stored_form_holds_no_private_key_and_differs_per_seal() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(2);
    let (first, second) = (seal_it(&root_key, &prekeys), seal_it(&root_key, &prekeys));
    assert_ne!(first, second, "a fresh nonce per seal");
    let plaintext = plaintext_of(&prekeys);
    let secrets = [
        &plaintext[SIGNED_PRIVATE_AT..SIGNED_PRIVATE_AT + 32],
        &plaintext[KYBER_SECRET_AT..KYBER_SECRET_AT + 64],
        &plaintext[FIRST_ONE_TIME_AT + 37..FIRST_ONE_TIME_AT + 69],
    ];
    for secret in secrets {
        assert!(!first.windows(secret.len()).any(|window| window == secret));
    }
    assert_eq!(first.len(), OVERHEAD_LEN + plaintext.len());
}

#[test]
fn the_version_is_checked_before_the_length_and_before_any_decryption() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let sealed = seal_it(&root_key, &prekeys);
    let empty = Some(LocalProtectionError::Malformed);
    assert_eq!(open_it(&root_key, &[]).err(), empty);
    for (version, error) in [
        (0, LocalProtectionError::FormatVersionBelowFloor),
        (2, LocalProtectionError::FormatVersionUnknown),
        (255, LocalProtectionError::FormatVersionUnknown),
    ] {
        assert_eq!(
            open_it(&root_key, &[version, 1, 2]).err(),
            Some(error),
            "short record, version {version}"
        );
        let mut edited = sealed.clone();
        edited[0] = version;
        assert_eq!(open_it(&root_key, &edited).err(), Some(error));
    }
    assert_eq!(open_it(&root_key, &[1, 2, 3]).err(), empty);
}

#[test]
fn only_the_lengths_of_a_whole_count_of_one_time_prekeys_are_read() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let sealed = seal_it(&root_key, &prekeys);
    let malformed = Some(LocalProtectionError::Malformed);
    assert_eq!(
        open_it(&root_key, &sealed[..sealed.len() - 1]).err(),
        malformed
    );
    let mut longer = sealed.clone();
    longer.push(0);
    assert_eq!(open_it(&root_key, &longer).err(), malformed);
    // One more whole one-time prekey than the record holds is a length the
    // writer can produce, so it reaches the tag and fails there.
    longer.extend_from_slice(&[0; 68]);
    assert_eq!(
        open_it(&root_key, &longer).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
    // One more than the cap is a length the writer cannot produce: no AEAD.
    let beyond_the_cap = vec![1; OVERHEAD_LEN + FIXED_PLAINTEXT_LEN + 101 * 69];
    assert_eq!(open_it(&root_key, &beyond_the_cap).err(), malformed);
}

#[test]
fn the_cap_of_one_hundred_one_time_prekeys_is_sealed_and_one_more_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, mut prekeys) = prekeys_holding(MAX_HELD_ONE_TIME_PREKEYS);
    let sealed = seal_it(&root_key, &prekeys);
    assert_eq!(sealed.len(), OVERHEAD_LEN + MAX_PLAINTEXT_LEN);
    let opened = open_it(&root_key, &sealed).expect("open at the cap");
    assert_eq!(
        opened.one_time_prekey_ids().len(),
        MAX_HELD_ONE_TIME_PREKEYS
    );
    let held = prekeys.one_time_prekey_ids();
    let (_, one_more) = generate_one_time_prekeys(1, &|id| held.contains(&id)).expect("batch");
    prekeys.add_one_time_prekeys(one_more);
    assert_eq!(
        prekeys.seal(&root_key).err(),
        Some(LocalProtectionError::TooManyOneTimePrekeys)
    );
}

#[test]
fn two_one_time_prekeys_with_the_same_id_are_not_sealed() {
    let root_key = RootKey::generate(None);
    let (_, mut prekeys) = prekeys_holding(2);
    let repeated = prekeys.one_time[0].id();
    prekeys.one_time[1] = crate::prekeys::OneTimePrekeySecret::new(
        repeated,
        &libsignal_protocol::KeyPair::generate(&mut crate::random::AbortingRng),
    )
    .expect("secret");
    assert_eq!(
        prekeys.seal(&root_key).err(),
        Some(LocalProtectionError::DuplicateOneTimePrekeyId)
    );
}

#[test]
fn no_prekeys_at_all_is_a_valid_set() {
    let root_key = RootKey::generate(None);
    let (_, mut prekeys) = prekeys_holding(1);
    prekeys.one_time.clear();
    let opened = open_it(&root_key, &seal_it(&root_key, &prekeys)).expect("open");
    assert_eq!(opened.one_time_prekey_ids(), Vec::<u32>::new());
}

/// The tag proves the plaintext is what a writer sealed, not that the writer
/// wrote the one canonical form: each of these is sealed with the real key
/// and AAD and must still be refused as malformed, and the unedited
/// plaintext opens (the control, so the refusals are about the edit).
#[test]
fn a_sealed_plaintext_that_is_not_canonical_is_refused_after_the_tag() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(2);
    let canonical = plaintext_of(&prekeys);
    assert!(open_it(&root_key, &sealed_around(&root_key, &canonical)).is_ok());

    let edits: [Edit; 9] = [
        ("signed public key type byte", 12, |_| 0x06),
        (
            "signed private key not clamped",
            SIGNED_PRIVATE_AT,
            |byte| byte | 1,
        ),
        // Bit 255 is the top bit of the last of the 32 key bytes (the type
        // byte comes first); libsignal's own parser keeps it, ADR 0001 2.9
        // refuses it.
        ("signed public key bit 255 set", 44, |byte| byte | 0x80),
        (
            "one-time public key bit 255 set",
            FIRST_ONE_TIME_AT + 36,
            |byte| byte | 0x80,
        ),
        ("Kyber public key type byte", KYBER_PUBLIC_AT, |_| 0x07),
        ("Kyber secret key type byte", KYBER_SECRET_AT, |_| 0x07),
        ("count one below the length", COUNT_AT, |_| 1),
        ("count above the cap", COUNT_AT, |_| 101),
        (
            "one-time private key not clamped",
            FIRST_ONE_TIME_AT + 37,
            |byte| byte | 1,
        ),
    ];
    for (name, at, edit) in edits {
        let mut edited = canonical.clone();
        edited[at] = edit(edited[at]);
        assert_eq!(
            open_it(&root_key, &sealed_around(&root_key, &edited)).err(),
            Some(LocalProtectionError::Malformed),
            "{name}"
        );
    }
}

const SIGNED_PUBLIC_AT: usize = 12;
const ONE_TIME_PUBLIC_AT: usize = FIRST_ONE_TIME_AT + 4;
const ONE_TIME_PRIVATE_AT: usize = FIRST_ONE_TIME_AT + 4 + 33;
const KYBER_SECRET_BODY_AT: usize = KYBER_SECRET_AT + 1;
/// Where the Kyber secret key embeds the public key (FIPS 203: after the
/// 1536 bytes of `dk_PKE`).
const KYBER_EMBEDDED_PUBLIC_AT: usize = KYBER_SECRET_BODY_AT + 1536;

/// `plaintext` with `bytes` written at `at`, sealed with the real key: the
/// pair edits below are all real keys, so only the pairing is wrong.
fn sealed_with(root_key: &RootKey, plaintext: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut edited = plaintext.to_vec();
    edited[at..at + bytes.len()].copy_from_slice(bytes);
    sealed_around(root_key, &edited)
}

fn malformed(result: Result<PrivatePrekeys, LocalProtectionError>) -> bool {
    result.err() == Some(LocalProtectionError::Malformed)
}

/// PS-425: libsignal pairs any two valid keys, so a canonical plaintext whose
/// private key belongs to another public key must be refused at open, for the
/// signed and the one-time prekey. The control writes the key's own bytes back.
#[test]
fn a_curve_private_key_that_does_not_derive_its_public_key_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let canonical = plaintext_of(&prekeys);
    for (name, private_at) in [
        ("signed", SIGNED_PRIVATE_AT),
        ("one-time", ONE_TIME_PRIVATE_AT),
    ] {
        let own = canonical[private_at..private_at + 32].to_vec();
        assert!(
            open_it(
                &root_key,
                &sealed_with(&root_key, &canonical, private_at, &own)
            )
            .is_ok(),
            "{name}: control"
        );
        let stranger = KeyPair::generate(&mut AbortingRng).private_key.serialize();
        assert_ne!(stranger.as_slice(), own.as_slice());
        assert!(
            malformed(open_it(
                &root_key,
                &sealed_with(&root_key, &canonical, private_at, &stranger)
            )),
            "{name}: another real private key"
        );
    }
}

/// The same pair edit on the other half: a real, canonical public key from
/// another pair in front of the unchanged private key.
#[test]
fn a_curve_public_key_that_the_private_key_does_not_derive_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let canonical = plaintext_of(&prekeys);
    for (name, public_at) in [
        ("signed", SIGNED_PUBLIC_AT),
        ("one-time", ONE_TIME_PUBLIC_AT),
    ] {
        let stranger = KeyPair::generate(&mut AbortingRng).public_key.serialize();
        assert!(
            malformed(open_it(
                &root_key,
                &sealed_with(&root_key, &canonical, public_at, &stranger)
            )),
            "{name}"
        );
    }
}

/// PS-425: the Kyber public key stored beside the secret key must be the one
/// the secret key embeds. Real keys of another pair on either side, and one
/// flipped bit on either side, are refused; the control opens.
#[test]
fn a_kyber_public_key_that_the_secret_key_does_not_embed_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let canonical = plaintext_of(&prekeys);
    let stranger = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut AbortingRng);
    let stranger_public = stranger.public_key.serialize();
    let stranger_secret = stranger.secret_key.serialize();

    let own_public = canonical[KYBER_PUBLIC_AT..KYBER_PUBLIC_AT + 1569].to_vec();
    assert!(
        open_it(
            &root_key,
            &sealed_with(&root_key, &canonical, KYBER_PUBLIC_AT, &own_public)
        )
        .is_ok(),
        "control"
    );
    assert!(
        malformed(open_it(
            &root_key,
            &sealed_with(&root_key, &canonical, KYBER_PUBLIC_AT, &stranger_public)
        )),
        "another pair's public key"
    );
    assert!(
        malformed(open_it(
            &root_key,
            &sealed_with(&root_key, &canonical, KYBER_SECRET_AT, &stranger_secret)
        )),
        "another pair's secret key"
    );
    for (name, at) in [
        ("stored public key", KYBER_PUBLIC_AT + 800),
        ("embedded public key", KYBER_EMBEDDED_PUBLIC_AT + 800),
        (
            "first byte of the embedded public key",
            KYBER_EMBEDDED_PUBLIC_AT,
        ),
        (
            "last byte of the embedded public key",
            KYBER_EMBEDDED_PUBLIC_AT + 1567,
        ),
    ] {
        let mut edited = canonical.clone();
        edited[at] ^= 1;
        assert!(
            malformed(open_it(&root_key, &sealed_around(&root_key, &edited))),
            "{name}"
        );
    }
}

/// PS-426: a changed `dk_PKE` or `H(ek)` byte leaves the embedded public key
/// intact but breaks the decapsulation round-trip, so it is refused after the
/// tag.
#[test]
fn a_changed_kyber_decapsulation_key_byte_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let canonical = plaintext_of(&prekeys);
    let hash_at = KYBER_EMBEDDED_PUBLIC_AT + 1568;
    for (name, at) in [
        ("first dk_PKE byte", KYBER_SECRET_BODY_AT),
        ("a dk_PKE byte", KYBER_SECRET_BODY_AT + 10),
        ("last dk_PKE byte", KYBER_SECRET_BODY_AT + 1535),
        ("first H(ek) byte", hash_at),
        ("last H(ek) byte", hash_at + 31),
    ] {
        let mut edited = canonical.clone();
        edited[at] ^= 1;
        assert!(
            malformed(open_it(&root_key, &sealed_around(&root_key, &edited))),
            "{name}"
        );
    }
}

/// Documented limit (`secrets::codec` module doc): `z`, the implicit-rejection
/// seed, is read only for a ciphertext that fails the re-encryption check, so
/// the round-trip cannot see it and a changed `z` opens.
#[test]
fn a_changed_kyber_rejection_seed_is_not_detected_a_documented_limit() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let canonical = plaintext_of(&prekeys);
    let mut edited = canonical.clone();
    edited[KYBER_SECRET_AT + 3168] ^= 1;
    assert!(open_it(&root_key, &sealed_around(&root_key, &edited)).is_ok());
}

#[test]
fn an_id_out_of_range_a_duplicate_or_a_wrong_length_inside_the_tag_is_refused() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(2);
    let canonical = plaintext_of(&prekeys);
    let malformed = Some(LocalProtectionError::Malformed);

    for at in [0, KYBER_AT, FIRST_ONE_TIME_AT] {
        let mut zero_id = canonical.clone();
        zero_id[at..at + 4].fill(0);
        assert_eq!(
            open_it(&root_key, &sealed_around(&root_key, &zero_id)).err(),
            malformed
        );
    }

    let mut too_high = canonical.clone();
    too_high[FIRST_ONE_TIME_AT..FIRST_ONE_TIME_AT + 4]
        .copy_from_slice(&(MAX_PREKEY_ID + 1).to_be_bytes());
    assert_eq!(
        open_it(&root_key, &sealed_around(&root_key, &too_high)).err(),
        malformed
    );

    let mut repeated = canonical.clone();
    let second = FIRST_ONE_TIME_AT + 69;
    let first_id: [u8; 4] = canonical[FIRST_ONE_TIME_AT..FIRST_ONE_TIME_AT + 4]
        .try_into()
        .expect("four bytes");
    repeated[second..second + 4].copy_from_slice(&first_id);
    assert_eq!(
        open_it(&root_key, &sealed_around(&root_key, &repeated)).err(),
        malformed
    );

    // The count byte says 2 and the length holds 2; a plaintext one byte
    // short has a length no count can produce.
    let short = &canonical[..canonical.len() - 1];
    assert_eq!(
        open_it(&root_key, &sealed_around(&root_key, short)).err(),
        malformed
    );
}

/// The purpose string is in the AAD: a record sealed with the device key's
/// label (same root key, version and ids) is not a set of private prekeys.
#[test]
fn a_record_with_another_purpose_label_does_not_open() {
    let root_key = RootKey::generate(None);
    let (_, prekeys) = prekeys_holding(1);
    let mut other = aad(FORMAT_VERSION, registration_id(), device());
    other[..PRIVATE_PREKEYS_AAD.len()].copy_from_slice(b"pigeon.store.device-auth-key.v1");
    let sealed =
        seal_plaintext(&root_key, &[9; NONCE_LEN], &other, &plaintext_of(&prekeys)).expect("seal");
    assert_eq!(
        open_it(&root_key, &sealed).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
    // And a wrapped database key is far too short to be read as prekeys.
    let (_, database_wrap) =
        crate::local_protection::database_key::create_database_key(&root_key).expect("create");
    let as_prekeys = database_wrap.to_bytes();
    assert_eq!(
        open_it(&root_key, &as_prekeys).err(),
        Some(LocalProtectionError::Malformed)
    );
}

#[test]
fn the_aad_is_purpose_then_version_then_registration_id_then_device_id() {
    let mut expected = b"pigeon.store.private-prekeys.v1".to_vec();
    expected.push(1);
    expected.extend_from_slice(&4242_u32.to_be_bytes());
    expected.push(2);
    assert_eq!(
        aad(1, registration_id(), device()).as_slice(),
        expected.as_slice()
    );
    assert_eq!(PRIVATE_PREKEYS_AAD.len(), 31);
}

/// The wiped-buffer promise is in the types: the plaintext and the decrypted
/// copy are `Zeroizing`, and the opened value is a `PrivatePrekeys`, whose
/// private keys are in wiped blocks (`prekeys/secrets.rs`).
#[test]
fn the_plaintext_buffers_are_zeroizing_types() {
    const _: fn(&PrivatePrekeys) -> Result<Zeroizing<Vec<u8>>, NotEncodable> =
        PrivatePrekeys::encode;
    type OpenPlaintext = fn(
        &RootKey,
        &[u8],
        &[u8],
        &[u8],
        &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LocalProtectionError>;
    const _: OpenPlaintext = open_plaintext;
}

#[test]
fn the_held_one_time_ids_are_listed_in_the_order_added() {
    let (_, prekeys) = prekeys_holding(3);
    let ids = prekeys.one_time_prekey_ids();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|id| (1..=MAX_PREKEY_ID).contains(id)));
    let plaintext = plaintext_of(&prekeys);
    for (index, id) in ids.iter().enumerate() {
        let at = FIRST_ONE_TIME_AT + index * 69;
        assert_eq!(plaintext[at..at + 4], id.to_be_bytes());
    }
}
