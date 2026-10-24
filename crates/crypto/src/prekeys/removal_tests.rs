// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-444: removing a spent one-time prekey from the private prekeys. Real
//! libsignal prekeys and sessions, no stand-ins. The reseal under a real root
//! key (Argon2id, AES-256-GCM) is in `tests/prekey_removal.rs`: the root key
//! cannot be made outside `local_protection` here without its password KDF.

use std::sync::Arc;

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::account::AccountId;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::prekey_batch::generate_one_time_prekeys;
use crate::seed::Seed;
use crate::session::{Session, first_message_one_time_prekey_id};

const REGISTRATION_ID: u32 = 4242;

fn identity_from(seed: &[u8; 64]) -> IdentityPrivateKey {
    Seed::from_provisioning(seed)
        .expect("seed")
        .identity()
        .expect("identity")
}

fn bob() -> IdentityPrivateKey {
    identity_from(b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98")
}

fn alice() -> IdentityPrivateKey {
    identity_from(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid")
}

fn clock() -> Arc<FixedClock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

fn account_of(identity: &IdentityPrivateKey) -> AccountId {
    AccountId::of(&identity.public_key().expect("public"))
}

/// Bob's published bundle (it carries one one-time prekey) and his private
/// prekeys holding that one plus `extra` more.
fn bob_holding(extra: usize) -> (PublicBundle, PrivatePrekeys) {
    let (public, mut private) = generate_prekeys_with_registration_id(
        &bob(),
        device(2),
        RegistrationId::new(REGISTRATION_ID).expect("valid"),
        &*clock(),
    )
    .expect("prekeys");
    let held = private.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(extra, &|id| held.contains(&id)).expect("batch");
    private.add_one_time_prekeys(more);
    (public, private)
}

/// The set through the canonical plaintext encoding that `seal` seals and
/// `open` reads (`PrivatePrekeys::encode` and `decode`).
fn through_the_sealed_encoding(prekeys: &PrivatePrekeys) -> PrivatePrekeys {
    let plaintext = prekeys.encode().expect("encodes");
    PrivatePrekeys::decode(&plaintext, REGISTRATION_ID, device(2)).expect("decodes")
}

#[test]
fn removing_a_held_prekey_returns_true_and_keeps_the_order_of_the_others() {
    let (_, mut private) = bob_holding(3);
    let ids = private.one_time_prekey_ids();
    assert_eq!(ids.len(), 4);
    assert!(private.remove_one_time_prekey(ids[1]));
    assert_eq!(private.one_time_prekey_ids(), [ids[0], ids[2], ids[3]]);
}

#[test]
fn removing_the_same_prekey_twice_returns_false_the_second_time() {
    let (_, mut private) = bob_holding(2);
    let spent = private.one_time_prekey_ids()[0];
    assert!(private.remove_one_time_prekey(spent));
    assert!(!private.remove_one_time_prekey(spent));
    assert_eq!(private.one_time_prekey_ids().len(), 2);
}

#[test]
fn removing_an_id_that_is_not_held_changes_nothing() {
    let (_, mut private) = bob_holding(2);
    let before = private.encode().expect("encodes").to_vec();
    let not_held = (1..=MAX_PREKEY_ID)
        .find(|id| !private.one_time_prekey_ids().contains(id))
        .expect("a free id");
    assert!(!private.remove_one_time_prekey(not_held));
    assert!(!private.remove_one_time_prekey(0));
    assert_eq!(private.encode().expect("encodes").to_vec(), before);
}

#[test]
fn removing_the_last_one_time_prekey_leaves_a_set_that_still_encodes() {
    let (_, mut private) = bob_holding(0);
    let only = private.one_time_prekey_ids()[0];
    assert!(private.remove_one_time_prekey(only));
    let reread = through_the_sealed_encoding(&private);
    assert_eq!(reread.one_time_prekey_ids(), Vec::<u32>::new());
}

#[test]
fn a_removal_survives_the_encoding_and_the_plaintext_shrinks() {
    let (_, mut private) = bob_holding(3);
    let before = private.encode().expect("encodes").len();
    let ids = private.one_time_prekey_ids();
    assert!(private.remove_one_time_prekey(ids[2]));
    assert!(private.encode().expect("encodes").len() < before);
    let reread = through_the_sealed_encoding(&private);
    assert_eq!(reread.one_time_prekey_ids(), [ids[0], ids[1], ids[3]]);
}

#[test]
fn the_removed_secret_type_zeroizes_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<OneTimePrekeySecret>();
}

/// The receive flow of PS-433 with real sessions: read the id, open, remove;
/// the set that is left no longer opens the same first message, so a replay of
/// it is refused.
#[test]
fn a_spent_prekey_that_was_removed_no_longer_opens_the_first_message() {
    let (bundle, mut held) = bob_holding(3);
    let alice_identity = alice();
    let mut alice_session = Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&bob()),
        &bundle,
        clock(),
    )
    .expect("initiate");
    let first = alice_session.encrypt(b"hello bob").expect("encrypt");

    let spent = first_message_one_time_prekey_id(&first)
        .expect("a first message")
        .expect("it names a one-time prekey");
    assert!(held.one_time_prekey_ids().contains(&spent));

    let accept = |prekeys: PrivatePrekeys| {
        Session::accept(
            &bob(),
            prekeys,
            &account_of(&alice_identity),
            device(1),
            clock(),
        )
        .expect("accept")
    };
    // Control: the set as it was opens the message.
    let mut control = accept(through_the_sealed_encoding(&held));
    assert_eq!(
        control.decrypt(&first).expect("opens").as_slice(),
        b"hello bob"
    );

    assert!(held.remove_one_time_prekey(spent));
    assert_eq!(held.one_time_prekey_ids().len(), 3);
    let mut replay = accept(through_the_sealed_encoding(&held));
    assert!(replay.decrypt(&first).is_err());
}
