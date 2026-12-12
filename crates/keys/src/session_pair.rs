// SPDX-License-Identifier: AGPL-3.0-only
//! A real session between two parties for the unit tests of the crate: Alice
//! and Bob with real identity keys and prekeys, Bob's published bundle, and
//! the first message. The parts that the public API alone builds are in
//! `session_parts`; this module adds Bob's prekeys to his stores through the
//! `test-support` saves. Compiled for tests only.

use crate::bundle::BundleParts;
use crate::curve::CurvePrivateKey;
use crate::message::SignalCiphertext;
pub(crate) use crate::session_parts::{Side, address, identity, now};
use crate::session_parts::{bob_keys, first_message as first_message_of};
use pigeon_crypto_primitives::random::AbortingRng;

/// Alice (account `a`, device 1) and Bob (account `b`, device 2), and Bob's
/// published bundle; Bob holds the private halves of its prekeys.
pub(crate) struct Pair {
    pub(crate) alice: Side,
    pub(crate) bob: Side,
    pub(crate) bundle: BundleParts,
    /// A copy of Bob's identity key, to sign a replacement prekey.
    pub(crate) bob_identity: CurvePrivateKey,
}

pub(crate) fn pair() -> Pair {
    let mut rng = AbortingRng;
    let (alice_public, alice_private) = identity(&mut rng);
    let keys = bob_keys(&mut rng);
    let (alice_address, bob_address) = (address('a', 1), address('b', 2));
    let bundle = keys.bundle;
    let bob_identity = keys.identity.duplicate();
    let mut bob = Side::new(
        bob_address.clone(),
        alice_address.clone(),
        keys.identity,
        22,
        alice_public,
    );
    let one_time = bundle.one_time.as_ref().expect("a one-time prekey");
    bob.pre_keys
        .save(one_time.id.into(), &one_time.key, &keys.one_time)
        .expect("saved");
    bob.signed_pre_keys
        .save(
            bundle.signed.id.into(),
            keys.created,
            &bundle.signed.key,
            &keys.signed,
            &bundle.signed.signature,
        )
        .expect("saved");
    bob.kyber_pre_keys
        .save(
            bundle.kyber.id.into(),
            keys.created,
            &bundle.kyber.key,
            &keys.kyber,
            &bundle.kyber.signature,
        )
        .expect("saved");
    let alice = Side::new(
        alice_address,
        bob_address,
        alice_private,
        11,
        bundle.identity,
    );
    Pair {
        alice,
        bob,
        bundle,
        bob_identity,
    }
}

/// Alice starts from Bob's bundle and seals `plaintext`: the first message.
pub(crate) fn first_message(pair: &mut Pair, plaintext: &[u8]) -> SignalCiphertext {
    first_message_of(&mut pair.alice, &pair.bundle, plaintext)
}
