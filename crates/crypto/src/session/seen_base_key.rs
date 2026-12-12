// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key rule of a first message (ADR 0011 section 2.6, "Replay and
//! delivery order"): a first message that starts a new state is refused when
//! its base key was already accepted with the same signed and Kyber prekey.
//!
//! libsignal asks for this check (`KyberPreKeyStore::mark_kyber_pre_key_used`,
//! last-resort Kyber prekey), and every Pigeon device has one Kyber prekey per
//! prekey pair (ADR 0014 section 2.6.1), but its in-memory store forgets across
//! opens and restarts. Here `SeenCheck`, run by `CheckedKyberPreKeys` on every
//! first-message open (the second open of `bind` too), asks the caller's
//! [`SeenBaseKeys`] port and records the marked key; the caller stores it
//! ([`super::first_message::BoundFirstMessage::fresh_state`]) in the
//! transaction that stores the session. A message that continues a held state
//! marks nothing, so message 2 is never refused. Why: ADR 0011 section 2.6.8,
//! `session/seen_base_key.rs`.

use crate::error::CryptoError;
use crate::prekeys::PrivatePrekeys;
use pigeon_keys::curve::{CurvePublicKey, PUBLIC_KEY_LEN};
use pigeon_keys::error::PublicKeyError;
use pigeon_keys::kyber_store::{HeldKyberPreKeys, MarkCheck};

/// Length of [`SeenBaseKey::base_key`]: the 33-byte serialized Curve25519 key,
/// `0x05` followed by the X25519 `u` (ADR 0001 section 2.9).
pub const BASE_KEY_BYTES: usize = PUBLIC_KEY_LEN;

/// The base key of a first message that started a new state, with the signed
/// and the Kyber prekey id it was accepted with: the value a [`SeenBaseKeys`]
/// port looks up and the caller stores.
///
/// Public data: the base key travels in clear in the message. It is built
/// only by this crate, from the key libsignal marked, never from the wire
/// bytes of a message, and only after the canonical check of ADR 0001 section
/// 2.9 (exact length, type byte `0x05`, canonical point, re-serialization
/// equal): one key has one encoding, so a re-encoded replay cannot look new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenBaseKey {
    signed_prekey_id: u32,
    kyber_prekey_id: u32,
    base_key: [u8; BASE_KEY_BYTES],
}

impl SeenBaseKey {
    /// The key libsignal marked, once it passed the canonical parser.
    const fn of_marked(
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: &CurvePublicKey,
    ) -> Self {
        Self {
            signed_prekey_id,
            kyber_prekey_id,
            base_key: base_key.serialize(),
        }
    }

    /// A seen base key for the tests of crates that cannot run a first message.
    ///
    /// The key is the public half of the scalar whose bytes 1 to 4 are `number`:
    /// the same number gives the same key, nothing is drawn, no key bytes go in.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal cannot derive the public key.
    #[cfg(any(test, feature = "test-support"))]
    #[inline(never)]
    pub fn for_tests(
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        number: u32,
    ) -> Result<SeenBaseKey, CryptoError> {
        use crate::secret::Secret;
        use pigeon_keys::curve::CurvePrivateKey;

        let mut scalar = Secret::zeroed();
        let bytes = scalar.fill_in_place();
        bytes.fill(0x11);
        bytes[1..5].copy_from_slice(&number.to_be_bytes());
        let public = CurvePrivateKey::new(scalar)
            .public_key()
            .map_err(crate::error::keys_error)?;
        Ok(Self::of_marked(signed_prekey_id, kyber_prekey_id, &public))
    }

    /// The id of the signed prekey the first message was accepted with.
    #[must_use]
    pub const fn signed_prekey_id(&self) -> u32 {
        self.signed_prekey_id
    }

    /// The id of the Kyber prekey the first message was accepted with.
    #[must_use]
    pub const fn kyber_prekey_id(&self) -> u32 {
        self.kyber_prekey_id
    }

    /// The base key, in its one canonical 33-byte encoding.
    #[must_use]
    pub const fn base_key(&self) -> &[u8; BASE_KEY_BYTES] {
        &self.base_key
    }
}

/// The base keys this device already accepted, as the caller committed them:
/// the read port of the seen-base-key rule. There is no default
/// implementation; the receiver brings the one over its own store.
pub trait SeenBaseKeys {
    /// Whether `base_key` was accepted before with the same prekey pair.
    ///
    /// Any failure to read (I/O, a busy or locked database, a stored value
    /// that is not the expected one) is `Err`, never `Ok(false)`: a "not seen"
    /// that is not known lets a replay open again (the rule of
    /// `HeldSessions::held_session`).
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if the seen base keys cannot be read; the open that
    /// asked fails with that error.
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError>;
}

/// The Kyber prekey store of one open of a first message: the device's held
/// Kyber prekey records (the adapter's `pigeon_keys::kyber_store`) with the
/// seen-base-key check of its `mark` call.
pub(super) type CheckedKyberPreKeys<'a> = HeldKyberPreKeys<SeenCheck<'a>>;

/// The store of one open: the Kyber prekeys of `prekeys`, the current one and
/// the retired one while it is held (borrowed, copied into libsignal records),
/// checked against `seen` and against the held pairs.
pub(super) fn checked_kyber_pre_keys<'a>(
    prekeys: &PrivatePrekeys,
    seen: &'a dyn SeenBaseKeys,
) -> Result<CheckedKyberPreKeys<'a>, CryptoError> {
    let check = SeenCheck {
        seen,
        held_pairs: prekeys
            .held_static_pairs()
            .map(|(signed, kyber)| (u32::from(signed.id()), u32::from(kyber.id())))
            .collect(),
        marked: None,
        refusal: None,
    };
    let mut store = HeldKyberPreKeys::new(check);
    for (_, kyber) in prekeys.held_static_pairs() {
        kyber.hold_in(&mut store)?;
    }
    Ok(store)
}

/// The seen-base-key check of one open. After libsignal returns,
/// [`SeenCheck::marked`] is the key this open accepted (a new state), and
/// [`SeenCheck::take_refusal`] the reason of a refused `mark`, which the
/// libsignal error does not carry.
pub(super) struct SeenCheck<'a> {
    seen: &'a dyn SeenBaseKeys,
    /// The (signed, Kyber) prekey ids of each held pair. libsignal looks the
    /// two prekeys of a first message up one by one, so a sender could name
    /// the signed prekey of one held pair with the Kyber prekey of the other;
    /// no honest bundle does (a bundle carries one pair), and the seen base key
    /// of such a mix would belong to no pair, so the wipe of a pair (ADR 0014
    /// section 2.6.1) would never remove it.
    held_pairs: Vec<(u32, u32)>,
    marked: Option<SeenBaseKey>,
    refusal: Option<CryptoError>,
}

impl SeenCheck<'_> {
    /// The base key libsignal marked as used: `Some` exactly when the open
    /// started a new state and the port had not seen the key.
    pub(super) const fn marked(&self) -> Option<SeenBaseKey> {
        self.marked
    }

    /// Why `mark` was refused, once: [`CryptoError::DuplicateMessage`] for a
    /// seen key, [`CryptoError::MalformedMessage`] for a signed and Kyber
    /// prekey that are not one held pair or a base key that is not canonical,
    /// the port's error for a lookup that failed. `None` when nothing was
    /// refused.
    pub(super) const fn take_refusal(&mut self) -> Option<CryptoError> {
        self.refusal.take()
    }

    /// The marked key, refused when its signed and Kyber prekey are not one
    /// held pair, when it is not canonical (both before the port is asked),
    /// when the port has seen it or when the port cannot answer.
    fn checked(
        &self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, PublicKeyError>,
    ) -> Result<SeenBaseKey, CryptoError> {
        if !self
            .held_pairs
            .contains(&(signed_prekey_id, kyber_prekey_id))
        {
            return Err(CryptoError::MalformedMessage);
        }
        let base_key = base_key.map_err(|_| CryptoError::MalformedMessage)?;
        let key = SeenBaseKey::of_marked(signed_prekey_id, kyber_prekey_id, &base_key);
        if self.seen.contains(&key)? {
            return Err(CryptoError::DuplicateMessage);
        }
        Ok(key)
    }
}

/// libsignal calls this after it decrypted a first message on a new state and
/// before it stores that state; a refusal stores nothing.
impl MarkCheck for SeenCheck<'_> {
    fn accept(
        &mut self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, PublicKeyError>,
    ) -> bool {
        match self.checked(signed_prekey_id, kyber_prekey_id, base_key) {
            Ok(key) => {
                self.marked = Some(key);
                true
            }
            Err(refusal) => {
                self.refusal = Some(refusal);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;

/// A first message that names the signed prekey of one held pair with the
/// Kyber prekey of the other is refused before the port is asked, so its base
/// key is never marked (ADR 0014 section 2.6.1: the wipe of a pair removes
/// every seen base key of that pair).
#[cfg(test)]
mod mixed_pair_tests {
    use super::*;
    use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
    use crate::mothers::doubles::MemorySeen;
    use crate::prekeys::PublicBundle;
    use crate::registration_id::RegistrationId;
    use crate::session::Session;
    use crate::session::binding::BindingError;
    use crate::session::fixture::{Party, SEED_A, SEED_B, clock, receive_first};

    /// Bob after one rotation, with Alice's first message to his old bundle
    /// and the static bundle of his new pair.
    struct Rotated {
        alice: Party,
        bob: Party,
        private: PrivatePrekeys,
        to_old: Vec<u8>,
        new_bundle: PublicBundle,
    }

    fn rotated() -> Rotated {
        let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
        let mut published = bob.publish();
        published.one_time = None;
        let mut to_old_session = alice.initiate(&bob, &published, clock());
        let to_old = alice.send_first(&mut to_old_session, b"to the old bundle");
        let mut private = published.private;
        let new_bundle = private
            .rotate_static_prekeys(&bob.identity, clock().as_ref())
            .expect("rotated");
        Rotated {
            alice,
            bob,
            private,
            to_old,
            new_bundle,
        }
    }

    /// Alice's first message to Bob from `bundle`, signed by Bob's device key
    /// at the next bundle version and verified as a contact verifies it.
    fn first_message_from(rotated: &Rotated, bundle: &PublicBundle) -> Vec<u8> {
        let (alice, bob) = (&rotated.alice, &rotated.bob);
        let wire = sign_device_bundle(&bob.device_key, &bob.keys, 2, bundle).expect("signed");
        let verified =
            VerifiedDeviceBundle::verify(&wire, &bob.keys, &bob.contact).expect("verifies");
        let mut session = Session::initiate_to_device_with_registration_id(
            &alice.identity,
            &alice.keys,
            alice.device_id,
            RegistrationId::generate(),
            &bob.contact,
            &verified,
            None,
            clock(),
        )
        .expect("initiate");
        alice.send_first(&mut session, b"first")
    }

    fn assert_mix_refused(retired_signed: bool) {
        let rotated = rotated();
        let mixed = rotated
            .private
            .mixed_static_bundle_for_tests(&rotated.bob.identity, retired_signed);
        let message = first_message_from(&rotated, &mixed);
        let opened = receive_first(
            &rotated.bob,
            &rotated.private,
            &rotated.alice,
            &Vec::new(),
            &message,
        );
        assert_eq!(
            opened.err(),
            Some(BindingError::Crypto(CryptoError::MalformedMessage))
        );
        assert_eq!(rotated.bob.seen.asks(), 0);
    }

    #[test]
    fn the_retired_signed_prekey_with_the_current_kyber_prekey_is_refused_and_marks_nothing() {
        assert_mix_refused(true);
    }

    #[test]
    fn the_current_signed_prekey_with_the_retired_kyber_prekey_is_refused_and_marks_nothing() {
        assert_mix_refused(false);
    }

    #[test]
    fn the_old_and_the_new_bundle_each_open_with_their_own_pair() {
        let rotated = rotated();
        let to_new = first_message_from(&rotated, &rotated.new_bundle);
        let retired = rotated.private.retired_prekey_ids().expect("retired");
        let current = rotated.private.static_prekey_ids();
        for (message, pair) in [(&rotated.to_old, retired), (&to_new, current)] {
            let bound = receive_first(
                &rotated.bob,
                &rotated.private,
                &rotated.alice,
                &Vec::new(),
                message,
            )
            .expect("opens");
            let fresh = bound.fresh_state.expect("a new state");
            assert_eq!(fresh.signed_prekey_id(), pair.signed_prekey_id());
            assert_eq!(fresh.kyber_prekey_id(), pair.kyber_prekey_id());
        }
        assert_eq!(rotated.bob.seen.asks(), 2);
    }

    /// A check holding the pairs (3, 4) and (7, 8).
    fn check_of_two_pairs(seen: &dyn SeenBaseKeys) -> SeenCheck<'_> {
        SeenCheck {
            seen,
            held_pairs: vec![(3, 4), (7, 8)],
            marked: None,
            refusal: None,
        }
    }

    #[test]
    fn the_check_refuses_a_pair_it_does_not_hold_before_the_lookup() {
        let seen = MemorySeen::default();
        let base_key =
            pigeon_keys::test_support::real_curve_public_key(&mut crate::random::AbortingRng)
                .expect("a real key");
        for (signed, kyber) in [(3, 8), (7, 4), (4, 3)] {
            let mut check = check_of_two_pairs(&seen);
            assert!(!check.accept(signed, kyber, Ok(base_key)));
            assert_eq!(check.marked(), None);
            assert_eq!(check.take_refusal(), Some(CryptoError::MalformedMessage));
        }
        assert_eq!(seen.asks(), 0);
        for (signed, kyber) in [(3, 4), (7, 8)] {
            let mut check = check_of_two_pairs(&seen);
            assert!(check.accept(signed, kyber, Ok(base_key)));
            assert_eq!(
                check.marked(),
                Some(SeenBaseKey::of_marked(signed, kyber, &base_key))
            );
        }
        assert_eq!(seen.asks(), 2);
    }
}
