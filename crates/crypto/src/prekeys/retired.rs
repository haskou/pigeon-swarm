// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the static prekeys and the life of the retired pair (ADR
//! 0014 section 2.6.1, "Rotation of the static part and the retired pair").
//!
//! A rotation makes a new signed and Kyber pair and keeps the old one as the
//! retired pair, so first messages to the old bundle still open. A set holds
//! at most one retired pair. It is stamped once, with the wall-clock time a
//! node first confirmed the new bundle, and wiped at the first app open at or
//! after the stamp plus [`RETIRED_STATIC_PREKEY_GRACE`]. An unstamped pair is
//! never wiped here: nodes still serve the old bundle, and the caller stamps it
//! (spec 3.2.1 rows P3 and P4). Every clock doubt keeps it. A set is due for
//! the next rotation only while it holds no retired pair (row P1).

use std::mem;
use std::num::NonZeroU64;

use libsignal_protocol::Timestamp;
use pigeon_proto::directory::DeviceBundle;
use zeroize::ZeroizeOnDrop;

use super::{
    KyberPrekeySecret, PrivatePrekeys, PublicBundle, RETIRED_STATIC_PREKEY_GRACE,
    STATIC_PREKEY_ROTATION_PERIOD, SignedPrekeySecret, StaticPrekeyIds, new_static_pair,
    static_bundle,
};
use crate::clock::{Clock, epoch_millis};
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};

/// [`RETIRED_STATIC_PREKEY_GRACE`] in milliseconds, the unit of the stamp.
const GRACE_MILLIS: u64 = RETIRED_STATIC_PREKEY_GRACE.as_secs() * 1000;

/// [`STATIC_PREKEY_ROTATION_PERIOD`] in milliseconds, the unit of the creation
/// time of a prekey record.
const ROTATION_PERIOD_MILLIS: u64 = STATIC_PREKEY_ROTATION_PERIOD.as_secs() * 1000;

/// The signed and Kyber prekeys a rotation replaced, with the stamp that
/// starts the grace period. Wiped on drop (each secret zeroizes); no `Debug`,
/// `Clone` or `Serialize`.
pub(crate) struct RetiredPrekeys {
    pub(crate) signed: SignedPrekeySecret,
    pub(crate) kyber: KyberPrekeySecret,
    /// Milliseconds since the epoch of the first confirmed publish of the new
    /// bundle; `None` until then.
    pub(crate) stamp: Option<NonZeroU64>,
}

impl ZeroizeOnDrop for RetiredPrekeys {}

impl RetiredPrekeys {
    /// The ids of the retired pair.
    pub(super) fn ids(&self) -> StaticPrekeyIds {
        StaticPrekeyIds {
            signed_prekey_id: u32::from(self.signed.id()),
            kyber_prekey_id: u32::from(self.kyber.id()),
        }
    }
}

impl PrivatePrekeys {
    /// Replaces the signed and Kyber prekeys with a new pair signed by
    /// `identity`, with ids other than the current ones, created at the time of
    /// `clock`, and keeps the old pair as the unstamped retired pair. The
    /// one-time prekeys stay as they are, in order. Returns the static bundle of
    /// the new pair, for the caller to sign at the next bundle version.
    ///
    /// Nothing changes unless it returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::RetiredPrekeysHeld`] while a retired pair is held (checked
    /// first); [`CryptoError::InvalidSignature`] when `identity` did not sign the
    /// current pair; [`CryptoError::ClockBeforeEpoch`]; [`CryptoError::Internal`]
    /// if libsignal refuses to sign.
    pub fn rotate_static_prekeys(
        &mut self,
        identity: &IdentityPrivateKey,
        clock: &dyn Clock,
    ) -> Result<PublicBundle, CryptoError> {
        if self.retired.is_some() {
            return Err(CryptoError::RetiredPrekeysHeld);
        }
        let identity_public = identity.public_key()?;
        if !self.signed_by(&identity_public) {
            return Err(CryptoError::InvalidSignature);
        }
        let created = Timestamp::from_epoch_millis(epoch_millis(clock)?);
        let (signed, kyber) = new_static_pair(identity, created, Some(self.static_prekey_ids()))?;
        let bundle = static_bundle(
            identity,
            self.registration_id,
            self.device_id,
            (&signed, &kyber),
            None,
        )?;
        self.retired = Some(Box::new(RetiredPrekeys {
            signed: mem::replace(&mut self.signed, signed),
            kyber: mem::replace(&mut self.kyber, kyber),
            stamp: None,
        }));
        Ok(bundle)
    }

    /// Whether `bundle` is the static bundle of this set's current pair, the
    /// one a kept rotation record may send (ADR 0014 section 2.6.1): its
    /// registration id and device id are this set's, its signed and Kyber
    /// prekeys (id, public key, signature) equal the current pair byte for byte,
    /// and its identity key is canonical and signed both. The root-key seal of
    /// the set binds that key to the own identity; no seed is needed.
    #[must_use]
    pub fn holds_current_static_bundle(&self, bundle: &DeviceBundle) -> bool {
        let (signed, kyber) = (self.signed.bundle_part(), self.kyber.bundle_part());
        let same_pair = bundle.signed_prekey.id == signed.id
            && bundle.signed_prekey.public_key == *signed.key.as_bytes()
            && bundle.signed_prekey.signature == signed.signature
            && bundle.kyber_prekey.id == kyber.id
            && *bundle.kyber_prekey.public_key == *kyber.key.as_bytes()
            && bundle.kyber_prekey.signature == kyber.signature;
        // The key is parsed in its canonical form before it verifies: a key
        // with bit 255 set verifies too, so two encodings would name one identity.
        same_pair
            && bundle.registration_id == self.registration_id
            && bundle.device_id == self.device_id.get()
            && IdentityPublicKey::from_serialized(&bundle.identity_public_key)
                .is_ok_and(|identity| self.signed_by(&identity))
    }

    /// Whether `identity` signed both the current signed and Kyber prekey.
    fn signed_by(&self, identity: &IdentityPublicKey) -> bool {
        let (signed, kyber) = (self.signed.bundle_part(), self.kyber.bundle_part());
        identity.verify_xeddsa(signed.key.as_bytes(), &signed.signature)
            && identity.verify_xeddsa(kyber.key.as_bytes(), &kyber.signature)
    }

    /// Stamps the retired pair with the time of `clock`, the moment a node
    /// first confirmed the bundle of the new pair. Returns whether it stamped:
    /// `false` when no retired pair is held or it is stamped already (a later
    /// confirmation never moves the stamp).
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] for a clock at or before the epoch,
    /// which gives no stamp; nothing changes.
    pub fn stamp_retired(&mut self, clock: &dyn Clock) -> Result<bool, CryptoError> {
        let Some(retired) = self.retired.as_mut() else {
            return Ok(false);
        };
        if retired.stamp.is_some() {
            return Ok(false);
        }
        let now = NonZeroU64::new(epoch_millis(clock)?).ok_or(CryptoError::ClockBeforeEpoch)?;
        retired.stamp = Some(now);
        Ok(true)
    }

    /// Wipes the retired pair once the grace period after its stamp has passed
    /// on `clock`, and returns its ids so the caller deletes its seen base keys
    /// in the transaction that stores this set. Called at app open, after the
    /// open read its mailboxes and intro queues (ADR 0014 section 2.6.1).
    ///
    /// Wipes nothing, and returns `None`, for an unstamped pair, a clock before
    /// the stamp plus [`RETIRED_STATIC_PREKEY_GRACE`] or without a time, and a
    /// sum that overflows.
    pub fn drop_retired(&mut self, clock: &dyn Clock) -> Option<StaticPrekeyIds> {
        let stamp = self.retired.as_ref()?.stamp?;
        let now = epoch_millis(clock).ok()?;
        if !grace_has_ended(stamp.get(), now) {
            return None;
        }
        self.retired.take().map(|retired| retired.ids())
    }

    /// The signed and Kyber prekey pairs a first message may name: the
    /// current pair, then the retired one while it is held.
    pub(crate) fn held_static_pairs(
        &self,
    ) -> impl Iterator<Item = (&SignedPrekeySecret, &KyberPrekeySecret)> {
        std::iter::once((&self.signed, &self.kyber)).chain(
            self.retired
                .as_deref()
                .map(|retired| (&retired.signed, &retired.kyber)),
        )
    }

    /// The ids of the retired pair, while one is held.
    #[must_use]
    pub fn retired_prekey_ids(&self) -> Option<StaticPrekeyIds> {
        self.retired.as_ref().map(|retired| retired.ids())
    }

    /// Whether the current pair is due for rotation at the time of `clock`
    /// (spec 3.2.1 row P1): no retired pair is held, and the current signed
    /// prekey was created at least [`STATIC_PREKEY_ROTATION_PERIOD`] before.
    /// Never due for a clock without a time or before the creation, nor when
    /// the sum overflows.
    #[must_use]
    pub fn static_rotation_due(&self, clock: &dyn Clock) -> bool {
        self.retired.is_none()
            && epoch_millis(clock)
                .is_ok_and(|now| rotation_period_has_passed(self.signed.created_millis(), now))
    }
}

#[cfg(test)]
impl PrivatePrekeys {
    /// A static bundle that no honest device publishes: the signed prekey of
    /// one held pair with the Kyber prekey of the other (the retired signed
    /// prekey when `retired_signed`), both real and signed by `identity`. For
    /// the tests that a first message naming such a mix is refused.
    pub(crate) fn mixed_static_bundle_for_tests(
        &self,
        identity: &IdentityPrivateKey,
        retired_signed: bool,
    ) -> PublicBundle {
        let retired = self.retired.as_deref().expect("a retired pair is held");
        let pair = if retired_signed {
            (&retired.signed, &self.kyber)
        } else {
            (&self.signed, &retired.kyber)
        };
        static_bundle(identity, self.registration_id, self.device_id, pair, None)
            .expect("bundle of real parts")
    }
}

/// Whether `now` is at or after `stamp` plus the grace period, both in
/// milliseconds since the epoch; a sum that overflows has not ended.
const fn grace_has_ended(stamp: u64, now: u64) -> bool {
    match stamp.checked_add(GRACE_MILLIS) {
        Some(end) => now >= end,
        None => false,
    }
}

/// Whether `now` is at or after `created` plus the rotation period, both in
/// milliseconds since the epoch; a sum that overflows is never due.
const fn rotation_period_has_passed(created: u64, now: u64) -> bool {
    match created.checked_add(ROTATION_PERIOD_MILLIS) {
        Some(due) => now >= due,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rotation_is_due_exactly_at_the_creation_plus_thirty_days() {
        let created = 1_700_000_000_000;
        assert_eq!(ROTATION_PERIOD_MILLIS, 2_592_000_000);
        assert!(!rotation_period_has_passed(created, created));
        assert!(!rotation_period_has_passed(
            created,
            created + 2_592_000_000 - 1
        ));
        assert!(rotation_period_has_passed(created, created + 2_592_000_000));
        assert!(rotation_period_has_passed(
            created,
            created + 2_592_000_000 + 1
        ));
        assert!(!rotation_period_has_passed(created, created - 1));
    }

    #[test]
    fn a_creation_whose_rotation_time_overflows_is_never_due() {
        assert!(!rotation_period_has_passed(
            u64::MAX - 2_592_000_000 + 1,
            u64::MAX
        ));
        assert!(rotation_period_has_passed(
            u64::MAX - 2_592_000_000,
            u64::MAX
        ));
    }

    #[test]
    fn the_grace_ends_exactly_at_the_stamp_plus_thirty_days() {
        let stamp = 1_700_000_000_000;
        assert!(!grace_has_ended(stamp, stamp));
        assert!(!grace_has_ended(stamp, stamp + GRACE_MILLIS - 1));
        assert!(grace_has_ended(stamp, stamp + GRACE_MILLIS));
        assert!(grace_has_ended(stamp, stamp + GRACE_MILLIS + 1));
        assert!(!grace_has_ended(stamp, stamp - 1));
    }

    #[test]
    fn a_stamp_whose_end_overflows_never_ends() {
        assert!(!grace_has_ended(u64::MAX - GRACE_MILLIS + 1, u64::MAX));
        assert!(grace_has_ended(u64::MAX - GRACE_MILLIS, u64::MAX));
    }
}
