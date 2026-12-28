// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed anchor of ADR 0027 sections 2.4 and 2.6: this device's own key,
//! its listing id L and the baseline tombstone set T, the input of every
//! observation step after the profile's baseline.
//!
//! L and T are fixed once, when the first observed set is written, and never
//! read from the current set: displacement is judged on each list alone against
//! them, so the step order stays independent and a stale list that lowers the
//! own key's id hides nothing (section 2.4, "Why a fixed anchor and not the
//! joined set"). [`OwnDeviceAnchor`] is made only by the baseline constructors
//! of [`super::transition::ObservedTransition`] and by the strict decode
//! [`OwnDeviceAnchor::from_bytes`]. The stored form has one encoding (canonical
//! keys, ADR 0001 section 2.9; at most 1024 keys, strictly ascending). Public
//! data. Layout: ADR 0027 section 10.2, `observation/anchor.rs`.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use super::super::entry::KeyBytes;
use super::error::ObservationError;
use super::observed_set::ObservedSet;
use super::raw::{ANCHOR_FORMAT, ANCHOR_HEADER_BYTES, RawAnchor, SetView};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;

/// This device's own key with its listing id L and the baseline tombstone
/// set T (module documentation). Public data.
///
/// Invariants, checked by every maker: every key of T is larger in byte order
/// than the own key, and, against the observed set it was made or read with,
/// the own key is held, every key of T is held as revoked, the own key's own
/// entry carries no mark, every marked key is larger than the own key, L is
/// not in the own key's id set (rule (b) never raises at L), and no key but
/// the own key is held as revoked below the set's floor (the step that raised
/// the floor dropped them, ADR 0027 section 2.10 point 2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnDeviceAnchor {
    own_key: DeviceAuthPublicKey,
    listing_id: DeviceId,
    baseline_tombstones: BTreeMap<KeyBytes, DeviceAuthPublicKey>,
}

impl OwnDeviceAnchor {
    /// An anchor from a baseline constructor, which computed T by the rules
    /// of ADR 0027 section 2.6, before it is checked: only the activation
    /// constructor observes with one, and it checks the anchor it keeps
    /// ([`Self::checked`]) against the set after that step.
    pub(super) fn unchecked(
        own_key: DeviceAuthPublicKey,
        listing_id: DeviceId,
        baseline_tombstones: impl IntoIterator<Item = DeviceAuthPublicKey>,
    ) -> Self {
        Self {
            own_key,
            listing_id,
            baseline_tombstones: baseline_tombstones
                .into_iter()
                .map(|key| (key.serialize(), key))
                .collect(),
        }
    }

    /// This anchor, once it matches `observed` ([`Self::check_against`]).
    pub(super) fn checked(self, observed: &ObservedSet) -> Result<Self, ObservationError> {
        self.check_against(observed)?;
        Ok(self)
    }

    /// This device's own device authentication key.
    #[must_use]
    pub const fn own_key(&self) -> &DeviceAuthPublicKey {
        &self.own_key
    }

    /// The listing id L: the device id this profile was listed under.
    #[must_use]
    pub const fn listing_id(&self) -> DeviceId {
        self.listing_id
    }

    /// The baseline tombstone set T, in ascending key order.
    #[must_use]
    pub fn baseline_tombstones(&self) -> Vec<DeviceAuthPublicKey> {
        self.baseline_tombstones.values().copied().collect()
    }

    /// Whether the key of `key_bytes` is in T.
    pub(super) fn is_baseline_tombstone(&self, key_bytes: &KeyBytes) -> bool {
        self.baseline_tombstones.contains_key(key_bytes)
    }

    /// This anchor with the keys of T for which `dropped` holds taken out:
    /// the keys a floor dropped from the observed set leave T in the same
    /// step (ADR 0027 section 2.10 point 2), so the anchor still matches the
    /// set.
    pub(super) fn without(&self, dropped: impl Fn(&KeyBytes) -> bool) -> Self {
        let mut anchor = self.clone();
        anchor
            .baseline_tombstones
            .retain(|key_bytes, _| !dropped(key_bytes));
        anchor
    }

    /// The keys of T, in ascending key order.
    pub(super) fn tombstone_keys(&self) -> impl Iterator<Item = (&KeyBytes, &DeviceAuthPublicKey)> {
        self.baseline_tombstones.iter()
    }

    /// The stored form of the module documentation.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            ANCHOR_HEADER_BYTES + self.baseline_tombstones.len() * DEVICE_AUTH_PUBLIC_KEY_BYTES,
        );
        bytes.push(ANCHOR_FORMAT);
        bytes.extend_from_slice(&self.own_key.serialize());
        bytes.push(self.listing_id.get());
        // At most `MAX_DEVICE_ENTRIES` (every key of T is held), which fits.
        let count = u16::try_from(self.baseline_tombstones.len()).unwrap_or(u16::MAX);
        bytes.extend_from_slice(&count.to_be_bytes());
        for key_bytes in self.baseline_tombstones.keys() {
            bytes.extend_from_slice(key_bytes);
        }
        bytes
    }

    /// Reads a stored anchor back, with every check of the module
    /// documentation, against `observed`, the observed set stored with it. Its
    /// keys are the checked keys of `observed` under the same bytes, so none is
    /// checked again; a key that `observed` does not hold refuses the anchor.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidAnchor`] for any length, format, key, id,
    /// count or order problem, a key of T that is not larger than the own
    /// key, and an anchor that does not match `observed` (the invariants of
    /// [`OwnDeviceAnchor`]). Nothing is partially read.
    pub fn from_bytes(bytes: &[u8], observed: &ObservedSet) -> Result<Self, ObservationError> {
        let raw = RawAnchor::parse(bytes)?;
        let held = |key_bytes: &KeyBytes| {
            observed
                .entry(key_bytes)
                .map(|entry| entry.key)
                .ok_or(ObservationError::InvalidAnchor)
        };
        Self {
            own_key: held(&raw.own_key)?,
            listing_id: raw.listing_id,
            baseline_tombstones: raw
                .tombstones
                .iter()
                .map(|key_bytes| held(key_bytes).map(|key| (*key_bytes, key)))
                .collect::<Result<_, _>>()?,
        }
        .checked(observed)
    }

    /// The invariants of [`OwnDeviceAnchor`] against `observed`. Every
    /// observation step checks them too, so an anchor read with one set is
    /// never used with another that it does not match.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidAnchor`] when one does not hold.
    pub(super) fn check_against(&self, observed: &ObservedSet) -> Result<(), ObservationError> {
        let view = SetView {
            entries: observed.entry_map(),
            marks: observed.marks(),
            checkpoint: observed.checkpoint(),
        };
        if view.matches_anchor(
            &self.own_key.serialize(),
            self.listing_id,
            self.baseline_tombstones.keys(),
        ) {
            Ok(())
        } else {
            Err(ObservationError::InvalidAnchor)
        }
    }
}
