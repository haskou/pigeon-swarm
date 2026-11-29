// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed anchor of ADR 0027 sections 2.4 and 2.6: this device's own key,
//! its **listing id** L and the **baseline tombstone set** T, the input of
//! every observation step after the profile's baseline.
//!
//! L and T are fixed once, when the profile's first observed set is written,
//! and are never read from the current observed set: displacement is judged
//! on each list alone against them, which keeps the step order independent
//! and lets a stale list that lowers the own key's id in the set hide nothing
//! (section 2.4, "Why a fixed anchor and not the joined set"). An
//! [`OwnDeviceAnchor`] is made only by the baseline constructors of
//! [`super::transition::ObservedTransition`] (account creation, recovery,
//! activation of a linked device) and by the strict decode of its stored
//! form, [`OwnDeviceAnchor::from_bytes`].
//!
//! The stored form, all integers big endian:
//!
//! ```text
//! format (1)        = 0x01
//! own key (33)      canonical device key (ADR 0001 section 2.9)
//! listing id (1)    1..=127
//! count (2)         0..=1024
//! count × device key (33), canonical, strictly ascending, each larger than
//!                   the own key and held by the observed set as revoked
//! ```
//!
//! Public data: keys and an id that every verified list of the account shows.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES};

use super::super::entry::{Entry, KeyBytes};
use super::error::ObservationError;
use super::observed_set::ObservedSet;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;

/// Format byte of the stored anchor.
const FORMAT: u8 = 0x01;
/// Bytes before the tombstones: format, own key, listing id, count.
const HEADER_BYTES: usize = 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 2;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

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
            HEADER_BYTES + self.baseline_tombstones.len() * DEVICE_AUTH_PUBLIC_KEY_BYTES,
        );
        bytes.push(FORMAT);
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
    /// documentation, against `observed`, the observed set stored with it.
    ///
    /// # Errors
    ///
    /// [`ObservationError::InvalidAnchor`] for any length, format, key, id,
    /// count or order problem, a key of T that is not larger than the own
    /// key, and an anchor that does not match `observed` (the invariants of
    /// [`OwnDeviceAnchor`]). Nothing is partially read.
    pub fn from_bytes(bytes: &[u8], observed: &ObservedSet) -> Result<Self, ObservationError> {
        let (header, body) = bytes
            .split_at_checked(HEADER_BYTES)
            .ok_or(ObservationError::InvalidAnchor)?;
        let (format, header) = header.split_at(1);
        let (own_key, header) = header.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
        let (listing_id, count) = header.split_at(1);
        let count = usize::from(u16::from_be_bytes(
            count
                .try_into()
                .map_err(|_| ObservationError::InvalidAnchor)?,
        ));
        if format != [FORMAT]
            || count > MAX_DEVICE_ENTRIES
            || body.len() != count * DEVICE_AUTH_PUBLIC_KEY_BYTES
        {
            return Err(ObservationError::InvalidAnchor);
        }
        let own_key = DeviceAuthPublicKey::from_serialized(own_key)
            .map_err(|_| ObservationError::InvalidAnchor)?;
        let listing_id = DeviceId::new(listing_id.first().copied().unwrap_or(0))
            .map_err(|_| ObservationError::InvalidAnchor)?;
        let mut baseline_tombstones = BTreeMap::new();
        for chunk in body.as_chunks::<DEVICE_AUTH_PUBLIC_KEY_BYTES>().0 {
            let key = DeviceAuthPublicKey::from_serialized(chunk)
                .map_err(|_| ObservationError::InvalidAnchor)?;
            if baseline_tombstones
                .last_key_value()
                .is_some_and(|(previous, _)| previous >= chunk)
            {
                return Err(ObservationError::InvalidAnchor);
            }
            baseline_tombstones.insert(*chunk, key);
        }
        Self {
            own_key,
            listing_id,
            baseline_tombstones,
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
        let own_bytes = self.own_key.serialize();
        let marks = observed.marks();
        let tombstones_held_revoked = self.baseline_tombstones.keys().all(|key_bytes| {
            *key_bytes > own_bytes && observed.entry(key_bytes).is_some_and(Entry::is_revoked)
        });
        let checkpoint = observed.checkpoint();
        let canonical_under_the_floor = observed.entry_map().iter().all(|(key_bytes, entry)| {
            *key_bytes == own_bytes || !entry.is_revoked() || !checkpoint.covers(entry.added_at)
        });
        let consistent = observed.entry(&own_bytes).is_some()
            && canonical_under_the_floor
            && tombstones_held_revoked
            && marks.keys.iter().all(|key_bytes| *key_bytes > own_bytes)
            && !marks.own_key_ids.contains(&self.listing_id);
        if consistent {
            Ok(())
        } else {
            Err(ObservationError::InvalidAnchor)
        }
    }
}
