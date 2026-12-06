// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 2 to 4 of the observation step (ADR 0027 section 2.2) over a
//! validated list: the evidence test, the signatures only with evidence, then
//! the classification of each evidence entry into notices (section 2.4) and
//! the join of the observed set with the list, marks included.
//!
//! Under a floor (section 2.10): the list is read through
//! [`DeviceSet::revokes`], so a held key it omits below its floor is a
//! revocation like a tombstone, and an entry of a key the set already revokes
//! by its own floor is nothing new; a higher floor or count is evidence; the
//! step drops the revoked keys below the joined floor (the own key stays) from
//! the set, its marks and the anchor's T; and the keys the list's
//! `compacted_count` shows this device never observed raise one aggregate
//! `DeviceAddedAndRemoved`.

use std::collections::BTreeMap;

use super::super::DeviceSet;
use super::super::checkpoint::Checkpoint;
use super::super::entry::{Entry, EntryState, KeyBytes};
use super::anchor::OwnDeviceAnchor;
use super::error::ObservationError;
use super::evidence::{Displacing, Evidence, evidence_of};
use super::intended::IntendedChange;
use super::notice::{OwnDeviceNotice, OwnDeviceNoticeKind};
use super::observed_set::{Marks, ObservedSet};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::device_join::stale::Novelty;

/// One observation step: the set it starts from, the anchor, the exempt
/// change and the list's version.
pub(super) struct Step<'input> {
    pub(super) observed: &'input ObservedSet,
    pub(super) anchor: &'input OwnDeviceAnchor,
    pub(super) exempt: &'input IntendedChange,
    pub(super) version: u64,
}

/// What one step yields: the set after it, the anchor after it, the notices,
/// the keys newly revoked and the keys the floor dropped.
pub(super) struct Outcome {
    pub(super) observed: ObservedSet,
    pub(super) anchor: OwnDeviceAnchor,
    pub(super) notices: Vec<OwnDeviceNotice>,
    pub(super) newly_revoked: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pub(super) dropped: Vec<DeviceAuthPublicKey>,
}

impl Step<'_> {
    /// Steps 2 to 4 over `received`, the validated set of the list. With no
    /// evidence the outcome is the set unchanged and `verify_signatures` is
    /// never called. The caller has checked the anchor against the set
    /// (`OwnDeviceAnchor::check_against`), or is the activation constructor,
    /// which checks the anchor it fixes against the set after the step.
    pub(super) fn run(
        &self,
        received: &DeviceSet,
        verify_signatures: impl FnOnce() -> Result<(), RecordError>,
    ) -> Result<Outcome, ObservationError> {
        let read = self.as_read(received);
        let evidence = evidence_of(self.observed, self.anchor, &read, self.version);
        let held = self.observed.checkpoint();
        let checkpoint = held.joined(received.checkpoint);
        if evidence.is_empty() && checkpoint == held {
            return Ok(Outcome {
                observed: self.observed.clone(),
                anchor: self.anchor.clone(),
                notices: Vec::new(),
                newly_revoked: Vec::new(),
                dropped: Vec::new(),
            });
        }
        verify_signatures()?;
        let removed_unseen = self.removed_unseen(received);
        let mut entries = self.join(&read, &evidence);
        let mut notices = Vec::new();
        let mut newly_revoked = Vec::new();
        for (entry, novelty) in &evidence.entries {
            notices.extend(self.classify(entry, *novelty));
            let newly = *novelty == Novelty::RevokesListed
                || (*novelty == Novelty::NewKey && entry.is_revoked());
            if newly {
                let device_id = entries
                    .get(&entry.key.serialize())
                    .map_or(entry.device_id, |joined| joined.device_id);
                newly_revoked.push((device_id, entry.key));
            }
        }
        notices.extend(
            evidence
                .displacing
                .iter()
                .map(|displacing| self.displaced(*displacing)),
        );
        // Ascending key order; the stable sort keeps an entry's own notice
        // (for example `DeviceAdded`) ahead of its `ThisDeviceDisplaced`.
        notices.sort_by_key(|notice| notice.key().map(|(_, key)| key.serialize()));
        if let Some(aggregate) = removed_unseen.and_then(OwnDeviceNotice::removed_unseen) {
            notices.push(aggregate);
        }
        let observation_full_version = if evidence.raises_observation_full {
            notices.push(OwnDeviceNotice::observation_full());
            Some(self.version)
        } else {
            self.observed.observation_full_version()
        };
        let dropped = self.drop_below(&mut entries, checkpoint);
        let mut marks = self.marks_after(&evidence);
        for key_bytes in dropped.keys() {
            marks.keys.remove(key_bytes);
        }
        Ok(Outcome {
            observed: ObservedSet::from_parts(
                *self.observed.account_id(),
                entries,
                marks,
                checkpoint,
                observation_full_version,
            ),
            anchor: self
                .anchor
                .without(|key_bytes| dropped.contains_key(key_bytes)),
            notices,
            newly_revoked,
            dropped: dropped.into_values().collect(),
        })
    }

    /// The list as the step reads it, in ascending key order (ADR 0027
    /// section 2.10 points 1 and 3): its entries but those of keys the set
    /// revokes by its own floor (the set already revokes them, so they are
    /// nothing new and no displacement), and a tombstone, under the id and
    /// `added_at` the set holds, for every held key the list omits and
    /// revokes by its floor ([`DeviceSet::revokes`]).
    fn as_read(&self, received: &DeviceSet) -> Vec<Entry> {
        let mut read: BTreeMap<KeyBytes, Entry> = received
            .entries
            .iter()
            .filter(|(_, entry)| !self.observed.revokes_by_its_floor(entry))
            .map(|(key_bytes, entry)| (*key_bytes, *entry))
            .collect();
        for (key_bytes, held) in self.observed.entry_map() {
            if !received.entries.contains_key(key_bytes)
                && received.revokes(&held.key, held.added_at)
            {
                let implied = Entry {
                    state: EntryState::Revoked,
                    ..*held
                };
                read.insert(*key_bytes, implied);
            }
        }
        read.into_values().collect()
    }

    /// The number n of keys added and removed that this device never observed
    /// (ADR 0027 section 2.10 point 4): the list's `compacted_count` less the
    /// count the set holds and less the held keys, in any state, that the
    /// list's floor drops; `None` when the list shows none.
    fn removed_unseen(&self, received: &DeviceSet) -> Option<u32> {
        let dropped_held = self
            .observed
            .entry_map()
            .iter()
            .filter(|(key_bytes, held)| {
                !received.entries.contains_key(*key_bytes)
                    && received.revokes(&held.key, held.added_at)
            })
            .count();
        let held_count = self.observed.checkpoint().compacted_count;
        received
            .checkpoint
            .compacted_count
            .saturating_sub(held_count)
            .checked_sub(u32::try_from(dropped_held).unwrap_or(u32::MAX))
            .filter(|unseen| *unseen > 0)
    }

    /// Drops from `entries` every key but the own key that is revoked with an
    /// `added_at` below the floor of `checkpoint` (row D22: the floor still
    /// revokes it), and returns them by key.
    fn drop_below(
        &self,
        entries: &mut BTreeMap<KeyBytes, Entry>,
        checkpoint: Checkpoint,
    ) -> BTreeMap<KeyBytes, DeviceAuthPublicKey> {
        let own_bytes = self.anchor.own_key().serialize();
        let dropped: BTreeMap<KeyBytes, DeviceAuthPublicKey> = entries
            .iter()
            .filter(|(key_bytes, entry)| {
                **key_bytes != own_bytes && entry.is_revoked() && checkpoint.covers(entry.added_at)
            })
            .map(|(key_bytes, entry)| (*key_bytes, entry.key))
            .collect();
        for key_bytes in dropped.keys() {
            entries.remove(key_bytes);
        }
        dropped
    }

    /// The observed set's entries joined with the list (ADR 0011 section 2.6, merge list,
    /// point 3: per key the smallest id and revoked wins), taking only the
    /// new keys the evidence admits.
    fn join(&self, received: &[Entry], evidence: &Evidence) -> BTreeMap<KeyBytes, Entry> {
        let mut entries = self.observed.entry_map().clone();
        let admitted = evidence.admitted();
        for entry in received {
            let key_bytes = entry.key.serialize();
            if let Some(held) = entries.get_mut(&key_bytes) {
                *held = held.join(*entry);
            } else if admitted.contains(&key_bytes) {
                entries.insert(key_bytes, *entry);
            }
        }
        entries
    }

    /// The marks after the step: each displacing entry sets its mark.
    fn marks_after(&self, evidence: &Evidence) -> Marks {
        let mut marks = self.observed.marks().clone();
        for displacing in &evidence.displacing {
            match displacing {
                Displacing::Key { key, .. } => {
                    marks.keys.insert(key.serialize());
                }
                Displacing::OwnKeyAt(device_id) => {
                    marks.own_key_ids.insert(*device_id);
                }
            }
        }
        marks
    }

    /// The notice one entry with a novelty raises (ADR 0027 section 2.4),
    /// less the intended change. A lower id alone raises nothing.
    fn classify(&self, entry: &Entry, novelty: Novelty) -> Option<OwnDeviceNotice> {
        let key_bytes = entry.key.serialize();
        let is_own_key = entry.key == *self.anchor.own_key();
        let kind = match novelty {
            Novelty::Known | Novelty::LowerId => return None,
            Novelty::NewKey if !entry.is_revoked() => {
                if self.exempt.lists(&key_bytes) {
                    return None;
                }
                OwnDeviceNoticeKind::DeviceAdded
            }
            Novelty::NewKey | Novelty::RevokesListed => {
                if self.exempt.revokes(&key_bytes) {
                    return None;
                }
                if is_own_key {
                    OwnDeviceNoticeKind::ThisDeviceRemoved
                } else if novelty == Novelty::NewKey {
                    OwnDeviceNoticeKind::DeviceAddedAndRemoved
                } else {
                    OwnDeviceNoticeKind::SiblingRemoved
                }
            }
        };
        Some(OwnDeviceNotice::about(kind, entry.device_id, entry.key))
    }

    /// The `ThisDeviceDisplaced` notice of one displacing entry. Never
    /// exempt: no gated operation intends to displace this device, so a
    /// displacement is raised even for an intended listing (a notice too
    /// many, never a silent change).
    fn displaced(&self, displacing: Displacing) -> OwnDeviceNotice {
        let (device_id, key) = match displacing {
            Displacing::Key { key, device_id } => (device_id, key),
            Displacing::OwnKeyAt(device_id) => (device_id, *self.anchor.own_key()),
        };
        OwnDeviceNotice::about(OwnDeviceNoticeKind::ThisDeviceDisplaced, device_id, key)
    }
}
