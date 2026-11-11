// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 2 to 4 of the observation step (ADR 0027 section 2.2) over validated
//! entries: the evidence test, the signatures only with evidence, then the
//! classification of each evidence entry into notices (section 2.4) and the
//! join of the observed set with the list, marks included.

use std::collections::BTreeMap;

use super::super::entry::{Entry, KeyBytes};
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

/// What one step yields: the set after it, the notices and the keys newly
/// revoked.
pub(super) struct Outcome {
    pub(super) observed: ObservedSet,
    pub(super) notices: Vec<OwnDeviceNotice>,
    pub(super) newly_revoked: Vec<(DeviceId, DeviceAuthPublicKey)>,
}

impl Step<'_> {
    /// Steps 2 to 4 over `received`, the validated entries of the list in
    /// ascending key order. With no evidence the outcome is the set
    /// unchanged and `verify_signatures` is never called. The caller has
    /// checked the anchor against the set (`OwnDeviceAnchor::check_against`),
    /// or is the activation constructor, which checks the anchor it fixes
    /// against the set after the step.
    pub(super) fn run(
        &self,
        received: &[Entry],
        verify_signatures: impl FnOnce() -> Result<(), RecordError>,
    ) -> Result<Outcome, ObservationError> {
        let evidence = evidence_of(self.observed, self.anchor, received, self.version);
        if evidence.is_empty() {
            return Ok(Outcome {
                observed: self.observed.clone(),
                notices: Vec::new(),
                newly_revoked: Vec::new(),
            });
        }
        verify_signatures()?;
        let entries = self.join(received, &evidence);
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
        let observation_full_version = if evidence.raises_observation_full {
            notices.push(OwnDeviceNotice::observation_full());
            Some(self.version)
        } else {
            self.observed.observation_full_version()
        };
        Ok(Outcome {
            observed: ObservedSet::from_parts(
                *self.observed.account_id(),
                entries,
                self.marks_after(&evidence),
                observation_full_version,
            ),
            notices,
            newly_revoked,
        })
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
