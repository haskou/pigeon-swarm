// SPDX-License-Identifier: AGPL-3.0-only
//! The evidence test of ADR 0027 section 2.2 step 2: which entries of a list
//! would change the observed set or raise a notice. It runs before any
//! signature and costs map lookups only, so a list with no evidence (a
//! replay, an identical copy, an older list already learned, a list this
//! device signed itself) costs a decode and those lookups and nothing else.
//! It shares its lookups with the stale step's `new_tombstones`
//! ([`HeldStates`], `identity_records::device_join::stale`).
//!
//! Displacing entries (section 2.4) are judged on this list alone against the
//! fixed anchor (listing id L, baseline tombstone set T), never against the
//! ids of the observed set:
//!
//! - (a) a key larger than the own key, not revoked, not in T, under L;
//! - (b) the own key under an id other than L;
//! - (c) when the list lists the own key as not revoked, each key of T that
//!   the list does not revoke (absent, or present and not revoked).
//!
//! Each counts only while its mark is unset: (a) and (c) once per key, (b)
//! once per id.

use std::collections::{BTreeMap, BTreeSet};

use super::super::entry::{Entry, KeyBytes};
use super::anchor::OwnDeviceAnchor;
use super::observed_set::ObservedSet;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::identity_records::device_join::stale::{HeldStates, Novelty};

/// A displacing entry of ADR 0027 section 2.4 whose mark is unset: the
/// notice it raises and the mark it sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Displacing {
    /// Rule (a) or (c): `key`, shown under `device_id` (for (c) on a key the
    /// list lacks, its id in the observed set, display only). Sets the key's
    /// mark.
    Key {
        key: DeviceAuthPublicKey,
        device_id: DeviceId,
    },
    /// Rule (b): the own key under this id. Adds the id to the own key's
    /// mark.
    OwnKeyAt(DeviceId),
}

/// The entries of one list that would change the observed set or raise a
/// notice.
pub(super) struct Evidence {
    /// Entries that revoke a key the set holds as listed, keys the set lacks
    /// that it has room for (the own key first, then in key order), and held
    /// keys under a smaller id, each with its novelty, in ascending key
    /// order.
    pub(super) entries: Vec<(Entry, Novelty)>,
    /// The displacing entries whose mark is unset.
    pub(super) displacing: Vec<Displacing>,
    /// The list carries a key the set cannot hold (no room under the cap) and
    /// its version is above the one the `ObservationFull` notice stores.
    pub(super) raises_observation_full: bool,
}

impl Evidence {
    /// Whether the list would change nothing and raise nothing.
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.displacing.is_empty() && !self.raises_observation_full
    }

    /// The new keys the set takes in.
    pub(super) fn admitted(&self) -> BTreeSet<KeyBytes> {
        admitted_keys(&self.entries)
    }
}

/// The evidence of `received`, the validated entries of a list of `version`
/// in ascending key order, against `observed` and `anchor`. A higher id for a
/// held key is not evidence unless it is a displacing entry. At the cap, a
/// key the set cannot hold is evidence only when `version` is above the
/// version the `ObservationFull` notice stores (dedupe per list version, ADR
/// 0027 section 2.6), and it is never a displacing entry: that notice covers
/// it, so a replay of such a list is free too.
pub(super) fn evidence_of(
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    received: &[Entry],
    version: u64,
) -> Evidence {
    let (entries, unheld_key) = novel_entries(observed, anchor, received);
    let displacing = displacing_entries(observed, anchor, received, &admitted_keys(&entries));
    let above_stored_version = observed
        .observation_full_version()
        .is_none_or(|stored| version > stored);
    Evidence {
        entries,
        displacing,
        raises_observation_full: unheld_key && above_stored_version,
    }
}

/// The keys of the [`Novelty::NewKey`] entries.
fn admitted_keys(entries: &[(Entry, Novelty)]) -> BTreeSet<KeyBytes> {
    entries
        .iter()
        .filter(|(_, novelty)| *novelty == Novelty::NewKey)
        .map(|(entry, _)| entry.key.serialize())
        .collect()
}

/// The entries with a novelty for the set, and whether a key the set cannot
/// hold was left out. The own key takes the room first, so the set always
/// holds it (ADR 0027 section 2.4: case (b) is always raised).
fn novel_entries(
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    received: &[Entry],
) -> (Vec<(Entry, Novelty)>, bool) {
    let states = HeldStates::of(&observed.records());
    let mut room = states.room();
    let own_key = anchor.own_key();
    let own_is_new = received.iter().any(|entry| {
        entry.key == *own_key && states.novelty(&entry.to_record()) == Novelty::NewKey
    });
    let own_admitted = own_is_new && room > 0;
    if own_admitted {
        room -= 1;
    }
    let mut entries = Vec::new();
    let mut unheld_key = false;
    for entry in received {
        match states.novelty(&entry.to_record()) {
            Novelty::Known => {}
            novelty @ (Novelty::RevokesListed | Novelty::LowerId) => {
                entries.push((*entry, novelty));
            }
            Novelty::NewKey if entry.key == *own_key => {
                if own_admitted {
                    entries.push((*entry, Novelty::NewKey));
                } else {
                    unheld_key = true;
                }
            }
            Novelty::NewKey if room > 0 => {
                room -= 1;
                entries.push((*entry, Novelty::NewKey));
            }
            Novelty::NewKey => unheld_key = true,
        }
    }
    (entries, unheld_key)
}

/// The displacing entries of rules (a), (b) and (c) whose mark is unset, on
/// this list alone against `anchor` (module documentation).
fn displacing_entries(
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    received: &[Entry],
    admitted: &BTreeSet<KeyBytes>,
) -> Vec<Displacing> {
    let own_bytes = anchor.own_key().serialize();
    let marks = observed.marks();
    let mut displacing = Vec::new();
    for entry in received {
        let key_bytes = entry.key.serialize();
        if key_bytes == own_bytes {
            // Rule (b), whatever the entry's state.
            let marked = marks.own_key_ids.contains(&entry.device_id);
            if entry.device_id != anchor.listing_id() && !marked {
                displacing.push(Displacing::OwnKeyAt(entry.device_id));
            }
            continue;
        }
        // Rule (a), only for a key the set holds or takes in (the
        // `ObservationFull` notice covers one it cannot hold).
        let held = observed.entry(&key_bytes).is_some() || admitted.contains(&key_bytes);
        if !entry.is_revoked()
            && key_bytes > own_bytes
            && entry.device_id == anchor.listing_id()
            && !anchor.is_baseline_tombstone(&key_bytes)
            && !marks.keys.contains(&key_bytes)
            && held
        {
            displacing.push(Displacing::Key {
                key: entry.key,
                device_id: entry.device_id,
            });
        }
    }
    displacing.extend(revived_tombstones(observed, anchor, received));
    displacing
}

/// Rule (c): when the list lists the own key as not revoked, each key of T
/// that it does not revoke and whose mark is unset. One lookup per key of T
/// (at most 1 024), no signature.
fn revived_tombstones(
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    received: &[Entry],
) -> Vec<Displacing> {
    let by_key: BTreeMap<KeyBytes, &Entry> = received
        .iter()
        .map(|entry| (entry.key.serialize(), entry))
        .collect();
    let lists_own_key = by_key
        .get(&anchor.own_key().serialize())
        .is_some_and(|entry| !entry.is_revoked());
    if !lists_own_key {
        return Vec::new();
    }
    let marks = observed.marks();
    anchor
        .tombstone_keys()
        .filter(|(key_bytes, _)| !marks.keys.contains(*key_bytes))
        .filter_map(|(key_bytes, key)| {
            let device_id = match by_key.get(key_bytes) {
                Some(entry) if entry.is_revoked() => return None,
                Some(entry) => entry.device_id,
                // Absent: shown under its id in the observed set, which holds
                // every key of T (display only).
                None => observed.entry(key_bytes)?.device_id,
            };
            Some(Displacing::Key {
                key: *key,
                device_id,
            })
        })
        .collect()
}
