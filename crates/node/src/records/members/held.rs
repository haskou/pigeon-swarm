// SPDX-License-Identifier: AGPL-3.0-only
//! The table itself, with its bound (ADR 0039 section 2.4).

use std::collections::HashMap;

use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES};

use super::{Claim, Device, MemberLimits};

/// What a claim is compared with when the table has nothing for it. No account id and
/// no device id is refused by it: the result counts only for an entry that was found.
const NOBODY: Device = Device {
    id: 0,
    key: [0; DEVICE_AUTH_PUBLIC_KEY_BYTES],
};

/// The devices of each account, the lowest id first.
pub(super) struct Held {
    limits: MemberLimits,
    accounts: HashMap<[u8; ACCOUNT_ID_BYTES], Box<[Device]>>,
    /// The places in use for devices over the ones that every account keeps.
    extra_in_use: usize,
    /// How many times an account was taken out because the file could not be read, or was
    /// not taken in because the table was full.
    losses: u64,
    /// How many of these a read of every account has made good.
    made_good: u64,
}

impl Held {
    /// An empty table with the room for all its accounts.
    pub(super) fn new(limits: MemberLimits) -> Self {
        Self {
            limits,
            accounts: HashMap::with_capacity(limits.accounts),
            extra_in_use: 0,
            losses: 0,
            made_good: 0,
        }
    }

    pub(super) fn pass(&self, claim: &Claim<'_>) -> bool {
        let held = self.accounts.get(claim.account_id);
        let devices = held.map_or(&[NOBODY][..], |devices| devices);
        let found = devices.binary_search_by_key(&claim.device.id, |device| device.id);
        let device = found.map_or(&NOBODY, |at| &devices[at]);
        let same = std::hint::black_box(device.key == claim.device.key);
        same && held.is_some() && found.is_ok()
    }

    /// Makes `devices`, in ascending order of their ids, the devices of `account_id`.
    /// Returns how many of them have no place: always the ones with the highest ids,
    /// and never one of the [`MemberLimits::kept_devices`] lowest. An account that finds
    /// the table full counts as lost.
    pub(super) fn put(&mut self, account_id: &[u8; ACCOUNT_ID_BYTES], devices: &[Device]) -> usize {
        self.extra_in_use -= self.extra_of(account_id);
        let free = self.limits.extra_devices - self.extra_in_use;
        let kept = devices.len().min(self.limits.kept_devices + free);
        let (kept, left_out) = devices.split_at(kept);
        if kept.is_empty() {
            self.accounts.remove(account_id);
        } else if let Some(held) = self.accounts.get_mut(account_id) {
            *held = kept.into();
        } else if self.accounts.len() < self.limits.accounts {
            self.make_room();
            self.accounts.insert(*account_id, kept.into());
        } else {
            // The file has a place for each member, so an account that is here has left it.
            self.losses += 1;
            return 0;
        }
        self.extra_in_use += self.extra_of(account_id);
        left_out.len()
    }

    /// Takes `account_id` out, and notes that the table is behind the file. Whether
    /// this is the first time.
    pub(super) fn lose(&mut self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> bool {
        self.put(account_id, &[]);
        let first = !self.is_behind();
        self.losses += 1;
        first
    }

    /// The ids of the devices of `account_id` that are not in `devices` with their key.
    pub(super) fn ids_not_in(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        devices: &[Device],
    ) -> Vec<u8> {
        let held = self.accounts.get(account_id).map_or(&[][..], |held| held);
        held.iter()
            .filter(|device| !devices.contains(device))
            .map(|device| device.id)
            .collect()
    }

    /// Whether the table may lack an account that the file has.
    pub(super) const fn is_behind(&self) -> bool {
        self.losses != self.made_good
    }

    pub(super) const fn losses(&self) -> u64 {
        self.losses
    }

    /// Notes that every account was read after `losses` losses.
    pub(super) const fn caught_up(&mut self, losses: u64) {
        self.made_good = losses;
    }

    pub(super) fn account_ids(&self) -> Vec<[u8; ACCOUNT_ID_BYTES]> {
        self.accounts.keys().copied().collect()
    }

    fn extra_of(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> usize {
        self.accounts.get(account_id).map_or(0, |devices| {
            devices.len().saturating_sub(self.limits.kept_devices)
        })
    }

    /// Makes the map again when the marks of removed accounts have used its room up:
    /// it would double its buckets otherwise.
    fn make_room(&mut self) {
        if self.accounts.capacity() == self.accounts.len() {
            let held = std::mem::take(&mut self.accounts);
            self.accounts.reserve(self.limits.accounts);
            self.accounts.extend(held);
        }
    }
}

#[cfg(test)]
mod tests;
