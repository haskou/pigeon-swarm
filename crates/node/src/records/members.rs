// SPDX-License-Identifier: AGPL-3.0-only
//! The members of a private network in memory: the accounts that hold a place in it,
//! each with the authentication keys of its active devices (ADR 0039 section 2.2).
//!
//! **The table refuses or passes on, and never admits.** A request of somebody who is
//! not in it is refused without a look at a file; for all others
//! [`Members::file_admits`] reads the file, which decides.
//!
//! **One way in.** The table never holds what a writer believes it stored. After every
//! commit that was tried, also one that answered an error, the account is read again
//! from the file ([`Refresh`]), one account after the other. The read that starts last
//! sees the last state, so the order of the commits does not matter. A read that
//! fails takes the account out. What another process wrote is read again by
//! [`MemberWatch`].
//!
//! Lock order: the write connection, `order`, the read connection, `held`. A request
//! takes `held` alone, for one look-up.

mod held;
pub(super) mod reader;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod watch;

use std::{
    pin::pin,
    sync::{Arc, Mutex},
};

use pigeon_crypto::network_access_proof::ProvenDevice;
use pigeon_proto::{
    directory::ProveAccess,
    identity_records::{ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, NetworkId},
};
use tokio::sync::Notify;

use self::held::Held;
pub(crate) use self::watch::{LOOK_EVERY, MemberWatch, run_member_watch};
use super::{RecordStoreError, database::RecordDatabase, member_changes, probe};
use crate::{networks::SetHealth, store::lock};

/// How much of its members one private network keeps in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberLimits {
    /// The most accounts of the network.
    pub accounts: usize,
    /// The devices that every account always keeps, the lowest ids first.
    pub kept_devices: usize,
    /// The places for all the devices over `kept_devices`, for the whole network.
    pub extra_devices: usize,
}

impl MemberLimits {
    /// The limits of a node: 11.66 MiB for each network when every place is taken
    /// (ADR 0039 section 2.4). The accounts are what a hash table of 32 768 buckets
    /// holds, so its room is reserved once.
    pub const NODE: Self = Self {
        accounts: 28_672,
        kept_devices: 8,
        extra_devices: 65_536,
    };
}

/// Why the members of a network could not be read at the start.
#[derive(Debug, thiserror::Error)]
pub enum MembersError {
    /// The file failed, or holds a row that is not valid.
    #[error("cannot read the members of the network")]
    Store(#[from] RecordStoreError),
    /// More accounts hold a place than a network may have.
    #[error("the network holds more than {most} accounts")]
    TooMany {
        /// The most there may be.
        most: usize,
    },
}

/// The key of an active device.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Device {
    id: u8,
    key: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
}

/// The account and the device that a request claims to be of.
#[derive(Clone, Copy)]
pub(crate) struct Claim<'a> {
    account_id: &'a [u8; ACCOUNT_ID_BYTES],
    device: Device,
}

impl<'a> Claim<'a> {
    /// What `proof` says, true or not.
    pub(crate) const fn of(proof: &'a ProveAccess) -> Self {
        Self {
            account_id: &proof.account_id,
            device: Device {
                id: proof.device_id,
                key: proof.device_auth_public_key,
            },
        }
    }

    /// What `device` proved.
    pub(crate) fn proven(device: &'a ProvenDevice) -> Self {
        Self {
            account_id: device.account_id(),
            device: Device {
                id: device.device_id().get(),
                key: device.key().serialize(),
            },
        }
    }
}

/// The members of one private network.
pub(crate) struct Members {
    network: NetworkId,
    /// The connections of the `IdentityDoc` store; only the reader is used here.
    database: Arc<RecordDatabase>,
    limits: MemberLimits,
    health: SetHealth,
    /// Held while one account is read and put into the table, so the table takes the
    /// states of the file in the order in which they were read. Never held over a
    /// write transaction or a signature check.
    order: Mutex<()>,
    held: Mutex<Held>,
    /// The newest row of the table of changes when every account was read.
    read_up_to: i64,
    /// Wakes whoever waits for a device to go.
    changed: Notify,
}

impl Members {
    /// The members of `network` in the file of `database`, every one read now.
    ///
    /// # Errors
    /// [`MembersError`]: a row cannot be read, or there are too many accounts.
    pub(super) fn open(
        network: NetworkId,
        database: Arc<RecordDatabase>,
        limits: MemberLimits,
        health: SetHealth,
    ) -> Result<Self, MembersError> {
        let mut members = Self {
            network,
            database,
            limits,
            health,
            order: Mutex::default(),
            held: Mutex::new(Held::new(limits)),
            read_up_to: 0,
            changed: Notify::new(),
        };
        members.read_up_to = members.fill()?;
        Ok(members)
    }

    /// Reads every account, and returns the newest row of the table of changes in the
    /// same state of the file.
    fn fill(&self) -> Result<i64, MembersError> {
        let _order = lock(&self.order);
        let reader = self.database.reader();
        let transaction = reader
            .unchecked_transaction()
            .map_err(RecordStoreError::from)?;
        let most = self.limits.accounts;
        let accounts = reader::accounts(&transaction, most.saturating_add(1))?;
        if accounts.len() > most {
            return Err(MembersError::TooMany { most });
        }
        let mut held = lock(&self.held);
        let mut left_out = 0;
        for account_id in accounts {
            let devices = reader::active_devices(&transaction, &account_id, &self.network)?;
            left_out += held.put(&account_id, &devices);
        }
        if left_out > 0 {
            self.health.devices_left_out(left_out);
        }
        Ok(member_changes::newest(&transaction)?)
    }

    /// Whether the table has the device of `claim`. The work is the same for every
    /// claim: one look-up, one search and one compare, with a key that nobody has when
    /// the table has none.
    pub(crate) fn pass(&self, claim: &Claim<'_>) -> bool {
        #[cfg(test)]
        test_support::count_a_look_up();
        lock(&self.held).pass(claim)
    }

    /// Whether the file has `device` as an active device of a member. This is what
    /// admits, and it is asked for every request.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the file cannot be read: neither yes nor no. It is
    /// logged here, and a damage closes the network.
    pub(crate) fn file_admits(&self, device: &ProvenDevice) -> Result<bool, RecordStoreError> {
        let claim = Claim::proven(device);
        let read = self.read(claim.account_id);
        if let Err(error) = &read {
            self.health.unread(error);
        }
        Ok(read?.contains(&claim.device))
    }

    /// Ends when the table no longer has `device`.
    pub(crate) async fn gone(&self, device: &ProvenDevice) {
        let mut changed = pin!(self.changed.notified());
        loop {
            // Registered before the look-up, so no change is missed between the two.
            changed.as_mut().enable();
            if !self.pass(&Claim::proven(device)) {
                return;
            }
            changed.as_mut().await;
            changed.set(self.changed.notified());
        }
    }

    /// The active devices of `account_id` in one state of the file; none for an
    /// account that is not a member.
    fn read(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<Vec<Device>, RecordStoreError> {
        #[cfg(test)]
        test_support::count_a_file_read();
        let reader = self.database.reader();
        let transaction = reader.unchecked_transaction()?;
        reader::active_devices(&transaction, account_id, &self.network)
    }

    /// To be made before a commit that may change `account_id`, and run after it.
    pub(super) const fn refresh<'a>(
        &'a self,
        account_id: &'a [u8; ACCOUNT_ID_BYTES],
    ) -> Refresh<'a> {
        Refresh {
            members: self,
            account_id,
            done: false,
        }
    }

    /// Makes `devices`, which the file has, the devices of the account, and returns the ids
    /// of those that the table had and the file does not.
    fn hold(&self, account_id: &[u8; ACCOUNT_ID_BYTES], devices: &[Device]) -> Vec<u8> {
        let (gone, left_out, first_loss) = {
            let mut held = lock(&self.held);
            let was_behind = held.is_behind();
            let gone = held.ids_not_in(account_id, devices);
            let left_out = held.put(account_id, devices);
            (gone, left_out, !was_behind && held.is_behind())
        };
        self.changed.notify_waiters();
        if first_loss {
            self.health.members_behind();
        }
        if left_out > 0 {
            self.health.devices_left_out(left_out);
        }
        gone
    }

    /// Takes the account out because its state in the file is not known.
    fn lose(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) {
        let first = lock(&self.held).lose(account_id);
        self.changed.notify_waiters();
        if first {
            self.health.members_behind();
        }
    }
}

/// The new read of one account after a commit that was tried. Dropped before it ran, by
/// a panic, it takes the account out.
#[must_use = "the account is taken out of the table when this is dropped"]
pub(super) struct Refresh<'a> {
    members: &'a Members,
    account_id: &'a [u8; ACCOUNT_ID_BYTES],
    done: bool,
}

impl Refresh<'_> {
    /// Reads the account after a write of the node. A failure is only logged: the answer
    /// of a write that was committed does not depend on it.
    pub(super) fn run(self) {
        let health = &self.members.health;
        if let Err(error) = self.read() {
            health.unread(&error);
        }
    }

    /// Reads the account from the file and puts what was read into the table. Returns the
    /// ids of the devices that were in the table and are no longer active in the file.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the file cannot be read: the account is taken out.
    pub(super) fn read(mut self) -> Result<Vec<u8>, RecordStoreError> {
        probe::after_commit();
        let _order = lock(&self.members.order);
        let read = self.members.read(self.account_id);
        self.done = true;
        match read {
            Ok(devices) => Ok(self.members.hold(self.account_id, &devices)),
            Err(error) => {
                self.members.lose(self.account_id);
                Err(error)
            }
        }
    }
}

impl Drop for Refresh<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.members.lose(self.account_id);
        }
    }
}
