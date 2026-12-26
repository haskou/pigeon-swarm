// SPDX-License-Identifier: AGPL-3.0-only
//! The use of one network on this device: its end, a new use of it, and the right of running work
//! to write and send in it (ADR 0021 section 2.6.2, "The end of the use of a network").
//!
//! Work in a network can wait for a node while the user ends the use of that network. So a receiver,
//! a send, a resend and a kept text take a [`UseOfNetwork`] when they begin, and every write they
//! make asks for it: [`Profile::in_use_in`] reads, inside the transaction of the write, that the use
//! still lasts. The functions that write take the value as an argument, so a write without it does
//! not compile. A request takes its permit from [`Profile::permit_in`], and a connection its entry
//! from [`Profile::entry_in`]: both ask the same and the removal of this device.
//!
//! A use is the own mailbox in the store and a count of the new uses of the network in this open.
//! The mailbox alone is not enough: an end and a new use while a send waits would pass. The version
//! of the mailbox moves with every rotation and its id comes back with a new use, so neither names a
//! use. The count is in memory because no work outlives the open: one process holds the profile.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    database::Transaction,
    error::{MailboxError, StoreError},
    network_end::{EndedNetwork, NetworkEnd, WhenRevocationWaits, end_network_in},
    own_mailboxes,
};

use super::{
    Profile,
    capability::{NetworkEntry, PermittedSigner},
    devices::revocation_reach::unreached_error,
};
use crate::{error::SdkError, identifiers::NetworkId, mailbox_vault::SendPermit};

/// What the end of the use of a network took away and left ([`Handle::end_network`]).
///
/// [`Handle::end_network`]: crate::Handle::end_network
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkUseEnded {
    /// The unsent texts of the network that were deleted.
    pub unsent_texts: usize,
    /// The kept texts and the copies of messages in the network that ended.
    pub copies: usize,
    /// The networks this device still uses. With none it receives no message.
    pub networks_left: usize,
    /// The newest revocation of an own device has not reached the network, or it is not known
    /// whether it has: the revoked device may still have access there.
    pub revocation_waits: bool,
}

impl NetworkUseEnded {
    /// The answer for `ended`.
    const fn of(ended: EndedNetwork) -> Self {
        Self {
            unsent_texts: ended.unsent_texts,
            copies: ended.copies,
            networks_left: ended.networks_left,
            revocation_waits: ended.revocation_waits,
        }
    }
}

/// What a call for a new use of a network came to ([`Handle::use_network_again`]).
///
/// [`Handle::use_network_again`]: crate::Handle::use_network_again
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed answer: the use began or there was none to begin"
)]
pub enum NetworkUse {
    /// This device uses the network again. No node has its new registration yet: the next open of
    /// the inbox sends it.
    Again,
    /// The use of the network was not ended on this device. Nothing was changed.
    WasNotEnded,
}

/// The right of one piece of work to write and send in one network: this device used the network
/// when the work began. It says nothing of now; every write and every request asks again (module
/// documentation).
///
/// Only [`Profile::use_of`] makes one. It carries no secret.
#[derive(Clone)]
pub(crate) struct UseOfNetwork {
    network: NetworkId,
    /// How many new uses of the network this open had begun.
    begun: u64,
}

impl UseOfNetwork {
    /// The network.
    pub(crate) const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The network, as the lower crates hold it.
    pub(crate) const fn as_proto(&self) -> &ProtoNetworkId {
        self.network.as_proto()
    }
}

/// How many new uses of each network began in this open. A network with none is not listed.
#[derive(Default)]
pub(in crate::profile) struct NewUses(Mutex<BTreeMap<ProtoNetworkId, u64>>);

impl NewUses {
    fn locked(&self) -> MutexGuard<'_, BTreeMap<ProtoNetworkId, u64>> {
        // Every write is one whole entry, so a poisoned lock holds whole entries.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn of(&self, network: &ProtoNetworkId) -> u64 {
        self.locked().get(network).copied().unwrap_or(0)
    }

    fn one_more(&self, network: &ProtoNetworkId) {
        *self.locked().entry(network.clone()).or_insert(0) += 1;
    }
}

/// The refusal of work in a network this device does not use.
const NOT_IN_USE: StoreError = StoreError::Mailbox(MailboxError::NetworkNotInUse);

impl Profile {
    /// The right to write and send in `network`, for work that begins now.
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`] when this device has no own mailbox in `network`;
    /// [`SdkError::Store`] when the database fails.
    pub(crate) fn use_of(&self, network: &NetworkId) -> Result<UseOfNetwork, SdkError> {
        // The count first: a new use that begins between the two reads leaves this value behind it.
        let used = UseOfNetwork {
            network: network.clone(),
            begun: self.new_uses.of(network.as_proto()),
        };
        self.check_use(&used)?;
        Ok(used)
    }

    /// Refuses a write of the work that holds `used` when that use is over, inside the
    /// transaction of the write.
    ///
    /// # Errors
    /// [`MailboxError::NetworkNotInUse`]; [`StoreError::BackendFault`]. The caller returns the error
    /// from its closure, which rolls the transaction back.
    pub(crate) fn in_use_in(
        &self,
        transaction: &Transaction<'_>,
        used: &UseOfNetwork,
    ) -> Result<(), StoreError> {
        if self.use_lasts_in(transaction, used)? {
            Ok(())
        } else {
            Err(NOT_IN_USE)
        }
    }

    /// Whether the use of `used` still lasts, inside the transaction of a write that differs by it.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`].
    pub(crate) fn use_lasts_in(
        &self,
        transaction: &Transaction<'_>,
        used: &UseOfNetwork,
    ) -> Result<bool, StoreError> {
        let network = used.as_proto();
        Ok(own_mailboxes::is_in_use_in(transaction, network)?
            && self.new_uses.of(network) == used.begun)
    }

    /// Whether the use of `used` still lasts, for work that is about to read or to go on. A write
    /// asks in its own transaction ([`Profile::in_use_in`]).
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`] when it is over; [`SdkError::Store`] when the database fails.
    pub(crate) fn check_use(&self, used: &UseOfNetwork) -> Result<(), SdkError> {
        self.transact(|transaction| Ok(self.in_use_in(transaction, used)?))
    }

    /// Refuses a network whose use ended on this device, for a call that a network never used takes.
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`]; [`SdkError::Store`].
    pub(crate) fn refuse_ended_use(&self, network: &NetworkId) -> Result<(), SdkError> {
        if own_mailboxes::is_resting(&self.database, network.as_proto())? {
            return Err(SdkError::NetworkNotInUse);
        }
        Ok(())
    }

    /// The permit of one request in the network of `used`: this device was not removed from its
    /// account and still uses the network. Taken right before the request, after every wait.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`]; [`SdkError::NetworkNotInUse`]; the errors of the two reads.
    pub(crate) fn permit_in(&self, used: &UseOfNetwork) -> Result<SendPermit<'_>, SdkError> {
        let permit = self.refuse_sending_when_removed()?;
        self.check_use(used)?;
        Ok(permit)
    }

    /// The device key of this profile, usable once, for a request in the network of `used`.
    ///
    /// # Errors
    /// As [`Profile::permit_in`].
    pub(crate) fn permitted_signer_in(
        &self,
        used: &UseOfNetwork,
    ) -> Result<PermittedSigner<'_>, SdkError> {
        let signer = self.permitted_signer()?;
        self.check_use(used)?;
        Ok(signer)
    }

    /// The entry of this device for one connection of class N of the work that holds `used`: none
    /// opens once that use is over. The dial is a wait too, so each request on the connection takes
    /// its own permit ([`Profile::permit_in`]).
    ///
    /// # Errors
    /// As [`Profile::permit_in`].
    pub(crate) fn entry_in(&self, used: &UseOfNetwork) -> Result<NetworkEntry<'_>, SdkError> {
        let _ = self.permit_in(used)?;
        self.entry_to(used.as_proto())
    }

    /// Ends the use of `network` on this device, in one transaction that asks no node. A removed
    /// device may do it: the call only deletes and ends what this device holds.
    ///
    /// For a program that runs one command and closes the profile. One with a running handle calls
    /// [`Handle::end_network`](crate::Handle::end_network), which closes the open inbox as well.
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`] when this device does not use the network;
    /// [`SdkError::RevocationWaits`] when the newest revocation has not reached the network, or that
    /// is not known, unless `even_if_a_revocation_waits`; [`SdkError::ClockUnusable`];
    /// [`SdkError::Store`]. Nothing is changed then.
    pub fn end_network(
        &self,
        network: &NetworkId,
        even_if_a_revocation_waits: bool,
    ) -> Result<NetworkUseEnded, SdkError> {
        let settings = self.outbox_settings();
        let now = self.outbox_now()?;
        let when = if even_if_a_revocation_waits {
            WhenRevocationWaits::GoOn
        } else {
            WhenRevocationWaits::Refuse
        };
        let end = self.transact(|transaction| {
            end_network_in(transaction, &settings, network.as_proto(), when, now)
                .map_err(unreached_error)
        })?;
        match end {
            NetworkEnd::NotInUse => Err(SdkError::NetworkNotInUse),
            NetworkEnd::RevocationWaits { record_unreadable } => {
                Err(SdkError::RevocationWaits { record_unreadable })
            }
            NetworkEnd::Ended(ended) => {
                self.empty_reads.forget(network.as_proto());
                Ok(NetworkUseEnded::of(ended))
            }
        }
    }

    /// Takes the own mailbox of `network` back into use after an end, at the next registration
    /// version with a new write key, and writes down who is to be told of it, in one transaction
    /// that asks no node. Nothing the end took away comes back, and work that began before the end
    /// stays refused. A program with a running handle calls
    /// [`Handle::use_network_again`](crate::Handle::use_network_again).
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::Store`]. Nothing is changed
    /// then.
    pub fn use_network_again(
        &self,
        network: &NetworkId,
        clock: &dyn Clock,
    ) -> Result<NetworkUse, SdkError> {
        let own_key = self.signer().public_key()?;
        let version =
            self.vault
                .wake_mailbox(&self.database, network.as_proto(), clock, |transaction| {
                    if self.own_device_is_removed_in(transaction, &own_key)? {
                        return Err(SdkError::OwnDeviceRemoved);
                    }
                    self.rearm_fanouts_in(transaction, network.as_proto())?;
                    // Before the commit: no work reads the new use with the count of the one before. A
                    // transaction that fails only refuses work that no use covers.
                    self.new_uses.one_more(network.as_proto());
                    Ok(())
                })?;
        Ok(match version {
            Some(_) => NetworkUse::Again,
            None => NetworkUse::WasNotEnded,
        })
    }
}

#[cfg(test)]
impl Profile {
    /// The use of the network named `network`, whose own mailbox is made here when it has none,
    /// for tests of work that begins in it.
    pub(crate) fn use_for_tests(&self, network: &[u8]) -> UseOfNetwork {
        use crate::mailbox_vault::MailboxVault as _;

        let network = NetworkId::new(network.to_vec()).unwrap();
        self.create(&network, &pigeon_platform::clock::SystemClock)
            .unwrap();
        self.use_of(&network).unwrap()
    }
}

#[cfg(test)]
impl UseOfNetwork {
    /// A use of the network named `network` that no profile gave, for a test that asks no profile
    /// about it and for the refusal of a network that was never used.
    pub(crate) fn not_asked_for_tests(network: &[u8]) -> Self {
        Self {
            network: NetworkId::new(network.to_vec()).unwrap(),
            begun: 0,
        }
    }
}

#[cfg(test)]
mod tests;
