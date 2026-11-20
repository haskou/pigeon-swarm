// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of ADR 0021 section 2.5: the accounts this
//! device started a conversation with, replied to, or added as a contact. Only
//! their active devices are sent a write grant (`devices/grants/send.rs`); a stranger
//! whose first message was never answered gets none.
//!
//! The set is written only by a user action, through
//! [`Profile::add_correspondent`] and [`Profile::accept_correspondent`]. No
//! send and no receive path writes it (ADR 0021 section 2.5): a received first
//! message makes its sender a contact, never a correspondent. The set is kept
//! by `pigeon_store::correspondents`.
//!
//! The whole set is read by one enumeration (`grantees.rs`), which the rotation
//! of a mailbox and the linking provisioning share. The two other
//! responsibilities that read it have a file each: `carried.rs` hands the set
//! to a device of the same account (the linking carrier), and `fanout.rs` keeps
//! the fan-out state of a linked device. The test plants of the fan-out records
//! are in `fanout_plants.rs`.

use std::sync::Arc;

use pigeon_core::payload::SizeClass;
use pigeon_crypto::{account::AccountId, clock::Clock, device::DeviceId};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::correspondents;

use crate::profile::Profile;
use crate::{
    device_account::DeviceAccount, directory::DirectoryClient, error::SdkError, port::DirectoryNode,
};

impl Profile {
    /// Makes `peer` an accepted correspondent: the user started a conversation
    /// with it, replied to it, or added it as a contact. Adding an account
    /// that already is one changes nothing. Sends nothing.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed` for a stored record that
    /// is not the one the store writes (it is not overwritten), `Sqlite`.
    pub fn add_correspondent(&self, peer: &AccountId) -> Result<(), SdkError> {
        correspondents::add(&self.database, peer)?;
        Ok(())
    }

    /// Whether `peer` is an accepted correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `Sqlite`; a malformed
    /// record is never read as "not a correspondent".
    pub fn is_correspondent(&self, peer: &AccountId) -> Result<bool, SdkError> {
        Ok(correspondents::contains(&self.database, peer)?)
    }

    /// The user accepted the request of `peer` (ADR 0021 section 2.5): makes
    /// it an accepted correspondent, then seals a grant-only message of this
    /// device's mailbox in `network` for each **active** device of the
    /// `DeviceList` the profile holds for it, in the size class `class`. A
    /// standby or revoked device gets none.
    ///
    /// Returns, for each active device id, its blob or why it was not sealed;
    /// one device that fails does not stop the others, and none of them is
    /// delivered here (the `Put` and the intro path are the caller's). A peer
    /// whose contact the profile does not hold has no device to grant: the list
    /// is empty and the peer is still a correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the set or the contact cannot be read or
    /// written; [`SdkError::PeerRecord`] for a stored contact that no longer
    /// verifies. The errors of one device's seal are in its entry, as
    /// [`Profile::seal_grant_only_for_device`] returns them.
    pub async fn accept_correspondent<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        network: &NetworkId,
        class: SizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<(DeviceId, Result<Vec<u8>, SdkError>)>, SdkError> {
        self.add_correspondent(peer)?;
        let Some(read) = self.read_contact(peer)? else {
            return Ok(Vec::new());
        };
        let mut sealed = Vec::new();
        for (device_id, _key) in read.contact.device_list().devices().active() {
            let blob = self
                .seal_grant_only_for_device(
                    account,
                    directory,
                    peer,
                    device_id,
                    network,
                    class,
                    Arc::clone(&clock),
                )
                .await;
            sealed.push((device_id, blob));
        }
        Ok(sealed)
    }
}

mod carried;
mod fanout;
#[cfg(test)]
mod fanout_plants;

#[cfg(test)]
mod blob_probe;
#[cfg(test)]
mod tests;
