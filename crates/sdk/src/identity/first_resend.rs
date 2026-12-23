// SPDX-License-Identifier: AGPL-3.0-only
//! Sending the first records of an identity again (ADR 0014 section 2.9.1): the records that a
//! first publication signed and kept and no node confirmed go to the node whose peer id the batch
//! is signed for, byte for byte.
//!
//! The order is: the device is not removed, the first publication is unconfirmed, the address
//! names the node of the batch, every kept message verifies ([`KeptFirstRecords::load`]), then one
//! connection that proves the peer id of the address, then the sender of the first publication
//! ([`send_kept_first_records`]). Nothing is signed, no witness is read and no id is drawn,
//! whatever the node answers; only the user starts it, and it has no timer.

use pigeon_crypto::clock::Clock;

use super::{
    DeviceIdentity, Published,
    first_publication::{connect_to_peer, send_kept_first_records},
    kept_first_records::KeptFirstRecords,
};
use crate::{error::SdkError, port::DirectoryConnector, profile::Profile};

impl DeviceIdentity {
    /// Sends the first records of this identity again to the node at `node_address`: one line
    /// over [`Profile::resend_first_publication`], the same body.
    ///
    /// # Errors
    /// As [`Profile::resend_first_publication`].
    pub async fn resend_first_publication<C: DirectoryConnector>(
        &self,
        connector: &C,
        node_address: &str,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        resend(&self.profile, connector, node_address, clock).await
    }
}

impl Profile {
    /// Sends the first records that this profile kept and no node confirmed again, unchanged,
    /// to the node at `node_address`, which must have the peer id the kept batch is signed for
    /// (another address of the same node is fine). It is the entry of a front end after the
    /// unlock, which holds a `Profile` and no [`DeviceIdentity`]. It signs nothing and takes no
    /// witness; no password is asked because no secret leaves. Read
    /// [`Profile::first_publication`] first.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::FirstRecordsNotKept`]
    /// unless the first publication is unconfirmed; [`SdkError::KeptFirstRecordsDoNotMatch`]
    /// when a kept record does not match this profile (nothing was sent);
    /// [`SdkError::Transport`] when the address is no node address, names another peer id than
    /// the kept batch (a changed node id), cannot be reached, proves another peer id, or refuses
    /// a record for another reason (the state stays unconfirmed, and the answer never makes
    /// anything signed); [`SdkError::RegistrationClosed`] when the node takes no new account and
    /// [`SdkError::AccountLimitReached`] when it says it takes no more accounts now (the kept
    /// records stay unconfirmed in both);
    /// [`SdkError::NotServedBack`] when a record read back differs.
    pub async fn resend_first_publication<C: DirectoryConnector>(
        &self,
        connector: &C,
        node_address: &str,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        resend(self, connector, node_address, clock).await
    }
}

/// The one body of both entries.
async fn resend<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    node_address: &str,
    clock: &dyn Clock,
) -> Result<Published, SdkError> {
    let kept = KeptFirstRecords::load(profile, node_address)?;
    // The peer id of the address is the one of the batch (the load compared them); the
    // connection that sends proves it again.
    let mut directory = connect_to_peer(connector, node_address, &kept.node_peer_id).await?;
    let published = send_kept_first_records(profile, &mut directory, kept, clock).await?;
    profile.remember_node(node_address);
    Ok(published)
}
