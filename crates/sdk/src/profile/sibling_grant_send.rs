// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step of the rotation: the new grant of this device's mailbox goes
//! to each active sibling of the own account through its intro queue (spec
//! section 4.5.7, "The account's own remaining devices", and the row W9 of
//! section 3.2.1; ADR 0021 section 2.6).
//!
//! The step runs inside the run of the rotation, after the registration of
//! version + 1 was accepted and after the grant-only messages of the
//! correspondents (`messenger/rotation_run.rs` calls it once per round), so it
//! gets the grant that the registration made and nothing else. Its outcome
//! does not hold the completion of the round.
//!
//! **The order of one run** (the steps of `sessions/device_send/own_account.rs`
//! for each sibling):
//!
//! 1. a removed device stops before any connection (rows W11 and D16);
//! 2. the first class N node is asked for the own `DeviceList`, which goes
//!    through the learning observation and is verified under the keys of the
//!    account; a list that shows this device removed stops the run before any
//!    bundle is fetched;
//! 3. the siblings are the holders of the ids that list names active, by the
//!    one holder rule (`Profile::own_holder_in`: a key the kept list or the
//!    observed set holds as revoked is no holder, and a standby key never is
//!    one), minus the own key;
//! 4. for each sibling, one blob: the one-entry own-device grant batch, sealed
//!    on the send-ready session of the sibling or on a new state from its
//!    verified bundle at the floor of the session (PQXDH with ML-KEM-1024, then
//!    SPQR), fetched from the same node, in the intro-queue size class;
//! 5. the blob goes into the sibling's intro queue (`ReserveIntro` and
//!    `PutIntro` on one connection), first at that node, then at the next class
//!    N node after a refusal or no answer, and never by a `Put` into the
//!    sibling's mailbox. A sibling no node took a blob for is pending: the step
//!    sends nothing more for it in this run.

use std::sync::Arc;

use pigeon_core::{error::CoreError, payload::SizeClass};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};

use super::Profile;
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::SdkError,
    port::{DirectoryConnector, IntroNode as _, NodeConnector},
};

/// What one run of the sibling step did, in counts only: it names no account,
/// device or network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiblingReport {
    sent: usize,
    pending: usize,
}

impl SiblingReport {
    /// The siblings a node stored the blob for in this run.
    #[must_use]
    pub const fn sent(&self) -> usize {
        self.sent
    }

    /// The active siblings no node stored a blob for in this run: the next run
    /// tries them again while the round is pending.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }
}

impl Profile {
    /// Sends `grant`, the grant of this device's new mailbox write key in its
    /// network, to every active sibling of the verified own `DeviceList`, one
    /// blob per sibling in this run, into the sibling's intro queue on the class
    /// N nodes `nodes` (the first one asked for the own list and the bundle, and
    /// tried first for the blob; see the module documentation). With no node,
    /// nothing is asked and nothing is sent.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device: nothing is asked of a
    /// node. Also when the list the step fetches itself shows this device
    /// removed: no bundle is fetched and no blob is sent.
    /// [`SdkError::OwnRecordsNotPublished`] before any request when the profile
    /// published no records to attach; the errors of the connection to the
    /// first node, of the own-list fetch, of the observation step and of the
    /// verification of the list: no sibling is known, nothing is sent. Whatever
    /// a node does to one sibling is in the report, not here.
    pub async fn send_sibling_grants<C: NodeConnector + DirectoryConnector>(
        &self,
        account: &DeviceAccount,
        connector: &C,
        nodes: &[&str],
        grant: &WriteGrant,
        clock: Arc<dyn Clock>,
    ) -> Result<SiblingReport, SdkError> {
        let _ = self.refuse_sending_when_removed()?;
        let own_records = self.sibling_records()?;
        let Some(first) = nodes.first() else {
            return Ok(SiblingReport::default());
        };
        let mut directory = DirectoryClient::new(connector.connect_directory(first).await?);
        let list = self
            .served_own_list(account.account(), &mut directory)
            .await?;
        let sending = self.sibling_sender(&own_records)?;
        let own_key = self
            .device
            .auth_key()
            .public_key()
            .map_err(CoreError::from)?;
        let mut report = SiblingReport::default();
        for (device_id, _) in list.list().devices().active() {
            let Some(sibling) = self.own_holder_in(list.list(), device_id)? else {
                continue;
            };
            if *sibling.key() == own_key {
                continue;
            }
            let sealed = self
                .seal_grant_to_holder(
                    account.account(),
                    &mut directory,
                    (&list, sibling),
                    (grant, SizeClass::IntroQueue),
                    (&sending, &clock),
                )
                .await;
            let stored = match sealed {
                Ok(blob) => {
                    self.leave_in_intro_queue(connector, nodes, &sibling, blob)
                        .await?
                }
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                // No session at the floor, a bundle that does not verify for
                // the listed key and the own account, a node that did not
                // answer: no blob for this sibling in this run.
                Err(_) => false,
            };
            if stored {
                report.sent += 1;
            } else {
                report.pending += 1;
            }
        }
        Ok(report)
    }

    /// Step 5 of the module documentation: leaves `blob` in the intro queue of
    /// `sibling` at the first node of `nodes` that stores it. Whether one did.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (each send takes its
    /// own permit).
    async fn leave_in_intro_queue<C: NodeConnector>(
        &self,
        connector: &C,
        nodes: &[&str],
        sibling: &RemoteDevice,
        blob: Vec<u8>,
    ) -> Result<bool, SdkError> {
        for address in nodes {
            let Ok(mut node) = connector.connect_outbound(address).await else {
                continue;
            };
            let permit = self.refuse_sending_when_removed()?;
            if node.send_intro(sibling, blob.clone(), permit).await.is_ok() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
