// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step of the rotation: the new grant of this device's mailbox
//! goes to each active sibling of the own account through its intro queue (spec
//! section 4.5.7 and row W9 of section 3.2.1; ADR 0021 section 2.6).
//!
//! It runs inside the rotation, after the registration of version + 1 and the
//! correspondents' messages; its outcome does not hold the round. Order (the
//! steps of `sessions/device_send/own_account.rs`): a removed device stops
//! before any connection (rows W11 and D16); the own `DeviceList` is fetched,
//! observed and verified, and a list that shows this device removed stops the
//! run before any bundle is fetched; the siblings are the active holders by the
//! one holder rule (`Profile::own_holder_in`) minus the own key; each gets one
//! blob, the one-entry own grant batch in the intro-queue size class; the blob
//! goes into its intro queue (`ReserveIntro`, `PutIntro`), at the next class N
//! node after a refusal, and never by a `Put` into its mailbox. A sibling no
//! node took a blob for is pending.

use std::sync::Arc;

use pigeon_core::{error::CoreError, payload::SizeClass};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};

use super::{
    Profile,
    sessions::device_send::{ServedHolder, SiblingMessage},
};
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
    /// Sends `grant`, the grant of this device's new mailbox write key, to
    /// every active sibling of the verified own `DeviceList`, one blob per
    /// sibling, into its intro queue on the class N nodes `nodes` (module
    /// documentation). With no node nothing is asked or sent.
    ///
    /// # Errors
    /// `OwnDeviceRemoved` (also when the fetched list shows it; no bundle
    /// fetched), `OwnRecordsNotPublished` (before any request), and the
    /// own-list fetch's: no sibling is known, nothing is sent;
    /// `OwnRecordInvalid` with `InvalidJoinState` while the own list is not
    /// settled (before any request). Per-sibling results are in the report.
    pub(crate) async fn send_sibling_grants<C: NodeConnector + DirectoryConnector>(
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
        let own_key = self.signer.public_key().map_err(CoreError::from)?;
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
                    ServedHolder {
                        holder: sibling,
                        list: &list,
                    },
                    SiblingMessage {
                        grant,
                        class: SizeClass::IntroQueue,
                    },
                    &own_records,
                    &clock,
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
    /// Errors: [`SdkError::OwnDeviceRemoved`] for a removed device (each send
    /// takes its own permit).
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
