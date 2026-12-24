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
//! node took a blob for is counted and gets nothing more from this round. The fan-out
//! (`messenger/send/fanout.rs`) takes the same steps one sibling at a time ([`SiblingStep`]),
//! because it records each one it told.

use std::sync::Arc;

use pigeon_core::{error::CoreError, own_list::VerifiedOwnList, payload::SizeClass};
use pigeon_crypto::{
    clock::Clock, device::DeviceId, identity_records::device_list::RemoteDevice,
    write_grant::WriteGrant,
};

use super::{
    Profile,
    devices::own_records::PublishedRecords,
    sessions::device_send::{ServedHolder, SiblingMessage},
};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{IntroSendError, SdkError, is_refusal},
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

    /// The active siblings no node stored a blob for in this run. The round
    /// completes after this step whatever it reached, so it does not try them
    /// again.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }
}

/// The sibling step after its requests for all siblings: the own list a node served, and what
/// each sibling in it gets.
pub(crate) struct SiblingStep<'a, C: DirectoryConnector> {
    account: &'a DeviceAccount,
    connector: &'a C,
    nodes: &'a [&'a str],
    grant: &'a WriteGrant,
    clock: Arc<dyn Clock>,
    own_records: PublishedRecords,
    directory: DirectoryClient<C::Node>,
    list: VerifiedOwnList,
}

impl<C: DirectoryConnector> SiblingStep<'_, C> {
    /// The active device ids of the served list, ascending; this device is one of them.
    pub(crate) fn device_ids(&self) -> Vec<DeviceId> {
        let active = self.list.list().devices().active();
        active.into_iter().map(|(device_id, _)| device_id).collect()
    }
}

/// What became of the blob for one sibling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SiblingAnswer {
    /// A node stored it.
    Stored,
    /// Every node refused it, or it could not be sealed.
    Refused,
    /// No node stored it, and one gave no answer.
    Silent,
}

impl SiblingAnswer {
    /// Whether a node stored the blob.
    pub(crate) const fn is_stored(self) -> bool {
        matches!(self, Self::Stored)
    }

    /// Whether a node gave no answer.
    pub(crate) const fn is_silent(self) -> bool {
        matches!(self, Self::Silent)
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
        let mut report = SiblingReport::default();
        let step = self.sibling_step(account, connector, nodes, grant, clock);
        let Some(mut step) = step.await? else {
            return Ok(report);
        };
        for device_id in step.device_ids() {
            let Some(sibling) = self.sibling_in(&step, device_id)? else {
                continue;
            };
            if self.send_to_sibling(&mut step, &sibling).await?.is_stored() {
                report.sent += 1;
            } else {
                report.pending += 1;
            }
        }
        Ok(report)
    }

    /// The step up to the served own list; `None` with no node. Errors: as
    /// [`Profile::send_sibling_grants`].
    pub(crate) async fn sibling_step<'a, C: DirectoryConnector>(
        &self,
        account: &'a DeviceAccount,
        connector: &'a C,
        nodes: &'a [&'a str],
        grant: &'a WriteGrant,
        clock: Arc<dyn Clock>,
    ) -> Result<Option<SiblingStep<'a, C>>, SdkError> {
        let _ = self.refuse_sending_when_removed()?;
        let own_records = self.sibling_records()?;
        let Some(first) = nodes.first() else {
            return Ok(None);
        };
        let mut directory = DirectoryClient::new(connector.connect_directory(first).await?);
        let list = self
            .served_own_list(account.account(), &mut directory)
            .await?;
        Ok(Some(SiblingStep {
            account,
            connector,
            nodes,
            grant,
            clock,
            own_records,
            directory,
            list,
        }))
    }

    /// The sibling that holds `device_id` in the list of `step`, by the one holder rule; `None`
    /// for this device and for a key the own lists revoke. Errors: `OwnRecordInvalid`, `Store`.
    pub(crate) fn sibling_in<C: DirectoryConnector>(
        &self,
        step: &SiblingStep<'_, C>,
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, SdkError> {
        let own_key = self.signer.public_key().map_err(CoreError::from)?;
        let holder = self.own_holder_in(step.list.list(), device_id)?;
        Ok(holder.filter(|holder| *holder.key() != own_key))
    }

    /// Seals the grant of `step` for `sibling` and leaves it in its intro queue.
    /// Errors: `OwnDeviceRemoved`; everything else is the answer.
    pub(crate) async fn send_to_sibling<C: NodeConnector + DirectoryConnector>(
        &self,
        step: &mut SiblingStep<'_, C>,
        sibling: &RemoteDevice,
    ) -> Result<SiblingAnswer, SdkError> {
        let sealed = self
            .seal_grant_to_holder(
                step.account.account(),
                &mut step.directory,
                ServedHolder {
                    holder: *sibling,
                    list: &step.list,
                },
                SiblingMessage {
                    grant: step.grant,
                    class: SizeClass::IntroQueue,
                },
                &step.own_records,
                &step.clock,
            )
            .await;
        match sealed {
            Ok(blob) => {
                self.leave_in_intro_queue(step.connector, step.nodes, sibling, blob)
                    .await
            }
            Err(SdkError::OwnDeviceRemoved) => Err(SdkError::OwnDeviceRemoved),
            Err(SdkError::Transport(error)) if !is_refusal(&error) => Ok(SiblingAnswer::Silent),
            // No session at the floor, or a bundle that does not verify for
            // the listed key and the own account.
            Err(_) => Ok(SiblingAnswer::Refused),
        }
    }

    /// Step 5 of the module documentation: leaves `blob` in the intro queue of
    /// `sibling` at the first node of `nodes` that stores it.
    /// Errors: [`SdkError::OwnDeviceRemoved`] for a removed device (each send
    /// takes its own permit).
    async fn leave_in_intro_queue<C: NodeConnector>(
        &self,
        connector: &C,
        nodes: &[&str],
        sibling: &RemoteDevice,
        blob: Vec<u8>,
    ) -> Result<SiblingAnswer, SdkError> {
        let mut answer = SiblingAnswer::Refused;
        for address in nodes {
            let sent = match connector.connect_outbound(address).await {
                Ok(mut node) => {
                    let permit = self.refuse_sending_when_removed()?;
                    node.send_intro(sibling, blob.clone(), permit).await
                }
                Err(error) => Err(IntroSendError::Transport(error)),
            };
            match sent {
                Ok(()) => return Ok(SiblingAnswer::Stored),
                Err(IntroSendError::Transport(error)) if !is_refusal(&error) => {
                    answer = SiblingAnswer::Silent;
                }
                Err(_) => {}
            }
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
