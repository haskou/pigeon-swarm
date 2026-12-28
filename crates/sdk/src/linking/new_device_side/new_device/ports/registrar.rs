// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox port over the vault of a draft: creates the mailbox of each
//! network, registers it at the class U node and returns the write grants.
//!
//! The registration rule is the one of [`crate::registration`] (record once
//! for each version, one rotation after `DENIED`, nothing sent for a version
//! already recorded); this type adds the store-free edge. A vault failure is
//! mapped to [`PortError::NewDeviceKeys`] at the first step, so no store error
//! reaches the crate.

use std::time::Duration;

use pigeon_crypto::clock::Clock;
use pigeon_new_device::{
    LinkingError as PortError, MailboxRegistrar, RegisterRetry, Registered, RetryDelays, RetryStep,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};

use super::provisioning::RegisteredGrants;
use crate::{
    error::{SdkError, TransportError},
    grant_node::node_of_address,
    identifiers::NetworkId as SdkNetworkId,
    mailbox_vault::{self, OwnMailboxGrant as _, SharedVault, mailbox_node},
    port::NodeConnector,
    registration::{Ensured, Resend, ensure_registered_with, is_no_answer, retry::RetrySchedule},
};

/// The schedule of the registration retry is the one of
/// [`crate::registration::retry`], shared with the rotation retry; the crate of
/// the ports only asks it for the next delay.
impl RetryDelays for RetrySchedule {
    fn next_delay(&mut self) -> Duration {
        Self::next_delay(self)
    }
}

/// Registers the mailboxes of one draft at `own_node`. It holds its own handle
/// of the vault (a clone shares the one lock) and its own copy of the address,
/// so it borrows nothing but the connector.
pub(in crate::linking::new_device_side::new_device) struct SdkRegistrar<'a, K> {
    connector: &'a K,
    vault: SharedVault,
    own_node: String,
}

impl<'a, K: NodeConnector> SdkRegistrar<'a, K> {
    /// The registrar of the mailboxes in `vault`, over class U connections to
    /// `own_node` that `connector` opens, one for each network.
    pub(in crate::linking::new_device_side::new_device) fn new(
        connector: &'a K,
        vault: &SharedVault,
        own_node: &str,
    ) -> Self {
        Self {
            connector,
            vault: vault.clone(),
            own_node: own_node.to_owned(),
        }
    }
}

impl<K: NodeConnector> MailboxRegistrar for SdkRegistrar<'_, K> {
    type Grants = RegisteredGrants;

    async fn register_all<R: RegisterRetry>(
        &self,
        networks: &[NetworkId],
        clock: &dyn Clock,
        mut new_retry: impl FnMut() -> R + Send,
    ) -> Result<Registered<RegisteredGrants, R::Stop>, PortError> {
        // The grants name the node the mailboxes are registered at: one that cannot be
        // named stops the registration before any mailbox is made.
        node_of_address(&self.own_node).map_err(|_| PortError::NewDeviceKeys)?;
        let mut grants = Vec::with_capacity(networks.len());
        for network in networks {
            let named = SdkNetworkId::from_proto(network.clone());
            let mut node = self.connector.connect_own(&named, &self.own_node).await?;
            let existing = mailbox_vault::load_for(&self.vault, network)
                .map_err(|_| PortError::NewDeviceKeys)?;
            let mailbox = match existing {
                Some(mailbox) => mailbox,
                None => mailbox_vault::create_for(&self.vault, network, clock)
                    .map_err(|_| PortError::NewDeviceKeys)?,
            };
            let mut resend = Redial {
                connector: self.connector,
                network: &named,
                own_node: &self.own_node,
                retry: new_retry(),
            };
            let ensured = ensure_registered_with(
                &mut resend,
                &mut node,
                &self.own_node,
                &self.vault,
                clock,
                mailbox,
            )
            .await
            .map_err(registration_error)?;
            match ensured {
                Ensured::Registered(registered) => {
                    let node = mailbox_node(&self.vault, &registered, &self.own_node)
                        .map_err(|_| PortError::NewDeviceKeys)?
                        .ok_or(PortError::NewDeviceKeys)?;
                    grants.push(registered.write_grant(node));
                }
                Ensured::Stopped(stop) => return Ok(Registered::Stopped(stop)),
            }
        }
        Ok(Registered::Grants(RegisteredGrants::new(grants)))
    }
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: two variants map by name and every other failure is one `NewDeviceKeys`"
)]
fn registration_error(error: SdkError) -> PortError {
    match error {
        SdkError::Transport(transport) => PortError::Transport(transport),
        SdkError::RegistrationRefused => PortError::MailboxRegistrationRefused,
        SdkError::RegistrationClosed => {
            PortError::Transport(TransportError::Rejected(ErrorCode::RegistrationClosed))
        }
        _ => PortError::NewDeviceKeys,
    }
}

/// The resend of one mailbox's record: the retry of the caller decides
/// whether to send again, and a resend dials the class U node anew, because the
/// stream that failed may be dead.
struct Redial<'a, K, R> {
    connector: &'a K,
    network: &'a SdkNetworkId,
    own_node: &'a str,
    retry: R,
}

impl<K: NodeConnector, R: RegisterRetry> Resend<K::Own> for Redial<'_, K, R> {
    type Stop = R::Stop;

    fn stop_before_send(&mut self) -> Option<R::Stop> {
        self.retry.stop_before_send()
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`SdkError` is an error enum, not a state: only a transport answer that never came is retried and every other error is returned as it is"
    )]
    async fn after_failure(
        &mut self,
        node: &mut K::Own,
        error: SdkError,
    ) -> Result<Option<R::Stop>, SdkError> {
        match &error {
            SdkError::Transport(transport) if is_no_answer(transport) => {}
            _ => return Err(error),
        }
        match self.retry.after_no_answer().await {
            RetryStep::Resend => {}
            RetryStep::Stop(stop) => return Ok(Some(stop)),
            RetryStep::GiveUp => return Err(error),
        }
        // Dial the class U node again, and only that node. A failed dial ends
        // the registration at once.
        *node = self
            .connector
            .connect_own(self.network, self.own_node)
            .await?;
        Ok(None)
    }
}
