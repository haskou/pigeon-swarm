// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation port over the SDK's [`Invitation`]: each method is the
//! method of the invitation of the same name, with its error mapped to the
//! store-free one of the port.

use std::future::Future;

use pigeon_crypto::{
    clock::MaybeSend, identity_records::linking_bundle::temporary::TemporaryIdentity,
};
use pigeon_new_device::{InvitationPort, LinkingError as PortError, PolledRound};
use pigeon_proto::mailbox_v1::IntroBlobName;

use super::error_map::port_error;
use crate::{
    linking::Invitation,
    linking_code::{CheckCode, LinkingCode},
    port::LinkingConnector,
};

/// The invitation of a linking as the crate of the ports sees it. A wrapper
/// and not the impl on [`Invitation`] itself: a trait impl on a public type is
/// public, and these ports are not part of the SDK's API.
pub(in crate::linking) struct PortInvitation<C: LinkingConnector>(Invitation<C>);

impl<C: LinkingConnector> PortInvitation<C> {
    /// Hands `invitation` to the ports.
    pub(in crate::linking) const fn new(invitation: Invitation<C>) -> Self {
        Self(invitation)
    }
}

impl<C: LinkingConnector> InvitationPort for PortInvitation<C> {
    type Code = LinkingCode;
    type CheckCode = CheckCode;

    fn code(&self) -> Result<&LinkingCode, PortError> {
        Invitation::code(&self.0).map_err(port_error)
    }

    fn check_code(&self) -> Result<CheckCode, PortError> {
        Invitation::check_code(&self.0).map_err(port_error)
    }

    fn identity(&self) -> Result<&TemporaryIdentity, PortError> {
        Invitation::identity(&self.0).map_err(port_error)
    }

    async fn poll_round(&mut self) -> Result<PolledRound, PortError> {
        // The read holds a connection and the answer of the node across its
        // awaits; boxed, the future of a caller carries a pointer, not that
        // state (`clippy::large_futures` on the linking of a new device).
        Box::pin(Invitation::poll_round(&mut self.0))
            .await
            .map_err(port_error)
    }

    async fn confirm(&mut self, names: &[IntroBlobName]) -> Result<(), PortError> {
        Box::pin(Invitation::confirm(&mut self.0, names))
            .await
            .map_err(port_error)
    }

    // `complete` and `cancel` take the invitation by value, and an `async fn`
    // that took it would hold it twice (as its argument and inside the call it
    // awaits), so the call is boxed and the caller's future stays small.
    fn complete(self) -> impl Future<Output = Result<(), PortError>> + MaybeSend {
        Box::pin(async move { Invitation::complete(self.0).await.map_err(port_error) })
    }

    fn cancel(self) -> impl Future<Output = Result<(), PortError>> + MaybeSend {
        Box::pin(async move { Invitation::cancel(self.0).await.map_err(port_error) })
    }
}
