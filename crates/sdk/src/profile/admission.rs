// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping the admission token of a public invitation (ADR 0021 section
//! 2.3.1, "Registration (values and rules)").
//!
//! [`Profile::keep_admission_token`] is the one entry that takes an invitation:
//! it reads the text with the invitation reader, converts the token once with
//! `AdmissionToken::from_wire`, and replaces the record of the network and the
//! issuer in one transaction. From there on only the secret `AdmissionToken`
//! is held, inside the store's `HeldAdmission`; no other path converts the wire
//! bytes of a token. A record that expired is deleted unused, when a messenger
//! starts and before each use.

use pigeon_crypto::{admission_token::AdmissionToken, clock::Clock};
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_proto::invitation::Invitation;
use pigeon_store::admission_tokens::{self, HeldAdmission};
#[cfg(feature = "test-support")]
use pigeon_store::error::StoreError;

use super::{Profile, network_nodes::keep_invited_in, unix_millis};
use crate::{error::SdkError, identifiers::NetworkId};

impl Profile {
    /// Keeps the admission token of the public invitation in `invitation_text`
    /// for `network`, with the addresses of the node that issued it,
    /// replacing the token held for that network and node. Every address of the invitation is kept
    /// with it as a node of `network`.
    ///
    /// The text is read at the time of `clock`; a refusal keeps nothing and
    /// never echoes the text or a token byte.
    ///
    /// # Errors
    /// [`SdkError::Invitation`] for any refusal of the reader (a cap, the
    /// canonical form, an entry, an expired invitation);
    /// [`SdkError::InvitationWithoutToken`] for an invitation with no token;
    /// [`SdkError::ClockUnusable`]; [`SdkError::Store`].
    pub fn keep_admission_token(
        &self,
        network: &NetworkId,
        invitation_text: &[u8],
        clock: &dyn Clock,
    ) -> Result<(), SdkError> {
        let now_ms = unix_millis(clock).map_err(|_| SdkError::ClockUnusable)?;
        let invitation = Invitation::parse(invitation_text, now_ms)?;
        let token = invitation
            .admission_token()
            .map(AdmissionToken::from_wire)
            .ok_or(SdkError::InvitationWithoutToken)?;
        let held = HeldAdmission::of_invitation(&invitation, token)?;
        self.transact(|transaction| {
            admission_tokens::keep_in(transaction, network.as_proto(), &held)?;
            keep_invited_in(transaction, network.as_proto(), &invitation)
        })
    }

    /// Deletes every held token that expired at the time of `clock`, unused,
    /// and every record that the store would refuse to read.
    ///
    /// # Errors
    /// [`SdkError::ClockUnusable`]; [`SdkError::Store`].
    pub(crate) fn discard_expired_admission(&self, clock: &dyn Clock) -> Result<(), SdkError> {
        let now_ms = unix_millis(clock).map_err(|_| SdkError::ClockUnusable)?;
        admission_tokens::discard_expired(&self.database, now_ms)?;
        Ok(())
    }

    /// The token held for `network` and the node of `issuer`, unless it expired at `clock`: an
    /// expired one is deleted unused (the sweep of [`Profile::discard_expired_admission`]) and not
    /// returned.
    ///
    /// # Errors
    /// [`SdkError::ClockUnusable`]; [`SdkError::Store`], also for a record that is malformed.
    pub(crate) fn held_unexpired_admission(
        &self,
        network: &ProtoNetworkId,
        issuer: &[u8],
        clock: &dyn Clock,
    ) -> Result<Option<HeldAdmission>, SdkError> {
        self.discard_expired_admission(clock)?;
        Ok(admission_tokens::load(&self.database, network, issuer)?)
    }

    /// Deletes the token held for `network` and the node of `issuer`, if any.
    ///
    /// # Errors
    /// [`SdkError::Store`].
    pub(crate) fn discard_admission_of(
        &self,
        network: &ProtoNetworkId,
        issuer: &[u8],
    ) -> Result<(), SdkError> {
        self.database
            .transaction(|transaction| admission_tokens::discard_in(transaction, network, issuer))
            .map(drop)
            .map_err(SdkError::from)
    }

    /// Whether a token is held for `network` and the node of `issuer_peer_id`,
    /// for tests only.
    ///
    /// # Errors
    /// [`StoreError`] for a record that is malformed.
    #[cfg(feature = "test-support")]
    pub fn admission_held_for_test(
        &self,
        network: &NetworkId,
        issuer_peer_id: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(admission_tokens::load(&self.database, network.as_proto(), issuer_peer_id)?.is_some())
    }
}

#[cfg(test)]
mod tests;
