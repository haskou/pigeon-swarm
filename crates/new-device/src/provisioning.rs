// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning the new device accepted, as this crate sees it (ADR 0025
//! sections 2.8.3 and 2.8.4): the rounds that accept it (N1 to N6) and the
//! port that answers every question the state machine asks of it.
//!
//! The provisioning holds the account's seed, the write keys of its grants and
//! the temporary session, so the crate holds it only as the opaque value `P`
//! of a [`ProvisioningPort`] that `pigeon-sdk` implements. No method of the
//! port takes or returns an owned secret or its bytes: it answers with counts,
//! a fact, public keys, verified public records with their signed bytes, and
//! the finished (sealed) reply blob. The sealing, the grant lookup for the
//! reply and the seed stay in the SDK, which is also the one place that makes
//! the token of the fresh `DeviceList` ([`ProvisioningPort::Fresh`], R3 of ADR
//! 0011 section 2.6).

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthPublicKey,
    identity::IdentityPublicKey,
    identity_records::{
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::temporary::TemporaryIdentity,
    },
};

use crate::{
    draft::{NewDeviceDraft, SeedDraft},
    error::LinkingError,
};

/// What one read round decided for the invitation (N6). `P` is the accepted
/// provisioning, held by value and never read here.
pub enum Round<P> {
    /// No provisioning can be accepted yet: no blob passed, or the answer was
    /// full and more blobs follow.
    Waiting,
    /// Every blob since the invitation began that passed N1 to N5 names this
    /// one account, and the last answer was not full.
    Accepted(Box<P>),
    /// Blobs of two different accounts passed N1 to N5: the invitation ends and
    /// accepts neither.
    AnotherDeviceAnswered,
}

/// The checks N1 to N6 over every read round of one invitation (ADR 0025
/// section 2.8.3). A fresh value (`Default`) is an invitation that read
/// nothing yet; the machine makes a new one when the node restarts the
/// invitation.
///
/// The rounds hold the first provisioning that passed until a round ends, so
/// they are a secret holder: an implementation derives neither `Clone` nor
/// `Debug`.
pub trait AcceptRounds<P>: Default + Send {
    /// Adds the blobs of one read round. `full` says the node may have left
    /// blobs out of the answer, so more may follow.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when an earlier round already decided.
    fn add_round(
        &mut self,
        identity: &TemporaryIdentity,
        clock: &Arc<dyn Clock>,
        blobs: &[Vec<u8>],
        full: bool,
    ) -> Result<Round<P>, LinkingError>;
}

/// What the state machine asks of an accepted provisioning `P`, for a drafter
/// `D` the caller supplies. Implemented by the SDK on a type of its own.
pub trait ProvisioningPort<P: ?Sized, D: ?Sized>: Send + Sync {
    /// The draft the seed holder makes: the one draft type of the linking,
    /// which the reply connector registers the mailboxes of
    /// ([`ReplyConnector::Draft`](crate::ReplyConnector::Draft)).
    type Draft: NewDeviceDraft;

    /// The holder that makes the draft from the seed of the provisioning.
    type Seed<'a>: SeedDraft<D, Draft = Self::Draft>
    where
        P: 'a;

    /// The token of a `DeviceList` fetched and verified for this reply (R3).
    /// Only the implementation makes one; the crate passes it back to
    /// [`ProvisioningPort::seal_confirmed_reply`] and reads the public list.
    type Fresh: Send;

    /// The write grants of the registered mailboxes, as the registrar of the
    /// reply holds them. The crate never reads inside.
    type Grants: Send;

    /// The seed holder of `provisioning`, borrowed; it names no seed.
    fn seed_holder<'a>(&self, provisioning: &'a P) -> Self::Seed<'a>;

    /// How many grants the provisioning carries.
    fn carried_grant_count(&self, provisioning: &P) -> usize;

    /// The existing device that sent the provisioning, as the verified list
    /// names it.
    fn initiator<'a>(&self, provisioning: &'a P) -> &'a RemoteDevice;

    /// The verified `IdentityDoc` the provisioning carried.
    fn identity_doc<'a>(&self, provisioning: &'a P) -> &'a VerifiedIdentityDoc;

    /// The verified `DeviceList` the provisioning carried.
    fn device_list<'a>(&self, provisioning: &'a P) -> &'a VerifiedDeviceList;

    /// The signed bytes of [`ProvisioningPort::device_list`].
    fn device_list_bytes<'a>(&self, provisioning: &'a P) -> &'a [u8];

    /// Whether the provisioning carries a grant for the mailbox of the
    /// initiator, which is where the reply goes.
    fn has_initiator_grant(&self, provisioning: &P) -> bool;

    /// R3 for one served list: the token of `served`, the bytes a directory
    /// node returned, when they verify under the keys of the account of
    /// `provisioning` and are not older than the list it carried. The one way
    /// to make a [`ProvisioningPort::Fresh`]; the machine calls it for each
    /// node it asks and goes on to the next node on an error.
    ///
    /// # Errors
    ///
    /// [`LinkingError::DeviceListUnavailable`] when `served` does not verify or
    /// is older than the list the provisioning carried.
    fn fresh_list_of_served(
        &self,
        provisioning: &P,
        served: &[u8],
    ) -> Result<Self::Fresh, LinkingError>;

    /// The list inside the token of a fresh fetch.
    fn fresh_list<'a>(&self, fresh: &'a Self::Fresh) -> &'a VerifiedDeviceList;

    /// The list inside the token, given up: the new device keeps it as the
    /// held list while it waits for its listing.
    fn take_fresh_list(&self, fresh: Self::Fresh) -> VerifiedDeviceList;

    /// Seals the reply of kind "confirmed" on the temporary session of
    /// `provisioning`, as the clear header of the reply names
    /// `temporary_identity_key` (ADR 0025 section 2.8.4). The initiator must
    /// be the active holder of its device id in `fresh`. Returns the finished
    /// blob.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Provisioning`] when the session was used or ended or R3
    /// failed; [`LinkingError::ReplyNotWritable`] when the reply does not fit.
    fn seal_confirmed_reply(
        &self,
        provisioning: &mut P,
        temporary_identity_key: &IdentityPublicKey,
        fresh: &Self::Fresh,
        device_key: &DeviceAuthPublicKey,
        grants: &Self::Grants,
    ) -> Result<Vec<u8>, LinkingError>;

    /// Seals the reply of kind "refused" (no key, no grant) on the temporary
    /// session. Returns the finished blob.
    ///
    /// # Errors
    ///
    /// As [`ProvisioningPort::seal_confirmed_reply`].
    fn seal_refused_reply(
        &self,
        provisioning: &mut P,
        temporary_identity_key: &IdentityPublicKey,
    ) -> Result<Vec<u8>, LinkingError>;

    /// Wipes the temporary session; the rest drops with the value.
    fn end_session(&self, provisioning: &mut P);
}

#[cfg(test)]
mod tests;
