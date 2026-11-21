// SPDX-License-Identifier: AGPL-3.0-only
//! The owner device publishes the merged `DeviceList` v+1 (ADR 0014 section
//! 2.4, "Revocations that arrive below the floor" and "Revocations carried by a
//! list refused as `CONFLICT`"; follow-up F6 of section 5; card PS-593).
//!
//! A node serves the signed bytes of the highest accepted version and never
//! merges: the account's devices join on their own side. A revocation can
//! therefore sit in a list that is not the one served (a stale list a relay
//! delivered, a list refused as `CONFLICT`), and the node's answer to the list
//! that carries it is `STALE` or `CONFLICT` with the instruction "fetch, merge
//! and publish the next version". This module is that instruction.
//!
//! The reconcile signs, so it runs behind the gate of spec section 3.2 (ADR 0025
//! section 2.8.4: no signature of a `DeviceList` without the password or
//! presence): it takes the [`UserAuthorization`] by value, and it is the
//! finishing operation of a revocation that was kept and that no node
//! confirmed. A standby, removed or unconfirmed device is refused before any
//! request; a removed device sends nothing for its own kept revocation (ADR
//! 0027 section 2.4).
//!
//! [`DeviceIdentity::reconcile_device_list`] fetches the list the node serves,
//! joins it with every list the caller received and with the list this device
//! kept (`Profile::next_list_base`, which also revokes every key whose linking
//! did not settle), and **publishes the join as v+1 only when it differs from
//! the served list**: a tombstone the served list lacks, or an entry it does
//! not hold. A join equal to the served list publishes nothing, so calling it
//! again after a success is free.
//!
//! **Received** means every list whose two signatures verify against the
//! account's `IdentityDoc`, whatever the node answered: accepted, `STALE` or
//! `CONFLICT`. A list that does not decode or verify teaches nothing: it is
//! left out of the join, counted in [`Reconciled::ignored_lists`], and cannot
//! start a publication.
//!
//! **The bound.** A refusal is followed by a fresh fetch and, if the join still
//! differs, another publication, at most [`MAX_LISTING_ATTEMPTS`](crate::profile::own_records::MAX_LISTING_ATTEMPTS) in all (the
//! one value for every loop that publishes the own list, ADR 0025 LV15): a
//! second owner device that publishes between every fetch and publish of this
//! one cannot keep it signing forever. A refusal is believed no further than a
//! verified served list shows: the `current` of a `STALE` is not signed. After a
//! `STALE`, a served list that is not above the version floor the refused list
//! was signed over ends the loop ([`ReconcileError::StaleNotConfirmed`], the
//! floor rule of `own_list::proof`); after a `CONFLICT`, a served list that is
//! not newer than the one the round was built from, or that adds nothing to the
//! join, ends it ([`ReconcileError::ConflictNotResolved`]). Another publication
//! would only sign the same join at the next version. Every list is kept in the
//! profile before its request leaves (PS-478), so one version is never signed
//! twice.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::identity_records::AccountKeys;

use super::DeviceIdentity;
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, PublishFailure,
        publish_noting_the_keep,
    },
    port::DirectoryNode,
    profile::{AuthorizationError, Profile, ProfileError, UserAuthorization},
};

/// What [`DeviceIdentity::reconcile_device_list`] did. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reconciled {
    /// The version of the list that now holds the join: the one this call
    /// published, or the served one when it already held the join.
    pub version: u64,
    /// Whether the node took a list this call published.
    pub published: bool,
    /// How many of the received lists were left out because they do not
    /// decode or their signatures do not verify.
    pub ignored_lists: usize,
}

/// Why [`DeviceIdentity::reconcile_device_list`] stopped. Carries no key and no
/// record bytes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReconcileError {
    /// The password confirmation was made for another account or device.
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    /// The profile refused: its seed could not be opened, or its listing is
    /// unconfirmed ([`ProfileError::ListingUnconfirmed`]). Carries no key.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// This device kept no own records: nothing was published yet, so there is
    /// no `IdentityDoc` to verify the lists against.
    #[error("this device published no records yet")]
    NoPublishedRecords,
    /// The node answered `STALE`, and the list it serves is not above the
    /// version floor the refused list was signed over (or is below the
    /// `current` it reported, which is not signed).
    #[error("the node answered STALE and no newer verified list confirms it")]
    StaleNotConfirmed,
    /// The node answered `CONFLICT` and serves no list newer than the one the
    /// round was built from, or none that adds anything to the join: the
    /// revocation it holds is in a list this device has not received, and
    /// signing the same join again cannot satisfy it.
    #[error("the node answered CONFLICT and serves no list that explains it")]
    ConflictNotResolved,
    /// [`MAX_LISTING_ATTEMPTS`](crate::profile::own_records::MAX_LISTING_ATTEMPTS) lists were refused in a row while the join
    /// kept changing: another device of the account publishes as fast.
    #[error("the version floor moved on after every publication")]
    VersionFloorNotReached,
    /// The directory, the profile or a record failed, or this device is
    /// removed or on standby, before the joined list was kept.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// The joined list is kept on this device and no node confirmed it: the
    /// directory failed or refused after the keep, and the served list does
    /// not hold the join. The cause is the inner error; another reconcile
    /// finishes it (spec section 3.2, "A revocation that no node confirmed").
    #[error(transparent)]
    Kept(SdkError),
}

impl ReconcileError {
    /// Whether a keep of the failed publication returned `Ok`: the joined list
    /// is kept on this device whatever the node answered (spec section 3.2, "A
    /// revocation that no node confirmed"), and another gated reconcile
    /// finishes it. The engine sets the fact right after the keep; before it
    /// every error means nothing was kept. The three typed ends of the rounds
    /// exist only after a keep, so they say it as well.
    #[must_use]
    pub const fn kept(&self) -> bool {
        match self {
            Self::Kept(_)
            | Self::StaleNotConfirmed
            | Self::ConflictNotResolved
            | Self::VersionFloorNotReached => true,
            Self::Authorization(_) | Self::Profile(_) | Self::NoPublishedRecords | Self::Sdk(_) => {
                false
            }
        }
    }
}

impl From<TransportError> for ReconcileError {
    fn from(error: TransportError) -> Self {
        Self::Sdk(error.into())
    }
}

impl DeviceIdentity {
    /// Publishes the merged `DeviceList` v+1 when the join of the served list,
    /// the lists in `received` and the list this device kept differs from the
    /// served list (module documentation), behind the password confirmation
    /// `authorization` (spec section 3.2, "A revocation that no node
    /// confirmed"). `received` holds the bytes of lists of this account the
    /// caller got from anywhere: a contact, a relay, a replica, the answer of a
    /// node; a list that does not verify is ignored.
    ///
    /// No revoked key is ever listed again by the result, whatever the order
    /// of `received` and of the lists' arrival: the join keeps every tombstone.
    ///
    /// The checks run in this order, before anything is read from the network:
    /// the authorization is spent for this account and device, the listing
    /// must be confirmed, and this device must be active (a standby or removed
    /// device signs and sends nothing).
    ///
    /// # Errors
    /// [`ReconcileError::Authorization`] for another account or device;
    /// [`ReconcileError::Profile`] for an unconfirmed listing;
    /// [`ReconcileError::Sdk`] with `OwnKeyStandby` or `OwnDeviceRemoved` for
    /// the standing; [`ReconcileError::NoPublishedRecords`] before this device
    /// published; [`ReconcileError::StaleNotConfirmed`],
    /// [`ReconcileError::ConflictNotResolved`] and
    /// [`ReconcileError::VersionFloorNotReached`] as described in the module
    /// documentation; [`ReconcileError::Kept`] when the joined list was kept
    /// and no node confirmed it; [`ReconcileError::Sdk`] when the node refuses
    /// for another reason or fails before the keep, when the served list does
    /// not verify, and for the profile and the signer.
    pub async fn reconcile_device_list<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
        received: &[&[u8]],
    ) -> Result<Reconciled, ReconcileError> {
        reconcile(
            &self.account,
            &self.profile,
            authorization,
            directory,
            received,
        )
        .await
    }
}

impl Profile {
    /// Publishes the merged `DeviceList` when the join differs from the served
    /// list, from an opened profile, behind the password confirmation
    /// `authorization` (spec section 3.2, "A revocation that no node
    /// confirmed"): the gated reconcile that finishes a kept list no node
    /// serves. It runs the same body as
    /// [`DeviceIdentity::reconcile_device_list`], so the checks and their order
    /// are the same.
    ///
    /// # Errors
    /// As [`DeviceIdentity::reconcile_device_list`], and
    /// [`ReconcileError::Profile`] when the seed of the profile cannot be
    /// opened.
    pub async fn reconcile_device_list<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
        received: &[&[u8]],
    ) -> Result<Reconciled, ReconcileError> {
        let account = self.stored_account()?;
        reconcile(&account, self, authorization, directory, received).await
    }
}

/// The shared body of the two receivers of the gated reconcile.
async fn reconcile<N: DirectoryNode>(
    account: &Account,
    profile: &Profile,
    authorization: UserAuthorization,
    directory: &mut DirectoryClient<N>,
    received: &[&[u8]],
) -> Result<Reconciled, ReconcileError> {
    let spent = authorization.spend_for(account)?;
    profile.refuse_unconfirmed_listing()?;
    let account_id = account.account_id().map_err(SdkError::from)?;
    profile.refuse_linking_unless_active(&account_id, &[])?;
    let kept = profile
        .published_records(&account_id)?
        .ok_or(ReconcileError::NoPublishedRecords)?;
    let keys = kept.identity_doc().keys();
    let identity_doc_bytes = kept.identity_doc_bytes();
    // Every input and every served list is observed before it is joined or
    // signed over (ADR 0027 section 2.2): a change another device made and
    // this join would re-sign raises its notice here, once, and is never
    // absorbed silently.
    for bytes in received {
        profile.observe_received_own_list(&account_id, keys, bytes)?;
    }
    let (verified, ignored_lists) = verify_received(received, keys);
    let subject = OwnListSubject {
        account,
        account_id: &account_id,
        keys,
        identity_doc_bytes,
    };
    let operation = OwnListOperation::Reconcile {
        spent,
        received: &verified,
    };
    let outcome = publish_noting_the_keep(directory, profile, &subject, operation).await?;
    match outcome {
        OwnListOutcome::Published { version, .. } => Ok(Reconciled {
            version,
            published: true,
            ignored_lists,
        }),
        OwnListOutcome::Settled { version }
        | OwnListOutcome::Confirmed {
            list_version: version,
        } => Ok(Reconciled {
            version,
            published: false,
            ignored_lists,
        }),
        OwnListOutcome::KeyRevoked => Err(SdkError::OwnDeviceRemoved.into()),
    }
}

impl From<PublishFailure> for ReconcileError {
    fn from(failure: PublishFailure) -> Self {
        let PublishFailure { error, kept } = failure;
        match error {
            OwnListError::StaleNotConfirmed => Self::StaleNotConfirmed,
            OwnListError::ConflictNotResolved => Self::ConflictNotResolved,
            OwnListError::VersionFloorNotReached => Self::VersionFloorNotReached,
            other if kept => Self::Kept(other.into()),
            other => Self::Sdk(other.into()),
        }
    }
}

/// The received lists whose signatures verify for the account, and how many
/// did not. The version rule is not applied: a list below the floor still
/// carries tombstones (ADR 0014 section 2.4).
fn verify_received(received: &[&[u8]], keys: &AccountKeys) -> (Vec<VerifiedOwnList>, usize) {
    let verified = received
        .iter()
        .filter_map(|bytes| VerifiedOwnList::verify(bytes.to_vec(), keys).ok())
        .collect::<Vec<_>>();
    let ignored = received.len() - verified.len();
    (verified, ignored)
}

#[cfg(test)]
mod tests;
