// SPDX-License-Identifier: AGPL-3.0-only
//! The rounds of the finishing and the giving up (ADR 0025 section 2.8.4, the
//! recovery paragraph, point 2): read the list a node serves, decide in the
//! order of the ADR, sign the join and publish it with the `STALE` rounds of
//! LV15, read again, until a verified served list settles the key. The rounds
//! are the shared publication of the own list
//! ([`crate::own_list::publish_own_device_list`], ADR 0025 section 2.8.4, A9,
//! and ADR 0027); the decision of each round is `own_list::plan`.

use pigeon_core::{
    account::Account,
    own_list::standing::{Standing, standing_of},
};
use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_records::{
        identity_doc::VerifiedIdentityDoc,
        listing_grant::{ListingGrant, TypedSeedAct},
    },
};

use super::super::{
    TypedSeedProof, candidate::RecoveryCandidate, error::RecoveryError, listing::ListingContext,
};
use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, fetch_served, publish_own_device_list,
    },
    port::{DirectoryConnector, DirectoryNode, NetworkEntry},
    profile::Profile,
};

/// What the rounds of the decision ended with.
pub(in crate::recovery) enum Settled {
    /// A verified served list shows the key listed alone under its id; the
    /// mark is cleared. Carries the version of that list.
    Confirmed { list_version: u64 },
    /// A verified served list shows the key revoked.
    KeyRevoked,
}

/// Whether the rounds end in a listed device or a revoked key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::recovery) enum Intent {
    Finish,
    GiveUp,
}

/// What the rounds need of the candidate once its seed became the account of
/// the profile's device (the seed moves into the account; it is not copied).
pub(super) struct Unfinished {
    pub(super) account: Account,
    pub(super) account_id: AccountId,
    /// The listing grant of the typed seed, until a proof takes it.
    grant: Option<ListingGrant<TypedSeedAct>>,
    pub(super) node_address: String,
    pub(super) identity_doc: VerifiedIdentityDoc,
    pub(super) identity_doc_bytes: Vec<u8>,
}

impl Unfinished {
    pub(super) fn of(candidate: RecoveryCandidate, profile: &Profile) -> Self {
        let RecoveryCandidate {
            seed,
            grant,
            account_id,
            node_address,
            identity_doc,
            identity_doc_bytes,
            list: _,
            environment: _,
        } = candidate;
        Self {
            account: Account::for_device(
                seed,
                profile.crypto_device_id(),
                profile.signer().registration_id(),
            ),
            account_id,
            grant: Some(grant),
            node_address,
            identity_doc,
            identity_doc_bytes,
        }
    }

    /// The proof of the typed seed of this recovery, once: the second call is
    /// refused like a gate that was not passed, and nothing is signed.
    ///
    /// # Errors
    /// [`RecoveryError::GateRefused`] when the proof was taken already.
    pub(super) fn proof(&mut self) -> Result<TypedSeedProof, RecoveryError> {
        let grant = self.grant.take().ok_or(RecoveryError::GateRefused)?;
        Ok(TypedSeedProof {
            account_id: self.account_id,
            grant,
        })
    }

    /// A connection to the node the account was found on.
    pub(super) async fn connect<C: DirectoryConnector>(
        &self,
        connector: &C,
    ) -> Result<DirectoryClient<C::Node>, RecoveryError> {
        let node = connector
            .connect_directory(NetworkEntry::public(), &self.node_address)
            .await?;
        Ok(DirectoryClient::new(node))
    }

    /// The listing context of `profile`.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] when the derived device key is not canonical.
    pub(super) fn context<'a>(
        &'a self,
        profile: &'a Profile,
    ) -> Result<ListingContext<'a>, SdkError> {
        Ok(ListingContext {
            account: &self.account,
            account_id: &self.account_id,
            keys: self.identity_doc.keys(),
            device_key: profile.signer().public_key()?,
            profile,
            identity_doc_bytes: &self.identity_doc_bytes,
        })
    }
}

/// The rounds of ADR 0025 2.8.4 point 2: read the served list, decide, publish,
/// read again, until a verified served list settles the key.
///
/// # Errors
/// [`RecoveryError::VersionFloorNotReached`] when the bound of lists (LV15) was
/// signed and the decision is to publish another;
/// [`RecoveryError::StaleNotConfirmed`] and [`RecoveryError::DeviceListConflict`]
/// when a refusal is not explained by a newer verified served list;
/// [`RecoveryError::DeviceListMissing`] and [`RecoveryError::DeviceList`] for
/// the served list; [`RecoveryError::Sdk`] for the profile and the transport.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`OwnListError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
)]
pub(in crate::recovery) async fn settle<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    proof: TypedSeedProof,
    intent: Intent,
) -> Result<Settled, RecoveryError> {
    let operation = match intent {
        Intent::Finish => OwnListOperation::RecoveryFinish(proof),
        Intent::GiveUp => OwnListOperation::RecoveryGiveUp(proof),
    };
    let outcome =
        publish_own_device_list(directory, context.profile, &context.subject(), operation)
            .await
            .map_err(|error| match error {
                // The join is the profile's own record: a refusal to sign it is
                // the own record's fault.
                OwnListError::Signing(error) => {
                    RecoveryError::Sdk(SdkError::from_join_signing(error))
                }
                other => other.into(),
            })?;
    match outcome {
        OwnListOutcome::Confirmed { list_version } => Ok(Settled::Confirmed { list_version }),
        OwnListOutcome::KeyRevoked => Ok(Settled::KeyRevoked),
        // The rounds end on a served list that settles the key.
        OwnListOutcome::Published { .. } | OwnListOutcome::Settled { .. } => {
            Err(SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState)).into())
        }
    }
}

/// The second fact that lets a profile with no kept list be removed (the first
/// is the recovery mark): a verified list that a node serves does not list its
/// key in any state. A listed key is never removed this way.
///
/// # Errors
/// [`RecoveryError::LeftoverIsListed`]; the errors of the served fetch.
pub(super) async fn ensure_leftover_unlisted<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
) -> Result<(), RecoveryError> {
    let own_key = context.device_key;
    let served = fetch_served(directory, context.profile, &context.subject()).await?;
    match standing_of(
        served.devices(),
        context.profile.crypto_device_id(),
        &own_key,
    ) {
        Standing::Absent => Ok(()),
        Standing::Revoked | Standing::Shared | Standing::Alone => {
            Err(RecoveryError::LeftoverIsListed)
        }
    }
}
