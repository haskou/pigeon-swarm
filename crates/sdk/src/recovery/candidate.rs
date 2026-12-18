// SPDX-License-Identifier: AGPL-3.0-only
//! The first half of a recovery: derive the account from the seed and check
//! that the node holds it, before anything is written to disk (spec section
//! 3.5, flow F08).

use pigeon_core::{account::seed_account_keys, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId,
    identity_records::{
        device_list::DeviceSet,
        identity_doc::VerifiedIdentityDoc,
        listing_grant::{ListingGrant, TypedSeedAct, TypedSeedGrantError},
    },
    seed::Seed,
};

use super::{
    error::RecoveryError,
    fetch::{fetch_if_held, fetch_list_if_held},
};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    directory::{DirectoryClient, FetchKind},
    error::{RecordCause, SdkError},
    identifiers::NetworkId,
    peer::verify_identity_doc,
    port::DirectoryConnector,
    profile::environment::ProfileEnvironment,
};

/// An account found on a node for a typed seed, before it is activated. Holds
/// the seed, so it has no `Debug`, `Clone` or `Serialize`, and the seed is
/// wiped when it is dropped.
pub struct RecoveryCandidate {
    pub(super) seed: Seed,
    /// The listing grant of the typed seed: every list the recovery signs
    /// spends a unit of it.
    pub(super) grant: ListingGrant<TypedSeedAct>,
    pub(super) account_id: AccountId,
    pub(super) node_address: String,
    pub(super) identity_doc: VerifiedIdentityDoc,
    pub(super) identity_doc_bytes: Vec<u8>,
    /// The `DeviceList` the node served and the verifier accepted, with its
    /// bytes (a resume confirms the listing on it and observes them).
    pub(super) list: VerifiedOwnList,
    /// The environment the recovery was begun in: every profile the
    /// activation, the resume, the finishing, the giving up and the exits of
    /// this candidate create or open is in it, so the profile keeps its
    /// Argon2id cost for its whole life.
    pub(super) environment: ProfileEnvironment,
}

impl RecoveryCandidate {
    /// The account the seed derives, to show the user before the device is
    /// activated (the safety number is shown by the verification flow, F09).
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.account_id)
    }

    /// The networks the account's `IdentityDoc` lists.
    #[must_use]
    pub fn networks(&self) -> Vec<NetworkId> {
        self.identity_doc
            .network_ids()
            .iter()
            .cloned()
            .map(NetworkId::from_proto)
            .collect()
    }

    /// Every device the fetched list names, revoked ones included.
    pub(super) fn listed(&self) -> &DeviceSet {
        self.list.list().devices()
    }

    /// The version of the fetched list.
    pub(super) fn list_version(&self) -> u64 {
        self.list.list().version()
    }

    /// The node the account was found on and the recovery publishes to.
    #[must_use]
    pub fn node_address(&self) -> &str {
        &self.node_address
    }
}

/// Derives the account of `typed_seed` (what a human typed or pasted, ADR 0001
/// section 2.2) and fetches its `IdentityDoc` and `DeviceList` from the node at
/// `node_address`, verifying both under the keys of the seed.
///
/// This writes nothing to disk. A seed with a typo derives another account,
/// whose `IdentityDoc` no node holds, so it ends in [`RecoveryError::NoIdentity`]
/// and the caller creates no profile.
///
/// # Errors
/// [`RecoveryError::Seed`] for a seed that is not canonical;
/// [`RecoveryError::NoIdentity`] when the node holds no `IdentityDoc` for the
/// account; [`RecoveryError::DeviceListMissing`] when it holds the
/// `IdentityDoc` but no `DeviceList`; [`RecoveryError::IdentityDoc`] and [`RecoveryError::DeviceList`]
/// when a served record does not verify; [`RecoveryError::Sdk`] when the node
/// cannot be reached or refuses a fetch.
pub async fn begin_recovery<C: DirectoryConnector>(
    connector: &C,
    node_address: &str,
    typed_seed: &str,
) -> Result<RecoveryCandidate, RecoveryError> {
    begin_recovery_in(
        connector,
        node_address,
        typed_seed,
        ProfileEnvironment::for_open(),
    )
    .await
}

/// As [`begin_recovery`], in `environment`: the candidate keeps it, and every
/// profile its activation, resume, finishing, giving up and exits create or
/// open is in it and keeps its Argon2id cost (as
/// [`Profile::open_or_create_in`](crate::Profile::open_or_create_in)).
///
/// # Errors
/// As [`begin_recovery`].
pub async fn begin_recovery_in<C: DirectoryConnector>(
    connector: &C,
    node_address: &str,
    typed_seed: &str,
    environment: ProfileEnvironment,
) -> Result<RecoveryCandidate, RecoveryError> {
    let (seed, grant) = ListingGrant::of_typed_seed(typed_seed).map_err(|error| match error {
        TypedSeedGrantError::NotASeed(error) => RecoveryError::from(error),
        TypedSeedGrantError::Crypto(error) => RecoveryError::Sdk(SdkError::from(error)),
    })?;
    // The account and the pinned PQ key are the seed pair's, so a served
    // document can only be the account's own (ADR 0012 section 2.8).
    let own_keys = seed_account_keys(&seed).map_err(SdkError::from)?;
    let account_id = *own_keys.account_id();
    let identity_pq = own_keys.identity_pq_public_key();

    let node = connector.connect_directory(node_address).await?;
    let mut directory = DirectoryClient::new(node);
    let account = *account_id.as_bytes();

    let identity_doc_bytes = fetch_if_held(&mut directory, FetchKind::IdentityDoc, account)
        .await?
        .ok_or(RecoveryError::NoIdentity)?;
    let identity_doc =
        verify_identity_doc(&identity_doc_bytes, &account_id, Some(identity_pq), None)
            .map_err(identity_doc_error)?;

    // An account with an IdentityDoc has a DeviceList (ADR 0014 section 2.4
    // writes it second). A node that holds the first and not the second is
    // behind or withholds it: starting from an empty list would pick device id
    // 1 and list a device the real list does not know (ADR 0011 section 2.6, merge list,
    // point 4), so the recovery stops and the caller tries another node.
    // No profile exists yet, so there is no observed set: the list leaves by
    // the exit of a recovery, for the account the seed derives.
    let served = fetch_list_if_held(&mut directory, account)
        .await?
        .ok_or(RecoveryError::DeviceListMissing)?
        .for_recovery(&seed)?;
    let list = VerifiedOwnList::verify(served, identity_doc.keys())
        .map_err(|error| RecoveryError::DeviceList(RecordCause(error)))?;
    Ok(RecoveryCandidate {
        seed,
        grant,
        account_id,
        node_address: node_address.to_owned(),
        identity_doc,
        identity_doc_bytes,
        list,
        environment,
    })
}

/// A served `IdentityDoc` that fails its verifier.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
)]
fn identity_doc_error(error: SdkError) -> RecoveryError {
    match error {
        SdkError::PeerRecord(RecordCause(record)) => {
            RecoveryError::IdentityDoc(RecordCause(record))
        }
        other => RecoveryError::Sdk(other),
    }
}
