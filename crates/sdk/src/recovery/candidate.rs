// SPDX-License-Identifier: AGPL-3.0-only
//! The first half of a recovery: the account the node holds for the typed seed
//! ([`super::seed`] parses the seed and asks the node), before anything is
//! written to disk (spec section 3.5, flow F08).

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    identity_records::{
        device_list::DeviceSet,
        identity_doc::VerifiedIdentityDoc,
        listing_grant::{ListingGrant, TypedSeedAct},
    },
    seed::Seed,
};

use super::{error::RecoveryError, seed::RecoverySeed};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    error::{RecordCause, SdkError},
    identifiers::NetworkId,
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
/// and the caller creates no profile. A caller that shows the account before it
/// asks a node, or that asks again after a failure, uses [`RecoverySeed`], which
/// this call is made of.
///
/// The profile of the candidate uses the key store of this computer, in a test
/// too. A test takes `test_cost()` or `without_key_store()`.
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
    RecoverySeed::parse(typed_seed)?
        .find(connector, node_address, environment)
        .await
        .map_err(|refused| refused.error)
}

/// A served `IdentityDoc` that fails its verifier.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
)]
pub(super) fn identity_doc_error(error: SdkError) -> RecoveryError {
    match error {
        SdkError::PeerRecord(RecordCause(record)) => {
            RecoveryError::IdentityDoc(RecordCause(record))
        }
        other => RecoveryError::Sdk(other),
    }
}
