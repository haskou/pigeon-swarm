// SPDX-License-Identifier: AGPL-3.0-only
//! The typed seed of a recovery, parsed apart from the lookup: the account it
//! derives is known with no network and no disk, and a lookup that fails gives
//! the seed back, so nobody types 64 characters twice (spec section 3.5, flow
//! F08).

use pigeon_core::{account::seed_account_keys, own_list::VerifiedOwnList};
use pigeon_crypto::{
    error::SeedError,
    identity_records::{
        AccountKeys,
        identity_doc::VerifiedIdentityDoc,
        listing_grant::{ListingGrant, TypedSeedAct, TypedSeedGrantError},
    },
    seed::Seed,
};

use super::{
    candidate::{RecoveryCandidate, identity_doc_error},
    error::RecoveryError,
};
use crate::{
    directory::{
        DirectoryClient, FetchKind,
        if_held::{fetch_if_held, fetch_list_if_held},
    },
    error::{RecordCause, SdkError, SeedCause},
    identifiers::AccountId as SdkAccountId,
    linking_code::MAX_CODE_INPUT_BYTES,
    peer::verify_identity_doc,
    port::{DirectoryConnector, NetworkEntry},
    profile::environment::ProfileEnvironment,
};

/// A typed seed that passed the parser, with the account it derives. It holds
/// the seed, so it has no `Debug`, `Display`, `Clone` or `Serialize`, and the
/// seed is wiped when it is dropped.
pub struct RecoverySeed {
    seed: Seed,
    /// The listing grant of the typed seed, handed on to the candidate.
    grant: ListingGrant<TypedSeedAct>,
    /// The public keys of the account the seed derives.
    own_keys: AccountKeys,
}

/// Why no account was found for a [`RecoverySeed`], and the seed given back so
/// that the caller may ask again, at this node or at another one. No `Debug`,
/// since it holds the seed.
#[non_exhaustive]
pub struct FindRefused {
    /// Why the lookup failed.
    pub error: RecoveryError,
    /// The seed the lookup was asked for, unchanged.
    pub seed: RecoverySeed,
}

impl RecoverySeed {
    /// Parses `typed_seed` (what a human typed or pasted, ADR 0001 section 2.2)
    /// and derives its account. No network, no disk.
    ///
    /// # Errors
    /// [`RecoveryError::Seed`] for a text that is not a seed; a text over
    /// [`MAX_CODE_INPUT_BYTES`] is refused as too long before a character of it
    /// is read. [`RecoveryError::Sdk`] when the keys cannot be derived.
    pub fn parse(typed_seed: &str) -> Result<Self, RecoveryError> {
        if typed_seed.len() > MAX_CODE_INPUT_BYTES {
            return Err(RecoveryError::Seed(SeedCause(SeedError::TooLong)));
        }
        let (seed, grant) =
            ListingGrant::of_typed_seed(typed_seed).map_err(|error| match error {
                TypedSeedGrantError::NotASeed(error) => RecoveryError::from(error),
                TypedSeedGrantError::Crypto(error) => RecoveryError::Sdk(SdkError::from(error)),
            })?;
        let own_keys = seed_account_keys(&seed).map_err(SdkError::from)?;
        Ok(Self {
            seed,
            grant,
            own_keys,
        })
    }

    /// The account the seed derives, to show the user before a node is asked. A
    /// seed with a typo that still parses derives another account.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(*self.own_keys.account_id())
    }

    /// Fetches the `IdentityDoc` and the `DeviceList` of the account from the
    /// node at `node_address` and verifies both under the keys of the seed.
    /// Writes nothing to disk. The candidate keeps `environment`, as
    /// [`begin_recovery_in`](super::begin_recovery_in) says.
    ///
    /// # Errors
    /// [`FindRefused`] with the seed and the error:
    /// [`RecoveryError::NoIdentity`] when the node holds no `IdentityDoc` for
    /// the account; [`RecoveryError::DeviceListMissing`] when it holds the
    /// `IdentityDoc` but no `DeviceList`; [`RecoveryError::IdentityDoc`] and
    /// [`RecoveryError::DeviceList`] when a served record does not verify;
    /// [`RecoveryError::Sdk`] when the node cannot be reached or refuses a fetch.
    pub async fn find<C: DirectoryConnector>(
        self,
        connector: &C,
        node_address: &str,
        environment: ProfileEnvironment,
    ) -> Result<RecoveryCandidate, Box<FindRefused>> {
        match self.fetch(connector, node_address).await {
            Ok(found) => Ok(RecoveryCandidate {
                seed: self.seed,
                grant: self.grant,
                account_id: *self.own_keys.account_id(),
                node_address: node_address.to_owned(),
                identity_doc: found.identity_doc,
                identity_doc_bytes: found.identity_doc_bytes,
                list: found.list,
                environment,
            }),
            Err(error) => Err(Box::new(FindRefused { error, seed: self })),
        }
    }

    /// The two records of the account, fetched and verified.
    async fn fetch<C: DirectoryConnector>(
        &self,
        connector: &C,
        node_address: &str,
    ) -> Result<Found, RecoveryError> {
        let node = connector
            .connect_directory(NetworkEntry::public(), node_address)
            .await?;
        let mut directory = DirectoryClient::new(node);
        let account_id = self.own_keys.account_id();
        let account = *account_id.as_bytes();

        let identity_doc_bytes = fetch_if_held(&mut directory, FetchKind::IdentityDoc, account)
            .await?
            .ok_or(RecoveryError::NoIdentity)?;
        // The account and the pinned PQ key are the seed pair's, so a served
        // document can only be the account's own (ADR 0012 section 2.8).
        let identity_doc = verify_identity_doc(
            &identity_doc_bytes,
            account_id,
            Some(self.own_keys.identity_pq_public_key()),
            None,
        )
        .map_err(identity_doc_error)?;

        // An account with an IdentityDoc has a DeviceList (ADR 0014 section 2.4
        // writes it second). A node that holds the first and not the second is
        // behind or withholds it: starting from an empty list would pick device
        // id 1 and list a device the real list does not know (ADR 0011 section
        // 2.6, merge list, point 4), so the recovery stops and the caller tries
        // another node. No profile exists yet, so there is no observed set: the
        // list leaves by the exit of a recovery, for the account the seed
        // derives.
        let served = fetch_list_if_held(&mut directory, account)
            .await?
            .ok_or(RecoveryError::DeviceListMissing)?
            .for_recovery(&self.seed)?;
        let list = VerifiedOwnList::verify(served, identity_doc.keys())
            .map_err(|error| RecoveryError::DeviceList(RecordCause(error)))?;
        Ok(Found {
            identity_doc,
            identity_doc_bytes,
            list,
        })
    }
}

/// What a node serves for the account of a seed, verified.
struct Found {
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    list: VerifiedOwnList,
}
