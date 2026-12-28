// SPDX-License-Identifier: AGPL-3.0-only
//! The own `IdentityDoc` that a node of the public network serves, taken over by this device (ADR
//! 0025 section 10).
//!
//! Another device of the account joins a network by a newer document. Until this device keeps that
//! document it does not know the network, and a revocation made here would leave it out. So the
//! check of the own list in the public network, a revocation and a join all read the served copy
//! first, through the one function [`Profile::take_over_own_doc`]. The rule over the two copies is
//! [`pigeon_core::own_doc::next_doc`]: no network of a copy is ever lost.
//!
//! | the served copy | [`DocUse::Learn`] | [`DocUse::Sign`] |
//! | --- | --- | --- |
//! | the kept bytes | nothing | nothing |
//! | older, names nothing new | nothing | the kept copy is published again |
//! | newer, names all of the kept one | it is kept | it is kept |
//! | each copy lacks a network, or a fork | a warning; the networks that the kept copy lacks wait for each revocation known here | the next version with all is signed, kept, published |
//! | none, or one that does not verify | an error, nothing changed | an error, nothing changed |
//!
//! A fork is one version with two contents. A document is kept before it is published, so a call
//! that stopped in between sends the same bytes the next time. One node that withholds the newer
//! copy hides its networks: a client cannot tell that from an account without news.

use std::collections::BTreeSet;

use pigeon_core::{
    account::Account,
    own_doc::{NextDoc, VerifiedOwnDoc, next_doc},
};
use pigeon_crypto::error::RecordError;
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::{directory::RecordKind, identity_records::NetworkId as ProtoNetworkId};

use crate::{
    directory::{DirectoryClient, FetchKind, if_held::fetch_if_held},
    error::{RecordCause, SdkError},
    identifiers::NetworkId,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry},
    profile::{Profile, own_records::PublishedRecords},
};

/// What a caller does with the served copy.
#[derive(Clone, Copy)]
pub(crate) enum DocUse<'a> {
    /// It only learns: nothing is signed and nothing is published.
    Learn,
    /// It signs for the account anyway, as `account`; `joined` is a network that the account
    /// enters by this call.
    Sign {
        account: &'a Account,
        joined: Option<&'a ProtoNetworkId>,
    },
}

impl Profile {
    /// Reads the own document over `directory`, a connection in the public network, and does with
    /// it what the table of the module says for `usage`. Returns the networks that the two copies
    /// name, those that this device could not keep without a signature among them.
    ///
    /// # Errors
    /// `OwnDeviceRemoved`; `OwnRecordsNotPublished` when the profile or the node holds no document;
    /// `PeerRecord` for a served one that does not verify under the own keys; `Transport`; `Core`
    /// when a document cannot be signed; `Store`. After a failed publication the new document is
    /// kept.
    pub(crate) async fn take_over_own_doc<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        usage: DocUse<'_>,
    ) -> Result<BTreeSet<ProtoNetworkId>, SdkError> {
        if self.own_device_is_removed()? {
            return Err(SdkError::OwnDeviceRemoved);
        }
        let account_id = *self.account_id().as_bytes();
        let served = fetch_if_held(directory, FetchKind::IdentityDoc, account_id).await?;
        let served = served.ok_or(SdkError::OwnRecordsNotPublished)?;
        // Read after the answer: another call may have replaced the records meanwhile.
        let records = self.records_or_refuse()?;
        let keys = records.identity_doc_crypto().keys();
        let served = VerifiedOwnDoc::verify(served, keys)
            .map_err(|error| SdkError::PeerRecord(RecordCause(error)))?;
        let kept = VerifiedOwnDoc::verify(records.identity_doc_bytes().to_vec(), keys)
            .map_err(own_record_invalid)?;
        let joined = match usage {
            DocUse::Learn => None,
            DocUse::Sign { joined, .. } => joined,
        };
        let networks = kept.networks().into_iter().chain(served.networks());
        let networks = networks.chain(joined).cloned().collect();
        let next = match (next_doc(&kept, &served, joined), usage) {
            (NextDoc::Kept, _) => None,
            (NextDoc::Served, _) => Some(served.clone()),
            (NextDoc::Unsigned(_), DocUse::Learn) => {
                tracing::warn!(
                    "the node serves an identity document of this account that only a signature \
                     joins with the kept one"
                );
                let known = kept.networks();
                let added = served.networks().into_iter();
                let added =
                    added.filter(|network| !network.is_public() && !known.contains(network));
                self.networks_of_another_copy_may_lack_a_revocation(&added.collect())?;
                return Ok(networks);
            }
            (NextDoc::Unsigned(unsigned), DocUse::Sign { account, .. }) => {
                let signed = unsigned.sign(account)?;
                Some(VerifiedOwnDoc::verify(signed, keys).map_err(own_record_invalid)?)
            }
        };
        if let Some(next) = &next {
            let joined = joined.filter(|network| !served.networks().contains(network));
            self.replace_own_doc(&kept, next, joined)?;
        }
        let kept = next.as_ref().unwrap_or(&kept);
        if matches!(usage, DocUse::Sign { .. }) && kept.bytes() != served.bytes() {
            let permit = self.refuse_sending_when_removed()?;
            directory
                .publish_record_proto(RecordKind::IdentityDoc, kept.bytes().to_vec(), permit)
                .await?;
        }
        Ok(networks)
    }

    /// As [`Profile::take_over_own_doc`] with [`DocUse::Learn`], for a caller whose own work goes
    /// on without the document: a failure is logged.
    pub(crate) async fn learn_own_doc<N: DirectoryNode>(&self, directory: &mut DirectoryClient<N>) {
        if let Err(error) = self.take_over_own_doc(directory, DocUse::Learn).await {
            tracing::warn!(error = %chain_text(&error), "the own identity document was not read");
        }
    }

    /// The networks of the account, in ascending byte order, once the node at `address` was asked
    /// in the public network for the newest document of the account: a caller that names a node for
    /// each network, for a revocation for example, asks here and not
    /// [`Profile::account_networks`]. A node that gives no document is logged, and the networks are
    /// those that this device knows.
    ///
    /// # Errors
    /// `OwnRecordInvalid` for kept records that do not verify, `Store`.
    pub async fn newest_account_networks<C: DirectoryConnector>(
        &self,
        connector: &C,
        address: &str,
    ) -> Result<Vec<NetworkId>, SdkError> {
        let asked = async {
            let entry = NetworkEntry::public();
            let mut directory = DirectoryClient::connect(connector, entry, address).await?;
            self.take_over_own_doc(&mut directory, DocUse::Learn).await
        };
        let named = asked.await.unwrap_or_else(|error: SdkError| {
            tracing::warn!(error = %chain_text(&error), "the own identity document was not read");
            BTreeSet::new()
        });
        self.networks_with(named)
    }

    /// The networks of the account and those of `named`, in ascending byte order.
    ///
    /// # Errors
    /// As [`Profile::account_networks`].
    pub(crate) fn networks_with(
        &self,
        named: BTreeSet<ProtoNetworkId>,
    ) -> Result<Vec<NetworkId>, SdkError> {
        let mut networks = named;
        for network in self.account_networks()? {
            networks.insert(network.as_proto().clone());
        }
        Ok(networks.into_iter().map(NetworkId::from_proto).collect())
    }

    /// The kept records of the account.
    ///
    /// # Errors
    /// `OwnRecordsNotPublished` when the profile keeps none; `OwnRecordInvalid`, `Store`.
    pub(crate) fn records_or_refuse(&self) -> Result<PublishedRecords, SdkError> {
        self.published_records_crypto(self.account_id())?
            .ok_or(SdkError::OwnRecordsNotPublished)
    }
}

const fn own_record_invalid(error: RecordError) -> SdkError {
    SdkError::OwnRecordInvalid(RecordCause(error))
}

#[cfg(test)]
mod tests;
