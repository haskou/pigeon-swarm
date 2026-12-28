// SPDX-License-Identifier: AGPL-3.0-only
//! Which networks of the account do not know the newest revocation of an own device yet (ADR 0025
//! section 10), over the record `pigeon_store::revocation_unreached`.
//!
//! A network enters in the transaction that commits an observed revocation (`rotation_join`), all
//! networks of the account at once, and a network that the account document adds later enters with
//! that document ([`Profile::new_networks_may_lack_a_revocation`]). A check that finds an older list
//! at its node puts it back ([`Profile::note_list_checked`]). It leaves only when its node
//! took the kept list ([`Profile::note_list_taken`]) or serves a list that verifies and says every
//! revocation this device knows ([`Profile::note_list_served`]). Both read the kept list in the
//! transaction that removes the network, so an answer to an older list removes nothing. Time, a
//! count and an answer that does not verify never remove one.
//!
//! What a front end shows is read from the record ([`Profile::networks_without_revocation`]). One
//! reason is kept in memory, for this open: that a node refused the kept list as old, because the
//! record holds network ids only. It never adds or removes a network.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_core::own_list::{VerifiedOwnList, offered::revoked_by};
use pigeon_crypto::{
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{DeviceSet, observation::observed_set::ObservedSet},
    },
};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    database::{Database, Transaction},
    error::{OwnDeviceError, StoreError},
    own_device_notices, own_mailboxes, own_records,
    revocation_unreached::{self, UnreachedError},
};

use super::{own_observation::own_store_error, own_records::PublishedRecords};
use crate::{
    error::{RecordCause, SdkError},
    identifiers::NetworkId,
    profile::Profile,
};

/// A network of the account whose nodes have not shown the newest revocation of an own device: the
/// revoked device can still read there what is for the members of the network. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnreachedNetwork {
    /// The network.
    pub network: NetworkId,
    /// What the network waits for.
    pub waits_for: UnreachedReason,
}

impl UnreachedNetwork {
    /// The network `network`, which waits for `waits_for`.
    #[must_use]
    pub const fn new(network: NetworkId, waits_for: UnreachedReason) -> Self {
        Self { network, waits_for }
    }
}

/// What a network without the newest revocation waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnreachedReason {
    /// The next check of the own list in that network, which sends the list again by itself.
    NextCheck,
    /// A new signature, which only the password gives
    /// ([`Profile::reconcile_device_list`] over a connection of that network).
    Password,
    /// The kept list, sent with the password ([`Profile::reconcile_device_list`] over a connection
    /// of that network): the use of the network ended on this device
    /// ([`Handle::end_network`](crate::Handle::end_network)), so no inbox there runs the check of
    /// the own list. After a new use it waits for the next check again.
    NetworkNotInUse,
    /// Another device of the account: this one was removed or is on standby, and sends nothing.
    /// The other device learns the revocation once it is open, and tells the network.
    AnotherDevice,
}

/// The version of the kept list that a node of a network refused as old, in memory for one open.
#[derive(Default)]
pub(in crate::profile) struct RefusedLists(Mutex<BTreeMap<ProtoNetworkId, u64>>);

impl RefusedLists {
    fn locked(&self) -> MutexGuard<'_, BTreeMap<ProtoNetworkId, u64>> {
        // Every write is one insert, so a poisoned lock holds a whole map.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a network must show: the list this profile keeps and the revocations it observed.
struct Known {
    kept: PublishedRecords,
    observed: ObservedSet,
}

impl Known {
    /// Whether `list` says every revocation of the kept list: its floor and its tombstones.
    fn kept_is_said_by(&self, list: &DeviceSet) -> bool {
        let kept = self.kept.core_list().devices();
        list.floor() >= kept.floor() && kept.revoked().iter().all(|key| self.revokes(list, key))
    }

    /// Whether `list` says every revocation this device knows, those that its kept list does not
    /// hold among them.
    fn is_said_by(&self, list: &DeviceSet) -> bool {
        self.kept_is_said_by(list)
            && self
                .observed
                .revoked_keys()
                .iter()
                .all(|key| self.revokes(list, key))
    }

    fn revokes(
        &self,
        list: &DeviceSet,
        key: &pigeon_crypto::device_auth::DeviceAuthPublicKey,
    ) -> bool {
        let kept = self.kept.core_list().devices();
        revoked_by(list, key, |key| {
            kept.added_at(key)
                .into_iter()
                .chain(self.observed.added_at(key))
                .min()
        })
    }

    /// Whether this device knows of any revoked key of the account.
    fn is_any_revocation(&self) -> bool {
        let kept = self.kept.core_list().devices();
        kept.floor() > 0 || !kept.revoked().is_empty() || !self.observed.revoked_keys().is_empty()
    }

    /// Whether the kept list needs the next signature before it can end the wait of a network.
    fn needs_a_signature(&self) -> bool {
        !self.kept.is_settled() || !self.is_said_by(self.kept.core_list().devices())
    }
}

/// How a network showed what it knows.
#[derive(Clone, Copy)]
enum Shown<'a> {
    /// Its node took these bytes.
    Took(&'a [u8]),
    /// Its node serves this list.
    Serves(&'a VerifiedOwnList),
}

impl Profile {
    /// The networks of the account in ascending byte order: those of its identity document, and the
    /// public one, in which every account is.
    ///
    /// # Errors
    /// `OwnRecordInvalid` for kept records that do not verify, `Store`.
    pub fn account_networks(&self) -> Result<Vec<NetworkId>, SdkError> {
        let networks = networks_of(self.kept_own_records()?.as_ref());
        Ok(networks.into_iter().map(NetworkId::from_proto).collect())
    }

    /// The networks of the account that do not know the newest revocation of an own device yet, in
    /// ascending byte order, each with what it waits for. Read from the store, with no request.
    /// Empty when every network showed it, and for a removed device, which sends nothing.
    ///
    /// # Errors
    /// `OwnRecordInvalid` for a record that does not decode or verify, `Store`.
    pub fn networks_without_revocation(&self) -> Result<Vec<UnreachedNetwork>, SdkError> {
        let networks = revocation_unreached::load(&self.database).map_err(unreached_error)?;
        if networks.is_empty() {
            return Ok(Vec::new());
        }
        let known = self.known_revocations()?;
        let version = known.as_ref().map(|known| known.kept.core_list().version());
        let unsigned = known.as_ref().is_some_and(Known::needs_a_signature);
        let is_standby = matches!(
            self.refuse_linking_unless_active(self.account_id(), &[]),
            Err(SdkError::OwnKeyStandby)
        );
        let refused = self.refused_lists.locked();
        networks
            .into_iter()
            .map(|network| {
                let is_old = version.is_some() && refused.get(&network).copied() == version;
                let waits_for = if is_standby {
                    UnreachedReason::AnotherDevice
                } else if unsigned || is_old {
                    UnreachedReason::Password
                } else if own_mailboxes::is_resting(&self.database, &network)? {
                    UnreachedReason::NetworkNotInUse
                } else {
                    UnreachedReason::NextCheck
                };
                Ok(UnreachedNetwork {
                    network: NetworkId::from_proto(network),
                    waits_for,
                })
            })
            .collect()
    }

    /// Whether `network` has not shown the newest revocation yet, or the record does not decode.
    ///
    /// # Errors
    /// As [`Profile::networks_without_revocation`].
    pub(crate) fn lacks_the_revocation(&self, network: &ProtoNetworkId) -> Result<bool, SdkError> {
        match revocation_unreached::load(&self.database) {
            Ok(networks) => Ok(networks.contains(network)),
            // It is not known which networks wait, so each one counts as waiting.
            Err(UnreachedError::Malformed) => Ok(true),
            Err(error) => Err(unreached_error(error)),
        }
    }

    /// The check of `network` read `served` from its node. Returns whether the list lacks a
    /// revocation of the kept one, so the kept list tells the node something.
    ///
    /// The network enters the record when the list lacks any revocation this device knows, the
    /// rule that ends the wait read the other way. A list that does not verify under `keys` says
    /// nothing, so it adds no network, and a removed device names none.
    ///
    /// # Errors
    /// `OwnRecordInvalid`, `Store`.
    pub(crate) fn note_list_checked(
        &self,
        network: &ProtoNetworkId,
        served: &[u8],
        keys: &AccountKeys,
    ) -> Result<bool, SdkError> {
        let Ok(served) = VerifiedOwnList::verify(served.to_vec(), keys) else {
            return Ok(true);
        };
        let own_key = self.signer().public_key()?;
        self.transact(|transaction| {
            let Some(known) = self.known_revocations_in(transaction)? else {
                return Ok(false);
            };
            if !known.is_said_by(served.devices())
                && !self
                    .own_device_is_removed_in(transaction, &own_key)
                    .map_err(own_store_error)?
            {
                enter(transaction, &BTreeSet::from([network.clone()]))?;
            }
            Ok(!known.kept_is_said_by(served.devices()))
        })
    }

    /// The node of `network` took `list`, bytes that this device sent: the network leaves the
    /// record when the profile keeps this very list still. A failure is logged and leaves the
    /// network where it is.
    pub(crate) fn note_list_taken(&self, network: &ProtoNetworkId, list: &[u8]) {
        self.note_shown(network, |profile| {
            profile.end_if_shown(network, Shown::Took(list))
        });
    }

    /// The node of `network` serves `list`, bytes as received: the network leaves the record when
    /// they verify under `keys` and say every revocation this device knows. A failure is logged and
    /// leaves the network where it is.
    pub(crate) fn note_list_served(
        &self,
        network: &ProtoNetworkId,
        list: &[u8],
        keys: &AccountKeys,
    ) {
        self.note_shown(network, |profile| {
            let Ok(list) = VerifiedOwnList::verify(list.to_vec(), keys) else {
                return Ok(());
            };
            profile.end_if_shown(network, Shown::Serves(&list))
        });
    }

    /// The node of `network` refused the kept list of `version` as older than its own, or as in
    /// conflict with it: only a new signature reaches the network.
    pub(crate) fn note_list_refused(&self, network: &ProtoNetworkId, version: u64) {
        self.refused_lists.locked().insert(network.clone(), version);
    }

    /// Runs `end` only while the record names `network`, so a fetch of an account that revoked
    /// nothing costs one read.
    fn note_shown(
        &self,
        network: &ProtoNetworkId,
        end: impl FnOnce(&Self) -> Result<(), SdkError>,
    ) {
        let noted = match self.lacks_the_revocation(network) {
            Ok(true) => end(self),
            Ok(false) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = noted {
            tracing::warn!(error = %chain_text(&error), "the networks without a revocation were not brought up to date");
        }
    }

    fn end_if_shown(&self, network: &ProtoNetworkId, shown: Shown<'_>) -> Result<(), SdkError> {
        self.transact(|transaction| {
            let Some(known) = self.known_revocations_in(transaction)? else {
                return Ok(());
            };
            let kept = known.kept.core_list();
            let ended = match shown {
                Shown::Took(list) => kept.bytes() == list && known.is_said_by(kept.devices()),
                Shown::Serves(list) => known.is_said_by(list.devices()),
            };
            if ended {
                revocation_unreached::end_in(transaction, network).map_err(unreached_error)?;
            }
            Ok(())
        })
    }

    /// Whether this device knows a revocation that its kept list does not say, or keeps a list with
    /// a key whose linking did not end: that list goes to nobody, and the password signs the next
    /// one. False for a profile that keeps no list.
    ///
    /// # Errors
    /// `OwnRecordInvalid`, `Store`.
    pub(crate) fn kept_list_needs_a_signature(&self) -> Result<bool, SdkError> {
        let known = self.known_revocations()?;
        Ok(known.as_ref().is_some_and(Known::needs_a_signature))
    }

    /// The document of the account adds networks, inside `transaction`, which keeps it.
    ///
    /// Another device entered the networks of `learned` before this one heard of them. Each enters
    /// the record when this device knows any revocation, also one that every network known so far
    /// has shown: nobody asked the new one. The account enters those of `joined` now, with a file
    /// that says every revocation known, so they wait only when another network does. Whether the
    /// owner of the node added that file is for the check of the network to see.
    ///
    /// # Errors
    /// `OwnRecordInvalid`, `Store`. A record that does not decode stays as it is and is logged.
    pub(super) fn new_networks_may_lack_a_revocation(
        &self,
        transaction: &Transaction<'_>,
        learned: &BTreeSet<&ProtoNetworkId>,
        joined: &BTreeSet<&ProtoNetworkId>,
    ) -> Result<(), SdkError> {
        let mut added = BTreeSet::new();
        let known = self.known_revocations_in(transaction)?;
        if known.is_some_and(|known| known.is_any_revocation()) {
            added.extend(learned.iter().copied().cloned());
        }
        match revocation_unreached::load_in(transaction) {
            Ok(waiting) if waiting.is_empty() => {}
            // `add_in` refuses a malformed record, and `enter` logs it.
            Ok(_) | Err(_) => added.extend(joined.iter().copied().cloned()),
        }
        if added.is_empty() {
            return Ok(());
        }
        enter(transaction, &added)
    }

    fn known_revocations(&self) -> Result<Option<Known>, SdkError> {
        self.transact(|transaction| self.known_revocations_in(transaction))
    }

    /// The kept list and the observed set as `transaction` sees them, or `None` while the profile
    /// keeps no list.
    fn known_revocations_in(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<Option<Known>, SdkError> {
        // One connection: the read inside the transaction sees its writes.
        let Some(kept) = self.published_records_crypto(self.account_id())? else {
            return Ok(None);
        };
        let (observed, _) = own_device_notices::load_observation_in(transaction, self.account_id())
            .map_err(own_store_error)?;
        Ok(Some(Known { kept, observed }))
    }
}

/// Every network of the account enters the record inside `transaction`, which commits a revocation
/// of another device. A revocation never fails because of this record: one that does not decode
/// stays as it is and is logged, and kept records that do not verify leave the public network.
///
/// # Errors
/// `Store` when the database fails.
pub(super) fn every_network_lacks_it(
    transaction: &Transaction<'_>,
    database: &Database,
    account_id: &pigeon_crypto::account::AccountId,
) -> Result<(), SdkError> {
    let kept = own_records::load(database)
        .map_err(SdkError::from)
        .and_then(|held| {
            held.map(|held| PublishedRecords::from_record(account_id, &held))
                .transpose()
        })
        .unwrap_or_else(|error| {
            tracing::warn!(error = %chain_text(&error), "the networks of the account could not be read");
            None
        });
    enter(transaction, &networks_of(kept.as_ref()))
}

/// Adds `networks` to the record inside `transaction`; one that does not decode stays as it is and
/// is logged.
fn enter(
    transaction: &Transaction<'_>,
    networks: &BTreeSet<ProtoNetworkId>,
) -> Result<(), SdkError> {
    match revocation_unreached::add_in(transaction, networks) {
        Ok(()) => Ok(()),
        Err(error @ UnreachedError::Malformed) => {
            tracing::warn!(error = %chain_text(&error), "a revocation could not name its networks");
            Ok(())
        }
        Err(error) => Err(unreached_error(error)),
    }
}

/// This device was removed: no network waits for it any more, inside `transaction`.
///
/// # Errors
/// `Store` when the database fails.
pub(super) fn no_network_waits(transaction: &Transaction<'_>) -> Result<(), SdkError> {
    revocation_unreached::clear_in(transaction).map_err(own_store_error)
}

/// The networks of the identity document of `kept`, and the public one.
fn networks_of(kept: Option<&PublishedRecords>) -> BTreeSet<ProtoNetworkId> {
    kept.into_iter()
        .flat_map(|kept| kept.identity_doc_crypto().network_ids())
        .cloned()
        .chain([ProtoNetworkId::public()])
        .collect()
}

/// The SDK error of a failure of the record: one that does not decode is an own record that does
/// not verify, and a record that another writer changed is read again as any own-device record.
pub(in crate::profile) fn unreached_error(error: UnreachedError) -> SdkError {
    match error {
        UnreachedError::Malformed => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState))
        }
        UnreachedError::Changed => {
            own_store_error(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
        }
        UnreachedError::Store(error) => own_store_error(error),
    }
}

#[cfg(test)]
pub(crate) mod tests;
