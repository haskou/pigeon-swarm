// SPDX-License-Identifier: AGPL-3.0-only
//! The refill of the one-time prekey pool of the intro node, in the prekey step
//! of a receiver (spec 3.2, "Prekey refresh"; ADR 0014 section 2.6.1): one batch
//! per step, the room under the cap of held private keys (no keys when there is
//! none), never deleting a held key to make room.
//!
//! In order: no publication in progress and the device not removed; a batch
//! kept unconfirmed for this node is sent again as the same bytes; the sequence
//! is reserved (`sequence`); the new batch is drawn and signed, and the merged
//! set, the ledger entry and the signed counter are written in one transaction;
//! only then the batch leaves. It offers the keys the node's list holds first,
//! then fresh keys. What an answer means is in `outcome`: no answer frees a
//! key, so a refusing node cannot make the device draw new ids again. A node
//! silent for 30 days is stamped by `silent`, after the refill of the step.

use std::cell::RefCell;

use pigeon_core::registration::{custody::CustodyBatch, resign::SignedFloor};
use pigeon_crypto::{
    error::CryptoError,
    prekeys::{PrivateOneTimePrekeys, PrivatePrekeys},
};
use pigeon_proto::{
    directory::{PrekeyBatch, limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH},
    identity_records::NetworkId,
};
use pigeon_store::error::StoreError;

use super::{
    PublicationState,
    custody::damaged,
    new_batch::{BatchFor, signed_batch_offering},
};
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::{SdkError, TransportError},
    port::DirectoryNode,
    profile::{NodeFaultCause, Profile, ProfileError, transaction::SWAP_ROUNDS},
};

mod outcome;
mod sequence;
mod silent;
mod state;

use outcome::{Origin, Transmitted, transmit};
use sequence::Start;
use state::{Raise, State};
#[cfg(test)]
pub(crate) use tests::{is_marked_resent, ledgered_ids, plant_published_node, retired_ids};

/// What a new batch carries besides the keys the list of the node holds.
#[derive(Clone, Copy, Default)]
enum Offer {
    /// Fresh keys for the room under the cap.
    #[default]
    Room,
    /// No fresh key: the batch signed again after a `STALE` answer carries the
    /// same keys as the batch it replaces.
    ListOnly,
}

/// A batch signed and written, and the ids of it that came from the list.
struct KeptBatch {
    batch: PrekeyBatch,
    /// The ids taken from the list of the node: retired if a refusal answers
    /// them. Empty for a batch signed again, whose keys were drawn in this call.
    taken: Vec<u32>,
}

/// Why a refill stopped. No variant carries a key.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RefillError {
    /// The device is removed, the node refused, or the request failed.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// A record of the publication, the signed counter, the retired list or the
    /// ledger is damaged, or another task changed them.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// The sealed set or the sequence record could not be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A publication is in progress: finish it first, it holds a signed batch.
    #[error("a publication is in progress; finish it before a refill")]
    PublicationInProgress,
    /// The profile holds no private prekeys: nothing was published.
    #[error("the profile holds no private prekeys to refill")]
    NoHeldPrekeys,
    /// The highest sequence of this node has no successor (the largest number
    /// is never signed, ADR 0014 section 2.9).
    #[error("no batch sequence is left to sign for this node")]
    NoBatchSequence,
    /// A `STALE` answer that no signature of this device answers.
    #[error("the node refused the batch as stale: {0}")]
    NodeFault(NodeFaultCause),
    /// Another task took the next sequence every time it was tried.
    #[error("the batch sequence of this node kept changing")]
    SequenceContended,
    /// Another task replaced the held set every time it was tried.
    #[error("the held prekeys kept changing")]
    HeldPrekeysContended,
    /// The new keys do not fit under the cap of held private keys.
    #[error("the new one-time prekeys would go above the cap of held keys")]
    OverCap,
    /// A new key repeats the id of a held key or of another new key.
    #[error("a new one-time prekey repeats a held id")]
    RepeatedId,
    /// A cryptographic failure other than the two refusals of the merge.
    #[error(transparent)]
    Crypto(CryptoError),
    /// The node's report cannot be true of the batch that was sent. The batch
    /// stays unconfirmed and is sent again first at the next refill.
    #[error("the node reported numbers that cannot be true of the batch")]
    ReceiptInvalid,
}

impl RefillError {
    /// How a request to the node failed, when that is what stopped the refill.
    pub(crate) const fn of_the_wire(&self) -> Option<&TransportError> {
        if let Self::Sdk(SdkError::Transport(error)) = self {
            Some(error)
        } else {
            None
        }
    }
}

/// What a refill did: the batch it sent last and the node's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refilled {
    /// How many keys the batch carried (0 when the device holds the most keys).
    pub(crate) keys: usize,
    /// What the node reported for it.
    pub(crate) receipt: PrekeyReceipt,
}

/// The node a refill sends to and the network its ledger entry is attributed
/// to.
struct NodeInNetwork<'a> {
    /// The bytes of the network the node belongs to.
    network: &'a [u8],
    /// The peer id of the node.
    node_peer_id: &'a [u8],
}

/// How far a refill came. It lives over calls: a call that is dropped while its batch is out leaves
/// it here, and the next one sends the same bytes.
#[derive(Default)]
pub(crate) struct Refill {
    /// The batch that an earlier refill left unconfirmed was sent again, or there was none.
    resent: bool,
    start: Start,
    offer: Offer,
    /// The batch that this refill signed and that has no answer yet. A call that goes on takes its
    /// answer as the one to this batch: taken for a batch of an earlier refill, a second one would
    /// be signed behind it, at every call.
    out: Option<KeptBatch>,
}

impl Profile {
    /// Sends the batch kept unconfirmed for the node of `directory`, if any,
    /// then a new batch of the room under the cap (the module documentation
    /// gives the order); the node's ledger entry is attributed to `network`
    /// before anything is sent. A failure that proves nothing leaves the keys
    /// and signed bytes for the next refill. `reached` is set once a batch is
    /// handed to the node's connection, whatever the node answers, and stays
    /// for a refill that stopped before (a removed device, a publication in
    /// progress, a refusal of the local records).
    pub(crate) async fn refill_one_time_prekeys<N: DirectoryNode>(
        &self,
        network: &NetworkId,
        directory: &mut DirectoryClient<N>,
        refill: &mut Refill,
        reached: &mut bool,
    ) -> Result<Refilled, RefillError> {
        let network = network.as_bytes();
        let _ = self.refuse_sending_when_removed()?;
        match self.publication_state()? {
            PublicationState::Interrupted(_) => return Err(RefillError::PublicationInProgress),
            PublicationState::Fresh | PublicationState::Published => {}
        }
        let node_peer_id = directory.node_peer_id();
        let state = State::read(self)?;
        if state.ledger().needs_network(&node_peer_id, network) {
            self.settle(|state| state.attribute(&node_peer_id, network))?;
        }
        if !refill.resent {
            if let Some(signed) = self.mark_resent(&node_peer_id)?
                && let Transmitted::Stale { current, .. } = transmit(
                    self,
                    directory,
                    &node_peer_id,
                    signed,
                    Origin::Resent,
                    reached,
                )
                .await?
            {
                refill.start = Start::AfterStale(current);
            }
            refill.resent = true;
        }
        let node = NodeInNetwork {
            network,
            node_peer_id: &node_peer_id,
        };
        self.send_new(&node, directory, refill, reached).await
    }

    /// Marks the batch kept for `node_peer_id`, if any, as sent again and
    /// returns its bytes: the mark is written before they are sent, so another
    /// handle that signed them reads its own answer as one to a resend.
    fn mark_resent(&self, node_peer_id: &[u8]) -> Result<Option<PrekeyBatch>, RefillError> {
        let signed = RefCell::new(None);
        self.settle(|state| *signed.borrow_mut() = state.mark_resent(node_peer_id))?;
        Ok(signed.into_inner())
    }

    /// Signs and sends one new batch of the room under the cap; after a
    /// `STALE` answer, one more above the floor it reports, and no more. A first
    /// request that was answered `STALE` is signed again with the same keys. A batch
    /// that a dropped call left out is sent on, and no other one is signed.
    async fn send_new<N: DirectoryNode>(
        &self,
        node: &NodeInNetwork<'_>,
        directory: &mut DirectoryClient<N>,
        refill: &mut Refill,
        reached: &mut bool,
    ) -> Result<Refilled, RefillError> {
        let node_peer_id = node.node_peer_id;
        // The new batch and the one signed again, so no node keeps this device signing.
        for _ in 0..2 {
            let kept = match &mut refill.out {
                Some(kept) => kept,
                empty => empty.insert(self.keep_new_batch(node, refill.start, refill.offer)?),
            };
            let keys = kept.batch.one_time_prekeys.len();
            let origin = Origin::First { taken: &kept.taken };
            let batch = kept.batch.clone();
            let answer = transmit(self, directory, node_peer_id, batch, origin, reached).await;
            refill.out = None;
            match answer? {
                Transmitted::Answered(receipt) => return Ok(Refilled { keys, receipt }),
                Transmitted::Stale {
                    current,
                    first_request,
                } if matches!(refill.start, Start::Next) => {
                    refill.start = Start::AfterStale(current);
                    if first_request {
                        refill.offer = Offer::ListOnly;
                    }
                }
                Transmitted::Stale { .. } => break,
                Transmitted::Refused(error) => return Err(SdkError::from(error).into()),
            }
        }
        Err(RefillError::NodeFault(NodeFaultCause::StaleAfterResign))
    }

    /// Reserves the sequence, signs the batch (the keys of the list when nothing
    /// was signed since, then fresh keys for `offer`) and writes the merged set,
    /// the ledger entry and the raised signed counter in one transaction, before
    /// anything is sent.
    fn keep_new_batch(
        &self,
        node: &NodeInNetwork<'_>,
        start: Start,
        offer: Offer,
    ) -> Result<KeptBatch, RefillError> {
        let NodeInNetwork {
            network,
            node_peer_id,
        } = *node;
        let mut state = State::read(self)?;
        let held = state.prekeys().one_time_prekey_ids().len();
        let reserved = sequence::reserve(self, node_peer_id, start)?;
        let now = self.stamp_seconds();
        let listed = state.take_list(node_peer_id, reserved.own, now);
        let again = state
            .prekeys()
            .one_time_public_halves(&listed)
            .ok_or_else(|| RefillError::Profile(damaged()))?;
        // Wants one batch (spec 4.9.8); the cap cuts it to the room that is left.
        let count = match offer {
            Offer::Room => MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
            Offer::ListOnly => 0,
        };
        let batch_for = BatchFor {
            node_peer_id,
            count,
            sequence: reserved.sequence,
        };
        let (batch, private) = signed_batch_offering(self, &batch_for, held, &again)?;
        let private = (batch.one_time_prekeys.len() > again.len()).then_some(private);
        let entry = (!batch.one_time_prekeys.is_empty()).then(|| {
            let kept = CustodyBatch {
                sequence: batch.sequence,
                ids: batch.one_time_prekeys.iter().map(|key| key.id).collect(),
                confirmed: false,
                signed: Some(batch.clone()),
                resent: false,
            };
            (node_peer_id, now, kept)
        });
        state.merge_batch(private, entry, network)?;
        let signed = SignedFloor {
            bundle_version: reserved.floor.floor.bundle_version,
            batch_sequence: reserved.sequence,
        };
        state.commit(
            self,
            Some(&Raise {
                floor: &reserved.floor,
                signed,
            }),
        )?;
        let taken = match offer {
            Offer::Room => listed,
            Offer::ListOnly => Vec::new(),
        };
        Ok(KeptBatch { batch, taken })
    }

    /// The sealed set as it stands, with the bytes it was read from.
    fn held_for_refill(&self) -> Result<pigeon_store::private_prekeys::HeldPrekeys, RefillError> {
        self.vault
            .sealed_prekeys(
                &self.database,
                self.signer().registration_id(),
                self.crypto_device_id(),
            )?
            .ok_or(RefillError::NoHeldPrekeys)
    }

    /// Reads the records, changes them with `change` and writes them in one
    /// transaction, reading again when another task wrote one meanwhile.
    fn settle(&self, change: impl Fn(&mut State)) -> Result<(), RefillError> {
        for _ in 0..SWAP_ROUNDS {
            let mut state = State::read(self)?;
            change(&mut state);
            between_read_and_replace();
            match state.commit(self, None) {
                Err(RefillError::Profile(ProfileError::PublicationChanged)) => {}
                result => return result,
            }
        }
        Err(RefillError::HeldPrekeysContended)
    }
}

/// Runs between reading the records and writing them, so a test can make
/// another handle write in that gap. Nothing in a release build.
#[cfg(test)]
fn between_read_and_replace() {
    tests::run_between_read_and_replace_hook();
}

/// Nothing happens between the read and the write outside tests.
#[cfg(not(test))]
const fn between_read_and_replace() {}

/// `held` with the private halves of a new batch added after its keys. The two
/// refusals of the merge are their own errors; a refused merge changes nothing
/// (`PrivatePrekeys::add_one_time_prekeys` is all or nothing).
fn merge(held: &mut PrivatePrekeys, private: PrivateOneTimePrekeys) -> Result<(), RefillError> {
    held.add_one_time_prekeys(private).map_err(merge_refusal)
}

/// The error of a refused merge.
#[expect(clippy::wildcard_enum_match_arm, reason = "CryptoError: rest is kept")]
fn merge_refusal(error: CryptoError) -> RefillError {
    match error {
        CryptoError::TooManyOneTimePrekeys => RefillError::OverCap,
        CryptoError::DuplicateOneTimePrekeyId => RefillError::RepeatedId,
        other => RefillError::Crypto(other),
    }
}

#[cfg(test)]
mod tests;
