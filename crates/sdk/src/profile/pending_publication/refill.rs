// SPDX-License-Identifier: AGPL-3.0-only
//! The refill of the one-time prekey pool of the intro node when the app opens
//! (spec 3.2, "Prekey refresh"; ADR 0014 section 2.6.1): one batch per open, the
//! room under the cap of held private keys (a batch of no keys when there is
//! none), never on a timer, never deleting a held key to make room.
//!
//! One refill, in order: no publication in progress and the device not
//! removed; a batch kept unconfirmed for this node is marked sent again and sent
//! as the same bytes; the sequence is reserved (`sequence`); the new batch is
//! drawn and signed, and the merged set, the ledger entry and the signed counter
//! are written in one transaction; only then the batch leaves. The new batch
//! offers the keys the node's list holds first (when nothing was signed since),
//! then fresh keys for the room. What the answer means is in `outcome`: no
//! answer frees a key, so a refusing node cannot make the device draw new ids
//! again; an answer confirms the batch and stamps the keys it shows gone
//! (`custody`), a refusal lists the keys of a first request, `STALE` signs the
//! same keys once more above the floor it reports, and an answer that proves
//! nothing keeps the keys and the signed bytes to be sent again first. A node
//! that stayed silent for 30 days is stamped by `silent`, after the refills of
//! the open.

use std::cell::RefCell;

use pigeon_crypto::{
    error::CryptoError,
    prekeys::{MAX_HELD_ONE_TIME_PREKEYS, PrivateOneTimePrekeys, PrivatePrekeys},
};
use pigeon_proto::{
    directory::{PrekeyBatch, limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH},
    identity_records::NetworkId,
};
use pigeon_store::error::StoreError;

use super::{
    PublicationState,
    custody::{CustodyBatch, damaged},
    new_batch::{BatchFor, signed_batch_offering},
    signed_floor::SignedFloor,
};
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::SdkError,
    port::DirectoryNode,
    profile::{NodeFaultCause, Profile, ProfileError},
};

mod outcome;
mod sequence;
mod silent;
mod state;

use outcome::{Origin, Transmitted, transmit};
pub(super) use sequence::FIRST_SIGNED;
use sequence::Start;
#[cfg(test)]
pub(crate) use silent::take_settled_calls;
use state::{Raise, State};

/// How many times a write of the records is tried again after another handle
/// replaced one of them between the read and the write.
const HELD_ATTEMPTS: usize = 3;

/// What a new batch carries besides the keys the list of the node holds.
#[derive(Clone, Copy)]
enum Offer {
    /// Fresh keys for the room under the cap.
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
    /// ledger is damaged, or another handle changed them.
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
    /// Another handle took the next sequence every time it was tried.
    #[error("the batch sequence of this node kept changing")]
    SequenceContended,
    /// Another handle replaced the held set every time it was tried.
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

/// What a refill did: the batch it sent last and the node's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refilled {
    /// How many keys the batch carried (0 when the device holds the most keys).
    pub(crate) keys: usize,
    /// What the node reported for it.
    pub(crate) receipt: PrekeyReceipt,
}

/// A refill and whether it reached a node: `reached` is true once a batch was
/// handed to the node's connection, whatever the node answered, and false for a
/// refill that stopped before (a removed device, a publication in progress, a
/// refusal of the local records). The step of the receiver stamps the silent
/// nodes only when it is true.
#[derive(Debug)]
pub(crate) struct Attempt {
    /// A batch was handed to the node's connection.
    pub(crate) reached: bool,
    /// What the refill did.
    pub(crate) result: Result<Refilled, RefillError>,
}

#[cfg(test)]
impl Attempt {
    /// The attempt of a test double that sends nothing: no node reached, no key.
    pub(crate) const fn nothing_sent() -> Self {
        Self {
            reached: false,
            result: Ok(Refilled {
                keys: 0,
                receipt: PrekeyReceipt {
                    stored: 0,
                    rejected: 0,
                },
            }),
        }
    }
}

/// How many keys a refill makes for a device that holds `held` private keys:
/// the room under the cap of held keys, and at most one batch (spec 4.9.8).
pub(super) fn top_up_count(held: usize) -> usize {
    MAX_HELD_ONE_TIME_PREKEYS
        .saturating_sub(held)
        .min(MAX_ONE_TIME_PREKEYS_PER_PUBLISH)
}

impl Profile {
    /// Sends the batch kept unconfirmed for the node of `directory`, if any,
    /// and then a new batch of the room under the cap (the module
    /// documentation gives the order). The node's ledger entry is attributed to
    /// `network` before anything is sent to it.
    ///
    /// The result is an [`RefillError`] on failure. A failure before the send
    /// leaves no key of this refill held but a burned sequence or id; a failure
    /// that proves nothing leaves the keys and the signed bytes for the next
    /// refill.
    pub(crate) async fn refill_one_time_prekeys<N: DirectoryNode>(
        &self,
        network: &NetworkId,
        directory: &mut DirectoryClient<N>,
    ) -> Attempt {
        let mut reached = false;
        let result = self
            .refill_reaching(network.as_bytes(), directory, &mut reached)
            .await;
        Attempt { reached, result }
    }

    /// The refill of [`Self::refill_one_time_prekeys`]; sets `reached` when a
    /// batch is handed to the node.
    async fn refill_reaching<N: DirectoryNode>(
        &self,
        network: &[u8],
        directory: &mut DirectoryClient<N>,
        reached: &mut bool,
    ) -> Result<Refilled, RefillError> {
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
        let mut start = Start::Next;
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
            start = Start::AfterStale(current);
        }
        self.send_new((network, &node_peer_id), directory, start, reached)
            .await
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
    /// request that was answered `STALE` is signed again with the same keys.
    async fn send_new<N: DirectoryNode>(
        &self,
        (network, node_peer_id): (&[u8], &[u8]),
        directory: &mut DirectoryClient<N>,
        mut start: Start,
        reached: &mut bool,
    ) -> Result<Refilled, RefillError> {
        let mut offer = Offer::Room;
        loop {
            let kept = self.keep_new_batch((network, node_peer_id), start, offer)?;
            let keys = kept.batch.one_time_prekeys.len();
            let origin = Origin::First { taken: &kept.taken };
            match transmit(self, directory, node_peer_id, kept.batch, origin, reached).await? {
                Transmitted::Answered(receipt) => return Ok(Refilled { keys, receipt }),
                Transmitted::Stale {
                    current,
                    first_request,
                } if matches!(start, Start::Next) => {
                    start = Start::AfterStale(current);
                    if first_request {
                        offer = Offer::ListOnly;
                    }
                }
                Transmitted::Stale { .. } => {
                    return Err(RefillError::NodeFault(NodeFaultCause::StaleAfterResign));
                }
                Transmitted::Refused(error) => return Err(SdkError::from(error).into()),
            }
        }
    }

    /// Reserves the sequence, signs the batch (the keys of the list when nothing
    /// was signed since, then fresh keys for `offer`) and writes the merged set,
    /// the ledger entry and the raised signed counter in one transaction, before
    /// anything is sent.
    fn keep_new_batch(
        &self,
        (network, node_peer_id): (&[u8], &[u8]),
        start: Start,
        offer: Offer,
    ) -> Result<KeptBatch, RefillError> {
        let mut state = State::read(self)?;
        let held = state.prekeys().one_time_prekey_ids().len();
        let reserved = sequence::reserve(self, node_peer_id, start)?;
        let now = self.custody_time();
        let listed = state.take_list(node_peer_id, reserved.own, now);
        let again = state
            .prekeys()
            .one_time_public_halves(&listed)
            .ok_or_else(|| RefillError::Profile(damaged()))?;
        let count = match offer {
            Offer::Room => top_up_count(held),
            Offer::ListOnly => 0,
        };
        let batch_for = BatchFor {
            node_peer_id,
            count,
            sequence: reserved.sequence,
        };
        let (batch, private) = signed_batch_offering(self, &self.account_id, &batch_for, &again)?;
        let private = (count > 0).then_some(private);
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
        pigeon_store::private_prekeys::load_with_seal(
            &self.database,
            &self.root_key,
            self.device().registration_id(),
            self.device_id(),
        )?
        .ok_or(RefillError::NoHeldPrekeys)
    }

    /// Reads the records, changes them with `change` and writes them in one
    /// transaction, reading again when another handle wrote one meanwhile.
    fn settle(&self, change: impl Fn(&mut State)) -> Result<(), RefillError> {
        for _ in 0..HELD_ATTEMPTS {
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
