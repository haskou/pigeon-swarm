// SPDX-License-Identifier: AGPL-3.0-only
//! What a message that carried a write grant hands out (ADR 0021 section 2.5;
//! spec section 4.5.5). The core inbox decrypts, binds, unpads and reads the
//! payload envelope; a grant body that is not exactly one record refuses the
//! whole message there. The grant goes to the gate (`gate.rs`, rows G1, G2),
//! which keeps, holds or drops it: what leaves the inbox is [`Received`], never
//! a grant. A failed check drops it, writes and logs nothing; the next message
//! or the intro path carries it again. A received message never makes its
//! sender an accepted correspondent.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_core::{account::Account, inbox::OpenOutcome, payload::BlobSource};
use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use zeroize::Zeroizing;

use super::gate::{AnswerNode, GrantSource, Held, HeldGrant, IntroAnswer};
use crate::{
    device_account::DeviceAccount,
    profile::{
        AckDue, AckQueuer, HistoryWriteError, Profile, Replies, SpentListFetch,
        pending_publication::Attempt,
        sessions::owed_acks::{Found, IdState, ShownId},
    },
};

/// What one blob of the own mailbox came to once the normal handler opened it:
/// the text of a message, with its sender only when this open confirmed it, or
/// a control message, which no history, user interface, event or binding shows.
/// A write grant never leaves in it.
pub(crate) enum Received {
    /// A message whose sender a `DeviceList` served in this open confirmed
    /// (`pigeon_core::send::fetched_lists`, the receive side): its text, wiped on
    /// drop, the confirmed device, and why its history row was not written
    /// (`None`: it was, or this is a message that is no conversation's, a
    /// sibling's).
    Message(
        Zeroizing<Vec<u8>>,
        ConfirmedSender<SpentListFetch>,
        Option<HistoryWriteError>,
    ),
    /// A message whose sender no list served in this open confirmed: its text,
    /// wiped on drop, and no sender. It is shown with no sender name (ADR 0002
    /// section 2.10, R7 receive side).
    Unconfirmed(Zeroizing<Vec<u8>>),
    /// A control message (grant-only): nothing to show.
    Control,
}

/// No content in a test failure message: the text is message content.
#[cfg(test)]
impl std::fmt::Debug for Received {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Message(..) => "Message(..)",
            Self::Unconfirmed(_) => "Unconfirmed(..)",
            Self::Control => "Control",
        })
    }
}

#[cfg(test)]
impl Received {
    /// The text of a message, confirmed or not, for the tests that expect one.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Message(text, ..) | Self::Unconfirmed(text) => text,
            Self::Control => panic!("a message was expected, a control message arrived"),
        }
    }

    /// The device that confirmed the sender, `None` for an unconfirmed message
    /// or a control message.
    pub(crate) fn confirmed_sender(
        &self,
    ) -> Option<&pigeon_crypto::identity_records::device_list::RemoteDevice> {
        match self {
            Self::Message(_, sender, _) => Some(sender.as_ref()),
            Self::Unconfirmed(_) | Self::Control => None,
        }
    }
}

/// The class N directory connection of a receiver, behind an object-safe seam so
/// that the receiver keeps its type parameters. It does four duties, each a
/// trait reached by an accessor that answers `None` for a connection that does
/// not do it: keeping a held grant ([`GrantKeeper`]), answering an intro
/// ([`IntroAnswerer`]), keeping the prekeys ([`PrekeyUpkeep`]) and queueing
/// the acknowledgement of a delivered text ([`AckQueuer`]). A new duty adds one
/// trait and one accessor with that default, so no existing implementer
/// changes.
pub(crate) trait ReceiverDirectory: crate::own_recheck::OwnListLearner {
    /// The connection as the keeper of held grants, `None` when it keeps none.
    fn grants(&mut self) -> Option<&mut dyn GrantKeeper> {
        None
    }

    /// The connection as the answerer of intros, `None` when it answers none:
    /// a connection that cannot seal answers nothing and the token is dropped.
    fn intros(&mut self) -> Option<&mut dyn IntroAnswerer> {
        None
    }

    /// The connection as the keeper of the prekeys, `None` when it keeps none.
    fn prekeys(&mut self) -> Option<&mut dyn PrekeyUpkeep> {
        None
    }

    /// The connection as the queuer of acknowledgements, `None` when it queues
    /// none: a connection that cannot seal acknowledges nothing and the token
    /// is dropped.
    fn acks(&mut self) -> Option<&mut dyn AckQueuer> {
        None
    }
}

/// The duty of a [`HeldGrant`]: the one thing it is given to
/// (`device_send/grant_confirm.rs`).
pub(crate) trait GrantKeeper {
    /// Keeps or drops `held` on this connection after the receive-side R3.
    /// Nothing is returned and nothing fails: a grant that is not kept is gone.
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
        clock: &'call Arc<dyn Clock>,
        held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;
}

/// The duty of the directory of the answer an [`IntroAnswer`] stands for.
pub(crate) trait IntroAnswerer {
    /// Runs the grant-only answer of `answer` for `network` with this
    /// connection as the directory of its seal and `node` as its class N
    /// connection (`Profile::answer_intro`, `sessions/intro_answer.rs`). Nothing
    /// is returned and nothing fails.
    fn answer_intro<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        answer: IntroAnswer,
        network: &'call NetworkId,
        node: &'call mut dyn AnswerNode,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;
}

/// The duty of keeping the prekeys of this device at this connection's node.
pub(crate) trait PrekeyUpkeep {
    /// Keeps the prekeys for the open of `network` (`Profile::keep_prekeys`):
    /// the static step, then the refill of the one-time prekeys. It says
    /// whether a batch reached the node.
    fn keep_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>>;
}

impl Profile {
    /// Takes the grant out of `opened`, gives it to the gate (rows G1, G2) and
    /// returns what is left to hand out: the sender only with `standing`
    /// (`ListsFetched::confirm`), the grant when the gate held it for R3, and
    /// the replies minted for the device the open bound: the answer token for
    /// an intro-queue message (`from`) and the acknowledgement due for a text.
    /// A message with a confirmed sender is also written to the history of its
    /// conversation, here and nowhere else: the one place every contact message
    /// passes after the ratchet step was stored, and no message of the own
    /// account does.
    ///
    /// The id of a text is added to the seen message ids of its sender with its
    /// history row (`sessions/owed_acks.rs`), before the grant is stored or
    /// an acknowledgement it carries is applied. An id found present at that
    /// insert (two copies that raced past the lookup of the open) makes the
    /// message a duplicate: nothing is stored or handed out, and
    /// [`AlreadyShown`] carries the acknowledgement the copy is owed.
    ///
    /// An acknowledgement the message carries ends the copy it names only when
    /// that copy awaits it under the address of the device the open bound
    /// (`Profile::acknowledge_copy`); it is never shown or written to the
    /// history. A store that cannot write the move leaves the copy awaiting.
    pub(in crate::profile) fn received_holding(
        &self,
        mut opened: OpenOutcome,
        source: &GrantSource<'_>,
        from: BlobSource,
        standing: Option<ConfirmedSender<SpentListFetch>>,
    ) -> Result<(Received, Replies), AlreadyShown> {
        let grant = opened.take_write_grant();
        let provenance = opened.provenance();
        let acked = opened.delivery_ack().copied();
        let id = opened.message_id().copied();
        let sent_ms = opened.sender_time_ms();
        note_sender_time(&opened);
        let due = AckDue::minted(self, source.sender, id.as_ref());
        let entry = id
            .zip(sent_ms)
            .map(|(id, sent_ms)| ShownId::new(source.sender, id, sent_ms));
        let (received, state) = match self.recorded(Received::of(opened, standing), entry.as_ref())
        {
            Ok(recorded) => recorded,
            Err(found) => {
                return Err(AlreadyShown {
                    ack: found
                        .entry()
                        .and_then(|seen| AckDue::again(self, source.sender, id.as_ref(), seen)),
                });
            }
        };
        let granted = grant.is_some().then(|| *source.sender.account_id());
        let held = grant
            .and_then(|grant| self.receive_grant(provenance, source, grant))
            .map(Held::Correspondent);
        if let Some(acked) = acked
            && let Err(error) = self.acknowledge_copy(source.sender, &acked)
        {
            // The ratchet step is stored and the blob is not opened again: the copy stays
            // awaiting until its wait passes and it is sealed again.
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "an acknowledgement was opened and its move was not recorded; the copy stays awaiting"
            );
        }
        let replies = Replies {
            held,
            answer: IntroAnswer::minted(self, source.sender, from),
            // A text whose id could not be recorded has no entry to settle: it is shown and
            // not acknowledged.
            ack: due.filter(|_| state == IdState::Recorded),
            granted,
        };
        Ok((received, replies))
    }

    /// `received` with its history row written when it is a message of a
    /// confirmed sender: the text is kept whatever the write did, and a failed
    /// write rides beside it. The id of its text is added with the row, or alone
    /// for a text that has none; the entry that held the id is the error.
    fn recorded(
        &self,
        received: Received,
        id: Option<&ShownId<'_>>,
    ) -> Result<(Received, IdState), Found> {
        match received {
            Received::Message(text, sender, _) => {
                let written = self.record_received_text(&sender, &text, id);
                match written.id {
                    IdState::Present(found) => Err(found),
                    state @ (IdState::Unnamed | IdState::Recorded | IdState::Unrecorded) => {
                        Ok((Received::Message(text, sender, written.history), state))
                    }
                }
            }
            Received::Unconfirmed(text) => match self.record_shown_id(id) {
                IdState::Present(found) => Err(found),
                state @ (IdState::Unnamed | IdState::Recorded | IdState::Unrecorded) => {
                    Ok((Received::Unconfirmed(text), state))
                }
            },
            Received::Control => Ok((Received::Control, IdState::Unnamed)),
        }
    }
}

/// A message whose text a second insert of its id found shown already: what is owed for the
/// copy.
pub(in crate::profile) struct AlreadyShown {
    /// The acknowledgement of the copy, when an accepted correspondent's one is owed.
    pub(in crate::profile) ack: Option<AckDue>,
}

impl Received {
    /// What a message of the own account's sibling comes to: the same outcome
    /// as [`Profile::received_holding`] with no grant, because the grant of a
    /// sibling is the batch of row G5 and a write grant beside it is discarded
    /// here, not judged.
    pub(in crate::profile) fn without_grant(
        mut opened: OpenOutcome,
        standing: Option<ConfirmedSender<SpentListFetch>>,
    ) -> Self {
        drop(opened.take_write_grant());
        Self::of(opened, standing)
    }

    /// The outcome of the open `opened` once its grant was taken out: a control
    /// message, a message with its confirmed sender, or one with none.
    fn of(opened: OpenOutcome, standing: Option<ConfirmedSender<SpentListFetch>>) -> Self {
        match (opened.is_control(), standing) {
            (true, _) => Self::Control,
            (false, Some(sender)) => Self::Message(opened.plaintext, sender, None),
            (false, None) => Self::Unconfirmed(opened.plaintext),
        }
    }
}

/// Hands the sender time of an opened message to the hook a test armed
/// ([`seen_times::collect`]). Nothing happens in a release build: the time is never displayed or
/// kept.
#[cfg(test)]
fn note_sender_time(opened: &OpenOutcome) {
    seen_times::run(opened.sender_time_ms());
}

/// Nothing is observed outside tests.
#[cfg(not(test))]
const fn note_sender_time(_opened: &OpenOutcome) {}

/// The test hook that reads the sender time of each message this test thread opens.
#[cfg(test)]
pub(crate) mod seen_times {
    use std::{cell::RefCell, rc::Rc};

    use crate::hook_slot::{self, Armed, HookSlot};

    type TimeHook = Box<dyn FnMut(Option<u64>)>;

    /// The times a collecting hook saw, in the order the messages were opened.
    pub(crate) type SeenTimes = Rc<RefCell<Vec<Option<u64>>>>;

    thread_local! {
        /// What runs with the sender time of each opened message; empty unless a test arms it.
        static SEEN: HookSlot<TimeHook> = const { hook_slot::empty() };
    }

    pub(super) fn run(sent_ms: Option<u64>) {
        hook_slot::run(&SEEN, |hook| hook(sent_ms));
    }

    /// Arms the hook until the guard is dropped, and returns the times it saw, one per opened
    /// message in order: `None` for a control message.
    pub(crate) fn collect() -> (Armed<TimeHook>, SeenTimes) {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&seen);
        let armed = hook_slot::arm(
            &SEEN,
            Box::new(move |sent_ms| sink.borrow_mut().push(sent_ms)),
        );
        (armed, seen)
    }
}
