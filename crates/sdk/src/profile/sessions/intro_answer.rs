// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to an accepted correspondent's message from the intro
//! queue (spec section 4.5.5, way 2, third bullet; section 4.5.8, "A contact
//! that lost its grant"; state-table row W10, the trigger that row G13 heals
//! through): bound B1 and the one function that runs the answer. The token, the
//! refusal of row W10 and the port the answer goes out on are the gate's
//! (`devices/grants/gate/answer.rs`); this module is above `devices` because it
//! seals on a stored session.
//!
//! **The answer** ([`Profile::answer_intro`]), in order; the first step that
//! fails ends it, unmarked and with nothing logged:
//!
//! 1. row W10 for the answer, [`Profile::intro_answer_refusal`], which composes
//!    the checks of `gate.rs`:
//!    another account, an accepted correspondent, the network listed by its
//!    held verified `IdentityDoc`, a mailbox of this device there; no key is
//!    opened and no node is asked before it passed;
//! 2. bound B1: at most one answer per (sender device address, network, own
//!    registration version) per profile open, in memory only. The version is
//!    read from the store now, never from a copy a receiver holds, so a
//!    rotation in this open allows one answer more. A key that is answered, or
//!    whose answer is running on another receiver, ends the answer. Without B1
//!    two devices whose grants both fail would answer each other forever;
//! 3. with a grant of the device in the network: one grant-only blob of class
//!    `MailboxPut` sealed on the session stored for the device (never a new
//!    one: no bundle, no one-time prekey) and one `Put`. `DENIED` goes on to
//!    step 4; any other failure ends the answer;
//! 4. one grant-only blob of class `IntroQueue`, sealed the same way, and one
//!    `ReserveIntro` with `PutIntro` into the device's intro queue;
//! 5. once a node stored a blob, the key of step 2 is marked. A blob no node
//!    stored is not marked, so the next message of the device is answered.
//!
//! Each seal is the one send path (`device_send/rounds.rs`), with its rules R4
//! (the holder re-read in the transaction of its commit), its send gate and its
//! grant offer. The two classes need two seals (spec section 4.5.8, "Padding of
//! intro blobs"); a seal that is not delivered is one skipped ratchet step for
//! the peer. The answer reads no own mailbox and never fails a poll.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use pigeon_core::payload::SizeClass;
use pigeon_crypto::{clock::Clock, identity_records::device_list::RemoteDevice};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_store::received_grants::SenderDeviceAddress;

use super::device_send::Sealed;
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    mailbox_vault,
    port::DirectoryNode,
    profile::{
        Profile,
        devices::grants::{
            gate::{AnswerNode, IntroAnswer},
            send::SendContent,
        },
        directory::address::sender_address,
    },
};

/// The key of bound B1: one answer per sender device, network and own
/// registration version.
#[derive(Clone, PartialEq, Eq, Hash)]
struct AnswerKey {
    sender: SenderDeviceAddress,
    network: NetworkId,
    version: u64,
}

/// Bound B1 for one open of the profile, in memory only and empty at every
/// open: held by the profile, so a second receiver of the same open shares it.
/// No `Debug`, `Clone` or `Serialize`: it names correspondents.
#[derive(Default)]
pub(in crate::profile) struct IntroAnswers(Mutex<Keys>);

/// What [`IntroAnswers`] keeps, behind one lock.
#[derive(Default)]
struct Keys {
    /// The keys a node stored an answer for.
    stored: HashSet<AnswerKey>,
    /// The keys an answer is running for.
    running: HashSet<AnswerKey>,
}

/// The right to answer one key, taken by [`IntroAnswers::begin`]. Dropped
/// without [`AnswerTurn::stored`] (a refused delivery, or a poll that was
/// dropped), it leaves the key unmarked.
struct AnswerTurn<'answers> {
    answers: &'answers IntroAnswers,
    key: AnswerKey,
}

impl IntroAnswers {
    /// The turn of `key`, or `None` when it was answered in this open or an
    /// answer for it is running. A poisoned lock reads as answered: no answer.
    fn begin(&self, key: AnswerKey) -> Option<AnswerTurn<'_>> {
        let mut keys = self.0.lock().ok()?;
        if keys.stored.contains(&key) || !keys.running.insert(key.clone()) {
            return None;
        }
        Some(AnswerTurn { answers: self, key })
    }
}

impl AnswerTurn<'_> {
    /// A node stored the answer: the key is marked for the rest of the open.
    fn stored(self) {
        if let Ok(mut keys) = self.answers.0.lock() {
            keys.stored.insert(self.key.clone());
        }
    }
}

impl Drop for AnswerTurn<'_> {
    fn drop(&mut self) {
        if let Ok(mut keys) = self.answers.0.lock() {
            keys.running.remove(&self.key);
        }
    }
}

impl Profile {
    /// Answers the message the token `answer` stands for with one grant-only
    /// send of this device's mailbox grant in `network`, the network of the
    /// mailbox the receiver reads (module documentation). `directory` is the
    /// receiver's class N directory connection, `node` its class N connection.
    /// Nothing is returned and nothing is logged: an answer that cannot go is
    /// dropped, and the next intro message of the device tries again.
    pub(in crate::profile) async fn answer_intro<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        (account, clock): (&DeviceAccount, &Arc<dyn Clock>),
        (answer, network): (IntroAnswer, &NetworkId),
        node: &mut dyn AnswerNode,
    ) {
        let sender = answer.into_sender();
        if !matches!(self.intro_answer_refusal(&sender, network), Ok(Ok(()))) {
            return;
        }
        let Some(turn) = self.begin_intro_answer(&sender, network) else {
            return;
        };
        let Ok(grant) = self.held_grant(&sender, network) else {
            return;
        };
        let seal = |class| {
            (
                account,
                &sender,
                SendContent::grant_only(network, class),
                clock,
            )
        };
        if let Some(grant) = grant {
            let Some(blob) = self
                .seal_answer(directory, seal(SizeClass::MailboxPut))
                .await
            else {
                return;
            };
            let Ok(permit) = self.refuse_sending_when_removed() else {
                return;
            };
            match node
                .put(grant.mailbox_id(), blob, grant.write_key(), permit.into())
                .await
            {
                Ok(()) => return turn.stored(),
                Err(SdkError::Transport(TransportError::Rejected(ErrorCode::Denied))) => {}
                Err(_) => return,
            }
        }
        let Some(blob) = self
            .seal_answer(directory, seal(SizeClass::IntroQueue))
            .await
        else {
            return;
        };
        let Ok(permit) = self.refuse_sending_when_removed() else {
            return;
        };
        if node.send_intro(&sender, blob, permit).await.is_ok() {
            turn.stored();
        }
    }

    /// Step 2 of the answer: the turn of the key of `sender` in `network` at the
    /// registration version of this device's mailbox there, read from the
    /// store now. The mailbox is dropped at once: only the version is kept.
    fn begin_intro_answer(
        &self,
        sender: &RemoteDevice,
        network: &NetworkId,
    ) -> Option<AnswerTurn<'_>> {
        let version = mailbox_vault::load_mailbox(&self.database, &self.root_key, network)
            .ok()??
            .registration_version();
        self.intro_answers.begin(AnswerKey {
            sender: sender_address(sender.account_id(), sender.key()),
            network: network.clone(),
            version,
        })
    }

    /// One grant-only blob of the content for `holder`, sealed on the session
    /// stored for it, or `None` when none may be sealed there.
    async fn seal_answer<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        (account, holder, content, clock): (
            &DeviceAccount,
            &RemoteDevice,
            SendContent<'_>,
            &Arc<dyn Clock>,
        ),
    ) -> Option<Vec<u8>> {
        let sealed = self
            .seal_on_stored_session(account, directory, holder, &content, Arc::clone(clock))
            .await;
        match sealed {
            Ok(Sealed::Blob(blob)) => Some(blob),
            Ok(Sealed::NoStoredSession) | Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Bound B1 alone: the keys, the running turn and the mark.

    use pigeon_proto::identity_records::NetworkId;
    use pigeon_store::received_grants::{
        SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash,
    };

    use super::{AnswerKey, IntroAnswers};

    fn key(device: u8, network: &[u8], version: u64) -> AnswerKey {
        AnswerKey {
            sender: SenderDeviceAddress::from_parts(
                SenderAccountId([1; 32]),
                SenderDeviceKeyHash([device; 32]),
            ),
            network: NetworkId::new(network.to_vec()).unwrap(),
            version,
        }
    }

    #[test]
    fn a_stored_answer_marks_its_key_for_the_rest_of_the_open() {
        let answers = IntroAnswers::default();

        answers.begin(key(1, b"public", 2)).unwrap().stored();

        assert!(answers.begin(key(1, b"public", 2)).is_none());
    }

    #[test]
    fn an_answer_no_node_stored_leaves_its_key_free() {
        let answers = IntroAnswers::default();

        drop(answers.begin(key(1, b"public", 2)).unwrap());

        assert!(answers.begin(key(1, b"public", 2)).is_some());
    }

    #[test]
    fn a_running_answer_holds_its_key_until_it_ends() {
        let answers = IntroAnswers::default();
        let running = answers.begin(key(1, b"public", 2)).unwrap();

        let second = answers.begin(key(1, b"public", 2));

        assert!(second.is_none(), "one answer at a time per key");
        drop(running);
        assert!(answers.begin(key(1, b"public", 2)).is_some());
    }

    #[test]
    fn another_device_network_or_version_is_another_key() {
        let answers = IntroAnswers::default();
        answers.begin(key(1, b"public", 2)).unwrap().stored();

        for other in [
            key(2, b"public", 2),
            key(1, b"private", 2),
            key(1, b"public", 3),
        ] {
            assert!(answers.begin(other).is_some());
        }
    }
}
