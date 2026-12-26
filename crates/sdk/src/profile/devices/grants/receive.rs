// SPDX-License-Identifier: AGPL-3.0-only
//! The duties of the class N directory connection of a receiver that belong to the grants and
//! the prekeys (ADR 0021 section 2.5): keeping a held grant ([`GrantKeeper`]), answering an
//! intro ([`IntroAnswerer`]) and keeping the prekeys ([`PrekeyUpkeep`]). The seam that joins them
//! to the acknowledgement duty and the message a receive hands out is `ReceiverDirectory` in
//! `sessions/first_message/received.rs`.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;

use super::gate::{AnswerNode, HeldGrant, IntroAnswer};
use crate::{
    device_account::DeviceAccount,
    profile::{PrekeyStep, Profile},
};

/// A [`HeldGrant`] that waits for the list of its giver, maybe over several calls. As little of the
/// secret as the grant shows: no `Debug`, `Clone` or `Serialize`.
pub(crate) struct GrantTurn {
    /// `None` once it was kept or dropped.
    pub(crate) held: Option<HeldGrant>,
    /// This turn took the one try of the address of its giver, so it may go on.
    pub(crate) took_the_try: bool,
}

impl GrantTurn {
    pub(crate) const fn new(held: HeldGrant) -> Self {
        Self {
            held: Some(held),
            took_the_try: false,
        }
    }

    /// Takes `other` in place of the grant that waits, when it came from the same device for the
    /// same network and is newer; the older of the two is dropped. Gives `other` back when it came
    /// from elsewhere.
    pub(crate) fn absorbs(&mut self, other: HeldGrant) -> Option<HeldGrant> {
        let Some(held) = self.held.as_ref().filter(|held| held.is_beside(&other)) else {
            return Some(other);
        };
        if other.is_newer_than(held) {
            self.held = Some(other);
        }
        None
    }
}

/// An answer that waits to be sealed and delivered, maybe over several calls.
pub(crate) struct PendingAnswer {
    pub(crate) token: IntroAnswer,
    /// The sealed answer and the version of the own registration that it carries. It is sealed
    /// once: a blob for each call would move the session on with each of them, and none would be
    /// the one that the call before left out.
    pub(crate) sealed: Option<(u64, Vec<u8>)>,
}

impl PendingAnswer {
    pub(crate) const fn new(token: IntroAnswer) -> Self {
        Self {
            token,
            sealed: None,
        }
    }
}

/// The duty of a [`HeldGrant`]: the one thing it is given to
/// (`device_send/grant_confirm.rs`).
pub(crate) trait GrantKeeper {
    /// Keeps or drops the grant of `turn` on this connection after the receive-side R3.
    /// Nothing is returned and nothing fails: a grant that is not kept is gone. A call that is
    /// dropped leaves the grant in `turn`, and the next one goes on.
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
        clock: &'call Arc<dyn Clock>,
        turn: &'call mut GrantTurn,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;
}

/// How a call for an answer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnswerEnd {
    /// It is stored at a node, or it cannot go.
    Over,
    /// It is sealed, and the connection of the intro queue is not free for it.
    NeedsNode,
}

/// The duty of the directory of the answer an [`IntroAnswer`] stands for.
pub(crate) trait IntroAnswerer {
    /// Runs the grant-only answer of `answer` for `network` with this
    /// connection as the directory of its seal and `node` as its class N
    /// connection (`Profile::answer_intro`, `sessions/intro_answer.rs`). Nothing
    /// fails, and an answer that cannot go is over. With no `node` the answer is
    /// sealed and stops there.
    fn answer_intro<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        answer: &'call mut PendingAnswer,
        network: &'call NetworkId,
        node: Option<&'call mut dyn AnswerNode>,
    ) -> Pin<Box<dyn Future<Output = AnswerEnd> + 'call>>;
}

/// The duty of keeping the prekeys of this device at this connection's node.
pub(crate) trait PrekeyUpkeep {
    /// Keeps the prekeys for the open of `network` (`Profile::keep_prekeys`):
    /// the static step, then the refill of the one-time prekeys. `step` says how
    /// far it came: a call that is dropped leaves the rest to the next one.
    fn keep_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        network: &'call NetworkId,
        step: &'call mut PrekeyStep,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;
}
