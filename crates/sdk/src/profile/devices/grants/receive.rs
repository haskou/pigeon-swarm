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
    profile::{Profile, pending_publication::Attempt},
};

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
