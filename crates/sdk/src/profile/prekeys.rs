// SPDX-License-Identifier: AGPL-3.0-only
//! The upkeep of this device's static prekey pair and the keys it holds, after
//! the first publication: the rotation of the pair (`rotation`, spec 3.2.1 rows
//! P1 to P4), the wipe of the retired keys (`wipe`, row P5), the keys held and
//! their ids (`held_prekeys`) and the status the user reads (`status`).
//!
//! The entries. The receiver calls [`Profile::keep_prekeys`] once a day, and an hour
//! after a step with no answer, from its first round that hands out nothing on, on its
//! directory connection: the static step, then the refill of the one-time pool. The
//! others need no node:
//! [`Profile::settle_cut_step`] of the receiver, which settles the bundle that a
//! step left on its way when nobody goes on with it, [`Profile::wipe_read_to_end`]
//! of the receiver, and [`Profile::check_late_wipe`] of the start of the messenger,
//! of the opening of an inbox and of the receiver.
//! An error of any of them is logged and fails no caller. The first publication,
//! its exits, the refill, the custody ledger and the retired list are in
//! `pending_publication`, which this module imports and which never imports this
//! module (ADR 0028 section 2.5.8).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_platform::error_chain::chain_text;

use super::{Profile, UseOfNetwork, pending_publication::Refill};
use crate::{
    directory::DirectoryClient,
    error::{TransportError, is_refusal},
    port::DirectoryNode,
};

mod held_prekeys;
mod rotation;
mod status;
mod wipe;

pub(in crate::profile) use held_prekeys::mark_held_ids_used;
pub(in crate::profile) use rotation::BundleOnItsWay;
#[cfg(test)]
pub(crate) use rotation::tests::planted;
pub use status::PublicationStatus;

/// How far the prekey step of one day came. It lives over calls: a call that is dropped leaves its
/// request out, and the next one goes on from here, so a cut makes no request of the step twice; only
/// a lost connection does: one time by itself (`was_repeated`), and once for each connection that the
/// receiver put in its place (`connection_was_lost`).
#[derive(Default)]
pub(crate) struct PrekeyStep {
    stage: Stage,
    /// A batch was handed to the connection of the node, whatever the node answered. Only then the
    /// silent nodes are stamped.
    reached: bool,
    /// A request of the step ended with no answer of the node.
    unanswered: bool,
    /// A stage was done once more after its connection was lost.
    was_repeated: bool,
}

/// The part of the step that is done next.
#[derive(Default)]
enum Stage {
    /// The static pair.
    #[default]
    Static,
    /// The refill of the one-time pool. The bundle of a retired pair is sent at every step, so with
    /// no memory of it a step that goes on would send it for ever and never reach the batch.
    Refill(Refill),
}

impl PrekeyStep {
    pub(crate) const fn reached(&self) -> bool {
        self.reached
    }

    pub(crate) const fn is_unanswered(&self) -> bool {
        self.unanswered
    }

    /// Another connection took the place of the one that the step used, whose answer never came.
    ///
    /// The node may have stored a batch that was out there. The refill begins again from its start,
    /// which marks the kept batch as sent before and only then sends it, so a refusal retires its
    /// keys. Sent on as a first request, a refusal would offer them to other senders once more.
    pub(crate) fn connection_was_lost(&mut self) {
        if matches!(self.stage, Stage::Refill(_)) {
            self.stage = Stage::Refill(Refill::default());
        }
    }

    /// A step that ended so.
    #[cfg(test)]
    pub(crate) fn ended_for_a_test(reached: bool, unanswered: bool) -> Self {
        Self {
            reached,
            unanswered,
            ..Self::default()
        }
    }

    /// A request ended with `error`: a refusal is an answer too. `true` when its stage is done once
    /// more at once, one time in a step: the connection was lost. The node closes one that opened no
    /// stream for some time, and on some lines the first request of the step meets that at every
    /// unlock, so without it a program that is never open for an hour would never publish a pair.
    fn is_repeated_after(&mut self, error: &TransportError) -> bool {
        if matches!(error, TransportError::Request(_)) && !self.was_repeated {
            self.was_repeated = true;
            return true;
        }
        self.unanswered |= !is_refusal(error);
        false
    }
}

impl Profile {
    /// Keeps the prekeys of this device at one node of the network of `used` for one day: the
    /// static step, then the refill of the one-time pool. A failed part is logged without a key and
    /// does not stop the next. A call that is dropped leaves the rest of `step` to the next one;
    /// each call reads the records again, so a device that was removed meanwhile sends nothing, and
    /// nothing is signed or sent once the use `used` is over. The part whose connection was lost is
    /// done once more, with the same bytes.
    pub(in crate::profile) async fn keep_prekeys<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        used: &UseOfNetwork,
        step: &mut PrekeyStep,
    ) {
        if matches!(step.stage, Stage::Static) {
            // Once more at most, so nothing that a node answers keeps the step here.
            for _ in 0..2 {
                let kept = self.keep_static_prekeys(directory, used).await;
                let failed = kept.unwrap_or_else(|error| {
                    tracing::warn!(error = %chain_text(&error), "the static prekeys were not kept");
                    None
                });
                if !failed.is_some_and(|error| step.is_repeated_after(&error)) {
                    break;
                }
            }
            step.stage = Stage::Refill(Refill::default());
        }
        // Once more at most here too.
        for _ in 0..2 {
            let Stage::Refill(refill) = &mut step.stage else {
                return;
            };
            let refilled = self
                .refill_one_time_prekeys(used, directory, refill, &mut step.reached)
                .await;
            let Err(error) = refilled else {
                return;
            };
            tracing::warn!(error = %chain_text(&error), "the one-time prekeys were not refilled");
            let error = error.of_the_wire();
            if !error.is_some_and(|error| step.is_repeated_after(error)) {
                return;
            }
            // From its start, so the batch that was lost is marked as sent before and a refusal of it
            // offers none of its keys again.
            step.stage = Stage::Refill(Refill::default());
        }
    }
}
