// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the room the history takes.

use super::{AccountKey, PortFuture};
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};

/// What the shell asks about the room the history takes: the deletion of one
/// chat, how full the history is, and its retention.
pub trait HistoryPort {
    /// Deletes the whole history of the chat with `account` from this device
    /// only. The contact keeps its own copy and is told nothing; the chat and
    /// the contact stay.
    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>>;

    /// How full the history of this device is, and the retention that is set.
    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>>;

    /// Sets the retention: `Some` keeps the newest messages of each chat and
    /// deletes the older ones now and again later, `None` keeps every
    /// message.
    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>>;
}
