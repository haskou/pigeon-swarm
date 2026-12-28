// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a node has the account. A node is asked before it becomes the entry
//! node; the node of the account is asked after the first open that failed, when
//! the inbox opens, and then at most once an hour.
//!
//! An account is published on one node and cannot be published on a second one
//! yet. So a node that does not have it gets no messages for it, and the client
//! takes no such node without a word. The refusal, the question and the notice are
//! a bound for that time only: this module, `backend::account_at`,
//! `backend::chat::account_at`, `model::account_at`, `model::shell::node_account`,
//! `model::shell::nodes::account`, `screens::account_question` and the messages
//! `node-account-*` go together once an account can be published on a second
//! node.
//!
//! The word of a node is no proof: the records of an account are public, so a node
//! can say that it has one that it does not serve, or that it does not have one.

/// What asking a node for the account came to, for a node that is to become the
/// entry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountAt {
    /// The node has the account.
    Held,
    /// The node does not have the account. The other nodes of the account were
    /// asked then.
    NotHeld(Elsewhere),
    /// No usable answer, or an open account whose own node is not known to
    /// serve yet. It never means that a node does not have the account.
    NotChecked,
}

/// Whether another node still serves the account that the asked one does not
/// have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Elsewhere {
    /// One does: the new node is not saved.
    Serves,
    /// One that had it does not answer now.
    NotServing,
    /// No other node of the account is known.
    NoneKnown,
    /// Each known one said that it does not have the account.
    NeitherHas,
}

/// What the node of the open session said about the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnNodeSays {
    /// It has the account.
    Held,
    /// It does not have the account.
    NotHeld,
}
