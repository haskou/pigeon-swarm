// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history through the public API of the store, on a real
//! `SQLCipher` profile: a conversation is read back page by page, newest first;
//! a message never shows in another conversation; the generic writers refuse the
//! namespace; a conversation and a profile take their history with them. The
//! damaged and planted rows are in the unit tests of the module, which can plant
//! them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod bound;
mod conversations;
mod conversations_cost;
mod deletion;
mod page_key_checks;
mod paging;
mod retention;
mod states;
pub(crate) mod support;
mod unlock;
