// SPDX-License-Identifier: AGPL-3.0-only
//! The head records of the message requests in a real `SQLCipher` database: the canonical form of
//! the head, its name, the writers and the removal. The eviction, the delete of a request the user
//! chose and the delete of a contact are in `eviction`, `delete` and `removal`; the list of the
//! open requests is in `listing`, and the setting that refuses strangers in `setting`. The accounts
//! are real (`fixtures`), because the removal derives the account of a request from its stored
//! contact.

mod codec;
mod delete;
mod eviction;
pub(crate) mod fixtures;
mod listing;
mod records;
mod removal;
mod setting;
mod worst;
