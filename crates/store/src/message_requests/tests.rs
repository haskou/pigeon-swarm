// SPDX-License-Identifier: AGPL-3.0-only
//! The head records of the message requests in a real `SQLCipher` database: the canonical form of
//! the head, its name, the writers and the removal. The eviction and the delete of a
//! contact are in `eviction` and `removal`; the accounts are real (`fixtures`), because the
//! eviction derives the account of its victim from the stored contact.

mod codec;
mod eviction;
mod fixtures;
mod records;
mod removal;
mod worst;
