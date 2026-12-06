// SPDX-License-Identifier: AGPL-3.0-only
//! The write order of the key files under a crash at every step (ADR 0008
//! section 2.10): the creation of a profile ([`KeyFiles::create`]), the
//! re-wrap of its root key ([`KeyFiles::replace_root_key`]) and a kind change
//! ([`KeyFiles::change_kind`]).
//!
//! A crash is a file operation that fails without happening and after which
//! nothing else runs, so a crash before step `n` is also the crash right
//! after step `n - 1`; with the run that does not crash, the table of every
//! test covers each point of the order. A crash inside one operation is the
//! platform's: every write is a synced temporary renamed or hard-linked into
//! place, so the file holds either its old or its new bytes
//! (`pigeon_platform::key_files`). The steps of the attempt list of kind
//! `0x10` are crashed in `key_file_attempts`.
//!
//! `exclusive_create` shows the exclusive create the order relies on: a key
//! file that the read before a creation missed is still never overwritten.
//!
//! As in `key_files`, the wrapped root keys are structurally valid wraps whose
//! sealed part is never opened: these tests are about files and their order.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod creation;
mod exclusive_create;
mod kind_change;
mod root_key_replacement;
mod support;
