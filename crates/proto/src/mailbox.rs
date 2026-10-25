// SPDX-License-Identifier: AGPL-3.0-only
//! The shared mailbox identifier and its fixed lengths.
//!
//! This module held the wire types of `/pigeon/mailbox/0`. That protocol is
//! retired and gone (PS-585, ADR 0021 §2.12): no protocol id, no protobuf
//! package and no codec remain, and a dial to it fails as an unsupported
//! protocol. What stays is what the other crates share: [`MailboxId`], its
//! length and the [`ProtoError`] of a wrong length. The size limits of
//! `/pigeon/mailbox/1` are in [`crate::mailbox_v1::limits`].
//!
//! The two retired signing domains stay in [`crate::challenge`] (ADR 0001
//! \[A21\]).

pub use crate::{error::ProtoError, limits::MAILBOX_ID_BYTES, mailbox_id::MailboxId};
