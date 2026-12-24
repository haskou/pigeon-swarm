// SPDX-License-Identifier: AGPL-3.0-only
//! The reserved record names: the one rule that every generic writer and
//! deleter of [`Database`](super::Database) and
//! [`Transaction`](super::Transaction) refuses a name that only the module of
//! its table writes (ADR 0028 section 2.1 rule 1). The namespaces are in ADR
//! 0011 section 2.6 (sessions) and section 2.6.7 (contact rows `contact.v1.`, contact
//! tombstones, kept nodes and the marks of the contacts that wrote), ADR 0028 section 2.10
//! (history), ADR 0021 section 2.6.2 (outbox and seen message ids) and ADR 0014 section 2.6.2
//! (message requests and seen base keys) and ADR 0021 section 2.5.3 (correspondents).
//!
//! A namespace is a prefix; the comparison is byte-exact. The crate-private
//! `RawRecords` does not call [`refuse`], so the module of a table still writes
//! its own names. Nothing is written or removed when it refuses.

use super::profile_format;
use crate::error::StoreError;
use crate::{
    contacts, correspondents, heard_from, history, kept_nodes, message_requests, outbox,
    seen_base_keys, seen_messages, sessions,
};

/// What a generic caller asks to do with a record name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    /// `put`, `put_if_absent` or `replace_if`.
    Write,
    /// `delete` or `delete_if_present`.
    Delete,
}

/// A prefix that is closed to the generic writers, and whether the generic
/// deleters may still remove the rows under it.
struct Namespace {
    prefix: &'static str,
    deletable: bool,
}

/// The sessions table is deletable here: its module removes its rows through
/// the public delete. The history goes only with its conversation, the
/// outbox only through its own module (ADR 0028 section 2.10, ADR 0021 section
/// 2.6.2), a contact row and a contact tombstone are written and removed only by `contacts`
/// (ADR 0011 section 2.6.7), a seen message id only by `seen_messages` (ADR 0021 section 2.6.2),
/// the head of a message request only by `message_requests` and a seen base key and its list only
/// by `seen_base_keys` (ADR 0014 section 2.6.2). The nodes kept with a contact are written and
/// removed only by `kept_nodes` (ADR 0011 section 2.6.7). A correspondent record, which authorizes
/// grants, is written and removed only by `correspondents` (ADR 0021 section 2.5.3), and the mark
/// that a contact wrote only by `heard_from` (ADR 0011 section 2.6.7).
const NAMESPACES: [Namespace; 11] = [
    Namespace {
        prefix: sessions::NAME_PREFIX,
        deletable: true,
    },
    Namespace {
        prefix: history::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: outbox::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: contacts::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: contacts::TOMBSTONE_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: seen_messages::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: message_requests::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: seen_base_keys::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: kept_nodes::RESERVED_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: correspondents::NAME_PREFIX,
        deletable: false,
    },
    Namespace {
        prefix: heard_from::RESERVED_PREFIX,
        deletable: false,
    },
];

/// Refuses `name` for `access` when it is the format record of the profile or
/// lies in a namespace closed to that access.
///
/// # Errors
///
/// [`StoreError::ReservedRecordName`], or the format error of the profile for
/// the name of its format record.
pub(super) fn refuse(name: &str, access: Access) -> Result<(), StoreError> {
    profile_format::refuse_format_name(name)?;
    let closed = NAMESPACES.iter().any(|namespace| {
        name.starts_with(namespace.prefix) && !(namespace.deletable && access == Access::Delete)
    });
    if closed {
        Err(StoreError::ReservedRecordName)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
