// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule of the reserved names: which name is refused for which access.

use super::{Access, refuse};
use crate::error::{ProfileFormatError, StoreError};

#[test]
fn every_closed_prefix_is_refused_to_a_writer() {
    for name in [
        "session.v1.x",
        "history.",
        "history.v1.n.a",
        "outbox.q.v1.x",
        "outbox.u.v1.x",
        "contact.v1.x",
        "contact.tombstone.v1.x",
        "seen-message.v1.s.x",
        "message-request.",
        "message-request.v1.a.x",
        "message-request.v1.k.x",
        "kept-nodes.v1.x",
        "correspondent.v1.x",
        "heard-from.v1.x",
        "trust.v1.x",
        "contact.device_notices.v1.x",
        "local-name.v1.x",
        "grant.v1.x",
    ] {
        assert_eq!(
            refuse(name, Access::Write),
            Err(StoreError::ReservedRecordName),
            "{name}"
        );
    }
}

#[test]
fn the_closed_namespaces_are_refused_to_a_deleter_and_the_sessions_are_not() {
    for name in [
        "history.",
        "history.v1.n.a",
        "outbox.",
        "outbox.t.v1.x",
        "outbox.u.v1.x",
        "contact.v1.x",
        "contact.tombstone.v1.x",
        "seen-message.v1.s.x",
        "message-request.",
        "message-request.v1.a.x",
        "message-request.v1.k.x",
        "kept-nodes.v1.x",
        "correspondent.v1.x",
        "heard-from.v1.x",
        "trust.v1.x",
        "contact.device_notices.v1.x",
        "local-name.v1.x",
        "grant.v1.x",
    ] {
        assert_eq!(
            refuse(name, Access::Delete),
            Err(StoreError::ReservedRecordName),
            "{name}"
        );
    }
    assert_eq!(refuse("session.v1.x", Access::Delete), Ok(()));
}

#[test]
fn a_name_that_only_looks_like_a_prefix_is_not_refused() {
    for name in [
        "session.v1",
        "History.v1.x",
        "xoutbox.",
        "outbox",
        "session.v10.x",
        "contact.tombstone.v10.x",
        "contact.v1",
        "contact.v2.x",
        "contact.tombstone.v1",
        "message-request",
        "Message-request.v1.a.x",
        "xmessage-request.v1.a.x",
        "kept-nodes.v1",
        "kept-nodes.v10.x",
        "correspondent.v1",
        "correspondent.v10.x",
        "heard-from.v1",
        "heard-from.v10.x",
        "trust.v1",
        "trust.v10.x",
        "contact.device_notices.v1",
        "contact.device_notices.v10.x",
        "local-name.v1",
        "local-name.v10.x",
        "grant.v1",
        "grant.v10.x",
    ] {
        assert_eq!(refuse(name, Access::Write), Ok(()), "{name}");
        assert_eq!(refuse(name, Access::Delete), Ok(()), "{name}");
    }
}

#[test]
fn the_format_record_is_refused_to_a_writer_and_a_deleter_with_its_own_error() {
    for access in [Access::Write, Access::Delete] {
        assert_eq!(
            refuse(super::profile_format::RECORD_NAME, access),
            Err(StoreError::ProfileFormat(
                ProfileFormatError::ReservedRecordName
            ))
        );
    }
}
