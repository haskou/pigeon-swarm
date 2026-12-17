// SPDX-License-Identifier: AGPL-3.0-only
//! A rotation or a removal closes the stream of the mailbox; nothing else does
//! (ADR 0036 rule 8).

use std::sync::Arc;

use crate::{
    config::NotifyLimits,
    connection_gate::{SourceKeys, SourcePrefix},
    notify::{Admitted, ClosingRegistry, NoticeKey, NotifyHub},
    registration::Admission,
    registry::{
        MailboxRegistry, MemoryMailboxRegistry, RegisterOutcome,
        tests::{Owner, open},
    },
};

struct Fixture {
    registry: ClosingRegistry,
    stream: Admitted,
    owner: Owner,
    admission: Admission,
}

/// A registry with the mailbox of `owner` registered at version 1 and a stream
/// held for it.
fn fixture() -> Fixture {
    let hub = NotifyHub::new(NotifyLimits::new(Some(4), 8, 8).unwrap());
    let owner = Owner::new();
    let registry = ClosingRegistry::new(Arc::new(MemoryMailboxRegistry::new()), hub.clone());
    let admission = open(4);
    assert_eq!(
        registry.register(&owner.record(1), admission).unwrap(),
        RegisterOutcome::Registered
    );
    let stream = hub
        .admit(
            NoticeKey::Mailbox(owner.id()),
            SourceKeys::single_level(SourcePrefix::V4(1)),
        )
        .unwrap();
    Fixture {
        registry,
        stream,
        owner,
        admission,
    }
}

#[test]
fn a_higher_version_that_replaces_the_record_closes_the_stream() {
    let fixture = fixture();
    let outcome = fixture
        .registry
        .register(&fixture.owner.record(2), fixture.admission)
        .unwrap();
    assert_eq!(outcome, RegisterOutcome::Updated);
    assert!(fixture.stream.signal.is_closed());
}

#[test]
fn the_same_record_again_closes_nothing() {
    let fixture = fixture();
    let held = fixture
        .registry
        .registration(&fixture.owner.id())
        .unwrap()
        .unwrap();
    let outcome = fixture.registry.register(&held, fixture.admission).unwrap();
    assert_eq!(outcome, RegisterOutcome::AlreadyRegistered);
    assert!(!fixture.stream.signal.is_closed());
}

#[test]
fn a_record_the_registry_refuses_closes_nothing() {
    let fixture = fixture();
    // Version 1 again with other bytes: refused, the held record stays.
    let outcome = fixture
        .registry
        .register(&fixture.owner.record(1), fixture.admission)
        .unwrap();
    assert!(
        matches!(outcome, RegisterOutcome::Refused(_)),
        "{outcome:?}"
    );
    assert!(!fixture.stream.signal.is_closed());
}

#[test]
fn a_removal_closes_the_stream_and_the_removal_of_nothing_does_not() {
    let fixture = fixture();
    assert!(!fixture.registry.remove(&Owner::new().id()).unwrap());
    assert!(!fixture.stream.signal.is_closed());
    assert!(fixture.registry.remove(&fixture.owner.id()).unwrap());
    assert!(fixture.stream.signal.is_closed());
}

#[test]
fn the_registry_answers_through_the_decorator_as_before() {
    let fixture = fixture();
    let id = fixture.owner.id();
    assert!(fixture.registry.registration(&id).unwrap().is_some());
    assert_eq!(fixture.registry.mailbox_count().unwrap(), 1);
    fixture.registry.remove(&id).unwrap();
    assert!(fixture.registry.registration(&id).unwrap().is_none());
    assert_eq!(fixture.registry.mailbox_count().unwrap(), 0);
    assert!(matches!(
        fixture.registry.floor(&id).unwrap(),
        crate::registry::StoredFloor::Tombstone { highest_version: 1 }
    ));
}
