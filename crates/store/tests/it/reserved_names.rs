// SPDX-License-Identifier: AGPL-3.0-only
//! The generic writers and deleters of `Database` and `Transaction` refuse the
//! namespaces that only the module of a table writes and removes: the chat
//! history, the outbox, the contact rows and tombstones, the seen message ids, the message
//! requests, the accepted correspondents, the marks of the contacts that
//! wrote, the trust records, the device notices and the local names of the
//! contacts, and the received grants (ADR 0028 section 2.1 rule 1 and section
//! 2.10, ADR 0021 sections 2.5.3 and 2.6.2, ADR 0011 section 2.6.7, ADR 0014
//! section 2.6.2). One table
//! of the reserved names drives every case; a name that only looks like a
//! namespace is written and deleted. The sessions
//! namespace is in `transaction/sessions_table/reserved_names.rs`. Real
//! `SQLCipher` files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::mothers;
use pigeon_store::correspondents::trust;
use pigeon_store::error::StoreError;
use pigeon_store::{contact_device_notices, local_names, received_grants};

use crate::shared::Profile;

const RESERVED: StoreError = StoreError::ReservedRecordName;

/// One closed namespace: names the generic writers and deleters refuse, and
/// names next to it that they write and delete.
struct Namespace {
    label: &'static str,
    reserved: &'static [&'static str],
    neighbours: &'static [&'static str],
}

const NAMESPACES: [Namespace; 12] = [
    Namespace {
        label: "history",
        reserved: &[
            "history.v1.n.0000000000000000000000000000000000000000000000000000000000000000",
            "history.v1.total",
            "history.v1.i.00000000000000000000000000000000",
            "history.v1.0000000000000000000000000000000000000000000000000000000000000000.m.0000000000000000",
            "history.",
        ],
        neighbours: &[
            "history",
            "historyv1.x",
            "History.v1.x",
            "histor.v1.x",
            "a.history.x",
        ],
    },
    Namespace {
        label: "outbox",
        reserved: &[
            "outbox.q.v1.anything",
            "outbox.t.v1.anything",
            "outbox.",
            "outbox.future.v9.x",
        ],
        neighbours: &["OUTBOX.q.v1.x", "outbox", "xoutbox.q.v1.x"],
    },
    Namespace {
        label: "contact",
        reserved: &[
            "contact.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "contact.v1.",
            "contact.v1.tombstone",
        ],
        neighbours: &["contact.v1", "contact.v2.x", "Contact.v1.x"],
    },
    Namespace {
        label: "contact tombstone",
        reserved: &[
            "contact.tombstone.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "contact.tombstone.v1.",
        ],
        neighbours: &["contact.tombstone.v1", "Contact.tombstone.v1.x"],
    },
    Namespace {
        label: "seen message id",
        reserved: &[
            "seen-message.v1.s.anything",
            "seen-message.v1.o.anything",
            "seen-message.v1.n.anything",
            "seen-message.v1.total",
            "seen-message.v1.w.anything",
            "seen-message.v1.g",
            "seen-message.v1.wn",
            "seen-message.",
            "seen-message.future.v9.x",
        ],
        neighbours: &[
            "seen-message",
            "Seen-message.v1.total",
            "seen_message.v1.total",
            "xseen-message.v1.total",
        ],
    },
    Namespace {
        label: "message request",
        reserved: &[
            "message-request.v1.a.0000000000000000000000000000000000000000000000000000000000000000",
            "message-request.v1.k.0000000000000000000000000000000000000000000000000000000000000000",
            "message-request.",
            "message-request.future.v9.x",
        ],
        neighbours: &[
            "message-request",
            "Message-request.v1.a.x",
            "message_request.v1.a.x",
            "xmessage-request.v1.a.x",
        ],
    },
    Namespace {
        label: "correspondent",
        reserved: &[
            "correspondent.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "correspondent.v1.",
        ],
        neighbours: &[
            "correspondent.v1",
            "correspondent.v2.x",
            "Correspondent.v1.x",
        ],
    },
    Namespace {
        label: "mark that a contact wrote",
        reserved: &[
            "heard-from.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "heard-from.v1.",
        ],
        neighbours: &["heard-from.v1", "heard-from.v2.x", "Heard-from.v1.x"],
    },
    Namespace {
        label: "trust record",
        reserved: &[
            "trust.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "trust.v1.",
        ],
        neighbours: &["trust.v1", "trust.v10.x", "Trust.v1.x"],
    },
    Namespace {
        label: "device notices of a contact",
        reserved: &[
            "contact.device_notices.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "contact.device_notices.v1.",
        ],
        neighbours: &[
            "contact.device_notices.v1",
            "contact.device_notices.v10.x",
            "contact.device-notices.v1.x",
        ],
    },
    Namespace {
        label: "local name",
        reserved: &[
            "local-name.v1.0000000000000000000000000000000000000000000000000000000000000000",
            "local-name.v1.device.050000000000000000000000000000000000000000000000000000000000000000",
            "local-name.v1.",
        ],
        neighbours: &["local-name.v1", "local-name.v10.x", "Local-name.v1.x"],
    },
    Namespace {
        label: "received grant",
        reserved: &[
            "grant.v1.0000000000000000000000000000000000000000000000000000000000000000.0000000000000000000000000000000000000000000000000000000000000000.7075626c6963",
            "grant.v1.",
        ],
        neighbours: &["grant.v1", "grant.v10.x", "Grant.v1.x"],
    },
];

#[test]
fn every_generic_writer_of_the_database_refuses_a_reserved_name_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    for namespace in &NAMESPACES {
        for name in namespace.reserved {
            let label = namespace.label;
            assert_eq!(database.put(name, b"x"), Err(RESERVED), "{label} {name}");
            assert_eq!(
                database.put_if_absent(name, b"x"),
                Err(RESERVED),
                "{label} {name}"
            );
            assert_eq!(
                database.replace_if(name, b"x", b"y"),
                Err(RESERVED),
                "{label} {name}"
            );
            assert_eq!(
                database.get(name).unwrap(),
                None,
                "{label} {name} was not written"
            );
        }
    }
}

#[test]
fn every_generic_writer_of_a_transaction_refuses_a_reserved_name_and_rolls_back() {
    let profile = Profile::new();
    let database = &profile.database;
    for namespace in &NAMESPACES {
        for name in namespace.reserved {
            let put_if_absent = database.transaction(|transaction| {
                transaction.put_if_absent("kept.if.committed", b"x")?;
                transaction.put_if_absent(name, b"x")
            });
            let replace_if =
                database.transaction(|transaction| transaction.replace_if(name, b"x", b"y"));

            assert_eq!(put_if_absent, Err(RESERVED), "{} {name}", namespace.label);
            assert_eq!(replace_if, Err(RESERVED), "{} {name}", namespace.label);
        }
    }
    assert_eq!(database.get("kept.if.committed").unwrap(), None);
}

#[test]
fn every_generic_deleter_refuses_a_reserved_name() {
    let profile = Profile::new();
    let database = &profile.database;
    for namespace in &NAMESPACES {
        for name in namespace.reserved {
            let label = namespace.label;
            assert_eq!(database.delete(name), Err(RESERVED), "{label} {name}");
            assert_eq!(
                database.transaction(|transaction| transaction.delete(name)),
                Err(RESERVED),
                "{label} {name}"
            );
            assert_eq!(
                database.transaction(|transaction| transaction.delete_if_present(name, "other")),
                Err(RESERVED),
                "{label} {name}"
            );
        }
    }
}

/// The rows of a contact that only their own modules write, each planted by the planter of its
/// module: no generic call changes or removes one, also not a call that knows the stored bytes.
#[test]
fn a_refused_call_leaves_the_stored_row_of_a_contact_as_it_is() {
    let profile = Profile::new();
    let database = &profile.database;
    let account = *mothers::Account::of(mothers::provisioning_a())
        .keys()
        .account_id();
    let digits = pigeon_crypto::hex::encode(account.as_bytes());
    trust::plant_row_for_a_test(database, &account, b"row").unwrap();
    contact_device_notices::plant_row_for_a_test(database, &account, b"row").unwrap();
    local_names::plant_row_for_a_test(database, &account, b"row").unwrap();
    let grant = format!("grant.v1.{digits}.{}.7075626c6963", "01".repeat(32));
    received_grants::plant_row_for_a_test(database, &grant, b"row").unwrap();
    database.put("required.row", b"r").unwrap();

    for name in [
        format!("trust.v1.{digits}"),
        format!("contact.device_notices.v1.{digits}"),
        format!("local-name.v1.{digits}"),
        grant,
    ] {
        assert_eq!(database.put(&name, b"other"), Err(RESERVED), "{name}");
        assert_eq!(
            database.replace_if(&name, b"row", b"other"),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(database.delete(&name), Err(RESERVED), "{name}");
        assert_eq!(
            database.transaction(|transaction| transaction.replace_if(&name, b"row", b"other")),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete(&name)),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| {
                transaction.delete_if_present(&name, "required.row")
            }),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(
            database.get(&name).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"row"[..]),
            "{name}"
        );
    }
}

#[test]
fn a_name_that_only_looks_like_a_namespace_is_written_and_deleted() {
    let profile = Profile::new();
    let database = &profile.database;
    for namespace in &NAMESPACES {
        for name in namespace.neighbours {
            let label = namespace.label;
            assert_eq!(database.put(name, b"x"), Ok(()), "{label} {name}");
            assert_eq!(
                database.put_if_absent(&format!("{name}-2"), b"x"),
                Ok(true),
                "{label} {name}"
            );
            assert_eq!(
                database.replace_if(name, b"x", b"y"),
                Ok(true),
                "{label} {name}"
            );
            assert_eq!(database.delete(name), Ok(()), "{label} {name}");
            assert_eq!(
                database.transaction(|transaction| transaction.delete(&format!("{name}-2"))),
                Ok(true),
                "{label} {name}"
            );
            database.put(name, b"x").unwrap();
            database.put("required.row", b"r").unwrap();
            assert_eq!(
                database.transaction(|transaction| {
                    transaction.delete_if_present(name, "required.row")
                }),
                Ok(true),
                "{label} {name}"
            );
            assert_eq!(
                database.transaction(|transaction| transaction.delete_if_present(name, "none")),
                Ok(false),
                "{label} {name}"
            );
        }
    }
}

/// The test-support planters write and remove a contact row the generic writers refuse, take no
/// name outside the contact prefix, and the load path judges what they planted.
#[test]
fn the_bytes_planter_writes_and_removes_contact_rows_and_takes_no_other_name() {
    use pigeon_store::contacts::{
        plant_bytes_for_a_test, remove_row_for_a_test, stored_account_ids,
    };
    use pigeon_store::error::ContactError;

    let profile = Profile::new();
    let name = format!("contact.v1.{}", "ab".repeat(32));

    assert_eq!(profile.database.put(&name, b"row"), Err(RESERVED));
    plant_bytes_for_a_test(&profile.database, &name, b"row").unwrap();
    assert_eq!(
        profile
            .database
            .get(&name)
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"row"[..])
    );
    assert_eq!(
        stored_account_ids(&profile.database).unwrap(),
        [Err(StoreError::Contact(ContactError::ContactMalformed))],
        "the load path judges the planted row"
    );
    assert_eq!(profile.database.delete(&name), Err(RESERVED));
    assert!(remove_row_for_a_test(&profile.database, &name).unwrap());
    assert!(profile.database.get(&name).unwrap().is_none());

    for other in ["contact.v2.x", "session.v1.x", "contact.tombstone.v1.x"] {
        assert_eq!(
            plant_bytes_for_a_test(&profile.database, other, b"row"),
            Err(StoreError::Contact(ContactError::ContactMalformed)),
            "{other}"
        );
        assert_eq!(
            remove_row_for_a_test(&profile.database, other),
            Err(StoreError::Contact(ContactError::ContactMalformed)),
            "{other}"
        );
    }
}
