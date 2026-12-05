// SPDX-License-Identifier: AGPL-3.0-only
//! The generic writers and deleters refuse the namespace of the history, so no caller can
//! plant a message or break the run of a conversation; another name is written.

use pigeon_store::database::Database;
use pigeon_store::error::{HistoryError, StoreError};

use super::support::{account_a, read, texts};
use crate::shared::Profile;

const RESERVED: StoreError = StoreError::History(HistoryError::ReservedRecordName);

/// A name in the history namespace: the counter of one conversation.
fn reserved_name() -> String {
    format!("history.v1.{}.n", "00".repeat(32))
}

#[test]
fn every_generic_writer_of_the_database_refuses_a_history_name() {
    let profile = Profile::new();
    let database: &Database = &profile.database;
    let name = reserved_name();

    assert_eq!(database.put(&name, b"x"), Err(RESERVED));
    assert_eq!(database.put_if_absent(&name, b"x"), Err(RESERVED));
    assert_eq!(database.replace_if(&name, b"x", b"y"), Err(RESERVED));
    assert_eq!(database.put("history.", b"x"), Err(RESERVED));
    assert_eq!(database.get(&name).unwrap(), None, "nothing was written");
}

#[test]
fn every_generic_writer_of_a_transaction_refuses_a_history_name_and_rolls_back() {
    let profile = Profile::new();
    let database = &profile.database;
    let name = reserved_name();

    let put_if_absent = database.transaction(|transaction| {
        transaction.put_if_absent("kept.if.committed", b"x")?;
        transaction.put_if_absent(&name, b"x")
    });
    let replace_if = database.transaction(|transaction| transaction.replace_if(&name, b"x", b"y"));

    assert_eq!(put_if_absent, Err(RESERVED));
    assert_eq!(replace_if, Err(RESERVED));
    assert_eq!(database.get("kept.if.committed").unwrap(), None);
}

#[test]
fn every_generic_delete_refuses_a_history_name_and_leaves_the_conversation_whole() {
    let profile = Profile::new();
    let database = &profile.database;
    let account = account_a();
    super::support::send_all(database, &account, &["one", "two"]);
    let hex = pigeon_crypto::hex::encode(account.as_bytes());
    let message = format!("history.v1.{hex}.m.{:016x}", 0);
    let counter = format!("history.v1.{hex}.n");

    for name in [&message, &counter, &reserved_name(), &"history.".to_owned()] {
        assert_eq!(database.delete(name), Err(RESERVED), "{name}");
        assert_eq!(
            database.transaction(|transaction| transaction.delete(name)),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete_if_present(name, "other")),
            Err(RESERVED),
            "{name}"
        );
    }

    assert_eq!(
        texts(&read(database, &account, None, 5).unwrap()),
        ["two", "one"]
    );
}

#[test]
fn a_name_that_only_looks_like_the_namespace_is_written_and_deleted() {
    let profile = Profile::new();
    let database = &profile.database;
    let close = [
        "history",
        "historyv1.x",
        "History.v1.x",
        "histor.v1.x",
        "a.history.x",
    ];

    for name in close {
        assert_eq!(database.put(name, b"x"), Ok(()), "{name}");
        assert_eq!(
            database.put_if_absent(&format!("{name}-2"), b"x"),
            Ok(true),
            "{name}"
        );
        assert_eq!(database.delete(name), Ok(()), "{name}");
        assert_eq!(
            database.transaction(|transaction| transaction.delete(&format!("{name}-2"))),
            Ok(true),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete_if_present(name, "none")),
            Ok(false),
            "{name}"
        );
    }
}

#[test]
fn a_refused_write_leaves_the_conversation_readable() {
    let profile = Profile::new();
    let account = account_a();
    super::support::send_all(&profile.database, &account, &["real"]);
    let counter = format!(
        "history.v1.{}.n",
        pigeon_crypto::hex::encode(account.as_bytes())
    );

    assert_eq!(profile.database.put(&counter, &[0; 8]), Err(RESERVED));

    assert_eq!(
        texts(&read(&profile.database, &account, None, 5).unwrap()),
        ["real"]
    );
}
