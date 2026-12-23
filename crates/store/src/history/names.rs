// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of one conversation: lower-case hex of fixed width, so one
//! message has one name and the names of a conversation sort by index.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message,
//! `history.v1.n.<account hex>` is the counter of its conversation and
//! `history.v1.i.<id hex>` is the pointer of a sent row (`pointer.rs`),
//! `history.v1.total` is the total of the profile and `history.v1.retention` the
//! retention setting. The counters sit under one prefix that no message name can
//! share (`n` is not a hex digit), so the total is rebuilt from one range read;
//! the total and the setting are outside it and outside every conversation prefix
//! (`t` and `r` are not hex digits and not `n`). The names are computed from the account and
//! the index and compared with what a read returns, never parsed back, so a row
//! under another spelling is not a message of the conversation.

use pigeon_core::history::row_id::RowId;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;

use super::NAME_PREFIX;

/// The start of every name of the conversation with the account of `account` bytes.
pub(super) fn conversation_prefix(account: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{NAME_PREFIX}{}.", hex::encode(account))
}

/// The name of the message at `index`: 16 hex digits, zero padded.
pub(super) fn message_name(account: &AccountId, index: u64) -> String {
    message_name_of(account.as_bytes(), index)
}

/// [`message_name`] for the account named by its bytes, as a pointer holds them.
pub(super) fn message_name_of(account: &[u8; ACCOUNT_ID_LEN], index: u64) -> String {
    format!("{}m.{index:016x}", conversation_prefix(account))
}

/// The start of every pointer name: `history.v1.i.<id hex>`, one record per sent row (see
/// `pointer.rs`). `i` is not a hex digit, so no message name can share the prefix, and it is
/// neither `n`, `t` nor `r`, so no counter, total or setting can.
pub(super) const POINTER_PREFIX: &str = "history.v1.i.";

/// The name of the pointer of the row with the lasting id `id`: 32 lower-case hex digits.
pub(super) fn pointer_name(id: &RowId) -> String {
    format!("{POINTER_PREFIX}{}", hex::encode(id.as_bytes()))
}

/// The start of every counter name: one record per conversation, read as one
/// range when the total is rebuilt.
pub(super) const COUNTER_PREFIX: &str = "history.v1.n.";

/// The name of the counter of the conversation with the account of `account` bytes: its rows
/// and their value bytes. A read may name the account by the bytes a contact card claims (the
/// pre-check of a send); a write always has the `AccountId` its send proved.
pub(super) fn counter_name(account: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{COUNTER_PREFIX}{}", hex::encode(account))
}

/// The name of the total of the profile: the rows and value bytes of every
/// conversation.
pub(super) const TOTAL_NAME: &str = "history.v1.total";

/// The name of the retention setting (`retention.rs`): one record for the profile.
pub(super) const RETENTION_NAME: &str = "history.v1.retention";

#[cfg(test)]
mod tests {
    use pigeon_crypto::mothers;

    use super::*;

    fn account_a() -> AccountId {
        *mothers::account_keys_a().unwrap().account_id()
    }

    fn account_b() -> AccountId {
        *mothers::account_keys_b().unwrap().account_id()
    }

    #[test]
    fn a_message_name_is_the_prefix_the_account_hex_and_sixteen_hex_digits() {
        let account = account_a();
        assert_eq!(
            message_name(&account, 255),
            format!(
                "history.v1.{}.m.00000000000000ff",
                hex::encode(account.as_bytes())
            )
        );
    }

    #[test]
    fn the_counter_is_one_name_under_the_counter_prefix_and_the_total_is_outside_it() {
        let account = account_a();
        assert_eq!(
            counter_name(account.as_bytes()),
            format!("history.v1.n.{}", hex::encode(account.as_bytes()))
        );
        assert!(counter_name(account.as_bytes()).starts_with(COUNTER_PREFIX));
        assert!(!TOTAL_NAME.starts_with(COUNTER_PREFIX));
        assert_eq!(TOTAL_NAME, "history.v1.total");
    }

    #[test]
    fn the_retention_name_is_outside_the_counters_and_every_conversation() {
        assert_eq!(RETENTION_NAME, "history.v1.retention");
        assert!(!RETENTION_NAME.starts_with(COUNTER_PREFIX));
        assert!(!RETENTION_NAME.starts_with(&conversation_prefix(account_a().as_bytes())));
        assert_ne!(RETENTION_NAME, TOTAL_NAME);
        assert!(
            !RETENTION_NAME
                .strip_prefix(NAME_PREFIX)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_hexdigit() || c == 'n'))
        );
    }

    #[test]
    fn the_names_of_a_conversation_sort_by_index() {
        let account = account_a();
        let names: Vec<String> = [0_u64, 9, 10, 255, 256, u64::MAX]
            .iter()
            .map(|index| message_name(&account, *index))
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(names.iter().all(|name| name.len() == names[0].len()));
    }

    #[test]
    fn the_names_of_two_accounts_share_no_prefix() {
        let first = conversation_prefix(account_a().as_bytes());
        let second = conversation_prefix(account_b().as_bytes());
        assert_ne!(first, second);
        assert!(!message_name(&account_b(), 0).starts_with(&first));
        assert_ne!(
            counter_name(account_a().as_bytes()),
            counter_name(account_b().as_bytes())
        );
    }

    #[test]
    fn no_counter_or_total_name_is_inside_the_prefix_of_a_conversation() {
        let prefix = conversation_prefix(account_a().as_bytes());
        assert!(!counter_name(account_a().as_bytes()).starts_with(&prefix));
        assert!(!TOTAL_NAME.starts_with(&prefix));
        assert!(!message_name(&account_a(), 0).starts_with(COUNTER_PREFIX));
    }

    #[test]
    fn a_pointer_name_is_the_prefix_and_the_32_hex_digits_of_the_id() {
        let id = RowId::from_bytes([0xAB; 16]);
        assert_eq!(
            pointer_name(&id),
            format!("history.v1.i.{}", "ab".repeat(16))
        );
        assert!(pointer_name(&id).starts_with(POINTER_PREFIX));
    }

    #[test]
    fn no_pointer_name_is_a_message_a_counter_a_total_or_a_setting() {
        let name = pointer_name(&RowId::from_bytes([0; 16]));
        assert!(!name.starts_with(&conversation_prefix(account_a().as_bytes())));
        assert!(!name.starts_with(COUNTER_PREFIX));
        assert_ne!(name, TOTAL_NAME);
        assert_ne!(name, RETENTION_NAME);
        // A conversation prefix starts with 64 hex digits and a dot: `i` is none of them.
        assert!(
            !POINTER_PREFIX
                .strip_prefix(NAME_PREFIX)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_hexdigit() || c == 'n'))
        );
    }
}
