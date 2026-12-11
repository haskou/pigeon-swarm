// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of one conversation: lower-case hex of fixed width, so one
//! message has one name and the names of a conversation sort by index.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message,
//! `history.v1.n.<account hex>` is the counter of its conversation and
//! `history.v1.total` is the total of the profile and `history.v1.retention` the
//! retention setting. The counters sit under one prefix that no message name can
//! share (`n` is not a hex digit), so the total is rebuilt from one range read;
//! the total and the setting are outside it and outside every conversation prefix
//! (`t` and `r` are not hex digits and not `n`). The names are computed from the account and
//! the index and compared with what a read returns, never parsed back, so a row
//! under another spelling is not a message of the conversation.

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;

use super::NAME_PREFIX;
use crate::contacts::account_hex;

/// The start of every name of the conversation with `account`.
pub(super) fn conversation_prefix(account: &AccountId) -> String {
    format!("{NAME_PREFIX}{}.", account_hex(account))
}

/// The name of the message at `index`: 16 hex digits, zero padded.
pub(super) fn message_name(account: &AccountId, index: u64) -> String {
    format!("{}m.{index:016x}", conversation_prefix(account))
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
        assert!(!RETENTION_NAME.starts_with(&conversation_prefix(&account_a())));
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
        let first = conversation_prefix(&account_a());
        let second = conversation_prefix(&account_b());
        assert_ne!(first, second);
        assert!(!message_name(&account_b(), 0).starts_with(&first));
        assert_ne!(
            counter_name(account_a().as_bytes()),
            counter_name(account_b().as_bytes())
        );
    }

    #[test]
    fn no_counter_or_total_name_is_inside_the_prefix_of_a_conversation() {
        let prefix = conversation_prefix(&account_a());
        assert!(!counter_name(account_a().as_bytes()).starts_with(&prefix));
        assert!(!TOTAL_NAME.starts_with(&prefix));
        assert!(!message_name(&account_a(), 0).starts_with(COUNTER_PREFIX));
    }
}
