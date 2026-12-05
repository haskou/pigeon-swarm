// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of one conversation: lower-case hex of fixed width, so one
//! message has one name and the names of a conversation sort by index.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message and
//! `history.v1.<account hex>.n` is its counter. The names are computed from the
//! account and the index and compared with what a read returns, never parsed
//! back, so a row under another spelling is not a message of the conversation.

use pigeon_crypto::account::AccountId;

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

/// The name of the counter of the conversation: the index the next message
/// takes.
pub(super) fn counter_name(account: &AccountId) -> String {
    format!("{}n", conversation_prefix(account))
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{hex, mothers};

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
        assert_eq!(
            counter_name(&account),
            format!("history.v1.{}.n", hex::encode(account.as_bytes()))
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
        assert!(!counter_name(&account_b()).starts_with(&first));
        assert!(counter_name(&account_a()).starts_with(&first));
    }
}
