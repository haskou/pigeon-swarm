// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of a message request: lower-case hex of the 32 account bytes, so one account
//! has one name per record and a row under another spelling is no request.
//!
//! `message-request.v1.a.<account hex>` is the head. Every name starts with the reserved prefix of
//! [`super`]. A name that a range read returns is read back only through [`parse_head`], which
//! accepts exactly the computed name. `message-request.v1.t.<account hex>.<index hex>` is one text
//! of the request (`texts.rs`), whose names are only compared with the computed ones.
//! `message-request.v1.refuse-strangers` is the setting of
//! `setting.rs`: both are outside [`HEAD_PREFIX`], so no range of the heads reads them.

use pigeon_core::message_requests::AccountBytes;
use pigeon_crypto::hex;

use crate::record_hex::unhex;

/// The start of the name of every head.
pub(super) const HEAD_PREFIX: &str = "message-request.v1.a.";

/// The name of the setting that refuses the first messages of strangers.
pub(super) const REFUSE_STRANGERS: &str = "message-request.v1.refuse-strangers";

/// The name of the head of `account`.
pub(super) fn head(account: &AccountBytes) -> String {
    format!("{HEAD_PREFIX}{}", hex::encode(account))
}

/// The start of the names of the texts of `account`.
pub(super) fn text_prefix(account: &AccountBytes) -> String {
    format!("message-request.v1.t.{}.", hex::encode(account))
}

/// The name of the text of `account` at `index`: 16 hex digits, so the names sort by index.
pub(super) fn text(account: &AccountBytes, index: u64) -> String {
    format!("{}{index:016x}", text_prefix(account))
}

/// The account a head name stands for, or `None` for a name that is not exactly the one computed
/// from an account: another length, upper case, a stray character, another prefix.
pub(super) fn parse_head(name: &str) -> Option<AccountBytes> {
    let account: AccountBytes = unhex(name.strip_prefix(HEAD_PREFIX)?)?.try_into().ok()?;
    (head(&account) == name).then_some(account)
}
