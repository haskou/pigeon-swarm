// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of the set of seen message ids: lower-case hex of fixed width, so one
//! (account, id) has one name per form and a row under another spelling is no entry.
//!
//! `seen-message.v1.s.<account hex>.<id hex>` is a shown entry, `…o.…` an owed one,
//! `seen-message.v1.n.<account hex>` the count of one account and `seen-message.v1.total` the
//! count of the set; `seen-message.v1.w.<account hex>` is the watermark of one account,
//! `seen-message.v1.g` the floor and `seen-message.v1.wn` the count of the watermarks. A name is
//! computed from the account and the id; a name that a range read returns is read back only
//! through [`parse_entry`] and [`parse_watermark`], which accept exactly the computed name.
//! Every name starts with `seen-message.`, the reserved prefix of [`super`].

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
pub(super) use pigeon_core::seen_messages::SeenForm as Form;
use pigeon_crypto::{account::ACCOUNT_ID_LEN, hex};

use crate::record_hex::unhex;

/// The account of an entry as the bytes its name carries.
pub(super) type AccountBytes = [u8; ACCOUNT_ID_LEN];

/// The name of the count of the whole set.
pub(super) const TOTAL_NAME: &str = "seen-message.v1.total";

/// The name of the floor of the set.
pub(super) const FLOOR_NAME: &str = "seen-message.v1.g";

/// The name of the count of the watermarks.
pub(super) const MARK_COUNT_NAME: &str = "seen-message.v1.wn";

/// The start of the name of every watermark.
pub(super) const WATERMARK_PREFIX: &str = "seen-message.v1.w.";

/// The start of the name of every shown entry.
pub(super) const SHOWN_PREFIX: &str = "seen-message.v1.s.";

/// The start of the name of every owed entry.
pub(super) const OWED_PREFIX: &str = "seen-message.v1.o.";

/// The start of the name of every per-account count.
pub(super) const COUNTER_PREFIX: &str = "seen-message.v1.n.";

/// The start of the name of every entry of `form`.
pub(super) const fn prefix_of(form: Form) -> &'static str {
    match form {
        Form::Shown => SHOWN_PREFIX,
        Form::Owed => OWED_PREFIX,
    }
}

/// The start of the names of `form` of `account`, ending in the dot before the id.
pub(super) fn account_prefix(form: Form, account: &AccountBytes) -> String {
    format!("{}{}.", prefix_of(form), hex::encode(account))
}

/// The name of the entry (`account`, `id`) in `form`.
pub(super) fn entry_name(form: Form, account: &AccountBytes, id: &MessageId) -> String {
    format!(
        "{}{}",
        account_prefix(form, account),
        hex::encode(id.as_bytes())
    )
}

/// The name of the count of `account`.
pub(super) fn counter_name(account: &AccountBytes) -> String {
    format!("{COUNTER_PREFIX}{}", hex::encode(account))
}

/// The name of the watermark of `account`.
pub(super) fn watermark_name(account: &AccountBytes) -> String {
    format!("{WATERMARK_PREFIX}{}", hex::encode(account))
}

/// The account a watermark name stands for, or `None` for a name that is not exactly the one
/// computed from an account.
pub(super) fn parse_watermark(name: &str) -> Option<AccountBytes> {
    let account: AccountBytes = unhex(name.strip_prefix(WATERMARK_PREFIX)?)?
        .try_into()
        .ok()?;
    (watermark_name(&account) == name).then_some(account)
}

/// The account and the id a name of `form` stands for, or `None` for a name that is not exactly
/// the one computed from them: another length, upper case, a stray character, another prefix.
pub(super) fn parse_entry(form: Form, name: &str) -> Option<(AccountBytes, MessageId)> {
    let rest = name.strip_prefix(prefix_of(form))?;
    let (account_hex, id_hex) = rest.split_once('.')?;
    let account: AccountBytes = unhex(account_hex)?.try_into().ok()?;
    let id = MessageId::from_bytes(<[u8; MESSAGE_ID_LEN]>::try_from(unhex(id_hex)?).ok()?);
    (entry_name(form, &account, &id) == name).then_some((account, id))
}

/// The account a per-account count name stands for, or `None` for a name that is not exactly the
/// one computed from an account.
pub(super) fn parse_counter(name: &str) -> Option<AccountBytes> {
    let account: AccountBytes = unhex(name.strip_prefix(COUNTER_PREFIX)?)?.try_into().ok()?;
    (counter_name(&account) == name).then_some(account)
}

#[cfg(test)]
mod tests;
