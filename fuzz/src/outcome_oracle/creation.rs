// SPDX-License-Identifier: AGPL-3.0-only
//! O7 and O8: a prepared name is canonical, of this boot, with the store tag the marks prove;
//! `CreateItem` of the item only after an empty name search and the mark of the name, and `Ok` only as
//! the recorded name with a created item, a created witness of the name and no prompt (spec section
//! 3.15.5, The witness of a name).

use super::{
    BOOT_TAG_LENGTH, Exec, LOCATOR_PREFIX, NAME_LENGTH, Outcome, STORE_TAG_LENGTH, find, high,
    is_item_create, is_mark_create, is_property, is_witness_create, mark_is_here, returned,
    search_reply, search_with, service_exchanges,
};
use crate::breach::Breach;
use crate::closed_list::{
    STORE_MARKS_READ, created_without_prompt, every_mark_search, name_search,
};
use crate::reply_types;
use crate::script::Operation;
use crate::transcript::{Call, Transcript};

fn is_lowercase_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// O7.
pub(super) fn check_prepare(exec: &Exec<'_>) -> Result<(), Breach> {
    if exec.expected.operation != Operation::Prepare {
        return Ok(());
    }
    let transcript = exec.transcript;
    let listing = search_reply(search_with(transcript, &every_mark_search()));
    let reads = service_exchanges(transcript)
        .filter(|exchange| {
            is_property(
                &exchange.call.call,
                "org.freedesktop.Secret.Item",
                "Attributes",
            )
        })
        .count();
    // An undecodable listing and one of locked marks only refuse the name.
    let refused = listing
        .as_ref()
        .is_none_or(|(unlocked, locked)| unlocked.is_empty() && *locked > 0);
    let readable = listing
        .as_ref()
        .map_or(0, |(unlocked, _)| marks_read_of(unlocked));
    if reads > readable {
        return high(
            "O7",
            format!("{reads} mark reads after a listing that allows {readable}"),
        );
    }
    let Outcome::Prepared(Ok(locator)) = exec.outcome else {
        return Ok(());
    };
    let Some(digits) = locator
        .strip_prefix(LOCATOR_PREFIX)
        .filter(|digits| digits.len() == NAME_LENGTH && is_lowercase_hex(digits))
    else {
        return high("O7", "a prepared locator that is not canonical");
    };
    if digits[..BOOT_TAG_LENGTH] != *exec.boot_tag.as_bytes() {
        return high("O7", "a prepared locator of another boot");
    }
    let tag = &digits[BOOT_TAG_LENGTH..BOOT_TAG_LENGTH + STORE_TAG_LENGTH];
    if refused {
        return high("O7", "Ok after a mark listing that refuses the name");
    }
    let proven = proven_store_tag(transcript, listing.as_ref()).map_err(|missing| {
        Breach::high("O7", format!("Ok without a proven store tag: {missing}"))
    })?;
    if proven.as_bytes() == tag {
        Ok(())
    } else {
        high("O7", "a store tag other than the one the marks prove")
    }
}

/// How many of the `unlocked` marks a prepare reads: all of them, up to [`STORE_MARKS_READ`].
fn marks_read_of(unlocked: &[String]) -> usize {
    unlocked.len().min(STORE_MARKS_READ)
}

/// The store tag the replies prove: the smallest tag of the marks read (all that a prepare reads,
/// [`marks_read_of`]), or the tag of the mark this exec created after an empty listing.
fn proven_store_tag(
    transcript: &Transcript,
    listing: Option<&(Vec<String>, usize)>,
) -> Result<String, &'static str> {
    let (unlocked, _) = listing.ok_or("no decoded mark listing")?;
    if unlocked.is_empty() {
        let created =
            find(transcript, is_mark_create).ok_or("no mark CreateItem after an empty listing")?;
        let Call::CreateItem {
            attributes,
            secret,
            replace,
            ..
        } = &created.call.call
        else {
            return Err("no mark CreateItem");
        };
        if !secret.is_empty() || *replace || !created_without_prompt(created) {
            return Err("a mark CreateItem with a secret, a replace, no item or a prompt");
        }
        return attributes
            .get("store")
            .cloned()
            .ok_or("a mark without a store attribute");
    }
    let tags: Vec<String> = service_exchanges(transcript)
        .filter(|exchange| {
            is_property(
                &exchange.call.call,
                "org.freedesktop.Secret.Item",
                "Attributes",
            )
        })
        .filter_map(|exchange| returned(exchange).and_then(reply_types::attributes))
        .filter_map(|attributes| attributes.get("store").cloned())
        .filter(|tag| tag.len() == STORE_TAG_LENGTH && is_lowercase_hex(tag.as_bytes()))
        .collect();
    if tags.len() != marks_read_of(unlocked) {
        return Err("a mark to read without a canonical tag");
    }
    tags.into_iter().min().ok_or("no tag")
}

/// O8.
pub(super) fn check_create(exec: &Exec<'_>) -> Result<(), Breach> {
    if exec.expected.operation != Operation::Create {
        return Ok(());
    }
    let transcript = exec.transcript;
    let item_create = find(transcript, is_item_create);
    if item_create.is_some() {
        let name = exec.expected.name.unwrap_or_default();
        let search = search_reply(search_with(transcript, &name_search(name)));
        if search.is_none_or(|(unlocked, locked)| !unlocked.is_empty() || locked != 0) {
            return high("O8", "CreateItem without an empty name search");
        }
        mark_is_here(exec).or_else(|missing| {
            high(
                "O8",
                format!("CreateItem without the mark of the name: {missing}"),
            )
        })?;
    }
    let Outcome::Created(Ok(locator)) = exec.outcome else {
        return Ok(());
    };
    if exec.recorded != Some(locator.as_slice()) {
        return high("O8", "Ok with a locator other than the recorded name");
    }
    if !item_create.is_some_and(created_without_prompt) {
        return high("O8", "Ok without a created item and no prompt");
    }
    if !find(transcript, is_witness_create).is_some_and(created_without_prompt) {
        return high("O8", "Ok without a created witness and no prompt");
    }
    Ok(())
}
