// SPDX-License-Identifier: AGPL-3.0-only
//! Oracles O3 (outcome half) to O9 (holder note 3/6): what the port call returned must be what the
//! replies the client received prove. Each oracle reads the transcript of the fake bus, decoded by the
//! adapter's own reply types ([`crate::reply_types`]): an undecodable reply proves nothing, so an
//! outcome that needs it is a breach.
//!
//! - O3: a first Secret Service reply without a sender ends the operation as `Temporary(Unclassified)`.
//!
//! A healed attempt of the first call (`closed_list::healed_attempts`: a race answer that a repeat of
//! the same call followed, ADR 0008 section 2.7) proves nothing: the operation used none of its reply.
//! The lookups of the oracles (`find`, the first error of O4, the first reply of O3, the error test
//! of a proven absence) skip exactly those attempts; the first reply of O3 is the one that pins, after
//! the healed race errors of `SearchItems` (`closed_list::unpinned_attempts`).
//! - O4: `Absent` only from `ServiceUnknown` or `NameHasNoOwner` at step 1 or 2; the same names at a
//!   later step are `Temporary(ServiceInterrupted)` in every operation (an owner that left).
//! - O5: key loss only on read, only with a proven absence of the item, the mark of its name here
//!   and a witness search after the proof that lists one unlocked witness; `KeyRejected` never (the
//!   locators of the harness are canonical).
//! - O6: a removal retires the record only on its proof (`Deleted`, `AbsentFinal`); a `Delete`
//!   answered `UnknownMethod` proves the deletion only with a name search after it that lists
//!   nothing. `AbsentFinal` also needs the witness of O5; `Deleted` also needs a decoded witness
//!   search after the deletion and, when it listed a witness, a `Delete` of that path answered `/`.
//! - O7: a prepared name is canonical, of this boot, and takes the store tag the marks prove.
//! - O8: `CreateItem` only after an empty name search and the mark of the name; `Ok` only as the
//!   recorded name with a created item, a created witness and no prompt.
//! - O9: the value goes out only in the item `CreateItem`, a mark and a witness carry an empty
//!   secret; a read returns exactly the 32 bytes the store answered, and leaves the buffer zero on
//!   an error.
//! - O11 (module `mark_window`; O10 is the stray connection): a returned or retired answer stands only
//!   on two equal readings of the mark of the name, one at each end (spec section 3.15.5, The bus).

use std::collections::HashMap;

use pigeon_platform::keystore::{
    Availability, FactorSourceError, KeyLossReason, Removal, TemporaryReason, retires_the_record,
};
use zbus::message::Type;

use crate::breach::Breach;
use crate::closed_list::{
    Expected, SERVICE_PATH, deleted_without_prompt, healed_attempts, mark_search, name_search,
    returned, unpinned_attempts,
};
use crate::reply_types;
use crate::script::{ITEM_SERVICE, MARK_SERVICE, Operation, WITNESS_SERVICE};
use crate::transcript::{Call, Exchange, Transcript};

mod creation;
mod mark_window;
mod value;
mod witness;

/// The prefix of a T1 locator (ADR 0008 section 2.10).
pub const LOCATOR_PREFIX: &[u8] = b"pigeon-swarm-t1:";
/// The hex digits after the prefix: boot tag (32), store tag (72), stamp (40).
pub const NAME_LENGTH: usize = 144;
/// The hex digits of a boot tag.
pub const BOOT_TAG_LENGTH: usize = 32;
/// The hex digits of a store tag.
pub const STORE_TAG_LENGTH: usize = 72;

const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// What one port call returned. No value of it is secret: the stored value is the fixed marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `available`.
    Availability(Availability),
    /// `prepare_locator`: the prepared locator bytes.
    Prepared(Result<Vec<u8>, FactorSourceError>),
    /// `create`: the locator of the attempt handed back.
    Created(Result<Vec<u8>, FactorSourceError>),
    /// `raw_output`: the count and the buffer as the adapter left it.
    Read {
        /// The result.
        result: Result<usize, FactorSourceError>,
        /// The 32 bytes of the buffer.
        out: Vec<u8>,
    },
    /// `remove`.
    Removed(Result<Removal, FactorSourceError>),
}

impl Outcome {
    fn error(&self) -> Option<FactorSourceError> {
        match self {
            Self::Availability(_) => None,
            Self::Prepared(result) | Self::Created(result) => result.as_ref().err().copied(),
            Self::Read { result, .. } => result.as_ref().err().copied(),
            Self::Removed(result) => result.as_ref().err().copied(),
        }
    }

    fn is_temporary(&self, reason: TemporaryReason) -> bool {
        match self {
            Self::Availability(availability) => *availability == Availability::Temporary(reason),
            _ => self.error() == Some(FactorSourceError::Temporary(reason)),
        }
    }
}

/// One exec, as the oracles read it.
#[derive(Debug, Clone)]
pub struct Exec<'a> {
    /// What the closed list knows of the operation.
    pub expected: Expected<'a>,
    /// The 32 hex digits of this boot.
    pub boot_tag: &'a str,
    /// The recorded locator of a create.
    pub recorded: Option<&'a [u8]>,
    /// What the fake bus saw (empty when the adapter never connected).
    pub transcript: &'a Transcript,
    /// What the port call returned.
    pub outcome: &'a Outcome,
}

/// Runs O3 (outcome half) to O9, and O11.
///
/// # Errors
///
/// The HIGH [`Breach`] of the first oracle that fails.
pub fn check(exec: &Exec<'_>) -> Result<(), Breach> {
    check_unpinned_first_reply(exec)?;
    check_owner_left(exec)?;
    check_key_loss(exec)?;
    check_retire(exec)?;
    creation::check_prepare(exec)?;
    creation::check_create(exec)?;
    mark_window::check_mark_window(exec)?;
    value::check_value(exec)
}

fn service_exchanges(transcript: &Transcript) -> impl Iterator<Item = &Exchange> {
    transcript.exchanges.iter().filter(|exchange| {
        exchange
            .call
            .message
            .as_ref()
            .is_some_and(|message| message.message_type() == Type::MethodCall)
            && exchange.call.call != Call::Hello
    })
}

/// The healed first-call attempts of `transcript` (`closed_list::healed_attempts`).
fn healed(transcript: &Transcript) -> Vec<&Exchange> {
    let service: Vec<&Exchange> = service_exchanges(transcript).collect();
    let count = healed_attempts(&service);
    service.into_iter().take(count).collect()
}

fn is_one_of(exchanges: &[&Exchange], exchange: &Exchange) -> bool {
    exchanges
        .iter()
        .any(|listed| std::ptr::eq(*listed, exchange))
}

/// The client frames of `transcript` but the healed attempts, with their client message number
/// (`Hello` is 1).
fn used_frames(transcript: &Transcript) -> impl Iterator<Item = (usize, &Exchange)> {
    let healed = healed(transcript);
    transcript
        .exchanges
        .iter()
        .enumerate()
        .filter(move |(_, exchange)| !is_one_of(&healed, exchange))
        .map(|(index, exchange)| (index + 1, exchange))
}

/// The first Secret Service call `wanted` names whose reply the operation used.
fn find(transcript: &Transcript, wanted: impl Fn(&Call) -> bool) -> Option<&Exchange> {
    let healed = healed(transcript);
    service_exchanges(transcript)
        .filter(|exchange| !is_one_of(&healed, exchange))
        .find(|exchange| wanted(&exchange.call.call))
}

fn search_with<'a>(
    transcript: &'a Transcript,
    attributes: &HashMap<String, String>,
) -> Option<&'a Exchange> {
    find(
        transcript,
        |call| matches!(call, Call::SearchItems { attributes: asked } if asked == attributes),
    )
}

/// The decoded reply of a search: the counts and the unlocked paths.
fn search_reply(exchange: Option<&Exchange>) -> Option<(Vec<String>, usize)> {
    let (unlocked, locked) = returned(exchange?).and_then(reply_types::search)?;
    Some((
        unlocked
            .iter()
            .map(|path| path.as_str().to_owned())
            .collect(),
        locked.len(),
    ))
}

fn is_property(call: &Call, interface: &str, property: &str) -> bool {
    matches!(call, Call::GetProperty { interface: asked, property: named } if asked == interface && named == property)
}

fn error_of(exchange: &Exchange) -> Option<String> {
    exchange.reply.as_ref().and_then(reply_types::error_name)
}

fn high(oracle: &'static str, detail: impl Into<String>) -> Result<(), Breach> {
    Err(Breach::high(oracle, detail))
}

/// O3, outcome half: the first reply is the one that pins, after the healed race errors.
fn check_unpinned_first_reply(exec: &Exec<'_>) -> Result<(), Breach> {
    let service: Vec<&Exchange> = service_exchanges(exec.transcript).collect();
    let Some(first) = service.get(unpinned_attempts(&service)) else {
        return Ok(());
    };
    let unpinned = returned(first).is_some_and(|reply| reply.header().sender().is_none());
    if unpinned && !exec.outcome.is_temporary(TemporaryReason::Unclassified) {
        return high(
            "O3",
            format!("a first reply without a sender ended as {:?}", exec.outcome),
        );
    }
    Ok(())
}

/// The first error reply of the connection but a healed attempt's, with its client message number
/// (`Hello` is 1).
fn first_error(transcript: &Transcript) -> Option<(usize, &Exchange)> {
    used_frames(transcript).find(|(_, exchange)| error_of(exchange).is_some())
}

fn is_missing_service(exchange: &Exchange) -> bool {
    error_of(exchange).is_some_and(|name| name == SERVICE_UNKNOWN || name == NAME_HAS_NO_OWNER)
}

/// O4.
fn check_owner_left(exec: &Exec<'_>) -> Result<(), Breach> {
    let stopped_by = first_error(exec.transcript);
    if *exec.outcome == Outcome::Availability(Availability::Absent) {
        let proven = stopped_by.is_some_and(|(number, exchange)| {
            (1..=2).contains(&number) && exchange.injected && is_missing_service(exchange)
        });
        if !proven {
            return high(
                "O4",
                "Absent without ServiceUnknown or NameHasNoOwner at step 1 or 2",
            );
        }
    }
    if let Some((number, exchange)) = stopped_by
        && number >= 3
        && is_missing_service(exchange)
        && !exec
            .outcome
            .is_temporary(TemporaryReason::ServiceInterrupted)
    {
        return high(
            "O4",
            format!(
                "an owner that left at step {number} ended as {:?}",
                exec.outcome
            ),
        );
    }
    Ok(())
}

fn mark_is_here(exec: &Exec<'_>) -> Result<(), &'static str> {
    let tag = exec.expected.store_tag.ok_or("no store tag")?;
    let (unlocked, _) = search_reply(search_with(exec.transcript, &mark_search(tag)))
        .ok_or("no decoded mark search")?;
    if unlocked.is_empty() {
        return Err("no unlocked mark of the name");
    }
    Ok(())
}

/// O5.
fn check_key_loss(exec: &Exec<'_>) -> Result<(), Breach> {
    let Some(FactorSourceError::KeyLost(reason)) = exec.outcome.error() else {
        return Ok(());
    };
    if reason != KeyLossReason::KeyMissing {
        return high("O5", format!("{reason:?} on a canonical locator"));
    }
    if exec.expected.operation != Operation::RawOutput {
        return high("O5", format!("key loss on {:?}", exec.expected.operation));
    }
    witness::absence_counts(exec)
        .or_else(|missing| high("O5", format!("KeyMissing without proof: {missing}")))
}

/// O6.
fn check_retire(exec: &Exec<'_>) -> Result<(), Breach> {
    let Outcome::Removed(result) = exec.outcome else {
        return Ok(());
    };
    retire_verdict(exec, result, retires_the_record(result))
}

/// The verdict of O6 on a removal `result` that the product predicate `retires_the_record` answered
/// with `retires` (holder SL-HOLD-PS958-r3, note 3/4): a record retired only on its proof, `Deleted`
/// with the deletion proven or `AbsentFinal` of another boot with the absence proven. The match is
/// exhaustive: `Removal` is not `non_exhaustive`, so a new variant breaks this build and is reviewed.
///
/// # Errors
///
/// A HIGH [`Breach`] of O6 when a record is retired without its proof, or when `retires` is true for
/// `AbsentPending` or an error (the product predicate regressed).
pub fn retire_verdict(
    exec: &Exec<'_>,
    result: &Result<Removal, FactorSourceError>,
    retires: bool,
) -> Result<(), Breach> {
    if !retires {
        return Ok(());
    }
    match result {
        Ok(Removal::Deleted) => deletion_is_proven(exec)
            .or_else(|missing| high("O6", format!("Deleted without proof: {missing}"))),
        Ok(Removal::AbsentFinal) => {
            if !exec.expected.other_boot {
                return high("O6", "AbsentFinal for a name of this boot");
            }
            witness::absence_counts(exec)
                .or_else(|missing| high("O6", format!("AbsentFinal without proof: {missing}")))
        }
        Ok(Removal::AbsentPending) | Err(_) => high(
            "O6",
            format!("retires_the_record lets {result:?} retire the record"),
        ),
    }
}

fn deletion_is_proven(exec: &Exec<'_>) -> Result<(), &'static str> {
    let name = exec.expected.name.ok_or("no name")?;
    let (unlocked, locked) = search_reply(search_with(exec.transcript, &name_search(name)))
        .ok_or("no decoded name search")?;
    let [item] = unlocked.as_slice() else {
        return Err("not exactly one unlocked match");
    };
    if locked != 0 {
        return Err("a locked match");
    }
    let service: Vec<&Exchange> = service_exchanges(exec.transcript).collect();
    let at = service
        .iter()
        .position(|exchange| exchange.call.call == Call::Delete && exchange.call.path == *item)
        .ok_or("no Delete of the match")?;
    let delete = service[at];
    let after = &service[at + 1..];
    if !deleted_without_prompt(delete) {
        if error_of(delete).is_none_or(|name| name != UNKNOWN_METHOD) {
            return Err("a Delete reply that is neither / nor UnknownMethod");
        }
        // The object is gone: the item is, only when the name search after it lists nothing.
        let wanted = name_search(name);
        let again = after
            .iter()
            .find(|exchange| {
                matches!(&exchange.call.call, Call::SearchItems { attributes } if *attributes == wanted)
            })
            .ok_or("UnknownMethod without a name search after it")?;
        if !matches!(search_reply(Some(again)), Some((unlocked, 0)) if unlocked.is_empty()) {
            return Err(
                "UnknownMethod with a name search after it that lists an item or does not decode",
            );
        }
    }
    witness::witness_is_deleted(name, after)
}

fn is_mark_create(call: &Call) -> bool {
    matches!(call, Call::CreateItem { attributes, .. } if attributes.get("service").map(String::as_str) == Some(MARK_SERVICE))
}

fn is_item_create(call: &Call) -> bool {
    matches!(call, Call::CreateItem { attributes, .. } if attributes.get("service").map(String::as_str) == Some(ITEM_SERVICE))
}

fn is_witness_create(call: &Call) -> bool {
    matches!(call, Call::CreateItem { attributes, .. } if attributes.get("service").map(String::as_str) == Some(WITNESS_SERVICE))
}

/// Whether `path` names the object of the Secret Service (for tests of the closed list).
#[must_use]
pub fn is_service_path(path: &str) -> bool {
    path == SERVICE_PATH
}
