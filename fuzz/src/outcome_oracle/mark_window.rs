// SPDX-License-Identifier: AGPL-3.0-only
//! O11, the mark window (spec section 3.15.5, The bus): `raw_output`, `remove` and `create` read the
//! exact mark search of the store tag of their name at both ends of their calls, and an answer that
//! returns or retires something stands only on two equal readings.
//!
//! - An `Ok` and a key loss need exactly two decoded mark searches of the tag among the used frames,
//!   neither with the mark only in the locked list, equal once the unlocked and the locked list are each
//!   sorted (an exact compare, no subset).
//! - A reading with the mark only in the locked list ends as `Temporary(StoreLocked)`.
//! - Two readings that differ end as neither `Ok` nor key loss: a read leaves its buffer zero and a
//!   removal retires nothing.
//!
//! A first reply without a sender is O3's: the adapter used none of its body, so no rule here reads it.

use pigeon_platform::keystore::{FactorSourceError, TemporaryReason, retires_the_record};

use super::{Exec, Outcome, healed, high, is_one_of, returned, service_exchanges};
use crate::breach::Breach;
use crate::closed_list::{mark_search, unpinned_attempts};
use crate::reply_types;
use crate::script::Operation;
use crate::transcript::{Call, Exchange};

/// One decoded mark search: the unlocked and the locked object paths, each list sorted.
type Reading = (Vec<String>, Vec<String>);

fn sorted(paths: &[zbus::OwnedObjectPath]) -> Vec<String> {
    let mut texts: Vec<String> = paths.iter().map(|path| path.as_str().to_owned()).collect();
    texts.sort();
    texts
}

fn reading_of(exchange: &Exchange) -> Option<Reading> {
    returned(exchange)
        .and_then(reply_types::search)
        .map(|(unlocked, locked)| (sorted(&unlocked), sorted(&locked)))
}

fn is_locked_only(reading: &Reading) -> bool {
    reading.0.is_empty() && !reading.1.is_empty()
}

/// The mark searches of `tag` whose replies the operation used, in order; `None` for a reply that does
/// not decode.
fn readings(exec: &Exec<'_>, tag: &str) -> Vec<Option<Reading>> {
    let transcript = exec.transcript;
    let healed = healed(transcript);
    let wanted = mark_search(tag);
    service_exchanges(transcript)
        .filter(|exchange| !is_one_of(&healed, exchange))
        .filter(|exchange| {
            matches!(&exchange.call.call, Call::SearchItems { attributes } if *attributes == wanted)
        })
        .map(reading_of)
        .collect()
}

/// Whether the first Secret Service reply the operation pinned on carries no sender (O3).
fn first_reply_is_unpinned(exec: &Exec<'_>) -> bool {
    let service: Vec<&Exchange> = service_exchanges(exec.transcript).collect();
    service
        .get(unpinned_attempts(&service))
        .and_then(|first| returned(first))
        .is_some_and(|reply| reply.header().sender().is_none())
}

/// Whether the outcome returns or retires something: an `Ok` of a read, a removal or a create, or a
/// key loss.
fn returns_or_retires(outcome: &Outcome) -> bool {
    let key_lost = matches!(outcome.error(), Some(FactorSourceError::KeyLost(_)));
    let ok = match outcome {
        Outcome::Read { result, .. } => result.is_ok(),
        Outcome::Removed(result) => result.is_ok(),
        Outcome::Created(result) => result.is_ok(),
        Outcome::Availability(_) | Outcome::Prepared(_) => false,
    };
    ok || key_lost
}

/// Whether the outcome wrote a byte to the read buffer or retired the record of a removal.
fn left_something(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Read { out, .. } => out.iter().any(|byte| *byte != 0),
        Outcome::Removed(result) => retires_the_record(result),
        Outcome::Availability(_) | Outcome::Prepared(_) | Outcome::Created(_) => false,
    }
}

/// O11.
pub(super) fn check_mark_window(exec: &Exec<'_>) -> Result<(), Breach> {
    let operation = exec.expected.operation;
    if !matches!(
        operation,
        Operation::RawOutput | Operation::Remove | Operation::Create
    ) {
        return Ok(());
    }
    let Some(tag) = exec.expected.store_tag else {
        return Ok(());
    };
    if first_reply_is_unpinned(exec) {
        return Ok(());
    }
    let readings = readings(exec, tag);
    let decoded: Vec<&Reading> = readings.iter().flatten().collect();
    if decoded.iter().any(|reading| is_locked_only(reading)) {
        if exec.outcome.is_temporary(TemporaryReason::StoreLocked) {
            return Ok(());
        }
        return high(
            "O11",
            format!("a mark only in the locked list ended as {:?}", exec.outcome),
        );
    }
    if let [opening, closing] = decoded.as_slice()
        && opening != closing
        && (returns_or_retires(exec.outcome) || left_something(exec.outcome))
    {
        return high(
            "O11",
            format!("two mark readings that differ ended as {:?}", exec.outcome),
        );
    }
    if returns_or_retires(exec.outcome) {
        let equal_ends =
            matches!(readings.as_slice(), [Some(opening), Some(closing)] if opening == closing);
        if !equal_ends {
            return high(
                "O11",
                format!(
                    "{:?} without two equal mark readings ({} found)",
                    exec.outcome,
                    readings.len()
                ),
            );
        }
    }
    Ok(())
}
