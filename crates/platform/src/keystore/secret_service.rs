// SPDX-License-Identifier: AGPL-3.0-only
//! The Secret Service adapter of the T1 tier on Linux (ADR 0008 sections 2.3,
//! 2.7 and 2.10; spec section 3.15.5): it stores the 32-byte value `crypto`
//! made in the default collection and returns it, over the checked bus of
//! `pigeon-secret-bus` ([`service_calls`], [`item_ops`]). Nothing here derives
//! or encrypts (ADR 0004 section 2 rule 2). The session is `plain`, the signed
//! residual (ADR 0008 section 2.3 rule 7 (b)): the leaf takes only a local
//! address and a bus peer of this user, and makes the one connection.
//!
//! Every check that needs no bus runs first. A T1 item is stored only under a
//! name [`prepare_locator`] wrote and the caller recorded durably; the name
//! carries its boot ([`boot`]) and store mark ([`store_mark`]), so [`remove`]
//! can tell a final absence. `raw_output`, `remove` and `create` read the mark
//! at both ends ([`mark_window`]), and `create` writes the witness
//! ([`witness`]), so a replaced or older store is temporary. Notes: ADR 0008
//! section 2.10.2, `keystore/secret_service.rs`.

mod boot;
mod classify;
mod item_ops;
mod locator;
mod mark_window;
mod service_calls;
mod store_mark;
mod witness;

#[cfg(test)]
mod daemon_tests;
#[cfg(test)]
mod pure_tests;

use std::future::Future;

use pigeon_secret_bus::{Bus, BusEnvironment, open_checked_stream};

use self::boot::BootTag;
pub(super) use self::boot::boot_of_t1_name;
use self::classify::{BusFailure, availability_of, store_error_of};
use self::locator::ItemName;
use super::{
    Availability, FactorSourceError, HardwareInput, KeyLocator, KeyLossReason, PreparedLocator,
    RawOutput, RecordedAttempt, Removal, T1Value, TemporaryReason,
};

const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);

/// See [`crate::keystore::FactorSource::available`].
pub(super) fn available() -> Availability {
    available_on(&BusEnvironment::of_process())
}

/// See [`crate::keystore::FactorSource::prepare_locator`].
pub(super) fn prepare_locator() -> Result<PreparedLocator, FactorSourceError> {
    prepare_on(&BusEnvironment::of_process())
}

/// See [`crate::keystore::FactorSource::create`] and [`crate::keystore::NewKey::Stored`]:
/// the attempt comes back only when the item was stored.
pub(super) fn create<'lock>(
    attempt: RecordedAttempt<'lock>,
    value: &T1Value,
) -> Result<RecordedAttempt<'lock>, FactorSourceError> {
    create_on(&BusEnvironment::of_process(), &attempt, value)?;
    Ok(attempt)
}

/// See [`crate::keystore::FactorSource::remove`].
pub(super) fn remove(locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
    remove_on(&BusEnvironment::of_process(), locator)
}

/// See [`crate::keystore::FactorSource::raw_output`].
pub(super) fn raw_output(
    locator: &KeyLocator,
    input: HardwareInput<'_>,
    out: &mut RawOutput,
) -> Result<usize, FactorSourceError> {
    raw_output_on(&BusEnvironment::of_process(), locator, input, out)
}

/// Runs `operation` on a fresh checked bus of `environment` (ADR 0008 section
/// 2.7, "The bus"): every operation of the adapter goes through here.
///
/// # Errors
///
/// The failure of the checked stream, of the bus or of `operation`.
fn run_on_bus<Answer, Operation, Pending>(
    environment: &BusEnvironment,
    operation: Operation,
) -> Result<Answer, BusFailure>
where
    Answer: Send,
    Operation: FnOnce(Bus) -> Pending + Send,
    Pending: Future<Output = Result<Answer, BusFailure>>,
{
    pigeon_secret_bus::run_on_bus(open_checked_stream(environment)?, operation)
}

fn available_on(environment: &BusEnvironment) -> Availability {
    match run_on_bus(
        environment,
        service_calls::require_an_unlocked_default_collection,
    ) {
        Ok(()) => Availability::Present,
        Err(failure) => availability_of(&failure),
    }
}

/// A new name of this boot for the store that answers (spec section 3.15.5, Prepare
/// and the store mark): a boot id that is not canonical is refused before any bus
/// call. Only this adapter makes a [`PreparedLocator`] (spec section 3.15.5, The
/// type chain).
fn prepare_on(environment: &BusEnvironment) -> Result<PreparedLocator, FactorSourceError> {
    let boot = BootTag::of_this_boot()?;
    let boot_of_the_name = &boot;
    let store = run_on_bus(environment, |bus| async move {
        store_mark::store_tag_for_a_new_name(&bus, boot_of_the_name).await
    })
    .map_err(|failure| store_error_of(&failure))?;
    Ok(PreparedLocator::new(KeyLocator::new(
        ItemName::prepared(&boot, &store).to_locator(),
    )))
}

/// Stores the value under exactly the recorded name (spec section 3.15.5, Create): a
/// non-canonical name and a name of another boot are refused before any bus call.
/// A name of another boot could land in this boot after a removal had judged its
/// absence final, so it is never created.
fn create_on(
    environment: &BusEnvironment,
    attempt: &RecordedAttempt<'_>,
    value: &T1Value,
) -> Result<(), FactorSourceError> {
    let name = ItemName::from_locator(attempt.locator().bytes()).ok_or(ADAPTER_FAULT)?;
    if !name.is_from_boot(&BootTag::of_this_boot()?) {
        return Err(ADAPTER_FAULT);
    }
    create_named_on(environment, &name, value)
}

fn create_named_on(
    environment: &BusEnvironment,
    name: &ItemName,
    value: &T1Value,
) -> Result<(), FactorSourceError> {
    run_on_bus(environment, |bus| {
        service_calls::create_item(bus, name, value)
    })
    .map_err(|failure| store_error_of(&failure))
}

fn remove_on(
    environment: &BusEnvironment,
    locator: &KeyLocator,
) -> Result<Removal, FactorSourceError> {
    let name = ItemName::from_locator(locator.bytes()).ok_or(ADAPTER_FAULT)?;
    let boot = BootTag::of_this_boot()?;
    run_on_bus(environment, |bus| async move {
        item_ops::remove_item(bus, &name, &boot).await
    })
    .map_err(|failure| store_error_of(&failure))
}

fn raw_output_on(
    environment: &BusEnvironment,
    locator: &KeyLocator,
    input: HardwareInput<'_>,
    out: &mut RawOutput,
) -> Result<usize, FactorSourceError> {
    if !matches!(input, HardwareInput::Stored) || out.len() != T1Value::LEN {
        return Err(ADAPTER_FAULT);
    }
    let name = ItemName::from_locator(locator.bytes())
        .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyRejected))?;
    run_on_bus(environment, |bus| async move {
        item_ops::read_item(bus, &name, out).await
    })
    .map_err(|failure| store_error_of(&failure))
}
