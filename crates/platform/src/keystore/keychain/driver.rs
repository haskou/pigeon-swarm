// SPDX-License-Identifier: AGPL-3.0-only
//! The operations of the Keychain adapter over the calls of [`KeychainCalls`] (spec section
//! 3.15.5): the order of the calls and every answer, pure and generic, so the Linux tests run
//! them on a fake.
//!
//! Every operation checks what needs no call first, then runs on its own worker within its
//! bounds ([`run_bounded`]). Its first call reads whether user interaction is allowed: allowed is
//! `Temporary(AdapterFault)` with no keychain call. `available` and `prepare_locator` then ask for
//! the signature of the program; no other operation does. `raw_output`, `remove` and `create`
//! decide inside the mark window of their name, with the verdicts the Linux adapter uses
//! (`keystore/t1_verdicts.rs`). A read hands its value back in its zeroizing buffer; it reaches
//! `out` only once the closing mark read agreed, after the worker answered.

use zeroize::Zeroizing;

use super::classify::{
    ADAPTER_FAULT, CallFailure, ITEM_NOT_FOUND, LockState, Method, Probe, SERVICE_UNAVAILABLE,
    apple_issued, availability_of, store_error_of,
};
use super::seam::{KeychainCalls, KeychainFile, Kind, StoredValue};
use super::worker::{Bounds, Calls, run_bounded};
use crate::keystore::t1_name::{BootTag, ItemName, StoreTag};
use crate::keystore::t1_verdicts::{
    MarkRead, STORE_MARKS_READ, mark_required, marks_to_read, presence_of_a_mark,
    read_answer_on_proven_absence, removal_on_proven_absence, takes_the_closing_read,
    verdict_of_the_window,
};
use crate::keystore::{
    Availability, FactorSourceError, HardwareInput, KeyLocator, KeyLossReason, PreparedLocator,
    RawOutput, Removal, T1Value, TemporaryReason,
};

/// The most matches an exact search of one name or tag asks for: two tell "one" from "more".
const EXACT_LIMIT: usize = 2;

/// The answer of an operation that stops on the lock state of the store.
const STORE_LOCKED: CallFailure =
    CallFailure::Answered(FactorSourceError::Temporary(TemporaryReason::StoreLocked));

/// The calls of one operation: each finished call is reported to the caller's bounds.
struct Session<'a, Keychain, Answer> {
    keychain: &'a Keychain,
    calls: &'a Calls<Answer>,
}

impl<Keychain: KeychainCalls, Answer> Session<'_, Keychain, Answer> {
    /// `call` on the keychain, then the report that one call finished.
    fn call<Value>(
        &self,
        call: impl FnOnce(&Keychain) -> Result<Value, CallFailure>,
    ) -> Result<Value, CallFailure> {
        let answer = call(self.keychain);
        self.calls.finished();
        answer
    }

    /// The first call of every operation: allowed user interaction is an adapter fault.
    fn require_no_interaction(&self) -> Result<(), CallFailure> {
        if self.call(KeychainCalls::interaction_allowed)? {
            Err(CallFailure::Answered(ADAPTER_FAULT))
        } else {
            Ok(())
        }
    }

    /// Whether this program has an Apple-issued signature, so that its next build can read what
    /// it stores.
    fn is_apple_issued(&self) -> Result<bool, CallFailure> {
        apple_issued(self.call(KeychainCalls::own_signature))
    }

    /// The lock state, read before the calls whose refusal it classifies.
    fn lock_state(&self) -> Result<LockState, CallFailure> {
        let status = self.call(KeychainCalls::status)?;
        Ok(if status.unlocked {
            LockState::Unlocked
        } else {
            LockState::Locked
        })
    }

    /// The accounts the search lists; `errSecItemNotFound` lists none.
    fn listed(
        &self,
        kind: Kind,
        account: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, CallFailure> {
        match self.call(|keychain| keychain.accounts(kind, account, limit)) {
            Err(CallFailure::Status(ITEM_NOT_FOUND)) => Ok(Vec::new()),
            listed => listed,
        }
    }

    /// Whether exactly one generic password of `kind` has `account`: none is `false`, one is
    /// `true`, anything else (two, or a match of another account) is unclassified.
    fn one_listed(&self, kind: Kind, account: &str) -> Result<bool, CallFailure> {
        match self.listed(kind, Some(account), EXACT_LIMIT)?.as_slice() {
            [] => Ok(false),
            [only] if only == account => Ok(true),
            _ => Err(CallFailure::UNCLASSIFIED),
        }
    }
}

/// The reply of the exact mark search of one tag: its accounts, sorted.
#[derive(Debug, PartialEq, Eq)]
struct MarkAccounts(Vec<String>);

impl MarkRead for MarkAccounts {
    /// A keychain search lists no locked entry apart: a locked keychain refuses the search.
    fn presence(&self) -> Result<bool, FactorSourceError> {
        presence_of_a_mark(self.0.len(), 0)
    }
}

fn mark_of<Keychain: KeychainCalls, Answer>(
    session: &Session<'_, Keychain, Answer>,
    tag: &StoreTag,
) -> Result<MarkAccounts, CallFailure> {
    let mut accounts = session.listed(Kind::Mark, Some(tag.as_str()), EXACT_LIMIT)?;
    accounts.sort_unstable();
    Ok(MarkAccounts(accounts))
}

/// Runs `body` inside the mark window of `tag`: the opening read, `body` with whether the name
/// was prepared in this store, then the closing read and the verdict when the answer returns or
/// retires something. A value of `body` that fails the verdict is dropped here, wiped.
fn within_the_mark_window<Keychain: KeychainCalls, Answer, Value>(
    session: &Session<'_, Keychain, Answer>,
    tag: &StoreTag,
    body: impl FnOnce(bool) -> Result<Value, CallFailure>,
) -> Result<Value, CallFailure> {
    let opening = mark_of(session, tag)?;
    let prepared_here = opening.presence().map_err(CallFailure::Answered)?;
    let answer = body(prepared_here);
    if !takes_the_closing_read(&answer) {
        return answer;
    }
    let closing = mark_of(session, tag)?;
    verdict_of_the_window(&opening, &closing).map_err(CallFailure::Answered)?;
    answer
}

/// Whether the witness of `name` is here, once its item was proven absent; searched only when
/// the mark of the name is here.
fn witness_here<Keychain: KeychainCalls, Answer>(
    session: &Session<'_, Keychain, Answer>,
    name: &ItemName,
    prepared_here: bool,
) -> Result<bool, CallFailure> {
    if prepared_here {
        session.one_listed(Kind::Witness, name.as_str())
    } else {
        Ok(false)
    }
}

/// Runs `operation` on a worker within `bounds`, with the calls of the keychain `open` makes.
fn run<Keychain, Open, Answer>(
    bounds: Bounds,
    open: Open,
    operation: impl FnOnce(&Session<'_, Keychain, Answer>) -> Result<Answer, CallFailure>
    + Send
    + 'static,
) -> Result<Answer, CallFailure>
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
    Answer: Send + 'static,
{
    run_bounded(bounds, move |calls| {
        let keychain = open();
        operation(&Session {
            keychain: &keychain,
            calls,
        })
    })
}

/// See [`crate::keystore::FactorSource::available`]: only a program without an Apple-issued
/// signature and a missing keychain file are `Absent`.
pub(super) fn available<Keychain, Open>(bounds: Bounds, open: Open) -> Availability
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
{
    let probe = run(bounds, open, |session| {
        session.require_no_interaction()?;
        if !session.is_apple_issued()? {
            return Ok(Probe::NotAppleIssued);
        }
        Ok(match session.keychain.keychain_file() {
            KeychainFile::Missing => Probe::NoFile,
            KeychainFile::NoHome => Probe::NoHome,
            KeychainFile::NotARegularFile => Probe::NotARegularFile,
            KeychainFile::Unreadable => Probe::FileError,
            KeychainFile::Regular => match session.call(KeychainCalls::status) {
                Ok(status) => Probe::State {
                    unlocked: status.unlocked,
                    readable: status.readable,
                    writable: status.writable,
                },
                Err(failure) => Probe::Failed(failure),
            },
        })
    });
    availability_of(probe.unwrap_or_else(Probe::Failed))
}

/// See [`crate::keystore::FactorSource::prepare_locator`]: a new name of the boot `boot` for the
/// store that answers, under the smallest of the marks it reads, or under a new mark when the
/// store lists none. A program without an Apple-issued signature has no store here, as in
/// [`available`].
pub(super) fn prepare_locator<Keychain, Open>(
    bounds: Bounds,
    open: Open,
    boot: &BootTag,
) -> Result<PreparedLocator, FactorSourceError>
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
{
    let boot_of_the_mark = boot.clone();
    let store = run(bounds, open, move |session| {
        session.require_no_interaction()?;
        if !session.is_apple_issued()? {
            return Err(CallFailure::Answered(SERVICE_UNAVAILABLE));
        }
        if session.lock_state()? == LockState::Locked {
            return Err(STORE_LOCKED);
        }
        let marks = session.listed(Kind::Mark, None, STORE_MARKS_READ)?;
        let tags = marks_to_read(&marks, 0)
            .map_err(CallFailure::Answered)?
            .iter()
            .map(|account| StoreTag::from_attribute(account).ok_or(CallFailure::UNCLASSIFIED))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(smallest) = tags.into_iter().min() {
            return Ok(smallest);
        }
        let tag = StoreTag::new_unique(&boot_of_the_mark);
        session.call(|keychain| keychain.create(Kind::Mark, tag.as_str(), &[]))?;
        Ok(tag)
    })
    .map_err(|failure| store_error_of(failure, Method::Prepare))?;
    Ok(PreparedLocator::new(KeyLocator::new(
        ItemName::prepared(boot, &store).to_locator(),
    )))
}

/// See [`crate::keystore::FactorSource::create`]: the value under exactly the recorded name. A
/// name that is not canonical or of another boot is refused before any call. The worker owns its
/// own zeroizing copy of the value, so a call past the bound never reads a freed `T1Value`.
pub(super) fn create<Keychain, Open>(
    bounds: Bounds,
    open: Open,
    this_boot: impl FnOnce() -> Result<BootTag, FactorSourceError>,
    locator: &KeyLocator,
    value: &T1Value,
) -> Result<(), FactorSourceError>
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
{
    let name = ItemName::from_locator(locator.bytes()).ok_or(ADAPTER_FAULT)?;
    if !name.is_from_boot(&this_boot()?) {
        return Err(ADAPTER_FAULT);
    }
    let copy = Zeroizing::new(value.bytes().to_vec());
    run(bounds, open, move |session| {
        session.require_no_interaction()?;
        if !session
            .listed(Kind::Item, Some(name.as_str()), EXACT_LIMIT)?
            .is_empty()
        {
            return Err(CallFailure::UNCLASSIFIED);
        }
        within_the_mark_window(session, &name.store_tag(), |prepared_here| {
            mark_required(prepared_here).map_err(CallFailure::Answered)?;
            session.call(|keychain| keychain.create(Kind::Item, name.as_str(), &copy))?;
            session.call(|keychain| keychain.create(Kind::Witness, name.as_str(), &[]))
        })
    })
    .map_err(|failure| store_error_of(failure, Method::Create))
}

/// See [`crate::keystore::FactorSource::raw_output`]: the value of the one item of the name,
/// written to `out` only after the closing mark read agreed.
pub(super) fn raw_output<Keychain, Open>(
    bounds: Bounds,
    open: Open,
    locator: &KeyLocator,
    input: HardwareInput<'_>,
    out: &mut RawOutput,
) -> Result<usize, FactorSourceError>
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
{
    if !matches!(input, HardwareInput::Stored) || out.len() != T1Value::LEN {
        return Err(ADAPTER_FAULT);
    }
    let name = ItemName::from_locator(locator.bytes())
        .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyRejected))?;
    let value = run(bounds, open, move |session| {
        session.require_no_interaction()?;
        let lock = session.lock_state()?;
        read_value(session, &name)
            .map_err(|failure| CallFailure::Answered(store_error_of(failure, Method::Read(lock))))
    })
    .map_err(|failure| store_error_of(failure, Method::Read(LockState::Locked)))?;
    if value.len() != out.len() {
        return Err(ADAPTER_FAULT);
    }
    out.buffer_mut().copy_from_slice(&value);
    Ok(T1Value::LEN)
}

fn read_value<Keychain: KeychainCalls, Answer>(
    session: &Session<'_, Keychain, Answer>,
    name: &ItemName,
) -> Result<Zeroizing<Vec<u8>>, CallFailure> {
    within_the_mark_window(session, &name.store_tag(), |prepared_here| {
        if !session.one_listed(Kind::Item, name.as_str())? {
            let witness_here = witness_here(session, name, prepared_here)?;
            return Err(CallFailure::Answered(read_answer_on_proven_absence(
                prepared_here,
                witness_here,
            )));
        }
        match session.call(|keychain| keychain.read_value(name.as_str()))? {
            StoredValue::Value(value) => Ok(value),
            StoredValue::WrongLength => Err(CallFailure::Answered(ADAPTER_FAULT)),
        }
    })
}

/// See [`crate::keystore::FactorSource::remove`]: the item, then its witness; an absence is
/// final only for a name of another boot with the mark and the witness here.
pub(super) fn remove<Keychain, Open>(
    bounds: Bounds,
    open: Open,
    this_boot: impl FnOnce() -> Result<BootTag, FactorSourceError>,
    locator: &KeyLocator,
) -> Result<Removal, FactorSourceError>
where
    Keychain: KeychainCalls,
    Open: FnOnce() -> Keychain + Send + 'static,
{
    let name = ItemName::from_locator(locator.bytes()).ok_or(ADAPTER_FAULT)?;
    let from_this_boot = name.is_from_boot(&this_boot()?);
    run(bounds, open, move |session| {
        session.require_no_interaction()?;
        let lock = session.lock_state()?;
        remove_value(session, &name, from_this_boot)
            .map_err(|failure| CallFailure::Answered(store_error_of(failure, Method::Remove(lock))))
    })
    .map_err(|failure| store_error_of(failure, Method::Remove(LockState::Locked)))
}

fn remove_value<Keychain: KeychainCalls, Answer>(
    session: &Session<'_, Keychain, Answer>,
    name: &ItemName,
    from_this_boot: bool,
) -> Result<Removal, CallFailure> {
    within_the_mark_window(session, &name.store_tag(), |prepared_here| {
        if !session.one_listed(Kind::Item, name.as_str())? {
            let witness_here = witness_here(session, name, prepared_here)?;
            return Ok(removal_on_proven_absence(
                from_this_boot,
                prepared_here,
                witness_here,
            ));
        }
        match session.call(|keychain| keychain.delete(Kind::Item, name.as_str())) {
            Err(CallFailure::Status(ITEM_NOT_FOUND)) => {
                if !session
                    .listed(Kind::Item, Some(name.as_str()), EXACT_LIMIT)?
                    .is_empty()
                {
                    return Err(CallFailure::UNCLASSIFIED);
                }
            }
            deleted => deleted?,
        }
        if session.one_listed(Kind::Witness, name.as_str())? {
            session.call(|keychain| keychain.delete(Kind::Witness, name.as_str()))?;
        }
        Ok(Removal::Deleted)
    })
}

#[cfg(test)]
mod tests;
