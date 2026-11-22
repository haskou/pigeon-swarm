// SPDX-License-Identifier: AGPL-3.0-only
//! Oracles O2 and O3 (holder note 3/6): every frame the client sent on one connection is a call of the
//! closed list of its operation, in its order, to the destination the owner pin allows.
//!
//! O2 is an automaton per operation over (destination, path, interface, member, arguments): the
//! sent sequence must be a prefix of one of the sequences of the operation. Where the list names an
//! argument rule (the one unlocked match, the `ReadAlias` collection, the `OpenSession` path,
//! `replace = false`, the listed collections and marks) the rule reads the reply the client
//! received, decoded by the adapter's own reply types; a reply that does not decode allows no
//! further call. `Prompt` is never allowed. After the `CreateItem` of an item only the `CreateItem`
//! of its witness follows, and after that one only the closing mark search. After the `Delete` of
//! an item only the witness search follows, or, after a `Delete` answered `UnknownMethod`, the
//! search of the name again; after the witness search only the `Delete` of the one witness it
//! listed or the closing mark search, and after that `Delete` only the closing mark search. After a
//! proven absence the witness search follows only when the opening mark read found the mark here
//! (spec section 3.15.5, The witness of a name). The call order of each operation is the one of
//! spec section 3.15.5 (`OpenSession` is never the first call; a read opens its session only on the
//! one match, right before `GetSecret`; read, remove and create read the mark of the name at both
//! ends of their calls, the mark window, and the closing read follows only an answer that returns a
//! value, a removal or a key loss).
//!
//! The first-call repeat (ADR 0008 section 2.7, holder SL-HOLD-PS1173 H1-H4 as amended by r2): the
//! first Secret Service call of an operation, and only that call, may be sent again, at most
//! [`RACE_REPEATS`] times, and only after its race answer (`is_a_race_answer`): `/` from
//! `ReadAlias("default")`, `UnknownMethod` from `Service.SearchItems`. The walk goes on from the reply
//! of the last attempt. A later `ReadAlias` (the absence proof, a new mark) is never repeated.
//!
//! O3 (holder SL-HOLD-PS958-r3, note 4/4): the first Secret Service call goes to
//! `org.freedesktop.secrets`; only its reply, when it is a method return, pins the owner; every later
//! call goes byte for byte to that sender, never to `org.freedesktop.secrets` again. A pinnable sender
//! is a unique name, or the bus daemon name `org.freedesktop.DBus` that `zbus` 6.2.1 parses as unique
//! ([`is_pinnable_owner`]). A first reply without a sender, or an error, allows no further call, with
//! one exception: the race error of a first `SearchItems` while a repeat is left pins nothing, and its
//! repeat goes to `org.freedesktop.secrets` again as a first call. The `/` of a first `ReadAlias` is a
//! method return: it pins its sender, and its repeats go to that owner.
//!
//! A client frame that is not a call (a return or an error) is allowed only as the answer to a method
//! call the injected bytes carried; it is not a call of the list.

use std::collections::HashMap;

use zbus::message::Type;

use crate::breach::Breach;
use crate::outcome_oracle::STORE_TAG_LENGTH;
use crate::reply_types;
use crate::script::{ITEM_SERVICE, MARK_SERVICE, Operation};
use crate::transcript::{Call, ClientCall, Exchange, Transcript};

mod owner_pin;
mod walks;
mod witness;

pub use owner_pin::is_pinnable_owner;
pub use witness::witness_search;

/// The well-known name of the Secret Service.
pub const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";
/// The bus daemon.
const BUS_DAEMON: &str = "org.freedesktop.DBus";
const BUS_DAEMON_PATH: &str = "/org/freedesktop/DBus";
/// The object of the Secret Service.
pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
/// The most marks `prepare` reads (ADR 0008 section 2.7, `STORE_MARK_CAP`).
pub const STORE_MARK_CAP: usize = 3;
/// The most repeats of the first call of an operation (ADR 0008 section 2.7, `RACE_REPEATS`; holder
/// SL-HOLD-PS1173 section 1): three sends in all.
pub const RACE_REPEATS: usize = 2;
/// The race error of a first `SearchItems` (ADR 0008 section 2.7).
const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
/// The object path that means "no object": the race answer of a first `ReadAlias("default")`.
const NO_OBJECT: &str = "/";

/// What the closed list needs to know of the exec besides the transcript.
#[derive(Debug, Clone)]
pub struct Expected<'a> {
    /// The operation of the connection.
    pub operation: Operation,
    /// The `account` of the name the operation is about (read, remove, create).
    pub name: Option<&'a str>,
    /// The store tag of that name.
    pub store_tag: Option<&'a str>,
    /// Whether the name is from another boot (remove: the mark search follows the absence proof).
    pub other_boot: bool,
}

const ORACLE: &str = "O2";

fn outside(operation: Operation, call: &ClientCall, wanted: &str) -> Breach {
    Breach::high(
        ORACLE,
        format!(
            "{operation:?}: client sent {}.{} on {} where the list allows {wanted}",
            call.interface, call.member, call.path
        ),
    )
}

/// Checks every client frame of `transcript` against the list of `expected.operation` (O2) and the
/// owner pin (O3).
///
/// # Errors
///
/// The HIGH [`Breach`] of the first frame outside the list or to a wrong destination.
pub fn check(expected: &Expected<'_>, transcript: &Transcript) -> Result<(), Breach> {
    let calls = calls_of(expected.operation, transcript)?;
    let Some((hello, service_calls)) = calls.split_first() else {
        return Ok(());
    };
    check_hello(expected.operation, &hello.call)?;
    owner_pin::check_destinations(service_calls)?;
    let mut walk = Walk {
        operation: expected.operation,
        calls: service_calls,
        at: 0,
    };
    match expected.operation {
        Operation::Available => walks::walk_available(&mut walk)?,
        Operation::Prepare => walks::walk_prepare(&mut walk)?,
        Operation::Create => walks::walk_create(&mut walk, expected)?,
        Operation::RawOutput => walks::walk_raw_output(&mut walk, expected)?,
        Operation::Remove => walks::walk_remove(&mut walk, expected)?,
    }
    walk.finish()
}

/// The client frames that are calls, after the answers to injected calls are set aside.
fn calls_of(operation: Operation, transcript: &Transcript) -> Result<Vec<&Exchange>, Breach> {
    let injected_calls: Vec<u32> = transcript
        .injected_frames
        .iter()
        .filter(|message| message.message_type() == Type::MethodCall)
        .map(|message| message.primary_header().serial_num().get())
        .collect();
    let mut calls = Vec::new();
    for exchange in &transcript.exchanges {
        let Some(message) = &exchange.call.message else {
            return Err(outside(operation, &exchange.call, "a frame that parses"));
        };
        match message.message_type() {
            Type::MethodCall => calls.push(exchange),
            Type::MethodReturn | Type::Error => {
                let answers_an_injected_call = message
                    .header()
                    .reply_serial()
                    .is_some_and(|serial| injected_calls.contains(&serial.get()));
                if !answers_an_injected_call {
                    return Err(outside(operation, &exchange.call, "no reply of its own"));
                }
            }
            Type::Signal => return Err(outside(operation, &exchange.call, "no signal")),
        }
    }
    Ok(calls)
}

fn check_hello(operation: Operation, call: &ClientCall) -> Result<(), Breach> {
    let is_hello = call.call == Call::Hello
        && call.destination.as_deref() == Some(BUS_DAEMON)
        && call.path == BUS_DAEMON_PATH;
    if is_hello {
        Ok(())
    } else {
        Err(outside(operation, call, "Hello to the bus daemon first"))
    }
}

struct Walk<'a> {
    operation: Operation,
    calls: &'a [&'a Exchange],
    at: usize,
}

impl<'a> Walk<'a> {
    /// The next call when it is `wanted` (by `accepts`); `None` once the calls are used up, so the
    /// sequence so far is a prefix.
    fn take(
        &mut self,
        wanted: &str,
        accepts: impl Fn(&ClientCall) -> bool,
    ) -> Result<Option<&'a Exchange>, Breach> {
        let Some(exchange) = self.calls.get(self.at).copied() else {
            return Ok(None);
        };
        if !accepts(&exchange.call) {
            return Err(outside(self.operation, &exchange.call, wanted));
        }
        self.at += 1;
        Ok(Some(exchange))
    }

    /// The first Secret Service call of the operation (`wanted`, by `accepts`) and its repeats: the
    /// `healed_attempts` are taken as the same call again, and a race answer with a repeat left
    /// allows only that repeat next. The last attempt, whose reply the walk goes on from; `None` once
    /// the calls are used up.
    fn take_first(
        &mut self,
        wanted: &str,
        accepts: impl Fn(&ClientCall) -> bool,
    ) -> Result<Option<&'a Exchange>, Breach> {
        let healed = healed_attempts(self.calls.get(self.at..).unwrap_or_default());
        let Some(mut attempt) = self.take(wanted, &accepts)? else {
            return Ok(None);
        };
        let again = format!("{wanted} again after its race answer");
        for _ in 0..healed {
            let Some(repeat) = self.take(&again, &accepts)? else {
                return Ok(None);
            };
            attempt = repeat;
        }
        if healed < RACE_REPEATS
            && is_a_race_answer(attempt)
            && let Some(call) = self.peek()
        {
            // The repeat was due, and the next call is another one.
            return Err(outside(self.operation, call, &again));
        }
        Ok(Some(attempt))
    }

    fn peek(&self) -> Option<&'a ClientCall> {
        self.calls.get(self.at).map(|exchange| &exchange.call)
    }

    /// No call may follow.
    fn finish(&self) -> Result<(), Breach> {
        match self.peek() {
            Some(call) => Err(outside(self.operation, call, "no further call")),
            None => Ok(()),
        }
    }
}

/// The reply of `exchange` when it is a method return (O2 and the outcome oracles).
pub(crate) fn returned(exchange: &Exchange) -> Option<&zbus::Message> {
    exchange
        .reply
        .as_ref()
        .filter(|reply| reply.message_type() == Type::MethodReturn)
}

/// Whether a `CreateItem` reply decodes to an item other than `/` and the prompt `/`: the one rule
/// of a created item, for O2 and the outcome oracles.
pub(crate) fn created_without_prompt(created: &Exchange) -> bool {
    returned(created)
        .and_then(reply_types::create_item)
        .is_some_and(|(item, prompt)| item.as_str() != "/" && prompt.as_str() == "/")
}

/// Whether a `Delete` reply decodes to the prompt `/`: the one rule of a deletion, for O2 and the
/// outcome oracles.
pub(crate) fn deleted_without_prompt(delete: &Exchange) -> bool {
    returned(delete)
        .and_then(reply_types::object_path)
        .is_some_and(|prompt| prompt.as_str() == "/")
}

fn is_service_call(call: &ClientCall, member: &str) -> bool {
    call.path == SERVICE_PATH && call.interface == SERVICE_INTERFACE && call.member == member
}

fn is_open_session(call: &ClientCall) -> bool {
    is_service_call(call, "OpenSession")
        && matches!(&call.call, Call::OpenSession { algorithm } if algorithm == "plain")
}

fn is_read_alias(call: &ClientCall) -> bool {
    is_service_call(call, "ReadAlias")
        && matches!(&call.call, Call::ReadAlias { alias } if alias == "default")
}

fn is_search(call: &ClientCall, wanted: &HashMap<String, String>) -> bool {
    is_service_call(call, "SearchItems")
        && matches!(&call.call, Call::SearchItems { attributes } if attributes == wanted)
}

fn is_get(call: &ClientCall, path: &str, interface: &str, property: &str) -> bool {
    call.path == path
        && call.interface == PROPERTIES_INTERFACE
        && matches!(&call.call, Call::GetProperty { interface: asked, property: named }
            if asked == interface && named == property)
}

/// The attributes of the search for the item of `name`.
#[must_use]
pub fn name_search(name: &str) -> HashMap<String, String> {
    HashMap::from([
        ("service".to_owned(), ITEM_SERVICE.to_owned()),
        ("account".to_owned(), name.to_owned()),
    ])
}

/// The attributes of the search for the mark of `tag`.
#[must_use]
pub fn mark_search(tag: &str) -> HashMap<String, String> {
    HashMap::from([
        ("service".to_owned(), MARK_SERVICE.to_owned()),
        ("store".to_owned(), tag.to_owned()),
    ])
}

/// The attributes of the search for every mark.
#[must_use]
pub fn every_mark_search() -> HashMap<String, String> {
    HashMap::from([("service".to_owned(), MARK_SERVICE.to_owned())])
}

/// What an exact search of the item of a name, or of its witness, allows next: the one listing rule
/// of the adapter (`service_calls::one_listed`).
enum NameSearch {
    /// The reply does not decode: no call may follow.
    Undecoded,
    /// Exactly one unlocked match and nothing locked: the calls on that item may follow.
    OneMatch(String),
    /// `([], [])`: the absence proof may follow.
    Empty,
    /// Any other decoded listing: no call may follow.
    Other,
}

fn name_search_of(search: &Exchange) -> NameSearch {
    let Some((unlocked, locked)) = returned(search).and_then(reply_types::search) else {
        return NameSearch::Undecoded;
    };
    match (unlocked.as_slice(), locked.as_slice()) {
        ([item], []) => NameSearch::OneMatch(item.as_str().to_owned()),
        ([], []) => NameSearch::Empty,
        _ => NameSearch::Other,
    }
}

/// What one exact search of the mark of the name decodes to (spec section 3.15.5, The bus).
#[derive(Clone, Copy, PartialEq, Eq)]
enum MarkEnd {
    /// Undecodable, or the mark only in the locked list: no call may follow.
    Stop,
    /// No mark of the tag: the name was not prepared in this store.
    NotHere,
    /// The mark is listed unlocked: the name was prepared here.
    Here,
}

fn mark_end(search: &Exchange) -> MarkEnd {
    let Some((unlocked, locked)) = returned(search).and_then(reply_types::search) else {
        return MarkEnd::Stop;
    };
    match (unlocked.is_empty(), locked.is_empty()) {
        (true, true) => MarkEnd::NotHere,
        (true, false) => MarkEnd::Stop,
        (false, _) => MarkEnd::Here,
    }
}

fn decoded_path(exchange: &Exchange) -> Option<String> {
    returned(exchange)
        .and_then(reply_types::object_path)
        .map(|path| path.as_str().to_owned())
}

/// How many leading attempts of the first call of `service_calls` (the Secret Service calls of one
/// connection, in order) are healed (ADR 0008 section 2.7; holder SL-HOLD-PS1173 H1-H4): at most
/// [`RACE_REPEATS`], each with a race answer and followed by a repeat of the same call. The last
/// attempt is never healed. Nothing of a healed reply is used: the operation goes on from the reply of
/// the attempt after them. The one source of the repeat for O2 (`Walk::take_first`), O3 and the
/// outcome oracles.
#[must_use]
pub(crate) fn healed_attempts(service_calls: &[&Exchange]) -> usize {
    service_calls
        .windows(2)
        .take(RACE_REPEATS)
        .take_while(|pair| {
            matches!(pair, [attempt, repeat]
                if is_a_race_answer(attempt) && is_the_same_call(&attempt.call, &repeat.call))
        })
        .count()
}

/// How many leading `healed_attempts` pin nothing: the healed race errors of a first `SearchItems`.
/// The pin comes from the reply of the attempt after them. A healed `/` of `ReadAlias` is a method
/// return: it pins its sender, so none of its attempts counts here.
#[must_use]
pub(crate) fn unpinned_attempts(service_calls: &[&Exchange]) -> usize {
    service_calls
        .iter()
        .take(healed_attempts(service_calls))
        .take_while(|exchange| is_a_search_race_error(exchange))
        .count()
}

/// Whether `other` is `one` again: the same object, interface, member and arguments (the destination
/// is the owner pin's, O3).
fn is_the_same_call(one: &ClientCall, other: &ClientCall) -> bool {
    one.call == other.call
        && one.path == other.path
        && one.interface == other.interface
        && one.member == other.member
}

/// Whether `exchange` is a first-call race answer (ADR 0008 section 2.7; holder SL-HOLD-PS1173 R3 as
/// amended by r2): `ReadAlias("default")` answered by a method return that decodes as `/`, or a
/// search race error (`is_a_search_race_error`). Nothing else is.
fn is_a_race_answer(exchange: &Exchange) -> bool {
    let alias_race =
        is_read_alias(&exchange.call) && decoded_path(exchange).as_deref() == Some(NO_OBJECT);
    alias_race || is_a_search_race_error(exchange)
}

/// Whether `exchange` is `Service.SearchItems` answered by the error `UnknownMethod`: the race answer
/// that pins nothing while a repeat is left. Its sender is not read (`zbus` 6.2.1 keeps none for the
/// adapter; holder SL-HOLD-PS1173-r2 A.0).
fn is_a_search_race_error(exchange: &Exchange) -> bool {
    is_service_call(&exchange.call, "SearchItems") && is_an_unknown_method_error(exchange)
}

/// Whether `exchange` was answered by the error `UnknownMethod`.
fn is_an_unknown_method_error(exchange: &Exchange) -> bool {
    exchange
        .reply
        .as_ref()
        .and_then(reply_types::error_name)
        .is_some_and(|name| name == UNKNOWN_METHOD)
}

/// Whether `tag` is a store tag in its one encoding: 72 lowercase hex digits (ADR 0008 section 2.10).
#[must_use]
pub fn is_canonical_store_tag(tag: &str) -> bool {
    tag.len() == STORE_TAG_LENGTH
        && tag
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
