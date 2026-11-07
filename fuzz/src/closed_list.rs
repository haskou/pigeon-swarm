// SPDX-License-Identifier: AGPL-3.0-only
//! Oracles O2 and O3 (holder note 3/6): every frame the client sent on one connection is a call of the
//! closed list of its operation, in its order, to the destination the owner pin allows.
//!
//! O2 is an automaton per operation over (destination, path, interface, member, arguments): the sent
//! sequence must be a prefix of one of the sequences of the operation. Where the list names an argument
//! rule (the one unlocked match, the `ReadAlias` collection, the `OpenSession` path, `replace = false`,
//! the listed collections and marks) the rule reads the reply the client received, decoded by the
//! adapter's own reply types; a reply that does not decode allows no further call. `Prompt` is never
//! allowed, and nothing follows a `CreateItem` or a `Delete`.
//!
//! O3 (holder SL-HOLD-PS958-r3, note 4/4): the first Secret Service call goes to
//! `org.freedesktop.secrets`; only its reply, when it is a method return, pins the owner; every later
//! call goes byte for byte to that sender, never to `org.freedesktop.secrets` again. A pinnable sender
//! is a unique name, or the bus daemon name `org.freedesktop.DBus` that `zbus` 6.2.1 parses as unique
//! ([`is_pinnable_owner`]). A first reply without a sender, or an error, allows no further call.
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

pub use owner_pin::is_pinnable_owner;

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

/// The reply of `exchange` when it is a method return.
fn returned(exchange: &Exchange) -> Option<&zbus::Message> {
    exchange
        .reply
        .as_ref()
        .filter(|reply| reply.message_type() == Type::MethodReturn)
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

fn decoded_path(exchange: &Exchange) -> Option<String> {
    returned(exchange)
        .and_then(reply_types::object_path)
        .map(|path| path.as_str().to_owned())
}

/// Whether `tag` is a store tag in its one encoding: 72 lowercase hex digits (ADR 0008 section 2.10).
#[must_use]
pub fn is_canonical_store_tag(tag: &str) -> bool {
    tag.len() == STORE_TAG_LENGTH
        && tag
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
