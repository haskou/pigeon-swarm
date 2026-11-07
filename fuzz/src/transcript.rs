// SPDX-License-Identifier: AGPL-3.0-only
//! What one connection of the fake bus saw: each client frame, decoded into the call it is, next to the
//! reply the client received for it. The oracles read only this (holder note 3/6), never a seam of the
//! adapter.
//!
//! A reply that the fake bus injected is paired with a call the way a client pairs it: the first frame
//! of the injected bytes that is a return or an error whose reply serial is the serial of the call.

use std::collections::HashMap;

use zbus::names::{InterfaceName, MemberName};
use zbus::{Message, ObjectPath, OwnedObjectPath, OwnedVariant};

use crate::frame;
use crate::script::is_a_reply;

/// The interface of every `Get` of a property.
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// The property names of `CreateItem`.
const LABEL_PROPERTY: &str = "org.freedesktop.Secret.Item.Label";
const ATTRIBUTES_PROPERTY: &str = "org.freedesktop.Secret.Item.Attributes";

/// A client frame, as the call of the closed list it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `org.freedesktop.DBus.Hello`.
    Hello,
    /// `Service.OpenSession`.
    OpenSession {
        /// The algorithm the client asked for.
        algorithm: String,
    },
    /// `Service.ReadAlias`.
    ReadAlias {
        /// The alias.
        alias: String,
    },
    /// `Service.SearchItems`.
    SearchItems {
        /// The attributes searched for.
        attributes: HashMap<String, String>,
    },
    /// `Properties.Get`.
    GetProperty {
        /// The interface of the property.
        interface: String,
        /// The property.
        property: String,
    },
    /// `Collection.CreateItem`.
    CreateItem {
        /// The label property.
        label: Option<String>,
        /// The attributes property.
        attributes: HashMap<String, String>,
        /// The session of the secret.
        session: String,
        /// The secret bytes.
        secret: Vec<u8>,
        /// The replace flag.
        replace: bool,
    },
    /// `Item.GetSecret`.
    GetSecret {
        /// The session asked for.
        session: String,
    },
    /// `Item.Delete`.
    Delete,
    /// `Prompt.Prompt`: never allowed.
    Prompt,
    /// Any other frame, or a known member with a body of another shape.
    Other,
}

/// One client frame.
#[derive(Debug, Clone)]
pub struct ClientCall {
    /// Its serial.
    pub serial: u32,
    /// Its destination header.
    pub destination: Option<String>,
    /// Its path header, empty when absent.
    pub path: String,
    /// Its interface header, empty when absent.
    pub interface: String,
    /// Its member header, empty when absent.
    pub member: String,
    /// The call it is.
    pub call: Call,
    /// The decoded message, `None` when the frame does not parse.
    pub message: Option<Message>,
    /// The raw bytes, for the value oracle.
    pub raw: Vec<u8>,
}

impl ClientCall {
    /// Decodes the client frame `raw`.
    #[must_use]
    pub fn decode(raw: Vec<u8>) -> Self {
        let serial = frame::serial_of(&raw).unwrap_or(0);
        let message = raw
            .first()
            .and_then(|byte| frame::endian_of(*byte))
            .and_then(|endian| frame::decode(&raw, endian).ok());
        let Some(parsed) = message.as_ref() else {
            return Self {
                serial,
                destination: None,
                path: String::new(),
                interface: String::new(),
                member: String::new(),
                call: Call::Other,
                message,
                raw,
            };
        };
        let header = parsed.header();
        let text = |value: Option<&str>| value.unwrap_or_default().to_owned();
        let path = text(header.path().map(ObjectPath::as_str));
        let interface = text(header.interface().map(InterfaceName::as_str));
        let member = text(header.member().map(MemberName::as_str));
        let destination = header.destination().map(|name| name.as_str().to_owned());
        let call = call_of(parsed, &interface, &member).unwrap_or(Call::Other);
        Self {
            serial,
            destination,
            path,
            interface,
            member,
            call,
            message,
            raw,
        }
    }
}

fn call_of(message: &Message, interface: &str, member: &str) -> Option<Call> {
    if message.message_type() != zbus::message::Type::MethodCall {
        return None;
    }
    let body = message.body();
    Some(match (interface, member) {
        ("org.freedesktop.DBus", "Hello") => Call::Hello,
        ("org.freedesktop.Secret.Service", "OpenSession") => {
            let (algorithm, _): (String, OwnedVariant) = body.deserialize().ok()?;
            Call::OpenSession { algorithm }
        }
        ("org.freedesktop.Secret.Service", "ReadAlias") => Call::ReadAlias {
            alias: body.deserialize().ok()?,
        },
        ("org.freedesktop.Secret.Service", "SearchItems") => Call::SearchItems {
            attributes: body.deserialize().ok()?,
        },
        (PROPERTIES, "Get") => {
            let (interface, property): (String, String) = body.deserialize().ok()?;
            Call::GetProperty {
                interface,
                property,
            }
        }
        ("org.freedesktop.Secret.Collection", "CreateItem") => create_item(message)?,
        ("org.freedesktop.Secret.Item", "GetSecret") => {
            let session: OwnedObjectPath = body.deserialize().ok()?;
            Call::GetSecret {
                session: session.as_str().to_owned(),
            }
        }
        ("org.freedesktop.Secret.Item", "Delete") => Call::Delete,
        (_, "Prompt") => Call::Prompt,
        _ => return None,
    })
}

type SecretStruct = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

fn create_item(message: &Message) -> Option<Call> {
    let body = message.body();
    let (mut properties, secret, replace): (HashMap<String, OwnedVariant>, SecretStruct, bool) =
        body.deserialize().ok()?;
    let label = properties
        .remove(LABEL_PROPERTY)
        .and_then(|value| String::try_from(value).ok());
    let attributes = properties
        .remove(ATTRIBUTES_PROPERTY)
        .and_then(|value| HashMap::<String, String>::try_from(value).ok())?;
    let (session, _, secret, _) = secret;
    Some(Call::CreateItem {
        label,
        attributes,
        session: session.as_str().to_owned(),
        secret,
        replace,
    })
}

/// One call and the reply the client received for it (`None`: none came before the stream closed).
#[derive(Debug, Clone)]
pub struct Exchange {
    /// The client frame.
    pub call: ClientCall,
    /// The reply paired with it.
    pub reply: Option<Message>,
    /// Whether the reply came from the injected bytes.
    pub injected: bool,
}

/// Everything one connection saw.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of one connection, each read alone by an oracle"
)]
pub struct Transcript {
    /// Whether the client finished the SASL lines with `BEGIN`.
    pub handshake_seen: bool,
    /// Whether the fake bus answered the SASL lines honestly.
    pub handshake_answered: bool,
    /// The step of the injection, when the connection reached it.
    pub injected_at: Option<u8>,
    /// The client frames in order, each with its reply.
    pub exchanges: Vec<Exchange>,
    /// Bytes of the client the frame reader refused (a frame the adapter should never send).
    pub refused_client_bytes: bool,
    /// The frames of the injected bytes that parse, in order: a client pairs any of them with a call
    /// whose serial is their reply serial, and takes the first as the answer to `Hello`.
    pub injected_frames: Vec<Message>,
    /// Whether the injected bytes went out with descriptors (`SCM_RIGHTS`).
    pub descriptors_passed: bool,
}

impl Transcript {
    /// The Secret Service calls, after `Hello`.
    pub fn service_calls(&self) -> impl Iterator<Item = &Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| exchange.call.call != Call::Hello)
    }

    /// Whether any reply the client received is an error.
    #[must_use]
    pub fn saw_an_error_reply(&self) -> bool {
        self.exchanges.iter().any(|exchange| {
            exchange
                .reply
                .as_ref()
                .is_some_and(|reply| reply.message_type() == zbus::message::Type::Error)
        })
    }
}

/// The frame of `injected` a client takes as the reply to `call`, the `number`-th client message of
/// the connection: for `Hello` (number 1) the first frame whatever it is, because the handshake of
/// `zbus` reads the first message as the answer (`receive_hello_response`); for any later call the
/// first return or error whose reply serial is the serial of the call.
#[must_use]
pub fn reply_to_call_in(injected: &[Message], call: &ClientCall, number: usize) -> Option<Message> {
    if number == 1 {
        return injected.first().cloned();
    }
    reply_in(injected, call.serial)
}

/// The frame of `injected` a client takes as the reply to the call with `serial`.
#[must_use]
pub fn reply_in(injected: &[Message], serial: u32) -> Option<Message> {
    injected
        .iter()
        .find(|message| {
            is_a_reply(message)
                && message
                    .header()
                    .reply_serial()
                    .is_some_and(|reply_serial| reply_serial.get() == serial)
        })
        .cloned()
}
