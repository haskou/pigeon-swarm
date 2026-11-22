// SPDX-License-Identifier: AGPL-3.0-only
//! The honest Secret Service of the fake bus: what `gnome-keyring` would answer to each call of the
//! adapter (D-Bus API of the freedesktop Secret Service 0.2), for one connection and its knobs.
//!
//! The script holds no state between connections beyond the fixed store tag [`FIXED_TAG`] and the
//! name of the item the harness created at start-up (holder note 7/6 item 4). The store holds the
//! witness of the name each exec is about (spec section 3.15.5, The witness of a name) unless knob
//! bit 6 removes it: the store of a name whose item another program deleted, or, with the name
//! search empty, a copy of the store taken before the item landed. Every Secret Service reply
//! carries the sender [`SERVICE_OWNER`], as `dbus-daemon` stamps it; without it no call passes the
//! owner pin of the adapter.

use std::collections::HashMap;

use zbus::message::Type;
use zbus::{Message, ObjectPath, Variant};

use crate::transcript::{Call, ClientCall};

/// The unique name the fake bus gives the Secret Service.
pub const SERVICE_OWNER: &str = ":1.7";
/// The unique name the fake bus gives the client in its `Hello` answer.
pub const CLIENT_NAME: &str = ":1.100";
/// The value the harness stores and reads: a fixed marker, never a secret; exactly 32 bytes.
pub const MARKER_VALUE: &[u8; 32] = b"PIGEON-FUZZ-MARKER-VALUE-32BYTES";
/// The tag of the mark every name of the harness takes: the smallest of any listed set (note 7/6 item 3).
pub const FIXED_TAG: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000001";
/// The tags of the further marks a `prepare` script may list, all above [`FIXED_TAG`].
pub const FURTHER_TAGS: [&str; 2] = [
    "000000000000000000000000000000000000000000000000000000000000000000000002",
    "000000000000000000000000000000000000000000000000000000000000000000000003",
];

/// The default collection.
pub const COLLECTION: &str = "/org/freedesktop/secrets/collection/login";
/// The second collection of the knob that lists two.
pub const OTHER_COLLECTION: &str = "/org/freedesktop/secrets/collection/other";
/// The item of the start-up name.
pub const ITEM: &str = "/org/freedesktop/secrets/collection/login/1";
/// The item a `CreateItem` makes.
pub const NEW_ITEM: &str = "/org/freedesktop/secrets/collection/login/2";
/// The witness of the name of the exec, as the witness search lists it.
pub const WITNESS: &str = "/org/freedesktop/secrets/collection/login/w1";
/// The witness the `CreateItem` of a witness makes.
pub const NEW_WITNESS: &str = "/org/freedesktop/secrets/collection/login/w2";
/// The session `OpenSession` answers.
pub const SESSION: &str = "/org/freedesktop/secrets/session/s1";
/// The paths of the marks, in the order of [`FIXED_TAG`] then [`FURTHER_TAGS`].
pub const MARK_PATHS: [&str; 3] = [
    "/org/freedesktop/secrets/collection/login/m0",
    "/org/freedesktop/secrets/collection/login/m1",
    "/org/freedesktop/secrets/collection/login/m2",
];
/// The object path that means "no object" and "no prompt".
pub const NO_OBJECT: &str = "/";

/// The `service` attribute of an item of the adapter.
pub const ITEM_SERVICE: &str = "pigeon-swarm";
/// The `service` attribute of a store mark.
pub const MARK_SERVICE: &str = "pigeon-swarm-store";
/// The `service` attribute of the witness of a name.
pub const WITNESS_SERVICE: &str = "pigeon-swarm-witness";

/// The error the script answers to anything it does not know.
const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// The port operation of one exec (input byte 0, bits 0-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// `available`.
    Available,
    /// `prepare_locator`.
    Prepare,
    /// `create` of a recorded attempt.
    Create,
    /// `raw_output` of the start-up locator.
    RawOutput,
    /// `remove` of the start-up locator.
    Remove,
}

impl Operation {
    /// The operation of bits 0-2 of `byte`; 5 to 7 are none (the exec returns at once).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte & 0b111 {
            0 => Some(Self::Available),
            1 => Some(Self::Prepare),
            2 => Some(Self::Create),
            3 => Some(Self::RawOutput),
            4 => Some(Self::Remove),
            _ => None,
        }
    }

    /// Every operation, in input order.
    pub const ALL: [Self; 5] = [
        Self::Available,
        Self::Prepare,
        Self::Create,
        Self::RawOutput,
        Self::Remove,
    ];
}

/// The honest-script knobs of input byte 2 (holder note 2/6, R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per bit of input byte 2, as the holder layout names them"
)]
pub struct Knobs {
    /// Bits 0-1: the marks a `prepare` finds, 0 to 3.
    pub marks_in_store: u8,
    /// Bit 2: the mark of the name is not in the store.
    pub mark_of_the_name_absent: bool,
    /// Bit 3: the store lists two collections.
    pub two_collections: bool,
    /// Bit 4: the name search finds nothing (read, remove).
    pub name_search_empty: bool,
    /// Bit 5: the locator is the start-up one with its boot digit rewritten (read, remove).
    pub other_boot_locator: bool,
    /// Bit 6: the witness search finds nothing (read, remove).
    pub witness_absent: bool,
}

impl Knobs {
    /// The one-mark script with every other knob off: the start-up chain and the `prepare` of every
    /// create exec (note 7/6 item 2).
    pub const ONE_MARK: Self = Self {
        marks_in_store: 1,
        mark_of_the_name_absent: false,
        two_collections: false,
        name_search_empty: false,
        other_boot_locator: false,
        witness_absent: false,
    };

    /// The knobs of `byte`.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self {
            marks_in_store: byte & 0b11,
            mark_of_the_name_absent: byte & 0b100 != 0,
            two_collections: byte & 0b1000 != 0,
            name_search_empty: byte & 0b1_0000 != 0,
            other_boot_locator: byte & 0b10_0000 != 0,
            witness_absent: byte & 0b100_0000 != 0,
        }
    }
}

/// The honest answers of one connection.
#[derive(Debug, Clone)]
pub struct Script {
    /// The operation the connection serves.
    pub operation: Operation,
    /// Its knobs.
    pub knobs: Knobs,
    /// The `account` of the start-up item, once the harness created it.
    pub start_up_name: Option<String>,
}

impl Script {
    /// The tags of the marks this store holds, smallest first.
    #[must_use]
    pub fn mark_tags(&self) -> Vec<&'static str> {
        if self.operation == Operation::Prepare {
            let count = usize::from(self.knobs.marks_in_store);
            return [FIXED_TAG, FURTHER_TAGS[0], FURTHER_TAGS[1]][..count].to_vec();
        }
        if self.knobs.mark_of_the_name_absent {
            Vec::new()
        } else {
            vec![FIXED_TAG]
        }
    }

    /// The collections the store lists.
    #[must_use]
    pub fn collections(&self) -> Vec<&'static str> {
        if self.knobs.two_collections {
            vec![COLLECTION, OTHER_COLLECTION]
        } else {
            vec![COLLECTION]
        }
    }

    /// The honest reply to `call`, as a message.
    ///
    /// # Errors
    ///
    /// The error of `zbus` when the reply cannot be built (a harness fault).
    pub fn reply_to(&self, call: &ClientCall) -> zbus::Result<Message> {
        let Some(message) = &call.message else {
            return Err(zbus::Error::InvalidReply);
        };
        let header = message.header();
        if matches!(call.call, Call::Hello) {
            return Message::method_return(&header).build(&CLIENT_NAME);
        }
        let reply = Message::method_return(&header).sender(SERVICE_OWNER);
        match &call.call {
            Call::OpenSession { .. } => reply.build(&(Variant::new(""), path(SESSION))),
            Call::ReadAlias { .. } => reply.build(&path(COLLECTION)),
            Call::SearchItems { attributes } => reply.build(&self.search(attributes)),
            Call::GetProperty {
                interface,
                property,
            } => self.property(message, call, interface, property),
            Call::CreateItem { attributes, .. } => {
                let witness =
                    attributes.get("service").map(String::as_str) == Some(WITNESS_SERVICE);
                let made = if witness { NEW_WITNESS } else { NEW_ITEM };
                reply.build(&(path(made), path(NO_OBJECT)))
            }
            Call::GetSecret { .. } if call.path == ITEM => reply.build(&((
                path(SESSION),
                Vec::<u8>::new(),
                MARKER_VALUE.to_vec(),
                "application/octet-stream",
            ),)),
            Call::Delete if call.path == ITEM || call.path == WITNESS => {
                reply.build(&path(NO_OBJECT))
            }
            _ => unknown_method(message),
        }
    }

    fn search(
        &self,
        attributes: &HashMap<String, String>,
    ) -> (Vec<ObjectPath<'static>>, Vec<ObjectPath<'static>>) {
        let service = attributes.get("service").map(String::as_str);
        let found: Vec<ObjectPath<'static>> = match (service, attributes.len()) {
            (Some(ITEM_SERVICE), 2) => {
                let account = attributes.get("account");
                let listed = !self.knobs.name_search_empty
                    && account.is_some_and(|name| Some(name) == self.start_up_name.as_ref());
                if listed { vec![path(ITEM)] } else { Vec::new() }
            }
            (Some(WITNESS_SERVICE), 2) if attributes.contains_key("account") => {
                if self.knobs.witness_absent {
                    Vec::new()
                } else {
                    vec![path(WITNESS)]
                }
            }
            (Some(MARK_SERVICE), 1) => (0..self.mark_tags().len())
                .map(|index| path(MARK_PATHS[index]))
                .collect(),
            (Some(MARK_SERVICE), 2) => {
                let wanted = attributes.get("store").map(String::as_str);
                self.mark_tags()
                    .iter()
                    .position(|tag| Some(*tag) == wanted)
                    .map(|index| path(MARK_PATHS[index]))
                    .into_iter()
                    .collect()
            }
            _ => Vec::new(),
        };
        (found, Vec::new())
    }

    fn property(
        &self,
        message: &Message,
        call: &ClientCall,
        interface: &str,
        property: &str,
    ) -> zbus::Result<Message> {
        let reply = Message::method_return(&message.header()).sender(SERVICE_OWNER);
        match (interface, property) {
            ("org.freedesktop.Secret.Collection", "Locked") => reply.build(&Variant::new(false)),
            ("org.freedesktop.Secret.Service", "Collections") => {
                let collections: Vec<ObjectPath<'static>> =
                    self.collections().into_iter().map(path).collect();
                reply.build(&Variant::new(collections))
            }
            ("org.freedesktop.Secret.Item", "Attributes") => {
                let Some(index) = MARK_PATHS.iter().position(|mark| *mark == call.path) else {
                    return unknown_method(message);
                };
                let Some(tag) = self.mark_tags().get(index).copied() else {
                    return unknown_method(message);
                };
                let attributes = HashMap::from([("service", MARK_SERVICE), ("store", tag)]);
                reply.build(&Variant::from(attributes))
            }
            _ => unknown_method(message),
        }
    }
}

fn path(text: &'static str) -> ObjectPath<'static> {
    ObjectPath::from_static_str_unchecked(text)
}

fn unknown_method(call: &Message) -> zbus::Result<Message> {
    Message::error(&call.header(), UNKNOWN_METHOD)
        .sender(SERVICE_OWNER)
        .build(&"no such method")
}

/// Whether `message` is a reply (a return or an error): what a client pairs with a call.
#[must_use]
pub fn is_a_reply(message: &Message) -> bool {
    matches!(message.message_type(), Type::MethodReturn | Type::Error)
}
