// SPDX-License-Identifier: AGPL-3.0-only
//! The reply types of the adapter (`pigeon-platform` `keystore::secret_service::service_calls` and
//! `store_mark`), decoded the way the adapter decodes them: the same body types, the same `Variant`
//! downcasts. The oracles read the facts of a reply through these, so a fact the harness counts is one
//! the adapter could read; an undecodable reply proves nothing.
//!
//! The list is closed and matches the adapter at the pinned zbus version; a change of a reply type in
//! the adapter is a changed call sequence, which stops this harness for a new holder.

use std::collections::HashMap;

use zbus::names::OwnedUniqueName;
use zbus::{Message, OwnedObjectPath, Variant};

/// `Hello`: the unique name of the client (`zbus` handshake, `receive_hello_response`).
#[must_use]
pub fn hello(reply: &Message) -> Option<OwnedUniqueName> {
    reply.body().deserialize().ok()
}

/// `OpenSession`: `(v o)`, the session path.
#[must_use]
pub fn open_session(reply: &Message) -> Option<OwnedObjectPath> {
    let body = reply.body();
    let (_, session): (Variant<'_>, OwnedObjectPath) = body.deserialize().ok()?;
    Some(session)
}

/// `ReadAlias`, `Item.Delete`: one `o`.
#[must_use]
pub fn object_path(reply: &Message) -> Option<OwnedObjectPath> {
    reply.body().deserialize().ok()
}

/// `Properties.Get` of `Collection.Locked`: a `v` downcast to `b`.
#[must_use]
pub fn locked(reply: &Message) -> Option<bool> {
    let body = reply.body();
    let value: Variant<'_> = body.deserialize().ok()?;
    value.downcast().ok()
}

/// `Properties.Get` of `Service.Collections`: a `v` downcast to `ao`. The paths are not checked by
/// `zbus` on this route (finding F2, `docs/security/fuzzing.md`).
#[must_use]
pub fn collections(reply: &Message) -> Option<Vec<OwnedObjectPath>> {
    let body = reply.body();
    let value: Variant<'_> = body.deserialize().ok()?;
    value.downcast().ok()
}

/// `SearchItems`: `(ao ao)`, unlocked then locked.
#[must_use]
pub fn search(reply: &Message) -> Option<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
    reply.body().deserialize().ok()
}

/// `Properties.Get` of `Item.Attributes`: a `v` downcast to `a{ss}`.
#[must_use]
pub fn attributes(reply: &Message) -> Option<HashMap<String, String>> {
    let body = reply.body();
    let value: Variant<'_> = body.deserialize().ok()?;
    value.downcast().ok()
}

/// `CreateItem`: `(o o)`, the item and the prompt.
#[must_use]
pub fn create_item(reply: &Message) -> Option<(OwnedObjectPath, OwnedObjectPath)> {
    reply.body().deserialize().ok()
}

/// `GetSecret`: `(o ay ay s)`, of which the adapter keeps the value.
#[must_use]
pub fn secret(reply: &Message) -> Option<(OwnedObjectPath, Vec<u8>, Vec<u8>, String)> {
    reply.body().deserialize().ok()
}

/// The error name of an error reply, as the adapter classifies it (its name only).
#[must_use]
pub fn error_name(reply: &Message) -> Option<String> {
    (reply.message_type() == zbus::message::Type::Error)
        .then(|| {
            reply
                .header()
                .error_name()
                .map(|name| name.as_str().to_owned())
        })
        .flatten()
}

/// The body of an error reply as the `s` detail `zbus` reads into its error; dropped by the adapter.
#[must_use]
pub fn error_detail(reply: &Message) -> Option<String> {
    reply.body().deserialize().ok()
}
