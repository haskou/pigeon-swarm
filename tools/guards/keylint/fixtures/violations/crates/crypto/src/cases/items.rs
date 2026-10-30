// SPDX-License-Identifier: AGPL-3.0-only
//! Item-level places: aliases, fields, constants, statics, impl headers, bounds, defaults.

use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};

pub type Alias = libsignal_core::curve::PublicKey; //~ KEY

pub struct Holds { pub key: PrivateKey } //~ KEY

pub enum HoldsInVariant { Variant(libsignal_protocol::IdentityKey) } //~ KEY

pub const NO_PAIR: Option<KeyPair> = None; //~ KEY

pub static NO_KEY: Option<&PublicKey> = None; //~ KEY

pub struct Marker;

impl From<PublicKey> for Marker { fn from(_: PublicKey) -> Self { Self } } //~ KEY

pub fn bounded<T: Into<PublicKey>>(_: T) {} //~ KEY

pub struct WithDefault<T = PublicKey>(pub Option<T>); //~ KEY

pub trait Provides { type Output; fn provide(&self) -> Self::Output; }

impl Provides for Marker { type Output = PublicKey; fn provide(&self) -> PublicKey { loop {} } } //~ KEY
