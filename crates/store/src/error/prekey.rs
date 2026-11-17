// SPDX-License-Identifier: AGPL-3.0-only
//! The used prekey ids, the private prekeys and the held one-time prekeys.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The used prekey ids, the private prekeys and the held one-time prekeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PrekeyError {
    /// A record of the used one-time prekey ids has a name that is not the
    /// canonical name of an id in range.
    #[error("the used prekey id records are malformed")]
    PrekeyIdsMalformed,
    /// A one-time prekey id outside `1..=0xFFFFFF` (ADR 0014 section 2.6 rule
    /// 4) was offered to be recorded.
    #[error("a prekey id is outside the valid range")]
    PrekeyIdOutOfRange,
    /// The sealed private prekeys of the profile do not open for this device: the record was sealed
    /// for another registration id or device id, or it was edited (PS-421). This is not a wrong
    /// password: the root key already opened the database key and the device key, so the password
    /// is right. Nothing is rewritten over the record.
    #[error("the sealed private prekeys do not open for this device")]
    PrivatePrekeysDoNotOpen,
    /// `keep` found a set already held and refused a second one (PS-421). A
    /// held set changes through `replace`, a compare-and-swap (PS-450).
    #[error("the profile already holds private prekeys")]
    PrivatePrekeysAlreadyHeld,
    /// The stored private prekeys are no longer the record the caller read:
    /// another handle or process replaced it in between, or it is gone. Nothing
    /// was written; read it again and decide again (PS-450).
    #[error("the stored private prekeys changed since they were read")]
    PrivatePrekeysChanged,
    /// The set offered to replace the stored one was made for another
    /// registration id or device id than the caller named. Nothing was written
    /// (PS-450).
    #[error("the private prekeys offered are not for this device")]
    PrivatePrekeysNotForThisDevice,
    /// Holding the one-time prekeys of another publication would put the
    /// device above the cap of 100 held private one-time prekeys (spec section
    /// 4.5, ADR 0014 section 2.8). What to evict is not decided; nothing is
    /// evicted and nothing is published.
    #[error("the device would hold more one-time prekeys than the cap allows")]
    HeldPrekeysOverCap,
}
