// SPDX-License-Identifier: AGPL-3.0-only
//! The directory domain of the profile: the contacts the profile holds, the
//! accepted correspondents, the accounts a write grant may go to and how far a
//! contact is trusted (spec sections 3.10.4 and 3.13.7; rows D18 to D20 of
//! section 3.2.1). It is the lowest domain of the profile: it imports neither
//! [`super::devices`] nor [`super::sessions`] (the order is in the
//! [`profile`](super) module documentation).
//!
//! - [`contact_device_notices`]: the notice of a removed contact device (rows D18
//!   to D20);
//! - `revoked_rows`: the deletion of the session rows and received grants of a
//!   revoked key (row D19, G11), called by the transaction that stores a contact
//!   and by the own-account paths of `devices`;
//! - `holder`: the one rule of "who holds a device id of a contact", called by
//!   every send and receive path and by the fan-out of a linked device;
//! - `address`: the sender address a received grant is stored under, which that
//!   deletion needs.
//!
//! Devices and grants are in [`super::devices`] and sessions in
//! [`super::sessions`].

pub(crate) mod address;
pub mod contact_device_notices;
pub(super) mod correspondents;
pub(super) mod grantees;
pub(in crate::profile) mod holder;
pub(in crate::profile) mod revoked_rows;
pub(super) mod stored_contacts;
pub(super) mod trust;
