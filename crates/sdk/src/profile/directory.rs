// SPDX-License-Identifier: AGPL-3.0-only
//! The directory domain of the profile: the contacts it holds, the accepted
//! correspondents, the accounts a write grant may go to and how far a contact
//! is trusted (spec sections 3.10.4 and 3.13.7; rows D18 to D20 of section
//! 3.2.1). It is the lowest domain: it imports neither [`super::devices`] nor
//! [`super::sessions`] (the order is in the [`profile`](super) module
//! documentation).
//!
//! [`contact_device_notices`] holds the notices about the devices of a contact;
//! `revoked_rows` the deletion of the session rows and received grants of a
//! revoked key (rows D19 and G11), called by the contact transaction and by the
//! own-account paths of `devices`; `contact_sweep` when the left-over rows of a
//! contact are swept; `name_changes` tells the owned handle which contact may
//! have another name to show; `contact_rows` reads the rows the contact list is
//! made of; `holder` the one rule of who holds a device
//! id of a contact; `address` the sender address a received grant is stored
//! under.

pub(crate) mod address;
pub mod contact_device_notices;
pub(crate) mod contact_rows;
pub(in crate::profile) mod contact_sweep;
pub(super) mod correspondents;
pub(super) mod grantees;
pub(in crate::profile) mod holder;
pub(in crate::profile) mod name_changes;
pub(in crate::profile) mod queue_drop;
pub(in crate::profile) mod revoked_rows;
pub(super) mod stored_contacts;
pub(super) mod trust;

pub(crate) use self::correspondents::AcceptedContact;
