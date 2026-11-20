// SPDX-License-Identifier: AGPL-3.0-only
//! The directory domain of the profile: the contacts the profile holds, the
//! accepted correspondents, the accounts a write grant may go to and how far a
//! contact is trusted (spec sections 3.10.4 and 3.13.7; rows D18 to D20 of
//! section 3.2.1).
//!
//! Devices and grants are in [`super::devices`] and sessions in
//! [`super::sessions`].

pub(super) mod correspondents;
pub(super) mod grantees;
pub(super) mod stored_contacts;
pub(super) mod trust;
