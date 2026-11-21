// SPDX-License-Identifier: AGPL-3.0-only
//! The devices and grants domain of the profile (spec section 3.2.1, the tables
//! of device and grant states; section 3.2.2 names the function of each row).
//!
//! What the profile does for the devices of its own account and the write grants
//! that travel between devices:
//!
//! - [`own_records`], [`own_observation`],
//!   [`own_standing`], [`own_exit`], [`recovery_mark`], [`rotation_schedule`],
//!   [`removal_preview`] and [`device_id`]: the own account's device list, the
//!   observed set, the standing of this device and its exits (rows D1 to D17,
//!   W1 to W11);
//! - [`grants`]: the grant gate and everything that keeps, holds, lists or
//!   offers a write grant (rows G1 to G11 and W10).
//!
//! `devices` imports [`super::directory`] and never [`super::sessions`], which
//! sits above it (the order is in the [`profile`](super) module documentation):
//!
//! - [`lists_fetched`]: the set of device addresses whose list this open fetched
//!   and the confirmed sender made from it, which the gate and the receive path
//!   of a grant read and the sessions fill;
//! - [`own_revoked_rows`]: the own half of the deletion of the rows of a revoked
//!   key (the contact half is `directory/revoked_rows.rs`).
//!
//! Sessions are in [`super::sessions`] and contacts in [`super::directory`].

pub(crate) mod device_id;
pub(crate) mod grants;
pub(crate) mod lists_fetched;
pub mod own_exit;
pub mod own_observation;
pub mod own_records;
pub(in crate::profile) mod own_revoked_rows;
pub(crate) mod own_standing;
pub(super) mod recovery_mark;
pub(super) mod removal_preview;
pub(super) mod rotation_schedule;
