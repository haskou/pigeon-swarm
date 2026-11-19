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
//! - [`contact_device_notices`]: the notice of a removed contact device
//!   (rows D18 to D20);
//! - [`grants`]: the grant gate and everything that keeps, holds, lists or
//!   offers a write grant (rows G1 to G11 and W10).
//!
//! Sessions are in [`super::sessions`] and contacts in [`super::directory`].

pub mod contact_device_notices;
pub(crate) mod device_id;
pub(crate) mod grants;
pub mod own_exit;
pub mod own_observation;
pub mod own_records;
pub(crate) mod own_standing;
pub(super) mod recovery_mark;
pub(super) mod removal_preview;
pub(super) mod rotation_schedule;
