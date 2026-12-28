// SPDX-License-Identifier: AGPL-3.0-only
//! The devices and grants domain of the profile (ADR 0025 Appendix A, the
//! tables of device and grant states).
//!
//! What the profile does for the devices of its own account and the write
//! grants that travel between devices: [`own_records`], [`own_observation`],
//! [`own_standing`], [`own_exit`], [`recovery_mark`], [`rotation_schedule`],
//! [`removal_preview`], [`revocation_reach`] and [`device_id`] hold the own device list,
//! the observed set, the standing of this device and its exits (rows D1 to D17, W1 to W11);
//! [`grants`] holds the grant gate and everything that keeps, holds, lists or
//! offers a write grant (rows G1 to G11 and W10); [`own_revoked_rows`] is the
//! own half of the deletion of the rows of a revoked key (the contact half is
//! `directory/revoked_rows.rs`). `devices` imports [`super::directory`] and
//! never [`super::sessions`], which sits above it (the order is in the
//! [`profile`](super) module documentation).

pub(crate) mod device_id;
pub(crate) mod grants;
pub mod own_exit;
pub mod own_observation;
pub mod own_records;
pub(in crate::profile) mod own_revoked_rows;
pub(crate) mod own_standing;
pub(super) mod recovery_mark;
pub(super) mod removal_preview;
pub mod revocation_reach;
pub(super) mod rotation_schedule;
