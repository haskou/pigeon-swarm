// SPDX-License-Identifier: AGPL-3.0-only
//! The profile side of the periodic re-check of the own `DeviceList`
//! (`crate::own_recheck`; ADR 0027 open point O1): the production draw that
//! reads the hedge key of the unlocked profile. It is here, a descendant of
//! `profile`, so the key stays a private field of [`Profile`](super::Profile).

mod draw;

pub use self::draw::RecheckDraw;
