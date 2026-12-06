// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of a contact that are facts of its inputs, as pure functions (spec
//! section 3.2): [`trust`] holds the Verified and changed rules of a contact
//! and the one token, [`trust::TrustVerdict`], that the store applies.

pub mod trust;
