// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice records (ADR 0027) in a real profile
//! database: the observed set and the notices load back after a restart, a
//! commit is a compare-and-swap on the transition's starting point and joins
//! the caller's transaction, the single `ObservationFull` record is reset and
//! never duplicated, an answer is the only way out of `pending`, and a
//! malformed record is refused and never overwritten.
//!
//! This module is part of the `own_records` test binary so that it shares its
//! real `SQLCipher` profile (Argon2id at 256 MiB) and its nextest group. The
//! transitions come from the real observation step of `pigeon-crypto`, over
//! lists signed with real `XEdDSA` and ML-DSA-87 identity keys and real device
//! keys; no doubles.

mod anchor;
mod commits;
mod key_checks;
mod list_write_marks;
mod notice_cap;
pub(crate) mod planted;
mod support;
