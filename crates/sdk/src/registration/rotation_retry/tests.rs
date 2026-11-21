// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance tests of the retry of the `Register` of a rotation (spec section
//! 3.2.1, rows W6 and W7; section 4.5.3; ADR 0021 sections 2.3 and 4, "Rotation
//! race"; card PS-1263, T card PS-1388).
//!
//! One case per file: `schedule` (60 s, doubling, the 16 min cap, never giving
//! up), `newest_version` (rotations made while it waits coalesce; the same
//! signed bytes after no answer; no rotation of a key), `status` (the status of
//! a pending rotation), `refusals` (what is not retried), `networks` (one wait
//! per mailbox).
//!
//! The keys, the records and the signatures are real: the vault is the one of a
//! device draft, the records are signed by the mailbox key and each one that
//! the node double receives is verified. Only the class U node is a double.
//! The wait is read from a manual clock the test moves by hand: no test sleeps.

mod counterexamples;
mod networks;
mod newest_version;
mod refusals;
mod scene;
mod schedule;
mod status;
