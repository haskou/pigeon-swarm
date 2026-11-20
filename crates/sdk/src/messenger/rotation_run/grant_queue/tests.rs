// SPDX-License-Identifier: AGPL-3.0-only
//! The security-lead's killer tests of the own-device revoke rotation (spec
//! section 4.5.7; ADR 0021 section 2.6; rows W5, W6, W8 and W9 of section
//! 3.2.1), written before the owner's submit for the survivors the holder note
//! of the card foresaw (SL-HOLD-PS808, item 5: HS3, HS5, HS6 and HS7).
//!
//! They live beside the delivery of the rotation because the acceptance tests
//! of the run (`rotation_run/tests/`) belong to the test card of the rotation
//! and stay closed to this card; their scene is private to that module, so
//! these tests bring their own (`nodes`, `people`). Real profiles on
//! `SQLCipher` files, real keys, real signed records, real bundles and real
//! libsignal sessions; only the transport and, where a test says so, the queue
//! are doubles.
//!
//! - `rounds` (HS3): two due rounds of one mailbox reach two versions with two
//!   keys, and a round that waits for its registration holds only the later
//!   rounds of its own mailbox.
//! - `answers` (HS6): `QUOTA_EXCEEDED`, `REGISTRATION_CLOSED` and a node that
//!   does not answer leave the round waiting for its registration and make no
//!   further version; a `DENIED` makes one, and only one per run.
//! - `delivery` (HS5): the product queue sends to the intro queue when no grant
//!   is held or the `Put` is `DENIED`, passes over a device a node refuses, and
//!   holds the round when no node answered.
//! - `receipt` (HS7, bind B2 to the receive-side R3): a session-starting
//!   grant-only message of the rotation is kept by its receiver only after the
//!   receiver's one `DeviceList` fetch confirms the sending device.
//! - `removal` (rows W11 and D16): a removal the sibling step learns stops
//!   the run, and its round does not complete.
//! - `scope` (findings 1 to 3 of the review of the rotation): a run touches
//!   only the mailbox of the network whose nodes it is given; the grant gate
//!   comes before any request about a correspondent; a correspondent whose
//!   records cannot be read is passed over and counted.
//! - `sealing` (the error-class arms of the sealing step, group run
//!   G-M14-1382 r1): a refusal of the `DeviceList` or bundle fetch is an
//!   answer, a node that does not answer leaves the round waiting.

mod answers;
mod delivery;
mod nodes;
mod people;
mod receipt;
mod removal;
mod rounds;
mod scope;
mod sealing;
