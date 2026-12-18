// SPDX-License-Identifier: AGPL-3.0-only
//! The `Receiver` that confirms what it is done with, against the real
//! `pigeon-node` binary (ADR 0021 sections 2.7, 2.8 and 4, "A grantee that
//! spams"). Two accounts made the way F01 makes them, a messenger and a receiver
//! over each profile, the real directory, intro queue and mailbox protocol: the
//! cryptography, the confirm proofs and the node's deletion are the product's
//! own. A garbage blob or a replay is deleted at the node after the receiver
//! confirmed it; a blob the receiver kept for a local cause is not.
//!
//! Every wait here is an event: a `Put` is stored when it is answered, so a poll
//! after it finds the blob, and no test polls a state that a redial or an expiry
//! could reset.

#[path = "receiver/garbage.rs"]
mod garbage;
#[path = "receiver/linking_only.rs"]
mod linking_only;
#[path = "receiver/notice.rs"]
mod notice;
#[path = "receiver/sessions.rs"]
mod sessions;
#[path = "receiver/support.rs"]
mod support;
#[path = "receiver/window.rs"]
mod window;
