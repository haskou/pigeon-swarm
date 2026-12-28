// SPDX-License-Identifier: AGPL-3.0-only
//! The one verification gate of a node (spec 4.5, ADR 0014 section 2.6.3): the
//! owner type that `pigeon-crypto` asks for, and the one function that builds
//! the gate.
//!
//! A `VerificationGate` is built from the charter of its owner, once, so the
//! record stores take the gate that [`DirectoryStores::open_for`] built and
//! none of them can build a gate of its own with a limit of its own. This module
//! is private to `directory::stores`: the field of [`DirectoryCharter`] is
//! private to it and `node_gate` is visible only to `stores`, so no other code
//! of the crate can make a charter or a gate.
//!
//! [`DirectoryStores::open_for`]: super::DirectoryStores::open_for

use std::sync::Arc;

use pigeon_crypto::signature_gate::{GateOwner, VerificationGate};

use crate::records::verification_gate::VerificationLimits;

/// The owner of the one verification gate of a node.
pub struct DirectoryGate;

/// The proof that its holder is the node's start-up, which builds the one gate.
/// No `Clone`, `Copy` or `Default`: one charter makes one gate.
#[must_use = "a charter builds the one gate of the node"]
pub struct DirectoryCharter(());

impl GateOwner for DirectoryGate {
    type Charter = DirectoryCharter;
}

/// The gate every record store of a node takes at open.
pub type NodeGate = Arc<VerificationGate<DirectoryGate>>;

/// The one gate of the node, with the sizes of its validated configuration. Only
/// `DirectoryStores::open_for` and `open_member_register` call it, each once and in
/// a process of its own.
pub(super) fn node_gate(limits: &VerificationLimits) -> NodeGate {
    Arc::new(VerificationGate::new(
        DirectoryCharter(()),
        limits.limit(),
        limits.queue(),
    ))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use pigeon_crypto::identity_records::profile::VerifiedProfile;
    use pigeon_crypto::signature_gate::Gated;

    use super::node_gate;
    use crate::config::Config;
    use crate::directory::test_support::Account;
    use crate::records::gate_tests::support::Saturated;

    #[test]
    fn the_gate_of_a_node_has_the_permits_and_the_waiting_places_of_its_limits() {
        let data = tempfile::tempdir().unwrap();
        let config = Config::try_parse_from([
            "pigeon-node",
            "--data-dir",
            data.path().to_str().unwrap(),
            "--max-concurrent-record-verifications",
            "2",
            "--max-queued-record-verifications",
            "3",
        ])
        .unwrap();
        let gate = node_gate(&config.verification_limits().unwrap());
        let alice = Account::alice();
        let record = alice.profile(1, "Alice");

        // Two permits and three places fill, and nothing more fits.
        let saturated = Saturated::of(&gate, 2, 3, alice.keys(), &record);
        let refused = VerifiedProfile::verify_gated(&record, alice.keys(), None, &mut gate.slot());

        assert!(matches!(refused, Err(Gated::Busy)));
        assert_eq!(gate.permits_out_for_tests(), 2);
        assert_eq!(gate.queued_for_tests(), 3);
        drop(saturated);
    }
}
