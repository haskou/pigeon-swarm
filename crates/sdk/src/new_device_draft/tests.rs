// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the in-memory draft, with real keys: the root key from the
//! real Argon2id chain, real mailbox keys, a real `SQLCipher` database at
//! activation. No doubles for crypto.

mod activation;
mod activation_lock;
mod baseline;
mod binding;
mod carried_correspondents;
mod carried_grants;
mod erase;
mod holders;
mod kept_records;
mod key_protection;
mod leftovers;
mod moved_database;
mod publish;
mod root_key_hedge;
mod staged_creation;
mod vault;

use pigeon_crypto::seed::Seed;
use pigeon_platform::{
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
};

use super::{DraftEnvironment, MemoryDrafter, secrets::Shared};
use crate::linking::{DeviceDraft, DeviceDrafter, ProvisionedSeed};
use crate::test_network::network;

/// The seed of the account the tests link.
pub(super) const SEED_TEXT: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// The password of the drafter the tests make.
pub(super) const PASSWORD: &str = "a password for the new device";

/// Memory that is unknown: no advisory check and never a raise (the same
/// reading `profile::test_environment` gives the profile tests).
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

pub(super) fn seed() -> Seed {
    crate::test_seed::from_provisioning(SEED_TEXT).expect("a canonical seed")
}

pub(super) fn drafter() -> MemoryDrafter {
    MemoryDrafter::new(
        PASSWORD,
        DraftEnvironment::with_ports(
            Box::new(UnknownMemory),
            Box::new(ManualMonotonicClock::stopped()),
        ),
    )
    .expect("a password that can be set")
}

/// A draft with its drafter and the shared items, for tests that look inside.
pub(super) struct Drafted {
    pub(super) drafter: MemoryDrafter,
    pub(super) draft: Box<dyn DeviceDraft>,
    pub(super) items: Shared,
}

pub(super) fn drafted() -> Drafted {
    let drafter = drafter();
    // Argon2id at the spec floor: at most two derivations at once.
    let draft = {
        drafter
            .draft(&ProvisionedSeed::new(&seed()))
            .expect("a draft")
    };
    let items = drafter.live_items().expect("a live draft");
    Drafted {
        drafter,
        draft,
        items,
    }
}
