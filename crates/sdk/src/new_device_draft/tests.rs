// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the in-memory draft, with real keys: the root key from the
//! real Argon2id chain, real mailbox keys, a real `SQLCipher` database at
//! activation. No doubles for crypto.

mod activation;
mod activation_failure_order;
mod activation_listing;
mod activation_lock;
mod activation_written;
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

use super::{MemoryDrafter, ProfileEnvironment, secrets::Shared};
use crate::linking::{DeviceDraft, DeviceDrafter, ProvisionedSeed};
use crate::profile::FirstRunChoice;
use crate::test_network::network;

/// The seed of the account the tests link.
pub(super) const SEED_TEXT: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// The password of the drafter the tests make.
pub(super) use crate::test_seed::NEW_DEVICE_PASSWORD as PASSWORD;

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
    drafter_choosing(FirstRunChoice::FollowSelection)
}

/// A drafter whose environment carries `choice`, the only place an activation
/// reads the first-run choice from.
pub(super) fn drafter_choosing(choice: FirstRunChoice) -> MemoryDrafter {
    MemoryDrafter::new(
        PASSWORD,
        ProfileEnvironment::with_ports(
            Box::new(UnknownMemory),
            Box::new(ManualMonotonicClock::stopped()),
        )
        .with_first_run_choice(choice),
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
    drafted_choosing(FirstRunChoice::FollowSelection)
}

pub(super) fn drafted_choosing(choice: FirstRunChoice) -> Drafted {
    let drafter = drafter_choosing(choice);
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
