// SPDX-License-Identifier: AGPL-3.0-only
//! The erase of the draft: each item by itself, all together, on drop, and
//! for every handle that outlives the draft (ADR 0025 section 2.8.5, "Wipe").

use crate::identifiers::NetworkId as SdkNetworkId;
use pigeon_crypto::clock::Clock;
use pigeon_platform::clock::SystemClock;

use super::{Drafted, drafted, drafter, seed};
use crate::test_network::network;
use crate::{
    linking::{DeviceDrafter, ProvisionedSeed},
    mailbox_vault::{MailboxVault, RegisteredAt as _},
    new_device_draft::secrets::{Secrets, locked},
    test_profile_net::ADDRESS_ONE,
    test_type_probes::assert_wiped_on_drop,
};
use pigeon_store::error::{KeyFileError, StoreError};

/// The secret items a draft is made of, by name.
const ITEMS: [&str; 6] = [
    "password",
    "root_key",
    "wrapped_root_key",
    "database_key",
    "wrapped_database_key",
    "device_key",
];

/// Which items a draft still holds.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    items: Vec<&'static str>,
    mailboxes: usize,
    registrations: usize,
}

impl Held {
    /// A fresh draft of [`full`]: every item, two mailboxes, one registration.
    fn everything_made() -> Self {
        Self {
            items: ITEMS.to_vec(),
            mailboxes: 2,
            registrations: 1,
        }
    }

    fn nothing() -> Self {
        Self {
            items: Vec::new(),
            mailboxes: 0,
            registrations: 0,
        }
    }

    /// What is left of [`Held::everything_made`] when `erased` are gone.
    fn without(erased: &[&str]) -> Self {
        Self {
            items: ITEMS
                .into_iter()
                .filter(|item| !erased.contains(item))
                .collect(),
            ..Self::everything_made()
        }
    }
}

fn held(secrets: &Secrets) -> Held {
    let present = [
        ("password", secrets.password.is_some()),
        ("root_key", secrets.root_key.is_some()),
        ("wrapped_root_key", secrets.wrapped_root_key.is_some()),
        ("database_key", secrets.database_key.is_some()),
        (
            "wrapped_database_key",
            secrets.wrapped_database_key.is_some(),
        ),
        ("device_key", secrets.device_key.is_some()),
    ];
    Held {
        items: present
            .into_iter()
            .filter_map(|(name, held)| held.then_some(name))
            .collect(),
        mailboxes: secrets.mailboxes.len(),
        registrations: secrets.registrations.len(),
    }
}

/// A draft with two mailboxes, one of them registered at a node.
fn full() -> Drafted {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    vault
        .create(&SdkNetworkId::from_proto(network(b"private")), &SystemClock)
        .unwrap();
    vault.mark_at(&first, ADDRESS_ONE).unwrap();
    drafted
}

/// The check that an erase is observable at all: a fresh draft holds every
/// item, so the tests below do not pass on an empty draft.
#[test]
fn a_new_draft_holds_every_item() {
    let drafted = full();
    assert_eq!(held(&locked(&drafted.items)), Held::everything_made());
}

/// Bound to the field types: a field that stops being a zeroizing type stops
/// this test from compiling. The destructuring names every field with no
/// `..`, so a field added later must be classified here; the wrapped keys,
/// the ids and the sealed mailbox and registration maps hold no plaintext
/// secret.
#[test]
fn every_secret_item_zeroizes_on_drop() {
    let drafted = full();
    let secrets = locked(&drafted.items);
    let Secrets {
        password,
        root_key,
        wrapped_root_key: _,
        database_key,
        wrapped_database_key: _,
        device_key,
        registration_id: _,
        account_id: _,
        mailboxes: _,
        registrations: _,
    } = &*secrets;
    assert_wiped_on_drop(password.as_ref().unwrap());
    assert_wiped_on_drop(root_key.as_ref().unwrap());
    assert_wiped_on_drop(database_key.as_ref().unwrap());
    assert_wiped_on_drop(device_key.as_ref().unwrap());
}

#[test]
fn erasing_the_profile_drops_the_password_and_the_database_key_only() {
    let drafted = full();
    locked(&drafted.items).erase_profile();
    assert_eq!(
        held(&locked(&drafted.items)),
        Held::without(&[
            "password",
            "wrapped_root_key",
            "database_key",
            "wrapped_database_key"
        ])
    );
}

#[test]
fn erasing_the_root_key_drops_only_the_root_key() {
    let drafted = full();
    locked(&drafted.items).erase_root_key();
    assert_eq!(held(&locked(&drafted.items)), Held::without(&["root_key"]));
}

#[test]
fn erasing_the_device_key_drops_only_the_device_key() {
    let drafted = full();
    locked(&drafted.items).erase_device_key();
    assert_eq!(
        held(&locked(&drafted.items)),
        Held::without(&["device_key"])
    );
}

#[test]
fn erasing_the_mailboxes_drops_their_keys_and_registrations_only() {
    let drafted = full();
    locked(&drafted.items).erase_mailboxes();
    assert_eq!(
        held(&locked(&drafted.items)),
        Held {
            mailboxes: 0,
            registrations: 0,
            ..Held::everything_made()
        }
    );
}

#[test]
fn the_erase_order_of_the_draft_leaves_nothing() {
    let mut drafted = full();
    drafted.draft.erase();
    assert_eq!(held(&locked(&drafted.items)), Held::nothing());
}

#[test]
fn erasing_twice_is_the_same_as_once() {
    let mut drafted = full();
    drafted.draft.erase();
    drafted.draft.erase();
    assert_eq!(held(&locked(&drafted.items)), Held::nothing());
}

#[test]
fn a_dropped_draft_erases_itself() {
    let Drafted {
        drafter,
        draft,
        items,
    } = full();
    drop(draft);
    assert_eq!(held(&locked(&items)), Held::nothing());
    drop(drafter);
}

#[test]
fn a_second_draft_erases_the_first() {
    let Drafted {
        drafter,
        draft,
        items,
    } = full();
    let second = drafter.draft(&ProvisionedSeed::new(&seed())).unwrap();
    assert_eq!(held(&locked(&items)), Held::nothing());
    assert_ne!(
        second.device_key(),
        draft.device_key(),
        "each draft has its own device key"
    );
}

/// A handle to the vault that outlives the erase (an `Arc` clone) finds
/// nothing and refuses every call.
#[test]
fn a_vault_handle_that_outlives_the_erase_refuses_every_call() {
    let mut drafted = full();
    let survivor = drafted.draft.mailboxes().vault().clone();
    let mailbox = survivor
        .load(&SdkNetworkId::from_proto(network(b"public")))
        .unwrap()
        .unwrap();
    drafted.draft.erase();
    let clock: &dyn Clock = &SystemClock;
    let refused = |result: Result<(), StoreError>| {
        assert!(
            matches!(result, Err(StoreError::KeyFile(KeyFileError::NoProfile))),
            "{result:?}"
        );
    };
    refused(
        survivor
            .load(&SdkNetworkId::from_proto(network(b"public")))
            .map(drop),
    );
    refused(
        survivor
            .create(&SdkNetworkId::from_proto(network(b"public")), clock)
            .map(drop),
    );
    refused(
        survivor
            .create(&SdkNetworkId::from_proto(network(b"new")), clock)
            .map(drop),
    );
    refused(survivor.rotate(&mailbox, clock).map(drop));
    refused(survivor.version_at(&mailbox, ADDRESS_ONE).map(drop));
    refused(survivor.mark_at(&mailbox, ADDRESS_ONE));
}

#[test]
fn the_drafter_holds_no_secret_after_the_draft_is_erased() {
    let mut drafted = full();
    assert!(drafted.drafter.holds_password());
    let items = drafted.items.clone();

    drafted.draft.erase();

    assert!(!drafted.drafter.holds_password());
    assert!(drafted.drafter.live_items().is_none());
    assert_eq!(held(&locked(&items)), Held::nothing());
}

#[test]
fn a_drafter_that_outlived_a_wipe_cannot_make_another_draft() {
    let mut drafted = full();
    drafted.draft.erase();

    assert!(
        drafted
            .drafter
            .draft(&ProvisionedSeed::new(&seed()))
            .is_err()
    );
}

#[test]
fn a_draft_that_a_newer_one_replaced_does_not_take_the_password_of_the_newer() {
    let drafted = full();
    let newer = {
        drafted
            .drafter
            .draft(&ProvisionedSeed::new(&seed()))
            .expect("a second draft")
    };

    drop(drafted.draft);

    assert!(drafted.drafter.holds_password());
    assert!(drafted.drafter.live_items().is_some());
    drop(newer);
    assert!(!drafted.drafter.holds_password());
}

#[test]
fn a_drafter_that_has_made_no_draft_holds_nothing() {
    assert!(drafter().live_items().is_none());
}
