// SPDX-License-Identifier: AGPL-3.0-only
//! `add-contact --username` against a real `pigeon-node`: the command itself runs, for accounts
//! whose own node is another one.

use pigeon_sdk::{
    AccountId, NetworkId, NodeRoles,
    handle::FullHandle,
    profile::username::{HandleLookup, LookedUp},
};

use super::{
    super::{
        CommandError,
        contacts::{
            NODES_REMOVED, NODES_STORED, add_contact, add_contact_through, by_username::one_holder,
        },
    },
    account_id_of_seed, account_keys_of, add, block_on, card_of, open,
};
use crate::{
    args::{AddContactArgs, ContactSource, DialArgs, NetworkIdBytes, ProfileArgs},
    notice_support::{
        OneDevice, account_with_one_device, account_with_one_device_at, connector,
        damage_the_directory, identity_node_with, node_process::PRIVATE_NETWORK, on_handle,
        publish_username,
    },
};

const PUBLIC: &[u8] = b"public";
/// The id of [`PRIVATE_NETWORK`].
const PRIVATE: &[u8] = b"n1";

/// The arguments of `add-contact` for `adder`.
fn args_of(adder: &OneDevice, contact: ContactSource, network: &[u8]) -> AddContactArgs {
    AddContactArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile: adder.first_profile.clone(),
            password_file: None,
        },
        contact,
        network: NetworkIdBytes(network.to_vec()),
    }
}

/// `username`, looked up at the node of `alice`.
fn at_the_node_of(alice: &OneDevice, username: &FullHandle) -> ContactSource {
    ContactSource::Username {
        username: username.clone(),
        node: alice.address.clone(),
    }
}

/// Runs `add-contact` for `adder` with `username`, looked up in `network` at the node of `alice`:
/// the result and what reached standard output.
fn add_by_username(
    adder: &OneDevice,
    username: &FullHandle,
    alice: &OneDevice,
    network: &[u8],
) -> (Result<(), CommandError>, String) {
    let args = args_of(adder, at_the_node_of(alice, username), network);
    let mut output = Vec::new();
    let outcome = block_on(add_contact(&args, open(adder), &mut output));
    (outcome, String::from_utf8(output).unwrap())
}

fn account_of(account: &OneDevice) -> AccountId {
    account_id_of_seed(account.seed.as_bytes())
}

/// Nothing was printed, and `adder` holds nothing of `alice`.
fn assert_nobody_added(adder: &OneDevice, alice: &OneDevice, output: &str) {
    assert_eq!(output, "");
    let profile = open(adder);
    assert!(profile.contact(&account_of(alice)).unwrap().is_none());
    assert!(!profile.is_correspondent(&account_of(alice)).unwrap());
}

#[test]
fn a_username_adds_its_holder_unverified_with_the_safety_number_of_the_card() {
    let (adder, alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice");

    let (outcome, by_username) = add_by_username(&adder, &username, &alice, PUBLIC);

    outcome.unwrap();
    let number = pigeon_crypto::safety_number::SafetyNumber::between(
        &account_keys_of(&adder.seed),
        &account_keys_of(&alice.seed),
    )
    .unwrap();
    assert_eq!(
        by_username,
        format!("contact added: unverified\nsafety number: {number}\n")
    );
    assert!(open(&adder).is_correspondent(&account_of(&alice)).unwrap());
    let (outcome, by_card) = add(&adder, &card_of(&alice));
    outcome.unwrap();
    assert_eq!(by_username, by_card);
}

/// The first nodes of a new contact are no change, and neither is an add that finds them as it
/// would leave them.
#[test]
fn an_add_that_changes_the_nodes_of_a_held_contact_says_so_on_standard_error() {
    let (adder, alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice");
    let card = adder.directory.path().join("alice.card");
    pigeon_test_support::files::write(&card, card_of(&alice).encode()).unwrap();
    let notes_of = |contact| {
        let args = args_of(&adder, contact, PUBLIC);
        let (mut output, mut notes) = (Vec::new(), Vec::new());
        let adding = add_contact_through(connector(), &args, open(&adder), &mut output, &mut notes);
        block_on(adding).unwrap();
        assert_eq!(String::from_utf8(output).unwrap().lines().count(), 2);
        String::from_utf8(notes).unwrap()
    };

    let by_card = || notes_of(ContactSource::Card(card.clone()));
    let by_username = || notes_of(at_the_node_of(&alice, &username));

    assert_eq!(by_card(), "", "a new contact");
    assert_eq!(by_username(), format!("{NODES_REMOVED}\n"));
    assert_eq!(by_username(), "", "no node is left to remove");
    assert_eq!(by_card(), format!("{NODES_STORED}\n"));
    assert_eq!(by_card(), "", "the same nodes");
}

#[test]
fn a_username_that_nobody_holds_or_that_was_withdrawn_is_not_found() {
    let (adder, alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice");
    let other_name = username.to_string().replace("alice", "alicia");
    let other_name = FullHandle::parse(&other_name).unwrap();

    let (never_held, output) = add_by_username(&adder, &other_name, &alice, PUBLIC);

    assert!(
        matches!(never_held, Err(CommandError::UsernameNotFound)),
        "{never_held:?}"
    );
    assert_nobody_added(&adder, &alice, &output);

    let roles = NodeRoles::choose(std::slice::from_ref(&alice.address)).unwrap();
    on_handle(&alice.first_profile, async |handle| {
        let public = NetworkId::public();
        handle.withdraw_username(&public, &roles).await.unwrap();
    });
    let (withdrawn, output) = add_by_username(&adder, &username, &alice, PUBLIC);

    assert!(
        matches!(withdrawn, Err(CommandError::UsernameNotFound)),
        "{withdrawn:?}"
    );
    assert_nobody_added(&adder, &alice, &output);
}

/// The last add is the control: the same node answers the same lookup in the public network.
#[test]
fn a_lookup_in_a_network_that_does_not_admit_the_account_finds_nobody_and_asks_no_other_network() {
    let node = identity_node_with(&["--private-network", PRIVATE_NETWORK]);
    let (adder, alice) = (account_with_one_device(), account_with_one_device_at(node));
    let username = publish_username(&alice.address, &alice.first_profile, "alice");

    let (not_found, output) = add_by_username(&adder, &username, &alice, PRIVATE);

    assert!(
        matches!(not_found, Err(CommandError::UsernameNotFound)),
        "{not_found:?}"
    );
    assert_nobody_added(&adder, &alice, &output);
    add_by_username(&adder, &username, &alice, PUBLIC)
        .0
        .unwrap();
}

#[test]
fn a_node_that_refuses_the_lookup_is_told_apart_from_one_that_finds_nobody() {
    let (adder, alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice");
    damage_the_directory(&alice.node);

    let (refused, output) = add_by_username(&adder, &username, &alice, PUBLIC);

    assert!(
        matches!(refused, Err(CommandError::LookupRefused(_))),
        "{refused:?}"
    );
    assert_nobody_added(&adder, &alice, &output);
}

#[test]
fn a_node_that_is_gone_is_not_reached() {
    let (adder, mut alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice");
    alice.node.stop();

    let (outcome, output) = add_by_username(&adder, &username, &alice, PUBLIC);

    assert!(
        matches!(outcome, Err(CommandError::LookupNotAnswered(_))),
        "{outcome:?}"
    );
    assert_nobody_added(&adder, &alice, &output);
}

/// Two accounts under one full username need a collision of 80 bits, so the entry of one account
/// stands for both.
#[test]
fn of_several_holders_none_is_picked() {
    let alice = account_with_one_device();
    let username = publish_username(&alice.address, &alice.first_profile, "alice");
    let roles = NodeRoles::choose(std::slice::from_ref(&alice.address)).unwrap();
    let lookup = on_handle(&alice.first_profile, async |handle| {
        let (public, typed) = (NetworkId::public(), username.to_string());
        let found = handle.find_full_handle(&public, &roles, &typed).await;
        found.unwrap()
    });
    let HandleLookup::Accounts(accounts) = lookup else {
        panic!("{lookup:?}");
    };
    let [LookedUp::Found(entry)] = accounts.as_slice() else {
        panic!("{accounts:?}");
    };
    let twice = vec![
        LookedUp::Found(entry.clone()),
        LookedUp::Found(entry.clone()),
    ];

    assert!(one_holder(HandleLookup::Accounts(accounts.clone())).is_ok());
    let refused = one_holder(HandleLookup::Accounts(twice));

    assert!(
        matches!(refused, Err(CommandError::UsernameHeldTwice)),
        "{refused:?}"
    );
}
