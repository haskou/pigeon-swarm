// SPDX-License-Identifier: AGPL-3.0-only
//! The end and the new use of a network on one real profile: what each answers, what they leave as
//! it is, and the refusal of every write and permit of work that began before. The rows of the store
//! are tested in `pigeon-store`; a running messenger in
//! `sessions/first_message/tests/sessions/reseal/other_network/ended.rs`.

use std::collections::BTreeMap;

use pigeon_core::time::seconds_of;
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
};

use super::{NetworkUse, NetworkUseEnded, UseOfNetwork};
use crate::{
    error::SdkError,
    mailbox_vault::{MailboxVault as _, ProvenNode, RegisteredAt as _, RegisteringVault as _},
    profile::{
        Profile,
        devices::revocation_reach::tests::{PRIVATE, PUBLIC, TwoNetworks, net},
        own_observation::tests::Scene,
    },
    test_profile_net::{ADDRESS_ONE, ADDRESS_TWO},
};

fn rows(profile: &Profile) -> BTreeMap<String, Vec<u8>> {
    Scene::every_record(profile)
}

/// Ends the use of the network named `name`, with no revocation that waits.
fn end(profile: &Profile, name: &str) -> Result<NetworkUseEnded, SdkError> {
    profile.end_network(&net(name), false)
}

fn use_again(profile: &Profile, name: &str) -> Result<NetworkUse, SdkError> {
    profile.use_network_again(&net(name), &SystemClock)
}

/// A profile that uses the networks [`PRIVATE`] and [`PUBLIC`].
fn in_both() -> Scene {
    let scene = Scene::new();
    for name in [PRIVATE, PUBLIC] {
        drop(scene.profile.use_for_tests(name.as_bytes()));
    }
    scene
}

#[test]
fn each_end_counts_the_networks_left_and_a_second_one_changes_nothing() {
    let scene = in_both();
    let ended = |networks_left| NetworkUseEnded {
        unsent_texts: 0,
        copies: 0,
        networks_left,
        revocation_waits: false,
    };

    assert_eq!(end(&scene.profile, PUBLIC), Ok(ended(1)));
    let left = rows(&scene.profile);
    for name in [PUBLIC, "never used"] {
        assert_eq!(end(&scene.profile, name), Err(SdkError::NetworkNotInUse));
        assert_eq!(rows(&scene.profile), left, "{name}");
    }
    assert_eq!(end(&scene.profile, PRIVATE), Ok(ended(0)));
}

#[test]
fn a_new_use_begins_once_with_the_same_mailbox_one_version_higher() {
    let scene = in_both();
    let read = || scene.profile.load(&net(PRIVATE)).unwrap();
    let before = read().unwrap();
    let in_use = rows(&scene.profile);
    assert_eq!(
        use_again(&scene.profile, PRIVATE),
        Ok(NetworkUse::WasNotEnded)
    );
    assert_eq!(rows(&scene.profile), in_use);
    end(&scene.profile, PRIVATE).unwrap();
    assert!(read().is_none(), "no mailbox of the network is in use");

    assert_eq!(use_again(&scene.profile, PRIVATE), Ok(NetworkUse::Again));

    let after = read().unwrap();
    assert_eq!(after.mailbox_id(), before.mailbox_id());
    assert_eq!(
        after.registration_version(),
        before.registration_version() + 1
    );
    let in_use = rows(&scene.profile);
    assert_eq!(
        use_again(&scene.profile, PRIVATE),
        Ok(NetworkUse::WasNotEnded)
    );
    assert_eq!(rows(&scene.profile), in_use);
}

#[test]
fn a_removed_device_ends_a_use_and_begins_none() {
    let scene = in_both();
    scene.remove_this_device();

    end(&scene.profile, PRIVATE).unwrap();
    let ended = rows(&scene.profile);
    let refused = use_again(&scene.profile, PRIVATE);

    assert_eq!(refused, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(rows(&scene.profile), ended);
}

#[test]
fn a_network_whose_use_ended_gets_no_second_mailbox() {
    let scene = in_both();
    let network = net(PRIVATE);
    end(&scene.profile, PRIVATE).unwrap();
    let ended = rows(&scene.profile);

    let made = scene.profile.create(&network, &SystemClock);

    let not_in_use = StoreError::Mailbox(MailboxError::NetworkNotInUse);
    assert_eq!(made.err(), Some(not_in_use));
    assert_eq!(rows(&scene.profile), ended);
    assert!(matches!(
        scene.profile.use_of(&network),
        Err(SdkError::NetworkNotInUse)
    ));
}

/// Everything in this file that asks for `used`: a permit, and a write of the registration of
/// `mailbox` that a node answered. Each is refused because the use is over, and changes no row.
fn assert_all_refused(profile: &Profile, used: &UseOfNetwork, mailbox: &OwnMailbox) {
    let before = rows(profile);
    let vault = profile.mailboxes_in(used);
    let node = |address| ProvenNode::for_tests(address).unwrap();
    let refused = [
        profile.check_use(used),
        profile.permit_in(used).map(drop),
        profile.permitted_signer_in(used).map(drop),
        profile.entry_in(used).map(drop),
        vault.refuse_when_removed().map(drop),
        vault
            .mark_registered(mailbox, &node(ADDRESS_ONE))
            .map_err(SdkError::from),
        vault
            .move_registered(mailbox, &node(ADDRESS_TWO))
            .map_err(SdkError::from),
        vault
            .rotate(mailbox, &SystemClock)
            .map(drop)
            .map_err(SdkError::from),
    ];

    for (index, refused) in refused.into_iter().enumerate() {
        assert_eq!(refused, Err(SdkError::NetworkNotInUse), "call {index}");
    }
    assert_eq!(rows(profile), before);
}

#[test]
fn work_that_began_before_the_end_is_refused_also_once_the_network_is_used_again() {
    let scene = in_both();
    let profile = &scene.profile;
    let network = net(PRIVATE);
    let used = profile.use_of(&network).unwrap();
    let mailbox = profile.load(&network).unwrap().unwrap();
    profile.mark_at(&mailbox, ADDRESS_ONE).unwrap();
    let _ = profile.permit_in(&used).unwrap();
    let _ = profile.permitted_signer_in(&used).unwrap();

    end(profile, PRIVATE).unwrap();
    assert_all_refused(profile, &used, &mailbox);

    use_again(profile, PRIVATE).unwrap();
    assert_all_refused(profile, &used, &mailbox);
    let now = profile.use_of(&network).unwrap();
    assert_all_refused(profile, &used, &profile.load(&network).unwrap().unwrap());
    // The controls: work of the new use, and work in the other network, goes on.
    let _ = profile.permit_in(&now).unwrap();
    let _ = profile.entry_in(&now).unwrap();
    let other = profile.use_of(&net(PUBLIC)).unwrap();
    let _ = profile.permit_in(&other).unwrap();
    let mailbox = profile.load(&network).unwrap().unwrap();
    let node = ProvenNode::for_tests(ADDRESS_ONE).unwrap();
    profile
        .mailboxes_in(&now)
        .mark_registered(&mailbox, &node)
        .unwrap();
}

/// A drain in another network and the wipe of the retired prekeys both ask what was read before.
#[test]
fn a_new_use_has_no_proof_of_the_reads_before_the_end_and_the_other_network_keeps_its_own() {
    let scene = in_both();
    let profile = &scene.profile;
    let (ended, other) = (net(PRIVATE), net(PUBLIC));
    let first_read = 1_800_000_000_000;
    let (later_read, now) = (first_read + 1000, first_read + 2000);
    for network in [&ended, &other] {
        profile.record_own_mailbox_read(network.as_proto(), Some(seconds_of(first_read)));
        profile.record_read_to_end(network.as_proto(), first_read);
    }

    end(profile, PRIVATE).unwrap();
    use_again(profile, PRIVATE).unwrap();

    let known = profile.own_mailboxes(other.as_proto(), None).unwrap();
    let recorded = BTreeMap::from([
        (PRIVATE.as_bytes().to_vec(), None),
        (PUBLIC.as_bytes().to_vec(), Some(seconds_of(first_read))),
    ]);
    assert_eq!(known.recorded, recorded, "the reads to empty");
    assert_eq!(profile.oldest_read_to_end(now), Ok(None));
    // Once the new use is read to the end, the read of the other network still counts.
    profile.record_read_to_end(ended.as_proto(), later_read);
    assert_eq!(profile.oldest_read_to_end(now), Ok(Some(first_read)));
}

/// The record of the networks that wait for the newest revocation.
const WAITING_RECORD: &str = "own.revocation_unreached.v1";

/// Keeps a revocation that no node has taken, in a profile that uses [`PRIVATE`].
fn with_a_waiting_revocation() -> TwoNetworks {
    let account = TwoNetworks::new();
    drop(account.scene.profile.use_for_tests(PRIVATE.as_bytes()));
    let devices = account.devices_without(&[account.second]);
    let list = account.scene.list(3, &devices);
    account.scene.keep_plain(&list).unwrap();
    assert_eq!(account.waiting().len(), 2, "both networks wait");
    account
}

#[test]
fn a_waiting_revocation_refuses_the_end_unless_the_caller_goes_on_and_its_record_stays() {
    for unreadable in [false, true] {
        let account = with_a_waiting_revocation();
        if unreadable {
            account.damage_the_record();
        }
        let profile = &account.scene.profile;
        let before = rows(profile);

        let refused = end(profile, PRIVATE);

        let waits = SdkError::RevocationWaits {
            record_unreadable: unreadable,
        };
        assert_eq!(refused, Err(waits));
        assert_eq!(rows(profile), before, "nothing was changed");

        let ended = profile.end_network(&net(PRIVATE), true).unwrap();

        assert!(ended.revocation_waits);
        let after = rows(profile);
        assert!(before.contains_key(WAITING_RECORD));
        assert_eq!(after.get(WAITING_RECORD), before.get(WAITING_RECORD));
        assert!(profile.load(&net(PRIVATE)).unwrap().is_none());
        use_again(profile, PRIVATE).unwrap();
        assert_eq!(
            rows(profile).get(WAITING_RECORD),
            before.get(WAITING_RECORD)
        );
    }
}
