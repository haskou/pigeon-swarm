// SPDX-License-Identifier: AGPL-3.0-only
//! The own profile through the messenger: a real profile on a `SQLCipher` file, the account's real
//! signatures, and a scripted directory node. A test fails when a record is signed twice for one
//! version, when anything is sent after a refusal, or when a held profile is overwritten.

use std::sync::Arc;

use pigeon_core::profile_record::PictureSlot;
use pigeon_crypto::{
    identity_records::profile::VerifiedProfile,
    mothers::{SignatureHalf, flipped_profile},
};
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    contacts::SignedRecord, local_names::LocalName, public_profiles::KeptOwnProfile,
};

use super::*;
use crate::{
    profile::own_observation::tests::Scene,
    public_profile::{PictureView, ProfilePicture},
    test_profile_net::{Peer, ProfileNet, Reply, address, content, webp, webp_with_exif},
};

const SEED_A: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

fn scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

fn messenger<'a>(net: &ProfileNet, scene: &'a Scene) -> Messenger<'a, ProfileNet> {
    Messenger::new(net.clone(), &scene.profile, Arc::new(SystemClock)).unwrap()
}

fn roles() -> NodeRoles {
    NodeRoles::choose(&[address(1)]).unwrap()
}

fn edit(name: &str, bio: &str) -> ProfileEdit {
    ProfileEdit {
        display_name: name.to_owned(),
        bio: bio.to_owned(),
        ..ProfileEdit::default()
    }
}

/// The verified profile of the kept bytes `sent`, against the keys of the account of `scene`.
fn verified(scene: &Scene, sent: &[u8]) -> VerifiedProfile {
    VerifiedProfile::verify(sent, &scene.keys(), None).unwrap()
}

/// Keeps `bytes` as a profile a node accepted, as another device's publication adopted earlier.
fn keep_accepted(scene: &Scene, version: u64, bytes: &[u8]) {
    let record = SignedRecord::new(version, bytes.to_vec()).unwrap();
    scene
        .profile
        .keep_own_profile(None, &KeptOwnProfile::unsent(record).into_accepted())
        .unwrap();
}

#[tokio::test]
async fn a_profile_that_signed_nothing_is_none_and_asks_no_node() {
    let (scene, net) = (scene(), ProfileNet::default());

    assert_eq!(messenger(&net, &scene).own_profile().unwrap(), None);
    assert_eq!(net.mesh.directory_connections().len(), 0);
}

#[tokio::test]
async fn the_first_publication_signs_version_one_keeps_it_and_sends_those_bytes() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1)]);
    let bio = "Line one\nLine two \u{3a9}";

    let own = messenger(&net, &scene)
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", bio))
        .await
        .unwrap();

    assert_eq!(own.profile().version(), 1);
    assert!(own.is_published());
    assert_eq!(own.profile().display_name(), "Alice");
    assert_eq!(own.profile().bio(), bio);
    let sent = net.published();
    assert_eq!(sent.len(), 1, "one request");
    let profile = verified(&scene, &sent[0]);
    assert_eq!(
        (profile.version(), profile.content().bio.as_str()),
        (1, bio)
    );
    assert_eq!(net.mesh.directory_connections(), [address(1)]);
}

#[tokio::test]
async fn the_published_profile_reads_back_the_same_after_a_restart() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1)]);
    let published = messenger(&net, &scene)
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "Hello \u{3a9}\nsecond line"),
        )
        .await
        .unwrap();

    let scene = scene.restart();
    let read = messenger(&net, &scene).own_profile().unwrap();

    assert_eq!(read, Some(published));
    assert_eq!(net.published().len(), 1, "reading sends nothing");
}

#[tokio::test]
async fn both_pictures_are_signed_and_shown_back_as_they_were_given() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1)]);
    let (avatar, banner) = (webp(192, 192), webp(768, 256));

    let own = messenger(&net, &scene)
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            ProfileEdit {
                avatar: Some(ProfilePicture::from_webp(avatar.clone())),
                banner: Some(ProfilePicture::from_webp(banner.clone())),
                ..edit("Alice", "")
            },
        )
        .await
        .unwrap();

    assert_eq!(
        own.profile().avatar(),
        &PictureView::Shown(ProfilePicture::from_webp(avatar))
    );
    assert_eq!(
        own.profile().banner(),
        &PictureView::Shown(ProfilePicture::from_webp(banner))
    );
}

#[tokio::test]
async fn a_refused_edit_signs_keeps_and_sends_nothing() {
    let over_cap = "x".repeat(191);
    let with_escape = "tidy\u{1b}[2J".to_owned();
    let refused = [
        ("bio over the character cap", edit("Alice", &over_cap)),
        ("bio with an escape character", edit("Alice", &with_escape)),
        ("name with a line feed", edit("Ali\nce", "")),
        (
            "avatar with an EXIF chunk",
            ProfileEdit {
                avatar: Some(ProfilePicture::from_webp(webp_with_exif())),
                ..edit("Alice", "")
            },
        ),
        (
            "banner of the avatar size",
            ProfileEdit {
                banner: Some(ProfilePicture::from_webp(webp(192, 192))),
                ..edit("Alice", "")
            },
        ),
    ];
    for (what, edit) in refused {
        let (scene, net) = (scene(), ProfileNet::default());
        let messenger = messenger(&net, &scene);

        let published = messenger
            .publish_own_profile(&crate::NetworkId::public(), &roles(), edit)
            .await;

        assert!(
            matches!(published, Err(SdkError::ProfileRefused(_))),
            "{what}: {:?}",
            published.err()
        );
        assert_eq!(
            messenger.own_profile().unwrap(),
            None,
            "{what}: nothing kept"
        );
        assert!(net.published().is_empty(), "{what}: nothing sent");
        assert!(
            net.mesh.directory_connections().is_empty(),
            "{what}: no connection"
        );
    }
}

#[tokio::test]
async fn the_next_version_is_the_held_one_plus_one_and_carries_the_extras_byte_exact() {
    let (scene, net) = (scene(), ProfileNet::default());
    let other_device = Peer::new(SEED_A);
    let held = other_device.profile_with_extras(4);
    keep_accepted(&scene, 4, &held);
    let held_extras = verified(&scene, &held).extras().clone();
    net.answer_publishes([Reply::Stored(5)]);

    let own = messenger(&net, &scene)
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "new"))
        .await
        .unwrap();

    assert_eq!(own.profile().version(), 5);
    let sent = verified(&scene, &net.published()[0]);
    assert_eq!(sent.version(), 5);
    assert_eq!(sent.extras(), &held_extras, "the unknown extras went on");
}

#[tokio::test]
async fn an_edit_equal_to_the_accepted_profile_signs_nothing_and_sends_its_bytes_to_each_network() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1), Reply::Stored(1)]);
    let messenger = messenger(&net, &scene);
    let private = crate::NetworkId::new(b"n1".to_vec()).unwrap();
    let first = messenger
        .publish_own_profile(&private, &roles(), edit("Alice", "same"))
        .await
        .unwrap();

    let again = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "same"))
        .await
        .unwrap();

    assert_eq!(again, first);
    let sent = net.published();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the bytes signed once");
    let networks: Vec<_> = net
        .mesh
        .joins()
        .into_iter()
        .map(|join| join.network)
        .collect();
    assert_eq!(networks, [private, crate::NetworkId::public()]);
}

#[tokio::test]
async fn a_changed_edit_after_an_accepted_profile_is_the_next_version() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1), Reply::Stored(2)]);
    let messenger = messenger(&net, &scene);
    messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "one"))
        .await
        .unwrap();

    let second = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "two"))
        .await
        .unwrap();

    assert_eq!(
        (second.profile().version(), second.profile().bio()),
        (2, "two")
    );
    assert_eq!(net.published().len(), 2);
}

#[tokio::test]
async fn a_send_that_never_finished_is_resent_with_the_very_bytes_after_a_restart() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Silence]);
    let first = messenger(&net, &scene)
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "kept before the send"),
        )
        .await;
    assert!(matches!(first, Err(SdkError::Transport(_))), "{first:?}");
    let kept = messenger(&net, &scene).own_profile().unwrap().unwrap();
    assert!(!kept.is_published(), "signed, not accepted");

    let scene = scene.restart();
    net.answer_publishes([Reply::Stored(1)]);
    let own = messenger(&net, &scene)
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "kept before the send"),
        )
        .await
        .unwrap();

    let sent = net.published();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same signature, never a second one");
    assert_eq!(own.profile(), kept.profile());
    assert!(own.is_published());
}

#[tokio::test]
async fn a_changed_edit_after_an_unsent_one_signs_the_next_version_not_a_second_signature() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Silence, Reply::Stored(2)]);
    let messenger = messenger(&net, &scene);
    let _lost = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "first try"),
        )
        .await;

    let own = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "second try"),
        )
        .await
        .unwrap();

    assert_eq!(
        (own.profile().version(), own.profile().bio()),
        (2, "second try")
    );
    let sent: Vec<u64> = net
        .published()
        .iter()
        .map(|bytes| verified(&scene, bytes).version())
        .collect();
    assert_eq!(
        sent,
        [1, 2],
        "no version went out with two different signatures"
    );
}

#[tokio::test]
async fn an_answer_that_was_lost_is_found_out_by_the_stale_of_the_resend() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Silence]);
    let messenger = messenger(&net, &scene);
    let _lost = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "landed"),
        )
        .await;
    // The node did store the first send: it serves it, and answers the resend with `STALE`.
    let landed = net.published()[0].clone();
    net.serve(&address(1), *scene.account_id().as_bytes(), landed);
    net.answer_publishes([Reply::Stale(1)]);

    let own = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "landed"),
        )
        .await
        .unwrap();

    assert!(own.is_published());
    assert_eq!(own.profile().version(), 1);
    assert_eq!(net.published().len(), 2);
}

#[tokio::test]
async fn a_newer_profile_of_another_device_is_adopted_and_never_overwritten() {
    let (scene, net) = (scene(), ProfileNet::default());
    let other_device = Peer::new(SEED_A);
    let own_account = *scene.account_id().as_bytes();
    let messenger = messenger(&net, &scene);
    net.answer_publishes([Reply::Stored(1)]);
    messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "one"))
        .await
        .unwrap();
    // Another device published version 2 first.
    let served = other_device.profile(2, "From the other device", "newer");
    net.serve(&address(1), own_account, served.clone());
    net.answer_publishes([Reply::Stale(2)]);

    let refused = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "my edit"),
        )
        .await;

    assert_eq!(refused, Err(SdkError::ProfileStale));
    let held = messenger.own_profile().unwrap().unwrap();
    assert_eq!(held.profile().version(), 2);
    assert_eq!(held.profile().display_name(), "From the other device");
    assert!(held.is_published());
    let kept = scene
        .profile
        .kept_own_profile(&scene.keys())
        .unwrap()
        .unwrap();
    assert_eq!(
        kept.kept().record().bytes(),
        served,
        "the served bytes, as served"
    );
    // The edit applied again goes on top of the adopted profile.
    net.answer_publishes([Reply::Stored(3)]);
    let again = messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "my edit"),
        )
        .await
        .unwrap();
    assert_eq!(
        (again.profile().version(), again.profile().bio()),
        (3, "my edit")
    );
}

#[tokio::test]
async fn a_stale_answer_with_a_served_profile_that_does_not_verify_adopts_nothing() {
    let (scene, net) = (scene(), ProfileNet::default());
    let stranger = Peer::new(pigeon_crypto::mothers::provisioning_b());
    let messenger = messenger(&net, &scene);
    net.answer_publishes([Reply::Stored(1), Reply::Stale(2)]);
    messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "one"))
        .await
        .unwrap();
    let held_before = messenger.own_profile().unwrap();
    net.serve(
        &address(1),
        *scene.account_id().as_bytes(),
        stranger.profile(2, "Mallory", "not this account"),
    );

    let refused = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", "two"))
        .await;

    assert!(
        matches!(refused, Err(SdkError::PeerRecord(_))),
        "{refused:?}"
    );
    let after = messenger.own_profile().unwrap().unwrap();
    assert_eq!(
        after.profile().version(),
        2,
        "the profile this device signed stays kept"
    );
    assert!(!after.is_published());
    assert_ne!(Some(after), held_before);
}

#[tokio::test]
async fn an_unknown_account_is_one_typed_error_and_one_request() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::UnknownAccount]);
    let messenger = messenger(&net, &scene);

    let refused = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", ""))
        .await;

    assert_eq!(refused, Err(SdkError::ProfileAccountUnknown));
    assert_eq!(net.published().len(), 1, "no retry loop");
    assert!(!messenger.own_profile().unwrap().unwrap().is_published());
}

#[tokio::test]
async fn a_node_that_stores_another_version_than_the_one_sent_is_not_believed() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(9)]);
    let messenger = messenger(&net, &scene);

    let published = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", ""))
        .await;

    assert_eq!(published, Err(SdkError::NotServedBack));
    assert!(!messenger.own_profile().unwrap().unwrap().is_published());
}

#[tokio::test]
async fn a_removed_device_signs_nothing_and_connects_to_no_node() {
    let (scene, net) = (Scene::new(), ProfileNet::default());
    scene.remove_this_device();
    let messenger = messenger(&net, &scene);

    let published = messenger
        .publish_own_profile(&crate::NetworkId::public(), &roles(), edit("Alice", ""))
        .await;

    assert_eq!(published, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(messenger.own_profile().unwrap(), None);
    assert_eq!(net.mesh.directory_connections().len(), 0);
}

#[tokio::test]
async fn a_kept_profile_whose_signature_was_damaged_is_an_error_and_never_a_profile() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1)]);
    let messenger = messenger(&net, &scene);
    messenger
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "intact"),
        )
        .await
        .unwrap();
    let kept = scene
        .profile
        .kept_own_profile(&scene.keys())
        .unwrap()
        .unwrap();
    let damaged = flipped_profile(kept.kept().record().bytes(), SignatureHalf::PostQuantum);
    let record = SignedRecord::new(2, damaged).unwrap();
    scene
        .profile
        .keep_own_profile(Some(&kept), &KeptOwnProfile::unsent(record).into_accepted())
        .unwrap();

    assert!(matches!(
        messenger.own_profile(),
        Err(SdkError::OwnRecordInvalid(_))
    ));
}

#[test]
fn a_slot_thumbnail_is_what_the_edit_signs() {
    let picture = ProfilePicture::from_webp(webp(192, 192));
    let thumbnail = PictureSlot::Avatar.thumbnail(picture.clone().into_webp());
    assert_eq!(thumbnail.image, picture.webp());
    assert_eq!(content_of(ProfileEdit::default(), None), content("", ""));
}

#[tokio::test]
async fn a_local_name_of_a_contact_is_in_no_profile_the_user_publishes() {
    let (scene, net) = (scene(), ProfileNet::default());
    net.answer_publishes([Reply::Stored(1)]);
    let bob = Peer::new(pigeon_crypto::mothers::provisioning_b());
    let (doc, list) = (bob.identity_doc(), bob.device_list(1, &bob.first_devices()));
    scene
        .profile
        .add_contact_from_answers(&bob.account_id(), &[(doc.as_slice(), list.as_slice())])
        .unwrap();
    let label = "Zq-label-8841-for-the-user-only";
    scene
        .profile
        .set_contact_local_name(&bob.account_id(), &LocalName::new(label).unwrap())
        .unwrap();

    let own = messenger(&net, &scene)
        .publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "a bio"),
        )
        .await
        .unwrap();

    let sent = net.published();
    assert_eq!(sent.len(), 1, "the publication was sent");
    assert!(sent.iter().all(|record| {
        !record
            .windows(label.len())
            .any(|window| window == label.as_bytes())
    }));
    assert_eq!(
        (own.profile().display_name(), own.profile().bio()),
        ("Alice", "a bio")
    );
}
