// SPDX-License-Identifier: AGPL-3.0-only
//! The preview of what the exit of a stuck publication removes: its binding to
//! the profile it was read from, its counts and what it shows. A real profile
//! on disk; the counts of the families with data are proven against a real node
//! in `tests/it/recovery/restored_beyond_window.rs` of `pigeon-libp2p-client`.

use crate::identifiers::{DeviceAuthPublicKey as SdkDeviceAuthPublicKey, DeviceId as SdkDeviceId};
use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey};

use super::{HeldData, RemovalPreview};
use crate::profile::Profile;
use crate::test_support::seed::hex;

const PASSWORD: &[u8] = b"removal preview test password";
const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

struct Disk {
    _directory: tempfile::TempDir,
    profile: Profile,
}

fn profile_of(seed: &[u8; 64]) -> Disk {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, seed).unwrap();
    Disk {
        _directory: directory,
        profile,
    }
}

fn nothing() -> HeldData {
    HeldData {
        contacts: 0,
        correspondents: 0,
        write_grants: 0,
        sessions: 0,
        mailboxes: 0,
    }
}

#[test]
fn a_new_profile_holds_nothing_and_the_preview_names_its_own_account_key_and_device_id() {
    let disk = profile_of(SEED);

    let preview = disk.profile.removal_preview().unwrap();

    assert_eq!(preview.held, nothing());
    assert_eq!(preview.stored_contacts(), 0);
    assert_eq!(preview.accepted_correspondents(), 0);
    assert_eq!(preview.write_grants(), 0);
    assert_eq!(preview.contacts_with_a_session(), 0);
    assert_eq!(preview.mailboxes(), 0);
    assert_eq!(preview.device_id(), disk.profile.device_id());
    assert_eq!(&preview.account_id().to_crypto(), disk.profile.account_id());
    assert_eq!(
        preview.device_key,
        SdkDeviceAuthPublicKey::from_crypto(disk.profile.signer().public_key().unwrap())
    );
}

#[test]
fn each_count_of_a_preview_is_read_from_its_own_family() {
    let disk = profile_of(SEED);
    let mut preview = disk.profile.removal_preview().unwrap();
    preview.held = HeldData {
        contacts: 1,
        correspondents: 2,
        write_grants: 3,
        sessions: 4,
        mailboxes: 5,
    };

    assert_eq!(preview.stored_contacts(), 1);
    assert_eq!(preview.accepted_correspondents(), 2);
    assert_eq!(preview.write_grants(), 3);
    assert_eq!(preview.contacts_with_a_session(), 4);
    assert_eq!(preview.mailboxes(), 5);
}

#[test]
fn a_preview_binds_to_the_profile_it_was_read_from_and_to_no_other() {
    let one = profile_of(SEED);
    let other_device = profile_of(SEED);
    let other_account = profile_of(OTHER_SEED);
    let preview = one.profile.removal_preview().unwrap();

    assert!(preview.binds_to(&one.profile.removal_preview().unwrap()));
    assert!(
        !preview.binds_to(&other_device.profile.removal_preview().unwrap()),
        "the same account, another device key"
    );
    assert!(
        !preview.binds_to(&other_account.profile.removal_preview().unwrap()),
        "another account"
    );
}

#[test]
fn a_preview_binds_to_the_device_id_too() {
    let disk = profile_of(SEED);
    let preview = disk.profile.removal_preview().unwrap();
    let mut other_id = disk.profile.removal_preview().unwrap();
    other_id.device_id =
        SdkDeviceId::from_crypto(DeviceId::new(preview.device_id.get() + 1).unwrap());

    assert!(!preview.binds_to(&other_id));
}

#[test]
fn a_preview_covers_a_profile_that_holds_no_more_in_any_family_and_none_that_holds_more() {
    let disk = profile_of(SEED);
    let mut shown = disk.profile.removal_preview().unwrap();
    shown.held = HeldData {
        contacts: 2,
        correspondents: 2,
        write_grants: 2,
        sessions: 2,
        mailboxes: 2,
    };
    let now = |change: fn(&mut HeldData)| {
        let mut now = disk.profile.removal_preview().unwrap();
        now.held = shown.held;
        change(&mut now.held);
        now
    };

    assert!(shown.covers(&now(|_| {})), "the same counts");
    assert!(shown.covers(&now(|held| held.contacts = 0)), "less data");
    assert!(!shown.covers(&now(|held| held.contacts = 3)));
    assert!(!shown.covers(&now(|held| held.correspondents = 3)));
    assert!(!shown.covers(&now(|held| held.write_grants = 3)));
    assert!(!shown.covers(&now(|held| held.sessions = 3)));
    assert!(!shown.covers(&now(|held| held.mailboxes = 3)));
}

#[test]
fn a_preview_holds_no_secret_type_and_a_new_field_must_be_typed_here() {
    let disk = profile_of(SEED);
    let preview = disk.profile.removal_preview().unwrap();

    // The destructure has no `..`: a field added to the preview stops this test
    // from compiling, and its type is read here before it is shown.
    let RemovalPreview {
        account_id,
        device_key,
        device_id,
        held,
    } = preview;
    let typed: (AccountId, DeviceAuthPublicKey, DeviceId, HeldData) = (
        account_id,
        device_key.to_crypto(),
        device_id.to_crypto(),
        held,
    );
    assert_eq!(typed.2, disk.profile.device_id().to_crypto());
}

#[test]
fn a_preview_shows_its_counts_and_the_fingerprint_and_never_the_key_or_the_account() {
    let disk = profile_of(SEED);
    let mut preview = disk.profile.removal_preview().unwrap();
    preview.held = HeldData {
        contacts: 7,
        correspondents: 6,
        write_grants: 5,
        sessions: 4,
        mailboxes: 3,
    };
    let key_hex = hex(&preview.device_key.serialize());
    let account_hex = hex(preview.account_id.as_bytes());

    let shown = preview.to_string();
    let debug = format!("{preview:?}");

    assert_eq!(
        shown,
        format!(
            "  device {} (fingerprint {})\n  stored contacts: 7\n  accepted correspondents: 6\n  \
             write grants: 5\n  contacts with a stored session: 4\n  mailboxes: 3",
            preview.device_id().get(),
            preview.device_fingerprint()
        ),
        "the device and the counts, and no sentence on what an exit does"
    );
    assert!(
        debug.contains(&preview.device_fingerprint().to_string()),
        "the Debug text names the fingerprint: {debug}"
    );
    assert!(
        debug.contains("contacts: 7"),
        "the Debug text holds the counts: {debug}"
    );
    for text in [&shown, &debug] {
        assert!(!text.contains(&key_hex), "the device key is not shown");
        assert!(!text.contains(&account_hex), "the account id is not shown");
    }
}
