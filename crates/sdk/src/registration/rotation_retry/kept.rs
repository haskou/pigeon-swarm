// SPDX-License-Identifier: AGPL-3.0-only
//! Which record the retry sends again (the kept record of one version): only the
//! registration of the same mailbox, at the same version, with the same write
//! key. Anything else is signed afresh, never sent as the old record, which a
//! node would answer `Ok` as a repeat of a mailbox it holds while the device
//! recorded the new mailbox as accepted. Real keys; the
//! records are signed by real mailbox keys.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::time::SystemTime;

use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey, mothers,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{RotationRegisterRetry, RotationRetryCause, registers};
use crate::{
    linking::{DeviceDraft, DeviceDrafter, ProvisionedSeed},
    mailbox_vault::MailboxVault,
    new_device_draft::{MemoryDrafter, ProfileEnvironment},
    registration::sign_record,
};

const PASSWORD: &str = "a password for the kept record tests";

/// The mailbox of a device draft made from `seed`, at version 1, in `network`.
fn mailbox_of(seed: &[u8; 64], network: &NetworkId) -> OwnMailbox {
    let seed = crate::test_support::seed::from_provisioning(seed).expect("a well-formed seed");
    let draft: Box<dyn DeviceDraft> = MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
        .expect("a password that can be set")
        .draft(&ProvisionedSeed::new(&seed))
        .expect("a draft");
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    draft
        .mailboxes()
        .vault()
        .create(&SdkNetworkId::from_proto(network.clone()), &clock)
        .expect("a mailbox is made")
}

fn network() -> NetworkId {
    NetworkId::new(b"net-a".to_vec()).expect("a network id")
}

/// A retry that holds the record of `mailbox` as its last failed send.
fn failed_with(mailbox: &OwnMailbox) -> (RotationRegisterRetry, MailboxRegistration) {
    let retry = RotationRegisterRetry::new();
    let record = sign_record(mailbox).expect("a record");
    retry.failed(
        mailbox.network(),
        Some(record),
        RotationRetryCause::QuotaExceeded,
        SystemTime::UNIX_EPOCH,
    );
    (retry, record)
}

#[test]
fn the_record_kept_for_this_mailbox_at_this_version_is_sent_again_as_it_is() {
    let mailbox = mailbox_of(mothers::provisioning_a(), &network());
    let (retry, kept) = failed_with(&mailbox);

    let record = retry.record_for(&mailbox).expect("a record");

    assert_eq!(record.content_bytes(), kept.content_bytes());
}

#[test]
fn another_mailbox_at_the_same_version_is_signed_afresh_not_sent_as_the_kept_record() {
    let old = mailbox_of(mothers::provisioning_a(), &network());
    let new = mailbox_of(mothers::provisioning_b(), &network());
    assert_eq!(old.registration_version(), new.registration_version());
    let (retry, kept) = failed_with(&old);

    let record = retry.record_for(&new).expect("a record");

    assert_eq!(record.mailbox_id(), new.mailbox_id());
    assert_ne!(record.content_bytes(), kept.content_bytes());
    assert!(record.verify_signature().is_ok());
}

/// A record of mailbox key `key` at `version` with `write_key`.
fn record(key: &MailboxKey, version: u64, write_key: &MailboxWriteKey) -> MailboxRegistration {
    let public = write_key.public_key().expect("a public half");
    MailboxRegistration::sign(key, version, &public).expect("a record")
}

#[test]
fn a_kept_record_is_for_the_mailbox_the_version_and_the_write_key_it_was_signed_for() {
    let key = MailboxKey::generate_for_tests().expect("a mailbox key");
    let other_key = MailboxKey::generate_for_tests().expect("a mailbox key");
    let write_key = MailboxWriteKey::generate_for_tests().expect("a write key");
    let other_write_key = MailboxWriteKey::generate_for_tests().expect("a write key");
    let write_public = write_key.public_key().expect("a public half");
    let other_write_public = other_write_key.public_key().expect("a public half");
    let kept = record(&key, 2, &write_key);
    let id = kept.mailbox_id();

    assert!(registers(&kept, id, 2, &write_public), "all three agree");
    assert!(!registers(&kept, id, 3, &write_public), "another version");
    assert!(
        !registers(&kept, id, 2, &other_write_public),
        "another write key at the same version"
    );
    assert!(
        !registers(
            &kept,
            record(&other_key, 2, &write_key).mailbox_id(),
            2,
            &write_public
        ),
        "another mailbox"
    );
}
