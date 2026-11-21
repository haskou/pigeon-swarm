// SPDX-License-Identifier: AGPL-3.0-only
//! The two confirms of the adapter (the own mailbox, ADR 0021 section 2.11, and
//! the own intro queue, section 2.7) against a node that denies them, on a real
//! libp2p connection (TCP, Noise, Yamux). The responder is the one of the
//! integration tests (`tests/support/raw_mailbox_responder.rs`, shared by
//! path): it answers every request but a challenge and an intro read with
//! `DENIED`, so a confirm that really sends its request comes back with the
//! rejection, and one that returns `Ok` without a request does not. The tests
//! start no `pigeon-node`, so a generated mutant stage runs them whether or not
//! it keeps a prebuilt node.

#[path = "../../tests/support/raw_mailbox_responder.rs"]
mod raw_mailbox_responder;

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey, registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName, IntroBlobNames, MailboxBlobDigest, MailboxBlobDigests,
    limits::{INTRO_BLOB_NAME_BYTES, MAILBOX_BLOB_DIGEST_BYTES},
};

use self::raw_mailbox_responder::RawMailboxResponder;
use super::{ClassN, ClassU, Libp2pNode};
use crate::{
    NetworkId,
    error::TransportError,
    mailbox_vault::MailboxVault as _,
    port::{IntroNode as _, OwnIntroQueue, OwnMailboxNode as _, SendPermit},
    profile::Profile,
};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"libp2p confirm test password";

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_confirm_the_node_denies_comes_back_as_the_rejection() {
    let responder = RawMailboxResponder::start(Vec::new()).await;
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
    let network = NetworkId::new(b"public".to_vec()).unwrap();
    let mailbox = profile.create(&network, &SystemClock).unwrap();
    let digests =
        MailboxBlobDigests::new(vec![MailboxBlobDigest::new([1; MAILBOX_BLOB_DIGEST_BYTES])])
            .unwrap();
    let mut node = Libp2pNode::<ClassU>::connect(responder.address())
        .await
        .unwrap();

    let result = node
        .confirm(mailbox.mailbox_key(), 1_790_000_000_000, &digests)
        .await;

    assert_eq!(result, Err(TransportError::Rejected(ErrorCode::Denied)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_confirm_the_node_denies_comes_back_as_the_rejection() {
    let responder = RawMailboxResponder::start(Vec::new()).await;
    let account = Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap();
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let own = OwnIntroQueue::for_test(
        account.account_id().unwrap(),
        DeviceId::new(1).unwrap(),
        &key,
    );
    let names = IntroBlobNames::new(vec![IntroBlobName::new([1; INTRO_BLOB_NAME_BYTES])]).unwrap();
    let mut node = Libp2pNode::<ClassN>::connect(responder.address())
        .await
        .unwrap();

    let result = node
        .confirm_own_intro(&own, &names, SendPermit::for_test())
        .await;

    assert_eq!(result, Err(TransportError::Rejected(ErrorCode::Denied)));
}
