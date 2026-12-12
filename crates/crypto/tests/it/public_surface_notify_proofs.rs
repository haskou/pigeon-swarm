// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0036 rule 3: the signature of every public function of the two notify
//! subscribes is pinned here, next to the list `public_items.txt` that
//! `public_inventory.rs` compares with the source. A change of a parameter or
//! a return type fails the coercion, not only the list.
#![expect(
    clippy::type_complexity,
    reason = "each binding spells a full signature on purpose; aliases would hide it"
)]

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::intro_notify_proof::{INTRO_NOTIFY_SUBSCRIBE_LEN, IntroNotifySubscribe};
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_notify_proof::{MAILBOX_NOTIFY_SUBSCRIBE_LEN, MailboxNotifySubscribe};
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;

#[test]
fn the_mailbox_subscribe_functions_have_the_documented_signatures() {
    let _: fn(
        &MailboxKey,
        &[u8],
        &ChallengeNonce,
    ) -> Result<MailboxNotifySubscribe, MailboxProofError> = MailboxNotifySubscribe::sign;
    let _: fn(&[u8]) -> Result<MailboxNotifySubscribe, MailboxProofError> =
        MailboxNotifySubscribe::from_bytes;
    let _: fn(&MailboxNotifySubscribe) -> [u8; MAILBOX_NOTIFY_SUBSCRIBE_LEN] =
        MailboxNotifySubscribe::to_bytes;
    let _: for<'a> fn(&'a MailboxNotifySubscribe) -> &'a MailboxId =
        MailboxNotifySubscribe::mailbox_id;
    let _: fn(
        &MailboxNotifySubscribe,
        &MailboxPublicKey,
        &[u8],
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = MailboxNotifySubscribe::verify;
    let _: fn(&[u8], &MailboxId, &ChallengeNonce) -> Result<Vec<u8>, MailboxProofError> =
        MailboxNotifySubscribe::signed_bytes;
    assert_eq!(MAILBOX_NOTIFY_SUBSCRIBE_LEN, 96);
}

#[test]
fn the_intro_subscribe_functions_have_the_documented_signatures() {
    let _: fn(
        &DeviceAuthKey,
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
    ) -> Result<IntroNotifySubscribe, MailboxProofError> = IntroNotifySubscribe::sign;
    let _: fn(&[u8]) -> Result<IntroNotifySubscribe, MailboxProofError> =
        IntroNotifySubscribe::from_bytes;
    let _: fn(&IntroNotifySubscribe) -> [u8; INTRO_NOTIFY_SUBSCRIBE_LEN] =
        IntroNotifySubscribe::to_bytes;
    let _: for<'a> fn(&'a IntroNotifySubscribe) -> &'a [u8; ACCOUNT_ID_LEN] =
        IntroNotifySubscribe::account_id;
    let _: fn(&IntroNotifySubscribe) -> DeviceId = IntroNotifySubscribe::device_id;
    let _: fn(
        &IntroNotifySubscribe,
        &DeviceAuthPublicKey,
        &[u8],
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = IntroNotifySubscribe::verify;
    let _: fn(
        &[u8],
        &[u8; ACCOUNT_ID_LEN],
        DeviceId,
        &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> = IntroNotifySubscribe::signed_bytes;
    assert_eq!(INTRO_NOTIFY_SUBSCRIBE_LEN, 97);
}
