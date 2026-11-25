// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: the secret types are public and nameable with the
//! exact paths the fail tests import, and can be moved and borrowed.
use pigeon_crypto::creation::PendingSeed;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::factor::Factor;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::local_protection::hedge_key::HedgeKey;
use pigeon_crypto::local_protection::record_tag::RecordKeys;
use pigeon_crypto::local_protection::{RootKey, Unlocked};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::password::Password;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::write_grant::{ReceivedWriteGrant, WriteGrant};
use pigeon_platform::keystore::{RawOutput, T1Value};

fn borrow(
    _: &Seed,
    _: &Password,
    _: &IdentityPrivateKey,
    _: &DeviceAuthKey,
    _: &PendingSeed,
    _: &RootKey,
    _: &Unlocked,
    _: &DatabaseKey,
    _: &RecordKeys,
    _: &HedgeKey,
    _: &IdentityPqKey,
    _: &MailboxKey,
    _: &MailboxWriteKey,
    _: &SecretPayload,
    _: &WriteGrant,
    _: &ReceivedWriteKey,
    _: &ReceivedWriteGrant,
    _: &Factor,
    _: &RawOutput,
    _: &T1Value,
) {
}

fn consume(
    _: Seed,
    _: Password,
    _: IdentityPrivateKey,
    _: DeviceAuthKey,
    _: PendingSeed,
    _: RootKey,
    _: Unlocked,
    _: DatabaseKey,
    _: RecordKeys,
    _: HedgeKey,
    _: IdentityPqKey,
    _: MailboxKey,
    _: MailboxWriteKey,
    _: SecretPayload,
    _: WriteGrant,
    _: ReceivedWriteKey,
    _: ReceivedWriteGrant,
    _: Factor,
    _: RawOutput,
    _: T1Value,
) {
}

fn main() {
    let _ = (borrow, consume);
}
