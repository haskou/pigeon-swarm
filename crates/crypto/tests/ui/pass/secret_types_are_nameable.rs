// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: the five secret types are public and nameable with the
//! exact paths the fail tests import, and can be moved and borrowed.
use pigeon_crypto::creation::PendingSeed;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;

fn borrow(_: &Seed, _: &Password, _: &IdentityPrivateKey, _: &DeviceAuthKey, _: &PendingSeed) {}

fn consume(_: Seed, _: Password, _: IdentityPrivateKey, _: DeviceAuthKey, _: PendingSeed) {}

fn main() {
    let _ = (borrow, consume);
}
