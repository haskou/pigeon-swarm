// SPDX-License-Identifier: AGPL-3.0-only
//! Frozen vectors of the device bundle and the one-time prekey batch (card
//! PS-310, ADR 0014 section 2.6): the committed messages, signed once with
//! real keys, still verify under the committed `DeviceList` and the account
//! of `SEED_V1`. `pigeon-proto` checks the same file's encodings and signed
//! layouts (`crates/proto/tests/it/directory_vectors.rs`), and
//! `crates/proto/tests/vectors/directory_oracle.py` rebuilds the signed
//! layouts independently of this code.
//!
//! The device key and the `XEdDSA` signatures are random, so
//! `print_directory_vectors` (ignored) gives other values on every run; the
//! committed file is the frozen one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, VerifiedPrekeyBatch, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use support::{SEED_V1, clock, from_hex, hex};

const VECTORS: &str = crate::vector_files::DIRECTORY;

fn value(name: &str) -> Vec<u8> {
    let prefix = format!("{name} = ");
    let line = VECTORS
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("vector {name} is missing"));
    from_hex(&line[prefix.len()..])
}

struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

fn alice() -> Account {
    let seed = Seed::from_provisioning(SEED_V1).expect("canonical test seed");
    Account {
        identity: seed.identity().expect("identity"),
        identity_pq: seed.identity_pq().expect("pq identity"),
    }
}

fn keys(account: &Account) -> AccountKeys {
    RecordSigner::new(&account.identity, &account.identity_pq)
        .expect("signer")
        .keys()
        .clone()
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

/// Device 1 of the frozen `DeviceList`, verified with the account's keys.
fn frozen_device(keys: &AccountKeys) -> RemoteDevice {
    VerifiedDeviceList::verify(&value("device_list.encoded"), keys, None)
        .expect("the frozen device list verifies")
        .active_device(device(1))
        .expect("device 1 is active")
}

#[test]
fn the_frozen_bundle_verifies_for_the_frozen_device() {
    let keys = keys(&alice());
    let device = frozen_device(&keys);
    assert_eq!(
        device.key().serialize().to_vec(),
        value("device_auth_public_key")
    );
    let bundle = DeviceBundle::decode(&value("device_bundle.encoded")).expect("decodes");
    let verified = VerifiedDeviceBundle::verify(&bundle, &keys, &device).expect("verifies");
    assert_eq!(verified.version(), 1);
    let one_time = PrekeyBatch::decode(&value("prekey_batch.encoded"))
        .expect("decodes")
        .one_time_prekeys;
    let assembled = verified.public_bundle(one_time.first()).expect("assembled");
    assert!(assembled.has_one_time_prekey());
}

#[test]
fn the_frozen_batch_verifies_at_its_node_only() {
    let keys = keys(&alice());
    let device = frozen_device(&keys);
    let batch = PrekeyBatch::decode(&value("prekey_batch.encoded")).expect("decodes");
    let node = value("node_peer_id");
    let signed = VerifiedPrekeyBatch::verify_signature(&batch, &node, &device).expect("verifies");
    assert_eq!(signed.sequence(), 1);
    let verified = signed.check_key_forms().expect("key forms");
    assert_eq!(verified.sequence(), 1);
    assert_eq!(verified.one_time_prekeys().len(), 3);
    let mut other_node = node.clone();
    other_node[node.len() - 1] ^= 1;
    assert_eq!(
        VerifiedPrekeyBatch::verify_signature(&batch, &other_node, &device).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn the_frozen_account_is_the_seed_v1_account() {
    let keys = keys(&alice());
    assert_eq!(keys.account_id().as_bytes().to_vec(), value("account_id"));
    assert_eq!(
        keys.identity_public_key().serialize().to_vec(),
        value("identity_public_key")
    );
}

/// Prints a new set of vectors (run with `--ignored --nocapture`); the
/// signatures and the device key are random, so the output is never equal to
/// the committed file.
#[test]
#[ignore = "generator of tests/vectors/directory.txt, run by hand"]
fn print_directory_vectors() {
    let alice = alice();
    let signer = RecordSigner::new(&alice.identity, &alice.identity_pq).expect("signer");
    let device_key = DeviceAuthKey::generate_for_tests().expect("random");
    let mut devices = DeviceSet::new();
    devices
        .add(device(1), device_key.public_key().expect("public"))
        .expect("added");
    let list = signer.device_list(1, &devices).expect("signed");
    let (static_bundle, _) = generate_static_prekeys_with_registration_id(
        &alice.identity,
        device(1),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("prekeys");
    let bundle = sign_device_bundle(&device_key, signer.keys(), 1, &static_bundle).expect("bundle");
    let (one_time, _) = generate_one_time_prekeys(3, &|_| false).expect("one-time");
    let node = b"\x00\x24\x08\x01\x12\x20pigeon-node-for-the-frozen-vectors";
    let batch = sign_prekey_batch(
        &device_key,
        node,
        PrekeyBatchContent {
            account_id: signer.keys().account_id(),
            device_id: device(1),
            sequence: 1,
            one_time_prekeys: one_time,
        },
    )
    .expect("batch");
    let keys = signer.keys();
    println!("account_id = {}", hex(keys.account_id().as_bytes()));
    println!(
        "identity_public_key = {}",
        hex(&keys.identity_public_key().serialize())
    );
    println!(
        "device_auth_public_key = {}",
        hex(&device_key.public_key().expect("public").serialize())
    );
    println!("device_list.encoded = {}", hex(&list));
    println!("device_bundle.signed = {}", hex(&bundle.signed_message()));
    println!(
        "device_bundle.encoded = {}",
        hex(&bundle.encode().expect("encodes"))
    );
    println!("node_peer_id = {}", hex(node));
    println!(
        "prekey_batch.signed = {}",
        hex(&batch.signed_message(node).expect("valid"))
    );
    println!(
        "prekey_batch.encoded = {}",
        hex(&batch.encode().expect("encodes"))
    );
}
