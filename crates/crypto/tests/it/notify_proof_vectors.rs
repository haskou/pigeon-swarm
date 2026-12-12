// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the notify subscribes (ADR 0036 rule 3), read through
//! the public API of `pigeon-crypto`. They were computed outside the code under
//! test: OpenSSL Ed25519 signatures from labelled seeds, carried to the
//! `XEdDSA` form libsignal verifies (Montgomery key, Edwards sign bit in bit 7
//! of signature byte 63), each checked again with OpenSSL verify and the key
//! with OpenSSL X25519. No libsignal and no `RustCrypto` computed them.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::from_hex;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::intro_notify_proof::IntroNotifySubscribe;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_key::MailboxPublicKey;
use pigeon_crypto::mailbox_notify_proof::MailboxNotifySubscribe;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mailbox_read_proof::MailboxReadProof;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;

/// The device id of the intro vector.
const DEVICE_ID: u8 = 3;

/// The node's peer id: an Ed25519 identity multihash, 38 bytes.
const NODE_PEER_ID: &str = concat!(
    "002408011220721c5ed8b291ce270fa689283b0efb59b00f3a1620cc418a79ca",
    "9bd8850363f3",
);
/// The nonce the node drew for the stream.
const NONCE: &str = "4ed93769a74a42826b9a0848e2ea61745e6a0193090bafafdd87618921ff89b7";
/// `MK_public` of the mailbox; its Edwards sign bit is 1.
const MAILBOX_PUBLIC_KEY: &str = concat!(
    "05",
    "f6fb7af06ce757cc730a62978189e1fc2b5321185cfea8676cea3d1d100f6617",
);
/// Another mailbox key.
const OTHER_MAILBOX_PUBLIC_KEY: &str = concat!(
    "05",
    "7dcaca024f27f0b84a070634f7fc8f764d10d82f9f13b9ecb9f0a6c775e39d62",
);
/// The mailbox id of [`MAILBOX_PUBLIC_KEY`].
const MAILBOX_ID: &str = "a6db434a10731512e608d89fabba99fb5c71ce666413215a758d67f688e9ae23";
/// The bytes the mailbox key signs.
const MAILBOX_SIGNED: &str = concat!(
    "706967656f6e2e6d61696c626f782d6e6f746966792e76312600240801122072",
    "1c5ed8b291ce270fa689283b0efb59b00f3a1620cc418a79ca9bd8850363f3a6",
    "db434a10731512e608d89fabba99fb5c71ce666413215a758d67f688e9ae234e",
    "d93769a74a42826b9a0848e2ea61745e6a0193090bafafdd87618921ff89b7",
);
/// The 96-byte subscribe: the mailbox id, then the signature.
const MAILBOX_SUBSCRIBE: &str = concat!(
    "a6db434a10731512e608d89fabba99fb5c71ce666413215a758d67f688e9ae23",
    "5b11d30df7e963334a28d8ccc80fe820bfc7af0fdbc67793003ed4c92c6cad41",
    "a34cfbc7967c8175a34fc11546bc34c946d00bdd38d7ebfecdf76cb37efae782",
);
/// The same layout, signed by the same key under the read domain.
const MAILBOX_READ_DOMAIN_SUBSCRIBE: &str = concat!(
    "a6db434a10731512e608d89fabba99fb5c71ce666413215a758d67f688e9ae23",
    "0ff5751cfc7eef8083106b5f804fc7925b95a17fb0e91b00e85f5938492d681d",
    "13491f37ce664a40c82d2a3e173670b8d7d36e406920bd2a01590724e08c1980",
);
/// The device authentication key of the queue; its Edwards sign bit is 1.
const DEVICE_PUBLIC_KEY: &str = concat!(
    "05",
    "c6d16e3c13e4788441904558f23c8bf987e1b83387ddd2c2532c306c9262b34b",
);
/// Another device key.
const OTHER_DEVICE_PUBLIC_KEY: &str = concat!(
    "05",
    "0183f2091a50b014a6c619b352abf1988c90f4b74e5297826952ed21f61c5549",
);
/// The account of the queue; the device id is [`DEVICE_ID`].
const ACCOUNT_ID: &str = "e924aa3acfb205289ed66d6ba44b0b6d10dc8bcf58abd58ec99a03f01c15122a";
/// The bytes the device key signs.
const INTRO_SIGNED: &str = concat!(
    "706967656f6e2e696e74726f2d6e6f746966792e763126002408011220721c5e",
    "d8b291ce270fa689283b0efb59b00f3a1620cc418a79ca9bd8850363f3e924aa",
    "3acfb205289ed66d6ba44b0b6d10dc8bcf58abd58ec99a03f01c15122a034ed9",
    "3769a74a42826b9a0848e2ea61745e6a0193090bafafdd87618921ff89b7",
);
/// The 97-byte subscribe: the account, the device id, then the signature.
const INTRO_SUBSCRIBE: &str = concat!(
    "e924aa3acfb205289ed66d6ba44b0b6d10dc8bcf58abd58ec99a03f01c15122a",
    "0325cd62ec87da1497482ed36bc708fe6c4470ec95ceececf635440e102c9d56",
    "ace4e4692e580906790e0c4b19f21ac7086a3d238366a38c1314d35683e44c8a",
    "8d",
);
/// The same layout, signed by the same key under the read domain.
const INTRO_READ_DOMAIN_SUBSCRIBE: &str = concat!(
    "e924aa3acfb205289ed66d6ba44b0b6d10dc8bcf58abd58ec99a03f01c15122a",
    "03e2535a6f08d5a1f4527c3a5582448669ef9d0070de8abf9d20ae857d21cb89",
    "fe43fb7bdaaf4eccb42c53254b9fa2af6b2312a7c0dddccb923cca419739f564",
    "8e",
);

fn nonce() -> ChallengeNonce {
    ChallengeNonce::new(from_hex(NONCE).try_into().expect("32 bytes"))
}

fn mailbox_key(hex: &str) -> MailboxPublicKey {
    MailboxPublicKey::from_serialized(&from_hex(hex)).expect("canonical key")
}

fn device_key(hex: &str) -> DeviceAuthPublicKey {
    DeviceAuthPublicKey::from_serialized(&from_hex(hex)).expect("canonical key")
}

fn mailbox_subscribe(hex: &str) -> MailboxNotifySubscribe {
    MailboxNotifySubscribe::from_bytes(&from_hex(hex)).expect("96 bytes")
}

fn intro_subscribe(hex: &str) -> IntroNotifySubscribe {
    IntroNotifySubscribe::from_bytes(&from_hex(hex)).expect("97 bytes")
}

#[test]
fn the_mailbox_vector_has_the_oracle_bytes_and_verifies() {
    let peer = from_hex(NODE_PEER_ID);
    let key = mailbox_key(MAILBOX_PUBLIC_KEY);
    let mailbox_id = MailboxId::new(from_hex(MAILBOX_ID).try_into().expect("32 bytes"));
    assert_eq!(key.mailbox_id(), mailbox_id);
    assert_eq!(
        MailboxNotifySubscribe::signed_bytes(&peer, &mailbox_id, &nonce()),
        Ok(from_hex(MAILBOX_SIGNED))
    );
    let subscribe = mailbox_subscribe(MAILBOX_SUBSCRIBE);
    assert_eq!(*subscribe.mailbox_id(), mailbox_id);
    assert_eq!(subscribe.to_bytes().to_vec(), from_hex(MAILBOX_SUBSCRIBE));
    assert_eq!(subscribe.verify(&key, &peer, &nonce()), Ok(()));
}

#[test]
fn the_mailbox_vector_is_refused_under_another_key() {
    let subscribe = mailbox_subscribe(MAILBOX_SUBSCRIBE);
    assert_eq!(
        subscribe.verify(
            &mailbox_key(OTHER_MAILBOX_PUBLIC_KEY),
            &from_hex(NODE_PEER_ID),
            &nonce()
        ),
        Err(MailboxProofError::InvalidSignature)
    );
}

/// The signature is a valid read proof of the same key, node and nonce, and
/// still no subscribe.
#[test]
fn the_mailbox_vector_signed_under_the_read_domain_is_refused() {
    let peer = from_hex(NODE_PEER_ID);
    let key = mailbox_key(MAILBOX_PUBLIC_KEY);
    let bytes = from_hex(MAILBOX_READ_DOMAIN_SUBSCRIBE);
    let read = MailboxReadProof::from_bytes(&bytes[32..]).expect("64 bytes");
    assert_eq!(read.verify(&key, &peer, &nonce()), Ok(()));
    assert_eq!(
        mailbox_subscribe(MAILBOX_READ_DOMAIN_SUBSCRIBE).verify(&key, &peer, &nonce()),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn the_mailbox_vector_at_95_or_97_bytes_is_refused() {
    let bytes = from_hex(MAILBOX_SUBSCRIBE);
    let mut longer = bytes.clone();
    longer.push(0);
    for wrong in [&bytes[..95], &longer[..]] {
        assert_eq!(
            MailboxNotifySubscribe::from_bytes(wrong),
            Err(MailboxProofError::SubscribeLayout),
            "{} bytes",
            wrong.len()
        );
    }
}

#[test]
fn the_intro_vector_has_the_oracle_bytes_and_verifies() {
    let peer = from_hex(NODE_PEER_ID);
    let account: [u8; 32] = from_hex(ACCOUNT_ID).try_into().expect("32 bytes");
    let device = DeviceId::new(DEVICE_ID).expect("device id");
    assert_eq!(
        IntroNotifySubscribe::signed_bytes(&peer, &account, device, &nonce()),
        Ok(from_hex(INTRO_SIGNED))
    );
    let subscribe = intro_subscribe(INTRO_SUBSCRIBE);
    assert_eq!(*subscribe.account_id(), account);
    assert_eq!(subscribe.device_id(), device);
    assert_eq!(subscribe.to_bytes().to_vec(), from_hex(INTRO_SUBSCRIBE));
    assert_eq!(
        subscribe.verify(&device_key(DEVICE_PUBLIC_KEY), &peer, &nonce()),
        Ok(())
    );
}

#[test]
fn the_intro_vector_is_refused_under_another_key() {
    let subscribe = intro_subscribe(INTRO_SUBSCRIBE);
    assert_eq!(
        subscribe.verify(
            &device_key(OTHER_DEVICE_PUBLIC_KEY),
            &from_hex(NODE_PEER_ID),
            &nonce()
        ),
        Err(MailboxProofError::InvalidSignature)
    );
}

/// The signature is a valid intro read proof of the same key, queue, node and
/// nonce, and still no subscribe.
#[test]
fn the_intro_vector_signed_under_the_read_domain_is_refused() {
    let peer = from_hex(NODE_PEER_ID);
    let key = device_key(DEVICE_PUBLIC_KEY);
    let bytes = from_hex(INTRO_READ_DOMAIN_SUBSCRIBE);
    let read = IntroReadProof::from_bytes(&bytes[33..]).expect("64 bytes");
    let device = DeviceId::new(DEVICE_ID).expect("device id");
    assert_eq!(
        read.verify_for_account_bytes(&key, &peer, &bytes[..32], device, &nonce()),
        Ok(())
    );
    assert_eq!(
        intro_subscribe(INTRO_READ_DOMAIN_SUBSCRIBE).verify(&key, &peer, &nonce()),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn the_intro_vector_at_96_or_98_bytes_is_refused() {
    let bytes = from_hex(INTRO_SUBSCRIBE);
    let mut longer = bytes.clone();
    longer.push(0);
    for wrong in [&bytes[..96], &longer[..]] {
        assert_eq!(
            IntroNotifySubscribe::from_bytes(wrong),
            Err(MailboxProofError::SubscribeLayout),
            "{} bytes",
            wrong.len()
        );
    }
}
