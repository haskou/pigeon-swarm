// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the network access proof (ADR 0039 section 2.1), read
//! through the public API of `pigeon-crypto`. They were computed outside the code
//! under test: OpenSSL Ed25519 signatures from labelled seeds, carried to the
//! `XEdDSA` form libsignal verifies (Montgomery key, Edwards sign bit in bit 7 of
//! signature byte 63), each checked again with OpenSSL verify and the key with OpenSSL
//! X25519. No libsignal and no `RustCrypto` computed them.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::from_hex;

use pigeon_crypto::network_access_proof::{AccessConnection, NetworkAccessProofError};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::ProveAccess;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::network_access::{
    NETWORK_ACCESS_DOMAIN, NetworkAccessFields, network_access_signed_fields,
};

/// The device id of the vectors.
const DEVICE_ID: u8 = 3;

/// The node's peer id: an Ed25519 identity multihash, 38 bytes.
const NODE_PEER_ID: &str = concat!(
    "002408011220b94bf09b496197e84920ab764100687f259ce92cd8354ca9cdb9",
    "a235d466bfd8",
);
/// The client's peer id, of the same form.
const CLIENT_PEER_ID: &str = concat!(
    "0024080112205e611ef4d4b588a1da8fff1872b89ed4c4ea9500a552c2331202",
    "81ca074cfbb7",
);
/// The id of a private network.
const PRIVATE_NETWORK: &str = "6d031fde9b29f06ba93194c969212c30f20ddee8292ce3edd9b25bdc2d641a66";
/// The challenge of the node.
const NONCE: &str = "e78456f2cf7cc160ad8a2818829b56382f23dab7a1f11ac8324d7a79f11077a1";
/// The account of the device.
const ACCOUNT_ID: &str = "a61644296bd1ef150b32c335a6a2028528305c0cafcd1d87918574590271471e";
/// The device authentication key; its Edwards sign bit is 1.
const DEVICE_PUBLIC_KEY: &str = concat!(
    "054942471268b0586f56c3bcf3414984e4b8890780cbc37b7310a66c4d38a125",
    "47",
);
/// Another device key.
const OTHER_DEVICE_PUBLIC_KEY: &str = concat!(
    "055ba2d191ddf8af2a9619b181e4018f3ac56a1da7f7a6aab92dde8e5ef396dd",
    "1a",
);
/// The bytes the device signs on a connection of the private network.
const PRIVATE_SIGNED: &str = concat!(
    "706967656f6e2e6e6574776f726b2d6163636573732e7631206d031fde9b29f0",
    "6ba93194c969212c30f20ddee8292ce3edd9b25bdc2d641a66002408011220b9",
    "4bf09b496197e84920ab764100687f259ce92cd8354ca9cdb9a235d466bfd800",
    "24080112205e611ef4d4b588a1da8fff1872b89ed4c4ea9500a552c233120281",
    "ca074cfbb7e78456f2cf7cc160ad8a2818829b56382f23dab7a1f11ac8324d7a",
    "79f11077a1a61644296bd1ef150b32c335a6a2028528305c0cafcd1d87918574",
    "590271471e03054942471268b0586f56c3bcf3414984e4b8890780cbc37b7310",
    "a66c4d38a12547",
);
/// The signature over [`PRIVATE_SIGNED`].
const PRIVATE_SIGNATURE: &str = concat!(
    "00d6f3112e46a011f982260391694b90a690447734a0885b0a61f0cae1354e65",
    "ac7a3e00341e296f4369eeb9d25322a970bf9f7a29b56f94330c5c294e008585",
);
/// The bytes the device signs on a connection that opened no network.
const PUBLIC_SIGNED: &str = concat!(
    "706967656f6e2e6e6574776f726b2d6163636573732e7631067075626c696300",
    "2408011220b94bf09b496197e84920ab764100687f259ce92cd8354ca9cdb9a2",
    "35d466bfd80024080112205e611ef4d4b588a1da8fff1872b89ed4c4ea9500a5",
    "52c233120281ca074cfbb7e78456f2cf7cc160ad8a2818829b56382f23dab7a1",
    "f11ac8324d7a79f11077a1a61644296bd1ef150b32c335a6a2028528305c0caf",
    "cd1d87918574590271471e03054942471268b0586f56c3bcf3414984e4b88907",
    "80cbc37b7310a66c4d38a12547",
);
/// The signature over [`PUBLIC_SIGNED`].
const PUBLIC_SIGNATURE: &str = concat!(
    "cf7cb8bc7a8bdb843adbf2eb987c4193b8149249c16d27cb346ff6460a977516",
    "81c1466fba5f1a20b6e79e63bb17c4c157578e012c3a0a5c4ae15292eefe5f8d",
);
/// The signature over the bytes of [`PRIVATE_SIGNED`] under `pigeon.network-access.v2`.
const NEXT_DOMAIN_SIGNATURE: &str = concat!(
    "14f4790de12f0d72115a54c55ab49ef4754cc06a4ca43994df5af6be34e40144",
    "5c3e3dfb93e7e837fdced9dd0aa99df621ad0144d30dc5f49e94b037c2eef488",
);

fn array<const N: usize>(hex: &str) -> [u8; N] {
    from_hex(hex).try_into().expect("the length of the field")
}

fn proof(key: &str, signature: &str) -> ProveAccess {
    ProveAccess {
        account_id: array(ACCOUNT_ID),
        device_id: DEVICE_ID,
        device_auth_public_key: array(key),
        nonce: ChallengeNonce::new(array(NONCE)),
        signature: array(signature),
    }
}

fn private() -> NetworkId {
    NetworkId::new(from_hex(PRIVATE_NETWORK)).expect("an id")
}

fn verified(network_id: &NetworkId, proof: &ProveAccess) -> Result<(), NetworkAccessProofError> {
    let proven = AccessConnection {
        network_id,
        node_peer_id: &from_hex(NODE_PEER_ID),
        client_peer_id: &from_hex(CLIENT_PEER_ID),
    }
    .verify(proof)?;
    assert_eq!(*proven.account_id(), proof.account_id);
    assert_eq!(proven.device_id().get(), proof.device_id);
    assert_eq!(proven.key().serialize(), proof.device_auth_public_key);
    Ok(())
}

#[test]
fn the_vectors_have_the_oracle_bytes_and_verify() {
    for (network_id, signed, signature) in [
        (private(), PRIVATE_SIGNED, PRIVATE_SIGNATURE),
        (NetworkId::public(), PUBLIC_SIGNED, PUBLIC_SIGNATURE),
    ] {
        let proof = proof(DEVICE_PUBLIC_KEY, signature);
        let fields = network_access_signed_fields(&NetworkAccessFields {
            network_id: &network_id,
            node_peer_id: &from_hex(NODE_PEER_ID),
            client_peer_id: &from_hex(CLIENT_PEER_ID),
            nonce: &proof.nonce,
            account_id: &proof.account_id,
            device_id: proof.device_id,
            device_auth_public_key: &proof.device_auth_public_key,
        })
        .expect("fields");
        assert_eq!(
            [NETWORK_ACCESS_DOMAIN.as_bytes(), &fields].concat(),
            from_hex(signed)
        );
        assert_eq!(verified(&network_id, &proof), Ok(()));
    }
}

#[test]
fn a_vector_is_refused_in_the_other_network_under_another_key_and_under_the_next_domain() {
    let refused = Err(NetworkAccessProofError::InvalidSignature);
    let own = proof(DEVICE_PUBLIC_KEY, PRIVATE_SIGNATURE);
    assert_eq!(verified(&NetworkId::public(), &own), refused);
    let other_key = proof(OTHER_DEVICE_PUBLIC_KEY, PRIVATE_SIGNATURE);
    assert_eq!(verified(&private(), &other_key), refused);
    let next_domain = proof(DEVICE_PUBLIC_KEY, NEXT_DOMAIN_SIGNATURE);
    assert_eq!(verified(&private(), &next_domain), refused);
}
