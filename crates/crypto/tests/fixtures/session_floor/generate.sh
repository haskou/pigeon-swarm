#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Generates `records.txt`: real libsignal session records and peer ciphertexts that
# are BELOW the Pigeon session floor (ADR 0012 section 4 PQ-2): a record of a
# session started without Kyber (message version 3, "pre-PQXDH") and a record of
# a session started with PQXDH but without SPQR (message version 4, no
# `pq_ratchet_state`). The
# pinned libsignal (`b2a5c30`, v0.105.4) cannot make either: its ratchet hardcodes
# PQXDH and SPQR `min_version` V1. They come from the last libsignal commit before
# "Integrate post-quantum ratchet SPQR" (b7b8040e3, 2025-06-04), where Kyber is
# optional and the SPQR state does not exist.
# The commit itself is untagged: it is 1 commit after the release tag v0.73.3 and
# 2 commits before v0.74.0, the first release with SPQR (checked with the GitHub
# compare API, 2026-11-09). Its workspace version reads 0.73.4, a development value.
#
# Runs INSIDE the dev container; from the repository root:
#   DEV_DOCKER_ARGS="--name pigeon-session-floor-gen" ./dev sh \
#     crates/crypto/tests/fixtures/session_floor/generate.sh \
#     > crates/crypto/tests/fixtures/session_floor/records.txt
# It fetches that one libsignal commit into the container's /tmp, adds a generator
# crate to its workspace (so the libsignal `Cargo.lock` and `[patch]` table apply),
# builds it with a target directory inside the container's /tmp, runs it and prints
# `name = hex` lines and the resolved versions as `#` lines. Needs network (git and
# the cargo registry). No Rust file is kept in the repository: this is test tooling,
# product crates never import it, and the output lines are the only artifact.
#
# The two identities are the accounts of the ADR 0001 section 2.4 vector seeds 1
# (Alice, the holder of the records) and 2 (Bob, the peer): the generator derives
# each private key as HKDF-SHA256(salt none, seed, info "pigeon.identity.v1") and
# refuses to go on unless the public key equals the ADR 0001 vector, so the
# records name the identities of `tests/support` `SEED_V1` and `SEED_V2`.
set -eu
libsignal_commit=40e9e89f1e3fb0daedc6d90f4b418515435b1e2e
work=$(mktemp -d /tmp/session-floor.XXXXXX)
trap 'rm -rf "$work"' EXIT
git init -q "$work/libsignal"
cd "$work/libsignal"
git fetch -q --depth 1 https://github.com/signalapp/libsignal "$libsignal_commit"
git checkout -q FETCH_HEAD
test "$(git rev-parse HEAD)" = "$libsignal_commit"

# The commit names a nightly in `rust-toolchain`; the image has one stable toolchain.
rm -f rust-toolchain rust-toolchain.toml
mkdir -p session-floor-gen/src
cat > session-floor-gen/Cargo.toml <<'TOML'
[package]
name = "session-floor-gen"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
libsignal-protocol = { workspace = true }
futures-util = { workspace = true }
hkdf = { workspace = true }
rand = { workspace = true }
sha2 = { workspace = true }
TOML
sed -i 's#^members = \[#members = [\n    "session-floor-gen",#' Cargo.toml

cat > session-floor-gen/src/main.rs <<'RUST'
use std::time::SystemTime;

use futures_util::FutureExt;
use hkdf::Hkdf;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::{CryptoRng, Rng, TryRngCore as _};
use sha2::Sha256;

/// ADR 0001 section 2.4 vector seeds 1 and 2 and their identity public keys.
const SEED_ALICE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_BOB: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
const PUBLIC_ALICE: &str = "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662";
const PUBLIC_BOB: &str = "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn identity_of(seed: &[u8; 64], expected_public: &str) -> IdentityKeyPair {
    let mut okm = [0_u8; 32];
    Hkdf::<Sha256>::new(None, seed)
        .expand(b"pigeon.identity.v1", &mut okm)
        .expect("32 bytes");
    let private = PrivateKey::deserialize(&okm).expect("a scalar");
    let public = private.public_key().expect("a public key");
    assert_eq!(hex(&public.serialize()), expected_public, "identity of the vector seed");
    IdentityKeyPair::new(IdentityKey::new(public), private)
}

/// A bundle of `store`'s identity, with a Kyber pre-key or without one.
async fn make_bundle<R: Rng + CryptoRng>(
    store: &mut InMemSignalProtocolStore,
    with_kyber: bool,
    device_id: u32,
    mut csprng: &mut R,
) -> Result<PreKeyBundle, SignalProtocolError> {
    let pre_key_pair = KeyPair::generate(&mut csprng);
    let signed_pre_key_pair = KeyPair::generate(&mut csprng);
    let identity_pair = store.get_identity_key_pair().await?;
    let signed_public = signed_pre_key_pair.public_key.serialize();
    let signed_signature = identity_pair
        .private_key()
        .calculate_signature(&signed_public, &mut csprng)?;
    let (pre_key_id, signed_id, kyber_id): (u32, u32, u32) =
        (csprng.random(), csprng.random(), csprng.random());
    let mut bundle = PreKeyBundle::new(
        store.get_local_registration_id().await?,
        device_id.into(),
        Some((pre_key_id.into(), pre_key_pair.public_key)),
        signed_id.into(),
        signed_pre_key_pair.public_key,
        signed_signature.to_vec(),
        *identity_pair.identity_key(),
    )?;
    store
        .save_pre_key(
            pre_key_id.into(),
            &PreKeyRecord::new(pre_key_id.into(), &pre_key_pair),
        )
        .await?;
    store
        .save_signed_pre_key(
            signed_id.into(),
            &SignedPreKeyRecord::new(
                signed_id.into(),
                Timestamp::from_epoch_millis(1_700_000_000_000),
                &signed_pre_key_pair,
                &signed_signature,
            ),
        )
        .await?;
    if with_kyber {
        let kyber_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut csprng);
        let kyber_public = kyber_pair.public_key.serialize();
        let kyber_signature = identity_pair
            .private_key()
            .calculate_signature(&kyber_public, &mut csprng)?;
        bundle = bundle.with_kyber_pre_key(
            kyber_id.into(),
            kyber_pair.public_key.clone(),
            kyber_signature.to_vec(),
        );
        store
            .save_kyber_pre_key(
                kyber_id.into(),
                &KyberPreKeyRecord::new(
                    kyber_id.into(),
                    Timestamp::from_epoch_millis(1_700_000_000_000),
                    &kyber_pair,
                    &kyber_signature,
                ),
            )
            .await?;
    }
    Ok(bundle)
}

async fn encrypt(
    store: &mut InMemSignalProtocolStore,
    remote: &ProtocolAddress,
    text: &str,
) -> Result<CiphertextMessage, SignalProtocolError> {
    message_encrypt(
        text.as_bytes(),
        remote,
        &mut store.session_store,
        &mut store.identity_store,
        SystemTime::now(),
    )
    .await
}

async fn decrypt(
    store: &mut InMemSignalProtocolStore,
    remote: &ProtocolAddress,
    message: &CiphertextMessage,
) -> Result<Vec<u8>, SignalProtocolError> {
    let mut csprng = OsRng.unwrap_err();
    message_decrypt(
        message,
        remote,
        &mut store.session_store,
        &mut store.identity_store,
        &mut store.pre_key_store,
        &store.signed_pre_key_store,
        &mut store.kyber_pre_key_store,
        &mut csprng,
    )
    .await
}

/// Alice starts a session with Bob (a bundle with or without Kyber), both sides
/// answer once, then Bob writes a second message that Alice has not read.
/// Returns Alice's record of Bob at that point, Bob's unread message and the
/// session version of the record.
async fn scenario(with_kyber: bool) -> Result<(Vec<u8>, Vec<u8>, u32), SignalProtocolError> {
    let mut csprng = OsRng.unwrap_err();
    let mut alice = InMemSignalProtocolStore::new(identity_of(SEED_ALICE, PUBLIC_ALICE), 1234)?;
    let mut bob = InMemSignalProtocolStore::new(identity_of(SEED_BOB, PUBLIC_BOB), 5678)?;
    let alice_address = ProtocolAddress::new("alice".to_owned(), 1.into());
    let bob_address = ProtocolAddress::new("bob".to_owned(), 2.into());

    let bundle = make_bundle(&mut bob, with_kyber, 2, &mut csprng).await?;
    process_prekey_bundle(
        &bob_address,
        &mut alice.session_store,
        &mut alice.identity_store,
        &bundle,
        SystemTime::now(),
        &mut csprng,
    )
    .await?;
    let first = encrypt(&mut alice, &bob_address, "first").await?;
    assert_eq!(first.message_type(), CiphertextMessageType::PreKey);
    let first = CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(
        first.serialize(),
    )?);
    decrypt(&mut bob, &alice_address, &first).await?;
    let reply = encrypt(&mut bob, &alice_address, "reply").await?;
    assert_eq!(reply.message_type(), CiphertextMessageType::Whisper);
    decrypt(&mut alice, &bob_address, &reply).await?;
    let unread = encrypt(&mut bob, &alice_address, "second").await?;
    assert_eq!(unread.message_type(), CiphertextMessageType::Whisper);

    let record = alice
        .session_store
        .load_session(&bob_address)
        .await?
        .expect("Alice has a record of Bob");
    let version = record.session_version()?;
    Ok((record.serialize()?, unread.serialize().to_vec(), version))
}

fn main() {
    for (name, with_kyber, expected_version) in [("pre_pqxdh", false, 3_u32), ("no_spqr", true, 4)] {
        let (record, unread, version) = scenario(with_kyber)
            .now_or_never()
            .expect("in-memory stores are ready at once")
            .expect("the scenario runs");
        assert_eq!(version, expected_version, "{name} session version");
        println!("# {name}: session version {version}, Kyber {with_kyber}");
        println!("{name}.alice_record = {}", hex(&record));
        println!("{name}.bob_unread_message = {}", hex(&unread));
    }
}
RUST

export RUSTUP_TOOLCHAIN=1.99.1
export CARGO_TARGET_DIR="$work/target"
export RUSTFLAGS="--cap-lints warn"
echo "# generated by crates/crypto/tests/fixtures/session_floor/generate.sh"
echo "# libsignal commit $libsignal_commit (the parent of b7b8040e3, Integrate post-quantum ratchet SPQR, workspace version 0.73.4 in Cargo.toml)"
echo "# rustc: $(rustc -V)"
cargo run -q -p session-floor-gen
grep -A1 -E '^name = "(libsignal-protocol|libcrux-ml-kem|hkdf|sha2|rand)"' Cargo.lock \
    | grep -v -- '--' | paste - - | sed 's/^/# resolved: /'
