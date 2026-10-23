#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle 1 of ADR 0008 section 2.11: the factor vectors from RustCrypto `p256`
# (RFC 9380 hash_to_curve, ECDH) with `hkdf`, `hmac`, `sha2`. Runs INSIDE the dev
# container; from the repository root:
#   ./dev sh crates/crypto/tests/vectors/factor_kat_rust.sh > <output file>
# It builds a throwaway project in the container's /tmp (own target dir, never a
# shared target volume), asserts the five RFC 9380 J.1.1 vectors first, then
# prints the vector lines of factor_kat.txt and the resolved crate versions as
# `#` lines. Needs network for the first download into the cargo registry
# volume. Time: 2 s on the dev VM with the crates already downloaded
# (measured 2026-10-23); the first run adds the download of about 20 crates.
# This is test tooling, not product code: product crates never import it.
set -eu
vectors_dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d /tmp/ps093-factor-kat.XXXXXX)
mkdir -p "$work/src"
cat > "$work/Cargo.toml" <<'TOML'
[package]
name = "ps093-factor-kat"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
p256 = { version = "=0.14.0", default-features = false, features = ["arithmetic", "ecdh", "group-digest"] }
hkdf = "=0.13.0"
hmac = "=0.13.0"
sha2 = "=0.11.1"

[workspace]
TOML
cat > "$work/src/main.rs" <<'RUST'
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::hash2curve::GroupDigest;
use p256::{NistP256, NonZeroScalar};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
fn seq(start: u8, len: usize) -> Vec<u8> { (0..len).map(|i| start.wrapping_add(i as u8)).collect() }
fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm).expand(info, &mut okm).unwrap();
    okm
}
fn h2c(dst: &[u8], msg: &[u8]) -> Vec<u8> {
    let p = NistP256::hash_from_bytes(&[msg], &[dst]).unwrap();
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}

fn main() {
    // 1. RFC 9380 J.1.1 self-check of the implementation.
    let rfc = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let mut n = 0;
    for line in rfc.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        let got = h2c(b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_", &unhex(f[0]));
        let want = format!("04{}{}", f[1], f[2]);
        assert_eq!(hex(&got), want, "RFC 9380 J.1.1 msg {}", f[0]);
        n += 1;
    }
    println!("# rfc9380_j11_vectors_matched = {n}");
    assert_eq!(n, 5, "expected the five RFC 9380 J.1.1 vectors");

    // 2. Peer points (msg = empty) per ECDH kind.
    let kinds_ecdh = [("macos-se", 0x01u8), ("windows-tpm", 0x02u8)];
    let d = seq(0x40, 32);
    let scalar = NonZeroScalar::try_from(&d[..]).unwrap();
    println!("device_scalar = {}", hex(&d));
    let device_pub = p256::PublicKey::from_secret_scalar(&scalar);
    println!("device_pub = {}", hex(device_pub.to_sec1_point(false).as_bytes()));
    for (name, _) in kinds_ecdh {
        let dst = format!("pigeon.factor.{name}.peer.v1");
        let peer = h2c(dst.as_bytes(), b"");
        println!("{name}.peer_dst = {dst}");
        println!("{name}.peer_pub = {}", hex(&peer));
        let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
        let shared = p256::ecdh::diffie_hellman(scalar, peer_pk.as_affine());
        let raw = shared.raw_secret_bytes();
        println!("{name}.raw = {}", hex(raw));
        let label = format!("pigeon.factor.{name}.v1");
        println!("{name}.factor = {}", hex(&hkdf32(None, raw, label.as_bytes())));
    }
    // 3. Linux TPM: HMAC-SHA256 with a known test key over the fixed input.
    let hmac_key = seq(0x60, 32);
    let input = b"pigeon.factor.linux-tpm.input.v1";
    let mut mac = Hmac::<Sha256>::new_from_slice(&hmac_key).unwrap();
    mac.update(input);
    let raw = mac.finalize().into_bytes();
    println!("linux-tpm.hmac_key = {}", hex(&hmac_key));
    println!("linux-tpm.input = {}", hex(input));
    println!("linux-tpm.raw = {}", hex(&raw));
    println!("linux-tpm.factor = {}", hex(&hkdf32(None, &raw, b"pigeon.factor.linux-tpm.v1")));
    // 4. Windows RSA fallback: digest that the TPM signs; HKDF over a 256-byte stand-in signature.
    let rsa_input = b"pigeon.factor.windows-tpm-rsa.input.v1";
    println!("windows-tpm-rsa.input = {}", hex(rsa_input));
    println!("windows-tpm-rsa.digest = {}", hex(&Sha256::digest(rsa_input)));
    let rsa_raw = seq(0x00, 256);
    println!("windows-tpm-rsa.raw = {}", hex(&rsa_raw));
    println!("windows-tpm-rsa.factor = {}", hex(&hkdf32(None, &rsa_raw, b"pigeon.factor.windows-tpm-rsa.v1")));
    // 5. T1 os-keychain: stored random value.
    let stored = seq(0x80, 32);
    println!("os-keychain.raw = {}", hex(&stored));
    println!("os-keychain.factor = {}", hex(&hkdf32(None, &stored, b"pigeon.factor.os-keychain.v1")));
    // 6. Label separation over the common raw 20..3f (ADR 0002 2.9 factor bytes).
    let common = seq(0x20, 32);
    for name in ["macos-se", "windows-tpm", "windows-tpm-rsa", "linux-tpm", "os-keychain"] {
        let label = format!("pigeon.factor.{name}.v1");
        println!("common.{name}.factor = {}", hex(&hkdf32(None, &common, label.as_bytes())));
    }
    // 7. T2 password-only wrap key from ADR 0002 2.9 vector A pw_keys.
    for (tag, pw) in [("A_256MiB", "446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db"), ("A_1MiB", "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19")] {
        println!("pwonly.{tag}.wrap_key = {}", hex(&hkdf32(None, &unhex(pw), b"pigeon.unlock.pwonly.v1")));
    }
    // 8. Chain: pw_key A 1 MiB || macos-se chain factor under pigeon.unlock.v1.
    let peer = h2c(b"pigeon.factor.macos-se.peer.v1", b"");
    let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
    let raw = p256::ecdh::diffie_hellman(scalar, peer_pk.as_affine());
    let factor = hkdf32(None, raw.raw_secret_bytes(), b"pigeon.factor.macos-se.v1");
    let mut ikm = unhex("00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19");
    ikm.extend_from_slice(&factor);
    println!("chain.A_1MiB.macos-se.unlock_v1.wrap_key = {}", hex(&hkdf32(None, &ikm, b"pigeon.unlock.v1")));
}
RUST
cd "$work"
CARGO_TARGET_DIR="$work/target" cargo run -q -- "$vectors_dir/rfc9380_j11_p256_ro.tsv"
grep -A1 -E '^name = "(p256|hash2curve|elliptic-curve|primeorder|primefield|hkdf|hmac|sha2|digest)"' Cargo.lock \
    | grep -v -- '--' | paste - - | sed 's/^/# resolved: /'
rm -rf "$work"
