#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle 1 of factor_hybrid_kat.txt (ADR 0008 section 2.11): RustCrypto `ml-kem`
# (FIPS 203, from the seeds) and `p256` (RFC 9380 hash_to_curve, ECDH) with
# `hkdf` and `sha2`. The product code decapsulates and encapsulates through
# libsignal, so no ML-KEM code is shared with it. Runs INSIDE the dev container;
# from the repository root:
#   ./dev sh crates/crypto/tests/vectors/factor_hybrid_kat_rust.sh > <output file>
# It builds a throwaway project in the container's /tmp (own target dir, never a
# shared target volume), asserts the five RFC 9380 J.1.1 vectors and the NIST ACVP
# key generation and encapsulation cases of ML-KEM-1024 first, then prints the
# vector lines and the resolved crate versions as `#` lines. Needs network for
# the first download into the cargo registry volume. Test tooling, not product
# code: product crates never import it.
set -eu
vectors_dir=$(cd "$(dirname "$0")" && pwd)
acvp_dir=$(cd "$vectors_dir/../../../keys/tests/vectors/ml_kem_1024" && pwd)
work=$(mktemp -d /tmp/factor-hybrid-kat.XXXXXX)
mkdir -p "$work/src"
cat > "$work/Cargo.toml" <<'TOML'
[package]
name = "factor-hybrid-kat-oracle"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
ml-kem = { version = "=0.2.1", features = ["deterministic"] }
# The trait crate that ml-kem 0.2.1 was written for; a later 0.3 does not build.
kem = "=0.3.0-pre.0"
p256 = { version = "=0.14.0", default-features = false, features = ["arithmetic", "ecdh", "group-digest"] }
hkdf = "=0.13.0"
sha2 = "=0.11.1"

[workspace]
TOML
cat > "$work/src/main.rs" <<'RUST'
use hkdf::Hkdf;
use ml_kem::kem::Decapsulate as _;
use ml_kem::{B32, EncapsulateDeterministic as _, EncodedSizeUser as _, KemCore as _, MlKem1024};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::hash2curve::GroupDigest;
use p256::{NistP256, NonZeroScalar};
use sha2::Sha256;

const KIND: &str = "macos-se-hybrid";

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
fn seq(start: u8, len: usize) -> Vec<u8> { (0..len).map(|i| start.wrapping_add(i as u8)).collect() }
fn b32(b: &[u8]) -> B32 { B32::try_from(b).unwrap() }
fn hkdf32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(None, ikm).expand(info, &mut okm).unwrap();
    okm
}
fn h2c(dst: &[u8], msg: &[u8]) -> Vec<u8> {
    let p = NistP256::hash_from_bytes(&[msg], &[dst]).unwrap();
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}
/// `label || 0x00 || ciphertext`.
fn info(ciphertext: &[u8]) -> Vec<u8> {
    [format!("pigeon.factor.{KIND}.v1").as_bytes(), &[0], ciphertext].concat()
}

fn main() {
    // 1. Self-checks: RFC 9380 J.1.1 and the NIST ACVP cases of ML-KEM-1024.
    let rfc = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let mut n = 0;
    for line in rfc.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        let got = h2c(b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_", &unhex(f[0]));
        assert_eq!(hex(&got), format!("04{}{}", f[1], f[2]), "RFC 9380 J.1.1 msg {}", f[0]);
        n += 1;
    }
    assert_eq!(n, 5, "expected the five RFC 9380 J.1.1 vectors");
    println!("# rfc9380_j11_vectors_matched = {n}");
    let acvp = std::env::args().nth(2).unwrap();
    let mut n = 0;
    for line in std::fs::read_to_string(format!("{acvp}/acvp_keygen.txt")).unwrap().lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (dk, ek) = MlKem1024::generate_deterministic(&b32(&unhex(f[1])), &b32(&unhex(f[2])));
        assert_eq!(hex(&ek.as_bytes()), f[3].to_lowercase(), "ek of tcId {}", f[0]);
        assert_eq!(hex(&dk.as_bytes()), f[4].to_lowercase(), "dk of tcId {}", f[0]);
        n += 1;
    }
    for line in std::fs::read_to_string(format!("{acvp}/acvp_encap.txt")).unwrap().lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let ek = unhex(f[1]);
        type Ek = <MlKem1024 as ml_kem::KemCore>::EncapsulationKey;
        let ek = Ek::from_bytes(ek.as_slice().try_into().unwrap());
        let (c, k) = ek.encapsulate_deterministic(&b32(&unhex(f[2]))).unwrap();
        assert_eq!((hex(&c), hex(&k)), (f[3].to_lowercase(), f[4].to_lowercase()), "tcId {}", f[0]);
        n += 1;
    }
    assert_eq!(n, 50, "expected 25 key generation and 25 encapsulation cases");
    println!("# acvp_ml_kem_1024_cases_matched = {n}");

    // 2. The P-256 half: the device scalar with the peer point of the kind.
    let d = seq(0x40, 32);
    let scalar = NonZeroScalar::try_from(&d[..]).unwrap();
    let dst = format!("pigeon.factor.{KIND}.peer.v1");
    let peer = h2c(dst.as_bytes(), b"");
    let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
    let ecdh = p256::ecdh::diffie_hellman(scalar, peer_pk.as_affine());
    let ecdh = ecdh.raw_secret_bytes().to_vec();
    println!("device_scalar = {}", hex(&d));
    println!("{KIND}.peer_dst = {dst}");
    println!("{KIND}.peer_pub = {}", hex(&peer));
    println!("{KIND}.ecdh = {}", hex(&ecdh));

    // 3. The ML-KEM half, from fixed seeds.
    let (seed_d, seed_z, m) = (seq(0xa0, 32), seq(0xc0, 32), seq(0xe0, 32));
    let (dk, ek) = MlKem1024::generate_deterministic(&b32(&seed_d), &b32(&seed_z));
    let (ciphertext, secret) = ek.encapsulate_deterministic(&b32(&m)).unwrap();
    assert_eq!(dk.decapsulate(&ciphertext).unwrap(), secret);
    println!("kem.d = {}", hex(&seed_d));
    println!("kem.z = {}", hex(&seed_z));
    println!("kem.m = {}", hex(&m));
    println!("kem.public_key = {}", hex(&ek.as_bytes()));
    println!("kem.secret_key = {}", hex(&dk.as_bytes()));
    println!("kem.ciphertext = {}", hex(&ciphertext));
    println!("kem.secret = {}", hex(&secret));

    // 4. The factor, and what it is with one byte of the ciphertext changed.
    let both = |a: &[u8], b: &[u8]| [a, b].concat();
    let factor = hkdf32(&both(&ecdh, &secret), &info(&ciphertext));
    println!("{KIND}.factor = {}", hex(&factor));
    for at in [0_usize, 1567] {
        let mut changed = ciphertext;
        changed[at] ^= 1;
        let rejected = dk.decapsulate(&changed).unwrap();
        println!("changed_{at}.kem_secret = {}", hex(&rejected));
        println!("changed_{at}.factor = {}", hex(&hkdf32(&both(&ecdh, &rejected), &info(&changed))));
    }

    // 5. Constructions that must NOT be the factor: halves swapped, ciphertext
    // left out of the info, separator left out of the info.
    println!("not.swapped.factor = {}", hex(&hkdf32(&both(&secret, &ecdh), &info(&ciphertext))));
    let label = format!("pigeon.factor.{KIND}.v1");
    println!("not.unbound.factor = {}", hex(&hkdf32(&both(&ecdh, &secret), label.as_bytes())));
    let unseparated = both(label.as_bytes(), &ciphertext);
    println!("not.unseparated.factor = {}", hex(&hkdf32(&both(&ecdh, &secret), &unseparated)));

    // 6. The label over the raw output 20 .. 5f, and the unlock chain.
    println!("common.{KIND}.factor = {}", hex(&hkdf32(&seq(0x20, 64), &info(&ciphertext))));
    let pw_key = unhex("00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19");
    println!("chain.A_1MiB.{KIND}.unlock_v1.wrap_key = {}", hex(&hkdf32(&both(&pw_key, &factor), b"pigeon.unlock.v1")));
}
RUST
cd "$work"
CARGO_TARGET_DIR="$work/target" cargo run -q -- "$vectors_dir/rfc9380_j11_p256_ro.tsv" "$acvp_dir"
grep -A1 -E '^name = "(ml-kem|kem|p256|hash2curve|elliptic-curve|hkdf|sha2|sha3)"' Cargo.lock \
    | grep -v -- '--' | paste - - | sed 's/^/# resolved: /'
rm -rf "$work"
