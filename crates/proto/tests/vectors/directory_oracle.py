#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for `directory.txt` (card PS-310, ADR 0014 section 2.6).

Written without any Pigeon code: a small protobuf reader (stdlib only) decodes
the frozen `DeviceBundle` and `PublishPrekeysRequest`, rebuilds the two signed
layouts of ADR 0014 section 2.6 from the decoded fields and compares them with
the committed `.signed` values; it recomputes the `AccountId` v2 of spec
section 3.13.7 from the bundle's identity key and the ML-DSA-87 identity key of
the same account (the `IdentityDoc` of `identity_records.txt`, whose identity
key must be the bundle's), and checks the Kyber type byte, the device id range
and the key lengths; a planted change of one field must change the
rebuilt layout. It also checks that the copy in `crates/crypto/tests/vectors/`
is byte-identical.

Run from the repository root, on the host (python3 only):

    python3 -I crates/proto/tests/vectors/directory_oracle.py

Expected last line: `oracle: bundle and batch layouts OK, planted change detected`.
Exit 0. The `XEdDSA` signatures have no stdlib or OpenSSL oracle; libsignal
verifies them in `crates/crypto/tests/it/directory_vectors.rs`.
"""

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "directory.txt")
CRYPTO_COPY = os.path.join(HERE, "..", "..", "..", "crypto", "tests", "vectors", "directory.txt")
# The same `SEED_V1` account's `IdentityDoc`: the source of its ML-DSA-87 key.
IDENTITY_RECORDS = os.path.join(HERE, "identity_records.txt")

BUNDLE_DOMAIN = b"pigeon.device-bundle.v1"
BATCH_DOMAIN = b"pigeon.prekey-batch.v1"
# Spec section 3.13.7: the two hash prefixes and the key kind byte of ML-DSA-87.
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v2"
PQ_KEY_HASH_PREFIX = b"pigeon.identity-pq-key-hash.v1"
K_MLDSA87 = b"\x87"
MLDSA87_PUBLIC_KEY_LEN = 2592


def read_vectors(path):
    values = {}
    with open(path, encoding="ascii") as file:
        for line in file:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, _, value = line.partition(" = ")
            if name in values:
                raise SystemExit(f"duplicate vector {name}")
            values[name] = bytes.fromhex(value)
    return values


def varint(data, at):
    value, shift = 0, 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, at
        shift += 7


def fields(data):
    """(number, value) pairs in wire order; value is int or bytes."""
    out, at = [], 0
    while at < len(data):
        key, at = varint(data, at)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            value, at = varint(data, at)
        elif wire_type == 2:
            length, at = varint(data, at)
            value = data[at:at + length]
            if len(value) != length:
                raise SystemExit("truncated field")
            at += length
        else:
            raise SystemExit(f"unexpected wire type {wire_type}")
        out.append((number, value))
    return out


def single(pairs):
    found = {}
    for number, value in pairs:
        if number in found:
            raise SystemExit(f"field {number} repeated")
        found[number] = value
    return found


def exact(value, length, name):
    if not isinstance(value, bytes) or len(value) != length:
        raise SystemExit(f"{name} is not {length} bytes")
    return value


def device_id(value):
    if not 1 <= value <= 127:
        raise SystemExit(f"device id {value} outside 1..=127")
    return value


def bundle_layout(encoded):
    bundle = single(fields(encoded))
    signed = single(fields(bundle[7]))
    kyber = single(fields(bundle[8]))
    kyber_key = exact(kyber[2], 1569, "kyber key")
    if kyber_key[0] != 0x0A:
        raise SystemExit("kyber type byte is not 0x0A")
    exact(bundle[9], 64, "bundle signature")
    return b"".join([
        BUNDLE_DOMAIN,
        exact(bundle[1], 32, "account_id"),
        bytes([device_id(bundle.get(2, 0))]),
        struct.pack(">Q", bundle.get(3, 0)),
        struct.pack(">I", bundle.get(4, 0)),
        exact(bundle[5], 33, "identity key"),
        exact(bundle[6], 33, "device key"),
        struct.pack(">I", signed.get(1, 0)),
        exact(signed[2], 33, "signed prekey"),
        exact(signed[3], 64, "signed prekey signature"),
        struct.pack(">I", kyber.get(1, 0)),
        kyber_key,
        exact(kyber[3], 64, "kyber prekey signature"),
    ]), bundle


def batch_layout(encoded, node_peer_id):
    pairs = fields(encoded)
    header = single([(n, v) for n, v in pairs if n != 4])
    keys = [single(fields(v)) for n, v in pairs if n == 4]
    if not 1 <= len(node_peer_id) <= 255 or len(keys) > 100:
        raise SystemExit("node peer id or key count out of range")
    exact(header[5], 64, "batch signature")
    parts = [
        BATCH_DOMAIN,
        bytes([len(node_peer_id)]),
        node_peer_id,
        exact(header[1], 32, "account_id"),
        bytes([device_id(header.get(2, 0))]),
        struct.pack(">Q", header.get(3, 0)),
        bytes([len(keys)]),
    ]
    for key in keys:
        parts.append(struct.pack(">I", key.get(1, 0)))
        parts.append(exact(key[2], 33, "one-time key"))
    return b"".join(parts)


def account_id_v2(identity_key, pq_key):
    """SHA-256(prefix || identity key 33 || 0x87 || pq_key_hash), spec 3.13.7."""
    pq_key_hash = hashlib.sha256(PQ_KEY_HASH_PREFIX + K_MLDSA87 + pq_key).digest()
    return hashlib.sha256(ACCOUNT_ID_PREFIX + identity_key + K_MLDSA87 + pq_key_hash).digest()


def pq_key_of_the_account(identity):
    """The ML-DSA-87 key of the `IdentityDoc` in identity_records.txt (field 4),
    after checking that its identity key (field 3) is `identity`."""
    doc = single(
        [(n, v) for n, v in fields(read_vectors(IDENTITY_RECORDS)["identity_doc.encoded"]) if n != 5]
    )
    if doc[3] != identity:
        raise SystemExit("the IdentityDoc of identity_records.txt has another identity key")
    return exact(doc[4], MLDSA87_PUBLIC_KEY_LEN, "ML-DSA-87 identity key")


def main():
    values = read_vectors(VECTORS)
    with open(VECTORS, "rb") as mine, open(CRYPTO_COPY, "rb") as theirs:
        if mine.read() != theirs.read():
            raise SystemExit("the crypto copy of directory.txt differs")
    layout, bundle = bundle_layout(values["device_bundle.encoded"])
    if layout != values["device_bundle.signed"]:
        raise SystemExit("bundle layout differs from device_bundle.signed")
    identity = bundle[5]
    account_id = account_id_v2(identity, pq_key_of_the_account(identity))
    if account_id != values["account_id"] or bundle[1] != account_id:
        raise SystemExit("account_id is not the AccountId v2 of the two identity keys")
    if single([(n, v) for n, v in fields(values["device_list.encoded"]) if n == 1])[1] != account_id:
        raise SystemExit("the DeviceList names another account")
    if identity != values["identity_public_key"] or bundle[6] != values["device_auth_public_key"]:
        raise SystemExit("bundle keys differ from the named vectors")
    batch = batch_layout(values["prekey_batch.encoded"], values["node_peer_id"])
    if batch != values["prekey_batch.signed"]:
        raise SystemExit("batch layout differs from prekey_batch.signed")
    planted = bytearray(values["device_bundle.encoded"])
    planted[-1] ^= 1  # last byte of the bundle signature field: not in the layout
    if bundle_layout(bytes(planted))[0] != layout:
        raise SystemExit("the signature is not supposed to be in the layout")
    planted = bytearray(values["device_bundle.encoded"])
    planted[3] ^= 1  # a byte of account_id
    if bundle_layout(bytes(planted))[0] == layout:
        raise SystemExit("planted change not detected")
    print("oracle: bundle and batch layouts OK, planted change detected")


if __name__ == "__main__":
    sys.exit(main())
