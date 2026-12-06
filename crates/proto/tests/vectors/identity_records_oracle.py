#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for `identity_records.txt` (spec §3.10.1).

Written without any Pigeon code: a small protobuf reader (stdlib only) decodes
each frozen record, checks its `format` field (spec §3.10.3), rebuilds the
signed message from the layouts of ADR 0011 section 2.2 (the capabilities and
extensions tail included) and compares it with the committed `.signed` value;
it recomputes
the `AccountId` v2 of spec section 3.13.7 from the record's two identity keys
(`hashlib`); and it verifies each record's ML-DSA-87 signature with OpenSSL
3.5 or later
(`openssl pkeyutl -verify -rawin`, the record's domain as the FIPS 204
context). A planted change of one message byte must make OpenSSL refuse. It also checks
that the copy in `crates/crypto/tests/vectors/` is byte-identical.

Run from the repository root, on the host (needs `openssl` >= 3.5 and python3):

    python3 -I crates/proto/tests/vectors/identity_records_oracle.py

Expected last line: `oracle: 7 records OK, planted change refused`. Exit 0.
The `XEdDSA` signature has no OpenSSL oracle; libsignal verifies it in
`crates/crypto/tests/it/identity_records.rs`.
"""

import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "identity_records.txt")
# The copy `pigeon-crypto` verifies the signatures of (a crate may only read its
# own files); it must stay byte-identical to this one.
CRYPTO_COPY = os.path.join(HERE, "..", "..", "..", "crypto", "tests", "vectors", "identity_records.txt")

# SubjectPublicKeyInfo prefix of an ML-DSA-87 key (OID 2.16.840.1.101.3.4.3.19,
# RFC 9881), followed by the 2 592 key bytes (FIPS 204 table 2).
MLDSA87_SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
MLDSA87_PUBLIC_KEY_LEN = 2592

# Spec section 3.13.7: the two hash prefixes and the key kind byte of ML-DSA-87.
PQ_KEY_HASH_PREFIX = b"pigeon.identity-pq-key-hash.v1"
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v2"
K_MLDSA87 = b"\x87"

DOMAINS = {
    "identity_doc": b"pigeon.identity-doc.v2",
    "device_list": b"pigeon.device-list.v2",
    "profile": b"pigeon.profile.v2",
}

# The `format` field of each record (the version of its domain, never in the
# signed bytes); `capabilities` and `extensions` are the two fields after it
# (`identity.proto`).
FORMAT = 2
FORMAT_FIELD = {"identity_doc": 8, "device_list": 6, "profile": 10}


def read_vectors(path):
    values = {}
    with open(path, encoding="ascii") as file:
        for line in file:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, _, value = line.partition(" = ")
            if not value:
                raise SystemExit(f"malformed vector line: {line!r}")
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
    """Every (field number, value) of a protobuf message, in order."""
    out, at = [], 0
    while at < len(data):
        key, at = varint(data, at)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            value, at = varint(data, at)
        elif wire_type == 2:
            length, at = varint(data, at)
            value, at = data[at : at + length], at + length
        else:
            raise SystemExit(f"unexpected wire type {wire_type}")
        out.append((number, value))
    return out


def single(parsed, number, default):
    values = [value for field, value in parsed if field == number]
    return values[0] if values else default


def varints(data):
    """The values of a packed run of varints."""
    out, at = [], 0
    while at < len(data):
        value, at = varint(data, at)
        out.append(value)
    return out


def extras_tail(kind, parsed):
    """u8 cap_count || caps u32 BE || u8 ext_count || (u32 type || u8 critical
    || u16 len || value), ADR 0011 section 2.2."""
    number = FORMAT_FIELD[kind]
    capabilities = [cap for field, value in parsed if field == number + 1 for cap in varints(value)]
    extensions = [fields(value) for field, value in parsed if field == number + 2]
    tail = bytes([len(capabilities)])
    for capability in capabilities:
        tail += capability.to_bytes(4, "big")
    tail += bytes([len(extensions)])
    for extension in extensions:
        value = single(extension, 3, b"")
        tail += single(extension, 1, 0).to_bytes(4, "big") + bytes([single(extension, 2, 0)])
        tail += len(value).to_bytes(2, "big") + value
    return tail


def header(domain, parsed):
    account_id, version = single(parsed, 1, b""), single(parsed, 2, 0)
    return domain + account_id + version.to_bytes(8, "big")


def identity_doc_message(parsed):
    message = header(DOMAINS["identity_doc"], parsed)
    message += single(parsed, 3, b"") + single(parsed, 4, b"")
    networks = [value for field, value in parsed if field == 5]
    message += bytes([len(networks)])
    for network in networks:
        message += bytes([len(network)]) + network
    return message + extras_tail("identity_doc", parsed)


def device_list_message(parsed):
    """The checkpoint (`floor` = 9, `compacted_count` = 10) after the version,
    and `added_at` (entry field 4) after each state byte (spec section 3.10.3)."""
    message = header(DOMAINS["device_list"], parsed)
    message += single(parsed, 9, 0).to_bytes(8, "big") + single(parsed, 10, 0).to_bytes(4, "big")
    entries = [fields(value) for field, value in parsed if field == 3]
    message += len(entries).to_bytes(2, "big")
    for entry in entries:
        message += single(entry, 1, b"") + bytes([single(entry, 2, 0)])
        message += b"\x02" if single(entry, 3, 0) else b"\x01"
        message += single(entry, 4, 0).to_bytes(8, "big")
    return message + extras_tail("device_list", parsed)


def thumbnail(parsed, number):
    image = single(parsed, number, None)
    if image is None:
        return b"\x00"
    image = fields(image)
    data = single(image, 4, b"")
    return (
        bytes([single(image, 1, 0)])
        + single(image, 2, 0).to_bytes(2, "big")
        + single(image, 3, 0).to_bytes(2, "big")
        + len(data).to_bytes(4, "big")
        + data
    )


def reference(parsed, number):
    original = single(parsed, number, None)
    if original is None:
        return b"\x00"
    original = fields(original)
    return (
        bytes([single(original, 1, 0)])
        + single(original, 2, b"")
        + single(original, 3, 0).to_bytes(4, "big")
        + single(original, 4, 0).to_bytes(2, "big")
        + single(original, 5, 0).to_bytes(2, "big")
    )


def profile_message(parsed):
    message = header(DOMAINS["profile"], parsed)
    name = single(parsed, 3, b"")
    message += len(name).to_bytes(2, "big") + name
    bio = single(parsed, 13, b"")
    message += len(bio).to_bytes(2, "big") + bio
    message += thumbnail(parsed, 4) + thumbnail(parsed, 5)
    message += reference(parsed, 6) + reference(parsed, 7)
    return message + extras_tail("profile", parsed)


def account_id_v2(identity_key, pq_key):
    """SHA-256(prefix || identity key 33 || 0x87 || pq_key_hash), spec 3.13.7."""
    pq_key_hash = hashlib.sha256(PQ_KEY_HASH_PREFIX + K_MLDSA87 + pq_key).digest()
    return hashlib.sha256(ACCOUNT_ID_PREFIX + identity_key + K_MLDSA87 + pq_key_hash).digest()


def openssl_verifies(public_key, message, signature, context):
    with tempfile.TemporaryDirectory(prefix="identity-records-oracle-") as scratch:
        paths = {name: os.path.join(scratch, name) for name in ("key.der", "msg", "sig")}
        for name, content in (
            ("key.der", MLDSA87_SPKI_PREFIX + public_key),
            ("msg", message),
            ("sig", signature),
        ):
            with open(paths[name], "wb") as file:
                file.write(content)
        result = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", paths["key.der"], "-in", paths["msg"], "-sigfile", paths["sig"],
                "-pkeyopt", "context-string:" + context.decode("ascii"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode == 0


def checkpoint_holds(parsed, compacted):
    """The canonical rules of the checkpoint: `added_at` in 1..=version, the
    floor at or below the version, floor 0 exactly when the count is 0, no
    tombstone below the floor; a compacted vector has a floor above 0."""
    version, floor, count = single(parsed, 2, 0), single(parsed, 9, 0), single(parsed, 10, 0)
    if floor > version or (floor == 0) != (count == 0) or (floor > 0) != compacted:
        return False
    for entry in (fields(value) for field, value in parsed if field == 3):
        added_at = single(entry, 4, 0)
        if not 1 <= added_at <= version or (single(entry, 3, 0) and added_at < floor):
            return False
    return True


def main():
    with open(VECTORS, "rb") as mine, open(CRYPTO_COPY, "rb") as theirs:
        if mine.read() != theirs.read():
            raise SystemExit("FAIL: crates/crypto/tests/vectors/identity_records.txt differs from this file")
    vectors = read_vectors(VECTORS)
    doc = fields(vectors["identity_doc.encoded"])
    identity_key, pq_key = single(doc, 3, b""), single(doc, 4, b"")
    if len(identity_key) != 33 or len(pq_key) != MLDSA87_PUBLIC_KEY_LEN:
        raise SystemExit("FAIL: the identity keys do not have the ML-DSA-87 lengths")
    account_id = account_id_v2(identity_key, pq_key)
    if account_id != vectors["account_id"] or single(doc, 1, b"") != account_id:
        raise SystemExit("FAIL: account_id is not the AccountId v2 of the two identity keys")

    builders = {
        "identity_doc": (identity_doc_message, 7),
        "device_list": (device_list_message, 5),
        "profile": (profile_message, 9),
    }
    # The compacted list carries a checkpoint: a floor and a count, and no
    # tombstone below the floor (spec section 3.10.4 point 7.1).
    names = {
        "identity_doc": ("identity_doc", "identity_doc_extras"),
        "device_list": ("device_list", "device_list_extras", "device_list_compacted"),
        "profile": ("profile", "profile_extras"),
    }
    records = 0
    for kind, (build, pq_signature_field) in builders.items():
        for name in names[kind]:
            parsed = fields(vectors[f"{name}.encoded"])
            if single(parsed, FORMAT_FIELD[kind], 0) != FORMAT:
                raise SystemExit(f"FAIL: {name}: format is not {FORMAT}")
            extras_fields = (FORMAT_FIELD[kind] + 1, FORMAT_FIELD[kind] + 2)
            has_extras = any(field in extras_fields for field, _ in parsed)
            if has_extras != name.endswith("_extras"):
                raise SystemExit(f"FAIL: {name}: capabilities or extensions where none belong")
            if kind == "device_list" and not checkpoint_holds(parsed, name.endswith("_compacted")):
                raise SystemExit(f"FAIL: {name}: checkpoint fields break the canonical rules")
            message = build(parsed)
            if message != vectors[f"{name}.signed"]:
                raise SystemExit(f"FAIL: {name}: rebuilt signed message differs from the vector")
            if single(parsed, 1, b"") != account_id:
                raise SystemExit(f"FAIL: {name}: account_id differs")
            signature = single(parsed, pq_signature_field, b"")
            if not openssl_verifies(pq_key, message, signature, DOMAINS[kind]):
                raise SystemExit(f"FAIL: {name}: OpenSSL refuses the ML-DSA-87 signature")
            records += 1
            print(f"{name}: signed message rebuilt, ML-DSA-87 signature verified by OpenSSL")

    # Planted change: one flipped byte of a signed message must be refused (the
    # last byte, inside the extension value the signatures cover).
    parsed = fields(vectors["profile_extras.encoded"])
    changed = bytearray(vectors["profile_extras.signed"])
    changed[-1] ^= 0x01
    if openssl_verifies(pq_key, bytes(changed), single(parsed, 9, b""), DOMAINS["profile"]):
        raise SystemExit("FAIL: planted change accepted")
    print(f"oracle: {records} records OK, planted change refused")


if __name__ == "__main__":
    sys.exit(main())
