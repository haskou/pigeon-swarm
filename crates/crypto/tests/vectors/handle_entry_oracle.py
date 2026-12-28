#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for tests/vectors/handle_entry.txt (spec 3.6.3 and 3.6.4, ADR 0012 section 10.6).

No libsignal, no RustCrypto, no Pigeon code. Python standard library (unicodedata, hashlib; a
Python whose unicodedata is Unicode 16.0.0, such as Python 3.14, checked first) and the OpenSSL
command line (3.5 or later, for ML-DSA-87) on the host:

  1. Names. Each typed text is normalised with unicodedata NFKC and str.casefold (the Unicode default
     case folding) and checked against the rules of spec 3.6.3, written out below in their own order.
  2. Index keys. For each vector account of account_id_v2.txt:
       suffix          = first 10 bytes of the AccountId
       full-handle key = SHA-256("pigeon.handle-index-key.v1" || u8 len(name) || name || suffix)
       name key        = SHA-256("pigeon.handle-name-key.v1" || u8 len(name) || name)
  3. Records. Each frozen record (signed once by the Rust signer; both signatures are randomized, so
     they are frozen, not recomputed) is parsed with the layout of spec 3.6.4, its fields compared
     with the rows, its signed bytes rebuilt, its index key computed for the index its kind byte names
     (3 entry and 4 withdrawal under the full-handle key, 5 entry and 6 withdrawal under the name key;
     1 and 2 are retired and refused), its AccountId recomputed from the two carried keys
     (and the keys compared with vector 1 of account_id_v2.txt and ml_dsa_87/openssl_frozen.txt).
     The XEdDSA signature is checked by OpenSSL as Ed25519 after the XEdDSA key conversion
     (y = (u - 1) / (u + 1), sign bit from the top bit of the signature); the ML-DSA-87 signature
     by OpenSSL with the domain as the FIPS 204 context. Both checks must also fail on a message
     with one changed byte, so they are not vacuous.
  4. Cap. The exact maximum of the encoding and of the signed bytes, from the field sizes.
  5. Folding table (handle_fold.txt). Every code point whose NFKC, then casefold, gives only
     a-z 0-9 _ . is listed with that result. The Rust walk over every code point must give exactly
     this set, so a Unicode change in Rust or in the oracle shows up as a test failure.

Usage:
  python3 -I handle_entry_oracle.py handle_entry.txt    check every row, exit 1 on any mismatch
  python3 -I handle_entry_oracle.py --print             print the rows of steps 1, 2 and 4
  python3 -I handle_entry_oracle.py --print-fold        print the rows of step 5 (handle_fold.txt)
"""
import hashlib
import os
import subprocess
import sys
import tempfile
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
ACCOUNT_VECTORS = os.path.join(HERE, "account_id_v2.txt")
OPENSSL_FROZEN = os.path.join(HERE, "ml_dsa_87", "openssl_frozen.txt")
FOLD_TABLE = os.path.join(HERE, "handle_fold.txt")
# The Unicode version of the frozen handle_fold.txt (Python 3.14 ships 16.0.0). Another version
# folds other code points, so the oracle refuses to run on it rather than report a bare mismatch.
UNICODE_VERSION = "16.0.0"
FOLD_HEADER = """\
# SPDX-License-Identifier: AGPL-3.0-only
# Every code point whose Unicode NFKC, then Unicode default case folding, gives only a-z 0-9 _ .
# (spec 3.6.3), with that result. Written by `handle_entry_oracle.py --print-fold` (Python
# unicodedata and str.casefold); read by the unit tests of `src/handle/name.rs`, which walk every
# code point through the Rust normaliser and must find exactly these rows.
"""

DOMAIN = b"pigeon.handle-entry.v1"
INDEX_KEY_PREFIX = b"pigeon.handle-index-key.v1"
NAME_KEY_PREFIX = b"pigeon.handle-name-key.v1"
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v2"
PQ_KEY_HASH_PREFIX = b"pigeon.identity-pq-key-hash.v1"
K_MLDSA87 = b"\x87"
# The closed list of kind bytes, each with the place of its key in index_keys(): 1 the full-handle
# key, 2 the name key. 1 and 2, which named no index, are retired.
INDEX_OF_KIND = {3: 1, 4: 1, 5: 2, 6: 2}
# Spec 3.6.4, table "Size of the cap".
NAME_MAX, ACCOUNT, IDENTITY_KEY, PQ_KEY, NETWORK_MAX, CLASSICAL_SIG, PQ_SIG = 24, 32, 33, 2592, 255, 64, 4627
SUFFIX = 10
ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789_.")
# Typed texts of step 1, as Python escapes so the file shows what each one is.
TYPED = [
    "Alice", "ａｌｉｃｅ", "ﬁona", "\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e",
    "Kate", "straße", "STRAẞE", "⅐", "ⅰⅱ", "ⓐⓑⓒ",
    "аlice", "αlice", "alicé", "al‍ice", "İnci", "ǅana",
    "ab", "a" * 24, "a" * 25, "alice@example.com", "alice＠mail", "a1234567", "a123456",
    "+15551234567", "1alice", "alice.", "al._ice", "bob²", "a.b_c9",
]


def check_name(name):
    """The rules of spec 3.6.3 in the order of the module documentation; None when canonical."""
    if len(name) < 3:
        return "TooShort"
    if len(name) > NAME_MAX:
        return "TooLong"
    if "@" in name:
        return "EmailShape"
    if any(ch not in ALLOWED for ch in name):
        return "InvalidCharacter"
    if not ("a" <= name[0] <= "z"):
        return "MustStartWithLetter"
    if name[-1] in "._":
        return "EndsWithSeparator"
    if any(a in "._" and b in "._" for a, b in zip(name, name[1:])):
        return "ConsecutiveSeparators"
    if sum(ch.isdigit() for ch in name) >= 7:
        return "PhoneShape"
    return None


def fold_rows():
    """Step 5: each code point whose NFKC then casefold is non-empty and only allowed characters."""
    rows = []
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        result = unicodedata.normalize("NFKC", chr(code)).casefold()
        if result and all(ch in ALLOWED for ch in result):
            rows.append(f"U+{code:04X} = {result}")
    return rows


def name_rows():
    rows = []
    for index, typed in enumerate(TYPED, 1):
        folded = unicodedata.normalize("NFKC", typed).casefold()
        refused = check_name(folded)
        rows.append((f"name.{index:02}.typed", typed.encode("utf-8").hex()))
        rows.append((f"name.{index:02}." + ("refused" if refused else "canonical"), refused or folded))
    return rows


def read_rows(path):
    rows = {}
    for line in open(path, encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            rows[key.strip()] = value.strip()
    return rows


def with_length(data):
    assert len(data) <= 255
    return bytes([len(data)]) + data


def index_keys(name, account_id):
    suffix = account_id[:SUFFIX]
    full = hashlib.sha256(INDEX_KEY_PREFIX + with_length(name) + suffix).digest()
    bare = hashlib.sha256(NAME_KEY_PREFIX + with_length(name)).digest()
    return suffix, full, bare


def key_rows():
    accounts = read_rows(ACCOUNT_VECTORS)
    rows = []
    for n, name in (("1", b"alice"), ("2", b"bob.smith_9"), ("3", b"x" * 24)):
        account_id = bytes.fromhex(accounts[f"vector{n}.account_id"])
        suffix, full, bare = index_keys(name, account_id)
        rows += [(f"key.{n}.account_id", account_id.hex()), (f"key.{n}.name", name.decode()),
                 (f"key.{n}.suffix", suffix.hex()), (f"key.{n}.full_handle_key", full.hex()),
                 (f"key.{n}.name_key", bare.hex())]
    return rows


def cap_rows():
    signed_fields = 1 + 1 + NAME_MAX + ACCOUNT + IDENTITY_KEY + PQ_KEY + 1 + NETWORK_MAX + 8 + 8
    return [("cap.max_encoded", str(signed_fields + CLASSICAL_SIG + PQ_SIG)),
            ("cap.max_signed_bytes", str(len(DOMAIN) + signed_fields))]


def parse_record(data):
    """The layout of spec 3.6.4; raises on any deviation."""
    at = 0

    def take(count):
        nonlocal at
        assert at + count <= len(data), "truncated"
        part = data[at:at + count]
        at += count
        return part
    fields = {"kind": take(1)[0]}
    assert fields["kind"] in INDEX_OF_KIND, "kind"
    fields["name"] = take(take(1)[0])
    fields["account_id"] = take(ACCOUNT)
    fields["identity_public_key"] = take(IDENTITY_KEY)
    fields["identity_pq_public_key"] = take(PQ_KEY)
    fields["network_id"] = take(take(1)[0])
    assert fields["network_id"], "empty network id"
    fields["version"] = int.from_bytes(take(8), "big")
    fields["published_at"] = int.from_bytes(take(8), "big")
    signed_end = at
    fields["classical_signature"] = take(CLASSICAL_SIG)
    fields["pq_signature"] = take(PQ_SIG)
    assert at == len(data), "trailing bytes"
    fields["signed_message"] = DOMAIN + data[:signed_end]
    return fields


def openssl_verify(work, der_key, message, signature, context=None):
    paths = {name: os.path.join(work, name) for name in ("key.der", "message", "signature")}
    for name, content in zip(paths, (der_key, message, signature)):
        with open(paths[name], "wb") as handle:
            handle.write(content)
    command = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", paths["key.der"],
               "-rawin", "-in", paths["message"], "-sigfile", paths["signature"]]
    if context is not None:
        command += ["-pkeyopt", "context-string:" + context]
    return subprocess.run(command, capture_output=True).returncode == 0


def xeddsa_as_ed25519(identity_key, signature):
    """The Ed25519 public key and signature of an XEdDSA signature (the XEdDSA conversion)."""
    p = 2**255 - 19
    u = int.from_bytes(identity_key[1:], "little") & ((1 << 255) - 1)
    y = (u - 1) * pow(u + 1, p - 2, p) % p
    sign = signature[63] >> 7
    edwards = (y | (sign << 255)).to_bytes(32, "little")
    der = bytes.fromhex("302a300506032b6570032100") + edwards
    return der, signature[:63] + bytes([signature[63] & 0x7F])


def mldsa87_der(public_key):
    return bytes.fromhex("30820a32300b060960864801650304031303820a2100") + public_key


def check_record(rows, n, failures):
    prefix = f"record.{n}."
    fields = parse_record(bytes.fromhex(rows[prefix + "bytes"]))
    expected = {"kind": int(rows[prefix + "kind"]), "name": rows[prefix + "name"].encode(),
                "network_id": bytes.fromhex(rows[prefix + "network_id"]),
                "version": int(rows[prefix + "version"]), "published_at": int(rows[prefix + "published_at"]),
                "signed_message": bytes.fromhex(rows[prefix + "signed_message"])}
    for key, value in expected.items():
        if fields[key] != value:
            failures.append(prefix + key)
    accounts, frozen = read_rows(ACCOUNT_VECTORS), read_rows(OPENSSL_FROZEN)
    if fields["identity_public_key"].hex() != accounts["vector1.identity_public_key"]:
        failures.append(prefix + "identity_public_key")
    if fields["identity_pq_public_key"].hex() != frozen["vector1.pk"]:
        failures.append(prefix + "identity_pq_public_key")
    pq_key_hash = hashlib.sha256(PQ_KEY_HASH_PREFIX + K_MLDSA87 + fields["identity_pq_public_key"]).digest()
    account_id = hashlib.sha256(ACCOUNT_ID_PREFIX + fields["identity_public_key"] + K_MLDSA87 + pq_key_hash).digest()
    if account_id != fields["account_id"] or account_id.hex() != accounts["vector1.account_id"]:
        failures.append(prefix + "account_id")
    index_key = index_keys(fields["name"], account_id)[INDEX_OF_KIND[fields["kind"]]]
    if index_key.hex() != rows[prefix + "index_key"]:
        failures.append(prefix + "index_key")
    message = fields["signed_message"]
    changed = message[:-1] + bytes([message[-1] ^ 1])
    ed_key, ed_signature = xeddsa_as_ed25519(fields["identity_public_key"], fields["classical_signature"])
    pq_key = mldsa87_der(fields["identity_pq_public_key"])
    with tempfile.TemporaryDirectory() as work:
        if not openssl_verify(work, ed_key, message, ed_signature):
            failures.append(prefix + "classical_signature")
        if openssl_verify(work, ed_key, changed, ed_signature):
            failures.append(prefix + "classical_signature (accepts a changed message)")
        if not openssl_verify(work, pq_key, message, fields["pq_signature"], DOMAIN.decode()):
            failures.append(prefix + "pq_signature")
        if openssl_verify(work, pq_key, changed, fields["pq_signature"], DOMAIN.decode()):
            failures.append(prefix + "pq_signature (accepts a changed message)")
        if openssl_verify(work, pq_key, message, fields["pq_signature"], "pigeon.identity-doc.v2"):
            failures.append(prefix + "pq_signature (accepts another domain)")


def main():
    if unicodedata.unidata_version != UNICODE_VERSION:
        print(f"FAIL handle_entry: this oracle needs a Python whose unicodedata is Unicode "
              f"{UNICODE_VERSION} (Python 3.14); this one is {unicodedata.unidata_version}",
              file=sys.stderr)
        return 1
    if sys.argv[1:] == ["--print-fold"]:
        print(FOLD_HEADER + "\n".join(fold_rows()))
        return 0
    if sys.argv[1:] == ["--print"]:
        for key, value in cap_rows() + name_rows() + key_rows():
            print(f"{key} = {value}")
        return 0
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    rows = read_rows(sys.argv[1])
    failures = [key for key, value in cap_rows() + name_rows() + key_rows() if rows.get(key) != value]
    with open(FOLD_TABLE, encoding="utf-8") as table:
        written = [line.rstrip("\n") for line in table if not line.startswith("#")]
    if written != fold_rows():
        failures.append("handle_fold.txt")
    records = sorted({key.split(".")[1] for key in rows if key.startswith("record.")})
    kinds = [int(rows[f"record.{n}.kind"]) for n in records]
    if kinds != list(INDEX_OF_KIND):
        failures.append(f"record kinds {kinds}")
    for n in records:
        check_record(rows, n, failures)
    if failures:
        print("FAIL handle_entry: " + ", ".join(failures), file=sys.stderr)
        return 1
    print(f"PASS handle_entry: {len(name_rows()) // 2} names, {len(fold_rows())} folding rows, "
          f"3 accounts of index keys, {len(records)} records (both signatures by OpenSSL), cap")
    return 0


if __name__ == "__main__":
    sys.exit(main())
