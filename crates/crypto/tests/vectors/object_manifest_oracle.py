#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Known-answer oracle of the object manifest and the block proofs of the data plane (ADR 0009 section 2.1).

Python standard library only: BLAKE3 is written out below from section 2 of the BLAKE3 paper
(https://github.com/BLAKE3-team/BLAKE3-specs), outside the `blake3` crate and outside every Rust line of `pigeon-crypto`.
Before it prints anything it computes every official test vector of blake3_official.txt, the file beside this script.

The construction, all lengths in bytes:

    object        byte i is i mod 251
    block i       object[i * B : (i + 1) * B], B = 2 ** block_size_log2
    tree root     BLAKE3-256(object); here also joined level by level from the hashes of the blocks, which must be equal
    manifest      0x01 || block_size_log2 (1) || object length (8, big-endian) || tree root (32)
    object root   BLAKE3-256("pigeon.object-manifest.v1" || manifest)
    proof of i    the hashes of the neighbours on the way from block i to the root, lowest first

Rows: `object <block_size_log2> <object length> <manifest> <object root>`, then one row `proof <index> <hashes>` for each
block of that object, where `-` stands for a proof with no hash.

Usage:

    object_manifest_oracle.py                         print the rows
    object_manifest_oracle.py <object_manifest_v1.txt>  check the file, exit 1 on any mismatch
"""
import pathlib
import struct
import sys

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
MASK = 0xFFFFFFFF
MIX = (
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
)
PREFIX = b"pigeon.object-manifest.v1"
OBJECTS = ((16, 1), (16, 65536), (16, 65537), (16, 102400), (16, 327697), (18, 786433))


def rotate(word, count):
    return ((word >> count) | (word << (32 - count))) & MASK


def compress(chaining, words, counter, length, flags):
    v = list(chaining) + list(IV[:4]) + [counter & MASK, counter >> 32, length, flags]
    m = list(words)
    for _ in range(7):
        for step, (a, b, c, d) in enumerate(MIX):
            for word, first, second in ((m[2 * step], 16, 12), (m[2 * step + 1], 8, 7)):
                v[a] = (v[a] + v[b] + word) & MASK
                v[d] = rotate(v[d] ^ v[a], first)
                v[c] = (v[c] + v[d]) & MASK
                v[b] = rotate(v[b] ^ v[c], second)
        m = [m[source] for source in PERMUTATION]
    return tuple(v[i] ^ v[i + 8] for i in range(8))


def chunk(data, counter, root):
    pieces = [data[at:at + 64] for at in range(0, len(data), 64)] or [b""]
    chaining = IV
    for number, piece in enumerate(pieces):
        flags = CHUNK_START if number == 0 else 0
        if number == len(pieces) - 1:
            flags |= CHUNK_END | (ROOT if root else 0)
        chaining = compress(chaining, struct.unpack("<16I", piece.ljust(64, b"\0")), counter, len(piece), flags)
    return chaining


def parent(left, right, root):
    return compress(IV, left + right, 0, 64, PARENT | (ROOT if root else 0))


def subtree(data, first_chunk, root):
    """The hash of `data`, which starts at chunk `first_chunk` of the input: the left part is the largest power of two."""
    if len(data) <= 1024:
        return chunk(data, first_chunk, root)
    split = 1024
    while split * 2 < len(data):
        split *= 2
    left = subtree(data[:split], first_chunk, False)
    return parent(left, subtree(data[split:], first_chunk + split // 1024, False), root)


def raw(words):
    return struct.pack("<8I", *words)


def blake3(data):
    return raw(subtree(data, 0, True))


def pattern(length):
    return bytes(i % 251 for i in range(length))


def check_official():
    text = pathlib.Path(__file__).with_name("blake3_official.txt").read_text(encoding="ascii")
    cases = [line.split() for line in text.splitlines() if not line.startswith("#")]
    if len(cases) != 35:
        sys.exit(f"FAIL blake3_official.txt: {len(cases)} cases, not 35")
    for length, expected in cases:
        if blake3(pattern(int(length))).hex() != expected:
            sys.exit(f"FAIL official vector of length {length}")


def tree(blocks, size):
    """Every level of the block tree, the blocks first and the root last."""
    if len(blocks) == 1:
        return [[subtree(blocks[0], 0, True)]]
    levels = [[subtree(block, index * size // 1024, False) for index, block in enumerate(blocks)]]
    while len(levels[-1]) > 1:
        low = levels[-1]
        up = [parent(low[i], low[i + 1], len(low) == 2) for i in range(0, len(low) - 1, 2)]
        levels.append(up + ([low[-1]] if len(low) % 2 else []))
    return levels


def proof(levels, index):
    hashes = []
    for level in levels[:-1]:
        if index ^ 1 < len(level):
            hashes.append(raw(level[index ^ 1]))
        index >>= 1
    return b"".join(hashes)


def rows():
    lines = []
    for log2, length in OBJECTS:
        data, size = pattern(length), 1 << log2
        levels = tree([data[at:at + size] for at in range(0, length, size)], size)
        tree_root = raw(levels[-1][0])
        if tree_root != blake3(data):
            sys.exit(f"FAIL the block tree of {length} bytes is not the BLAKE3 tree")
        manifest = bytes([1, log2]) + struct.pack(">Q", length) + tree_root
        lines.append(f"object {log2} {length} {manifest.hex()} {blake3(PREFIX + manifest).hex()}")
        lines += [f"proof {index} {proof(levels, index).hex() or '-'}" for index in range(len(levels[0]))]
    return lines


def main():
    check_official()
    expected = rows()
    if len(sys.argv) == 1:
        print("\n".join(expected))
        return
    text = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
    found = [line for line in text.splitlines() if not line.startswith("#")]
    if found != expected:
        sys.exit("FAIL object_manifest: the file differs from the oracle")
    print(f"PASS object_manifest: {len(expected)} rows equal, official vectors 35 of 35")


main()
