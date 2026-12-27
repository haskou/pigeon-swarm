#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit controls of metadata_check.py: its pure functions on synthetic input, with no cargo and no network.

Run by `tests/metadata_check.rs` (`python3 -I -B tests/support/metadata_check_units.py`); the whole-tree
controls (fixtures, stub registry) are in that file. Every rule that moved out of the Rust guard keeps
its negative control here or there.
"""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import metadata_check as m  # noqa: E402

CRATES_IO = m.CRATES_IO
TOKEN = "getrandom" + "_backend"  # built in two parts: no file of the tree holds the whole token


def package(name, version="1.0.0", source=CRATES_IO, dependencies=()):
    entry = {"name": name, "version": version, "dependencies": list(dependencies)}
    if source:
        entry["source"] = source
    return entry


class Fresh(unittest.TestCase):
    def setUp(self):
        m.violations.clear()
        for key in m.counts:
            m.counts[key] = 0
        self.scratch = tempfile.TemporaryDirectory()
        self.root = Path(self.scratch.name).resolve()
        self.addCleanup(self.scratch.cleanup)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def flagged(self, rule):
        return [line for line in m.violations if line.startswith(f"[{rule}]")]


class Requirements(unittest.TestCase):
    def test_a_requirement_inside_the_series_passes(self):
        for text in ("^0.9.4", "0.9", "~0.9.1", "=0.9.4", "0.9.4-beta", "0.9.4+build", " ^ 0.9.0"):
            self.assertTrue(m.series_ok(text, ("0", "9")), text)
        for text in ("^0.10.3", "0.10", "~0.10.0", "=0.10.3"):
            self.assertTrue(m.series_ok(text, ("0", "10")), text)

    def test_a_loose_or_foreign_requirement_fails(self):
        for text in (">=0.9", "*", "^0.10.3", "0.9.x", ">=0.9, <0.11", "^0.9, ^0.10", "0", "1.9.4", "^0.9.4.1", "<0.10", "", "0.9.4-beta.1"):  # a prerelease with a dot is refused: fail closed
            self.assertFalse(m.series_ok(text, ("0", "9")), text)
        for text in ("^0.9.4", ">=0.10", "*", "0.10.x"):
            self.assertFalse(m.series_ok(text, ("0", "10")), text)


class Globs(unittest.TestCase):
    def test_crypto_codec_and_toolkit_names(self):
        for name in ("sha2", "sha2-asm", "shake256", "module-lattice", "libsignal-protocol", "ml-kem", "ed25519-dalek", "libp2p-noise", "rustls-webpki"):
            self.assertTrue(m.matches(m.CRYPTO_PATTERNS, name), name)
        for name in ("serde", "tokio", "zeroize", "yamux"):
            self.assertFalse(m.matches(m.CRYPTO_PATTERNS, name), name)
        for name in ("png", "png-decoder", "zune-jpeg", "image-webp", "libwebp-sys2", "mozjpeg-sys", "flate2"):
            self.assertTrue(m.matches(m.CODEC_PATTERNS, name), name)
        for name in ("lodepng-rs", "pngquant-ish", "jpeg", "pngx"):  # a pattern without `*` is the whole name
            self.assertFalse(m.matches(m.CODEC_PATTERNS, name), name)
        for name in ("openssl-sys", "openssl-src", "aws-lc-sys", "ring", "boring-sys", "native-tls"):
            self.assertTrue(m.matches(m.TRANSITIVE_CRYPTO_PATTERNS, name), name)
        for name in ("rustls", "sha2", "tokio"):
            self.assertFalse(m.matches(m.TRANSITIVE_CRYPTO_PATTERNS, name), name)
        for link in ("openssl", "crypto", "ssl", "sqlcipher", "aws_lc_0_1", "ring_core_0_17_8", "sodium", "boringssl"):
            self.assertTrue(m.matches(m.TOOLKIT_LINKS, link), link)
        for link in ("z", "sqlite3", "git2"):
            self.assertFalse(m.matches(m.TOOLKIT_LINKS, link), link)

    def test_every_transitive_pattern_is_literally_a_direct_pattern(self):
        # ADR 0004 section 6 rule 3: the closure walk looks for a subset of what the direct rule refuses.
        for pattern in m.TRANSITIVE_CRYPTO_PATTERNS:
            self.assertIn(pattern, m.CRYPTO_PATTERNS)


class Graph(unittest.TestCase):
    """The product edge table as a graph (spec 2.1 and 2.2, ADR 0004 sections 3, 7, 11 and 12)."""

    def closure(self, crate):
        found, todo = set(), list(m.ALLOWED_EDGES[crate])
        while todo:
            name = todo.pop()
            if name not in found:
                found.add(name)
                todo += m.ALLOWED_EDGES[name]
        return found

    def dependants(self, crate):
        return [name for name, allowed in m.ALLOWED_EDGES.items() if crate in allowed]

    def test_the_table_has_the_twenty_nine_crates_of_spec_2_1(self):
        # 12 crates, `image` (ADR 0017 section 2.8), `win32` (ADR 0004 section 11), `macos` (section 15), `new-device` (section 12), `test-support` (section 9), `crypto-base`, `fsio`, `node-charter`, `store-charter`, `directory-charter`, `key-protection-charter`, `directory`, `secret-bus`, `sqlcipher`, `keys`, `crypto-primitives` and `key-protection` (section 3).
        self.assertEqual(len(m.ALLOWED_EDGES), 29)
        for crate in ("pigeon-crypto", "pigeon-platform", "pigeon-image", "pigeon-win32", "pigeon-macos"):
            self.assertIn(crate, m.ALLOWED_EDGES)

    def test_the_graph_is_acyclic(self):
        for crate in m.ALLOWED_EDGES:
            self.assertNotIn(crate, self.closure(crate), crate)

    def test_dev_only_edges_close_no_cycle_through_product_edges(self):
        # `crypto` never reaches a crate that dev-depends on it; the self edges resolve to the same package. The one
        # accepted dev cycle is the test generator of the key adapter, `keys` (dev) -> `crypto-primitives` -> `keys`
        # (ADR 0004 section 9): the dev edge compiles a second copy of `keys` for its own tests, and the primitive
        # layer holds no `keys` type that the test generator touches.
        accepted_cycles = {("pigeon-keys", "pigeon-crypto-primitives")}
        for crate, target, _ in m.DEV_ONLY_EDGES:
            if crate != target and (crate, target) not in accepted_cycles:
                self.assertNotIn(crate, self.closure(target), f"{target} reaches {crate}")

    def test_the_direction_of_spec_2_2_holds(self):
        # crypto <- core <- sdk <- {client, cli, sdk-node}
        self.assertIn("pigeon-crypto", m.ALLOWED_EDGES["pigeon-core"])
        self.assertIn("pigeon-core", m.ALLOWED_EDGES["pigeon-sdk"])
        for top in ("pigeon-client", "pigeon-cli", "pigeon-sdk-node"):
            self.assertIn("pigeon-sdk", m.ALLOWED_EDGES[top])
        self.assertNotIn("pigeon-core", self.closure("pigeon-crypto"))
        self.assertNotIn("pigeon-sdk", self.closure("pigeon-core"))
        # node: proto, crypto, net (spec 2.2) and platform (ADR 0004); never core or sdk, even transitively.
        self.assertEqual(m.ALLOWED_EDGES["pigeon-node"], ["pigeon-proto", "pigeon-crypto", "pigeon-net", "pigeon-platform", "pigeon-node-charter"])
        self.assertFalse({"pigeon-core", "pigeon-sdk"} & self.closure("pigeon-node"))
        # the adapters sit above sdk, which never reaches them nor `net` (ADR 0028 section 2.4).
        self.assertFalse({"pigeon-libp2p-client", "pigeon-net"} & self.closure("pigeon-sdk"))
        # core has no direct I/O edge and no path to store or net; proto is a leaf.
        for io in ("pigeon-store", "pigeon-net", "pigeon-platform"):
            self.assertNotIn(io, m.ALLOWED_EDGES["pigeon-core"])
        self.assertFalse({"pigeon-store", "pigeon-net"} & self.closure("pigeon-core"))
        # `store` may take `core` (ADR 0028 section 2.6), and never reaches `sdk`.
        self.assertIn("pigeon-core", m.ALLOWED_EDGES["pigeon-store"])
        self.assertNotIn("pigeon-sdk", self.closure("pigeon-store"))
        self.assertEqual(m.ALLOWED_EDGES["pigeon-proto"], [])

    def test_platform_names_only_its_leaves_so_crypto_to_platform_closes_no_cycle(self):
        self.assertEqual(m.ALLOWED_EDGES["pigeon-platform"], (leaves := ["pigeon-win32", "pigeon-macos", "pigeon-fsio", "pigeon-secret-bus", "pigeon-key-protection-charter"]))
        self.assertEqual(self.closure("pigeon-platform"), set(leaves))
        self.assertIn("pigeon-platform", m.ALLOWED_EDGES["pigeon-crypto"])

    def test_each_closed_crate_has_exactly_its_listed_edges_and_dependants(self):
        # ADR 0004 sections 3, 7 and 11: one row per crate whose edges and dependants are a closed set; the key adapter and
        # the primitive layer sit on the crypto base types and only `crypto` depends on them; the base sits only on `platform`.
        for crate, edges, dependants in (("pigeon-image", [], ["pigeon-core"]), ("pigeon-win32", [], ["pigeon-platform"]), ("pigeon-macos", [], ["pigeon-platform"]),
                                         ("pigeon-node-charter", [], ["pigeon-crypto", "pigeon-node"]), ("pigeon-store-charter", [], ["pigeon-crypto", "pigeon-store"]),
                                         ("pigeon-directory-charter", [], ["pigeon-crypto", "pigeon-directory"]), ("pigeon-directory", ["pigeon-crypto", "pigeon-directory-charter"], ["pigeon-sdk"]), ("pigeon-fsio", [], ["pigeon-platform"]),
                                         ("pigeon-key-protection-charter", [], ["pigeon-platform", "pigeon-crypto", "pigeon-store", "pigeon-key-protection"]),
                                         ("pigeon-secret-bus", [], ["pigeon-platform"]), ("pigeon-sqlcipher", ["pigeon-crypto"], ["pigeon-store"]),
                                         ("pigeon-keys", ["pigeon-crypto-base"], ["pigeon-crypto-primitives", "pigeon-crypto"]), ("pigeon-crypto-primitives", ["pigeon-crypto-base", "pigeon-keys", "pigeon-platform"], ["pigeon-crypto"]),
                                         ("pigeon-crypto-base", ["pigeon-platform"], ["pigeon-keys", "pigeon-crypto-primitives", "pigeon-crypto"])):
            self.assertEqual((m.ALLOWED_EDGES.get(crate), self.dependants(crate)), (edges, dependants), crate)

    def test_image_is_a_leaf_that_only_core_depends_on(self):
        # ADR 0017 section 2.8, ADR 0004 section 7: a closed leaf (the table case above), one edge in from `core`;
        # `sdk` reaches it through `core` and names no edge of its own.
        for crate in ("pigeon-crypto", "pigeon-net", "pigeon-node", "pigeon-platform", "pigeon-proto"):
            self.assertNotIn("pigeon-image", self.closure(crate), crate)
        # `store` reaches it through its edge to `core` (ADR 0004 section 14 item 2, ADR 0028 section 2.6).
        self.assertIn("pigeon-image", self.closure("pigeon-store"))
        self.assertIn("pigeon-image", self.closure("pigeon-sdk"))

    def test_the_unsafe_leaves_are_leaves_that_only_platform_depends_on(self):
        # ADR 0004 sections 11 and 15: closed leaves (the table case above); every other crate reaches them only through `platform`.
        for leaf in m.UNSAFE_LEAVES:
            for crate in ("pigeon-proto", "pigeon-image", "pigeon-net", *m.UNSAFE_LEAVES):
                self.assertNotIn(leaf, self.closure(crate), (leaf, crate))
            for crate in ("pigeon-crypto", "pigeon-store", "pigeon-libp2p-client", "pigeon-node"):
                self.assertIn(leaf, self.closure(crate), (leaf, crate))

    def test_new_device_names_no_store_and_no_platform_and_only_sdk_names_it(self):
        # ADR 0004 section 12: no edge to `store` or `platform`, no `store` in its closure, one edge in (from `sdk`).
        direct = m.ALLOWED_EDGES["pigeon-new-device"]
        self.assertEqual(direct, ["pigeon-crypto", "pigeon-proto", "pigeon-core"])
        self.assertNotIn("pigeon-store", self.closure("pigeon-new-device"))
        self.assertEqual(self.dependants("pigeon-new-device"), ["pigeon-sdk"])
        for crate in ("pigeon-crypto", "pigeon-core", "pigeon-net", "pigeon-node"):
            self.assertNotIn("pigeon-new-device", self.closure(crate), crate)
        self.assertIn("pigeon-new-device", self.closure("pigeon-sdk"))


class ClosedCrateEdges:
    """The direction rule on a planted dependent of a closed crate: the listed crates may depend on it in the normal
    kind, any other crate is refused in every kind. A subclass sets `CRATE`, `PERMITTED` and `REFUSED`."""

    CRATE = ""
    PERMITTED = ()
    REFUSED = ()

    def members(self, *dependents):
        # `dependents`: (crate, kind) pairs, each a member with one edge to the closed crate of that kind.
        members = {name: {"manifest_path": str(self.write(f"{name}/Cargo.toml", "")), "dependencies": []} for name in {self.CRATE} | {crate for crate, _ in dependents}}
        for crate, kind in dependents:
            members[crate]["dependencies"].append({"name": self.CRATE, "kind": kind, "rename": None, "features": [], "req": "*"})
        return members

    def test_the_listed_crates_may_depend_on_it(self):
        m.check_dependencies(self.members(*[(crate, None) for crate in self.PERMITTED]))
        self.assertEqual(self.flagged("direction"), [])

    def test_a_third_dependent_is_refused_in_every_kind(self):
        for crate, kind in self.REFUSED:
            m.violations.clear()
            m.check_dependencies(self.members((crate, kind)))
            flagged = self.flagged("direction")
            self.assertEqual(len(flagged), 1, f"{crate} ({kind}): {flagged}")
            self.assertIn(f"{crate}: depends on {self.CRATE} ({kind or 'normal'})", flagged[0])


class StoreCharterEdges(ClosedCrateEdges, Fresh):
    """The store charter leaf: only `crypto` and `store` (ADR 0004 section 3)."""

    CRATE = "pigeon-store-charter"
    PERMITTED = ("pigeon-crypto", "pigeon-store")
    REFUSED = (("pigeon-sdk", None), ("pigeon-sdk", "dev"), ("pigeon-core", "build"), ("pigeon-node", "dev"), ("pigeon-libp2p-client", None))


class DirectoryCharterEdges(ClosedCrateEdges, Fresh):
    """The directory charter leaf: only `crypto` and `directory` (ADR 0004 section 3)."""

    CRATE = "pigeon-directory-charter"
    PERMITTED = ("pigeon-crypto", "pigeon-directory")
    REFUSED = (("pigeon-sdk", None), ("pigeon-sdk", "dev"), ("pigeon-core", "build"), ("pigeon-store", "dev"), ("pigeon-libp2p-client", None))


class KeyProtectionCharterEdges(ClosedCrateEdges, Fresh):
    """The key protection charter leaf: only `crypto`, `platform`, `store` and `key-protection` (ADR 0004 section 13.3)."""

    CRATE = "pigeon-key-protection-charter"
    PERMITTED = ("pigeon-crypto", "pigeon-platform", "pigeon-store", "pigeon-key-protection")
    REFUSED = (("pigeon-sdk", None), ("pigeon-sdk", "dev"), ("pigeon-core", "build"), ("pigeon-node", "dev"), ("pigeon-libp2p-client", None), ("pigeon-sqlcipher", "dev"), ("pigeon-new-device", None))


class DirectoryEdges(ClosedCrateEdges, Fresh):
    """The seam crate of the R3 fetch: only `sdk` depends on it (ADR 0004 section 3)."""

    CRATE = "pigeon-directory"
    PERMITTED = ("pigeon-sdk",)
    REFUSED = (("pigeon-libp2p-client", None), ("pigeon-cli", "dev"), ("pigeon-crypto", "build"), ("pigeon-core", None), ("pigeon-store", None))


class Tables(unittest.TestCase):
    def test_the_graph_is_closed_and_has_no_self_edge(self):
        for crate, allowed in m.ALLOWED_EDGES.items():
            self.assertTrue(crate.startswith("pigeon-"), crate)
            self.assertEqual(len(allowed), len(set(allowed)), crate)
            self.assertNotIn(crate, allowed)
            for dependency in allowed:
                self.assertIn(dependency, m.ALLOWED_EDGES, f"{crate} -> {dependency}")

    def test_a_dev_only_edge_is_not_also_a_product_edge(self):
        for crate, dependency, feature in m.DEV_ONLY_EDGES:
            self.assertIn(crate, m.ALLOWED_EDGES)
            self.assertNotIn(dependency, m.ALLOWED_EDGES[crate])
            self.assertIsInstance(feature, str)

    def test_the_test_support_crate_is_a_leaf_that_only_dev_rows_name(self):
        # ADR 0004 section 9: no product edge names it, it names no member, eleven members take it as a dev edge with no feature.
        self.assertEqual(m.ALLOWED_EDGES.get("pigeon-test-support"), [])
        self.assertEqual([c for c, allowed in m.ALLOWED_EDGES.items() if "pigeon-test-support" in allowed], [])
        rows = sorted((c, f) for c, d, f in m.DEV_ONLY_EDGES if d == "pigeon-test-support")
        self.assertEqual(rows, [(f"pigeon-{c}", "") for c in ("cli", "client", "crypto", "directory", "fsio", "key-protection", "libp2p-client", "platform", "sdk", "sqlcipher", "store")])

    def test_the_rename_list_has_no_duplicate(self):
        self.assertEqual(len(m.CRYPTO_ALLOWED_RENAMES), len(set(m.CRYPTO_ALLOWED_RENAMES)))

    def test_the_vendored_table_is_well_formed(self):
        for row in m.VENDORED_PACKAGES:
            self.assertRegex(row["sums"], "^[0-9a-f]{64}$")
            paths = []
            for line in (Path(m.__file__).parents[2] / row["directory"] / "SHA256SUMS").read_text().splitlines():
                digest, separator, path = line.partition("  ")
                self.assertEqual((len(digest), separator), (64, "  "), line)
                int(digest, 16)
                self.assertFalse(path.startswith("/") or ".." in path.split("/"), line)
                paths.append(path)
            self.assertEqual(paths, sorted(set(paths)), row["name"])
            self.assertTrue(row["directory"].startswith("vendor/"))

    def test_the_tables_print_as_json_for_the_adr_test(self):
        self.assertEqual(sorted(m.TABLES), sorted(set(m.TABLES)))
        for name in m.TABLES:
            self.assertTrue(hasattr(m, name), name)


class Vendored(Fresh):
    """The reviewed copy of a registry crate (the yamux row): `SHA256SUMS` pins every file and the row pins `SHA256SUMS`."""

    def tree(self, files):
        for name, text in files.items():
            self.write(f"vendor/crate/{name}", text)
        listing = "".join(f"{hashlib.sha256(text.encode()).hexdigest()}  {name}\n" for name, text in sorted(files.items()))
        self.write("vendor/crate/SHA256SUMS", listing)
        return {"name": "crate", "version": "1.0.0", "directory": "vendor/crate", "sums": hashlib.sha256(listing.encode()).hexdigest()}

    def metadata(self, version="1.0.0", folder="vendor/crate", source=None):
        return {"packages": [{"name": "crate", "version": version, "source": source, "manifest_path": str(self.root / folder / "Cargo.toml")}]}

    def problems(self, row, metadata):
        return m.vendored_problems(row, self.root, metadata)

    FILES = {"Cargo.toml": "[package]\n", "src/lib.rs": "// lib\n"}

    def test_a_tree_that_matches_its_row_passes(self):
        row = self.tree(self.FILES)
        self.assertEqual(self.problems(row, self.metadata()), [])

    def test_the_same_name_at_another_version_is_not_bound(self):
        row = self.tree(self.FILES)
        self.assertIn("does not bind", self.problems(row, self.metadata(version="1.0.1"))[0])

    def test_one_changed_byte_of_a_listed_file_is_a_problem(self):
        row = self.tree(self.FILES)
        self.write("vendor/crate/src/lib.rs", "// lib!\n")
        problems = self.problems(row, self.metadata())
        self.assertEqual(len(problems), 2, problems)  # the new digest and the missing old one
        self.assertTrue(all("src/lib.rs" in line for line in problems))

    def test_a_changed_line_of_the_list_is_a_problem_also_when_it_fits_the_tree(self):
        row = self.tree(self.FILES)
        self.tree({**self.FILES, "src/lib.rs": "// lib!\n"})  # the file and its line change together, the row does not
        problems = self.problems(row, self.metadata())
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("SHA256SUMS has the sha256", problems[0])

    def test_a_changed_digest_in_the_row_is_a_problem(self):
        problems = self.problems({**self.tree(self.FILES), "sums": "0" * 64}, self.metadata())
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("not the reviewed 000", problems[0])

    def test_only_the_list_at_the_root_of_the_copy_is_left_out_of_the_tree(self):
        row = self.tree(self.FILES)
        for name in ("src/SHA256SUMS", "x  SHA256SUMS"):
            path = self.write(f"vendor/crate/{name}", "")
            self.assertEqual(len(self.problems(row, self.metadata())), 1, name)
            path.unlink()

    def test_a_copy_without_its_list_is_an_error(self):
        row = self.tree(self.FILES)
        (self.root / "vendor/crate/SHA256SUMS").unlink()
        with self.assertRaises(m.Bad):
            self.problems(row, self.metadata())

    def test_a_file_that_is_not_listed_is_a_problem(self):
        row = self.tree(self.FILES)
        self.write("vendor/crate/src/extra.rs", "")
        self.assertEqual(len(self.problems(row, self.metadata())), 1)

    def test_a_listed_file_that_is_missing_is_a_problem(self):
        row = self.tree(self.FILES)
        (self.root / "vendor/crate/src/lib.rs").unlink()
        self.assertEqual(len(self.problems(row, self.metadata())), 1)

    def test_a_symbolic_link_in_the_tree_is_never_followed_and_is_a_problem(self):
        row = self.tree(self.FILES)
        (self.root / "vendor/crate/src/link.rs").symlink_to(self.root / "vendor/crate/src/lib.rs")
        problems = self.problems(row, self.metadata())
        self.assertEqual(len(problems), 1)
        self.assertIn("non-regular  src/link.rs", problems[0])

    def test_a_package_that_cargo_takes_from_another_folder_is_a_problem(self):
        row = self.tree(self.FILES)
        self.assertIn("does not bind", self.problems(row, self.metadata(folder="elsewhere"))[0])

    def test_a_registry_package_of_that_name_is_not_the_local_one(self):
        row = self.tree(self.FILES)
        self.assertIn("does not bind", self.problems(row, self.metadata(source=CRATES_IO))[0])

    def test_a_case_folded_spelling_of_the_directory_is_not_the_row(self):
        row = self.tree(self.FILES)
        row["directory"] = "vendor/CRATE"
        if (self.root / "vendor/CRATE").exists():  # a case-insensitive file system: the real path is the same, nothing to prove
            self.skipTest("case-insensitive file system")
        with self.assertRaises(m.Bad):
            self.problems(row, self.metadata())

    def local_check(self, locked, row, members=None):
        members = members or {"pigeon-x": {"version": "0.0.0"}}
        return m.check_local_packages(self.root, members, locked, self.metadata(), require_all=True) if row else None

    def test_a_row_without_a_local_package_in_the_lock_is_an_error(self):
        saved = m.VENDORED_PACKAGES
        self.addCleanup(setattr, m, "VENDORED_PACKAGES", saved)
        m.VENDORED_PACKAGES = [self.tree(self.FILES)]
        locked = [package("pigeon-x", "0.0.0", source=None)]
        with self.assertRaises(m.Bad):
            self.local_check(locked, True)

    def test_a_source_less_package_that_is_neither_member_nor_row_is_a_violation(self):
        saved = m.VENDORED_PACKAGES
        self.addCleanup(setattr, m, "VENDORED_PACKAGES", saved)
        m.VENDORED_PACKAGES = []
        locked = [package("pigeon-x", "0.0.0", source=None), package("stranger", "0.1.0", source=None)]
        self.local_check(locked, True)
        self.assertEqual(len(self.flagged("local-package")), 1)
        self.assertIn("stranger", m.violations[0])

    def test_a_member_missing_from_the_lock_is_an_error(self):
        with self.assertRaises(m.Bad):
            m.check_local_packages(self.root, {"pigeon-x": {"version": "0.0.0"}}, [], self.metadata(), require_all=False)


class Edges(Fresh):
    def edges(self, locked):
        return m.lock_edges(locked)

    def test_a_dependency_missing_from_the_lock_is_an_error(self):
        with self.assertRaises(m.Bad):
            self.edges([package("a", dependencies=["ghost"])])

    def test_a_name_that_two_packages_share_is_an_error_without_a_version(self):
        with self.assertRaises(m.Bad):
            self.edges([package("a", dependencies=["b"]), package("b", "1.0.0"), package("b", "2.0.0")])

    def test_a_versioned_entry_picks_the_package_of_that_version(self):
        locked = [package("a", dependencies=["b 2.0.0"]), package("b", "1.0.0"), package("b", "2.0.0")]
        self.assertEqual(self.edges(locked), [[2], [], []])

    def test_a_source_qualifier_picks_the_package_of_that_source_and_ignores_the_revision(self):
        git = "git+https://example.invalid/b"
        locked = [package("a", dependencies=[f"b 1.0.0 ({git})"]), package("b", source=CRATES_IO), package("b", source=git + "#" + "1" * 40)]
        self.assertEqual(self.edges(locked), [[2], [], []])

    def test_a_malformed_dependency_list_is_an_error(self):
        with self.assertRaises(m.Bad):
            self.edges([{"name": "a", "version": "1", "dependencies": "b"}])


class Walk(Fresh):
    """The closure walk of one member over the lock graph (ADR 0004 section 6)."""

    def run_walk(self, locked, gateways=(), entries=(), start=0):
        edges = m.lock_edges(locked)
        members = {i for i, p in enumerate(locked) if "source" not in p}
        toolkit = lambda i: m.matches(m.TRANSITIVE_CRYPTO_PATTERNS, locked[i]["name"])  # noqa: E731
        return m.walk(start, locked, edges, members, list(gateways), list(entries), toolkit)

    def test_a_cycle_in_the_lock_ends_the_walk(self):
        locked = [package("pigeon-a", "0.0.0", None, ["b"]), package("b", dependencies=["c"]), package("c", dependencies=["b"])]
        visits, hits, _ = self.run_walk(locked)
        self.assertEqual((visits, hits), (3, []))

    def test_a_toolkit_is_reported_with_its_route(self):
        locked = [package("pigeon-a", "0.0.0", None, ["b"]), package("b", dependencies=["openssl-sys"]), package("openssl-sys")]
        _, hits, _ = self.run_walk(locked)
        self.assertEqual([(locked[t]["name"], route) for t, route in hits], [("openssl-sys", ["pigeon-a", "b", "openssl-sys"])])

    def test_the_walk_does_not_enter_other_workspace_members(self):
        locked = [package("pigeon-a", "0.0.0", None, ["pigeon-b"]), package("pigeon-b", "0.0.0", None, ["openssl-sys"]), package("openssl-sys")]
        _, hits, _ = self.run_walk(locked)
        self.assertEqual(hits, [])

    def below_gateway(self, listed):
        locked = [package("pigeon-a", "0.0.0", None, ["gate", "other"]), package("gate", dependencies=["sys"]), package("sys", dependencies=["openssl-src"]),
                  package("openssl-src"), package("other", dependencies=["openssl-src"])]
        return locked, self.run_walk(locked, gateways=[{1}], entries=[{"packages": listed}])

    def test_the_same_package_is_excused_below_the_gateway_and_reported_elsewhere(self):
        locked, (_, hits, excused) = self.below_gateway(["openssl-src"])
        self.assertEqual([(locked[t]["name"], route) for t, route in hits], [("openssl-src", ["pigeon-a", "other", "openssl-src"])])
        self.assertEqual(excused, {(0, "openssl-src")})

    def test_a_toolkit_below_the_gateway_that_is_not_listed_is_reported(self):
        locked, (_, hits, excused) = self.below_gateway(["openssl-sys"])
        self.assertEqual(sorted(route[-2] for _, route in hits), ["other", "sys"])
        self.assertEqual(excused, set())

    def test_two_entries_on_one_gateway_each_excuse_their_packages(self):
        locked = [package("pigeon-a", "0.0.0", None, ["gate"]), package("gate", dependencies=["openssl-src", "ring"]), package("openssl-src"), package("ring")]
        _, hits, excused = self.run_walk(locked, gateways=[{1}, {1}], entries=[{"packages": ["openssl-src"]}, {"packages": ["ring"]}])
        self.assertEqual((hits, excused), ([], {(0, "openssl-src"), (1, "ring")}))

    def test_a_package_is_excused_by_any_entry_of_the_gateway_it_passed(self):
        locked = [package("pigeon-a", "0.0.0", None, ["gate"]), package("gate", dependencies=["ring"]), package("ring")]
        _, hits, excused = self.run_walk(locked, gateways=[{1}, {1}], entries=[{"packages": ["openssl-src"]}, {"packages": ["ring"]}])
        self.assertEqual((hits, excused), ([], {(1, "ring")}))

    def test_a_package_that_only_has_the_gateway_name_is_not_the_gateway(self):
        # The gateway set holds a crates.io package; a git package of the same name is another index.
        locked = [package("pigeon-a", "0.0.0", None, ["gate 1.0.0 (git+https://x/gate)"]), package("gate", source="git+https://x/gate#" + "1" * 40, dependencies=["ring"]),
                  package("gate", source=CRATES_IO), package("ring")]
        edges = m.lock_edges(locked)
        self.assertEqual(edges[0], [1])
        _, hits, _ = m.walk(0, locked, edges, {0}, [{2}], [{"packages": ["ring"]}], lambda i: locked[i]["name"] == "ring")
        self.assertEqual(len(hits), 1)

    def test_a_git_dependency_entry_names_its_package_with_or_without_the_commit(self):
        # Cargo writes the commit after `#` in the entry; a hand-written lock may leave it out.
        for entry in ("gate 1.0.0 (git+https://x/gate#" + "1" * 40 + ")", "gate 1.0.0 (git+https://x/gate)"):
            locked = [package("pigeon-a", "0.0.0", None, [entry]), package("gate", source="git+https://x/gate#" + "1" * 40)]
            self.assertEqual(m.lock_edges(locked)[0], [1], entry)


class Exceptions(Fresh):
    LINE = "allow member=pigeon-store dependency=rusqlite feature=bundled-sqlcipher-vendored-openssl packages=openssl-src,openssl-sys"

    def read(self, text):
        return m.read_exceptions(self.write("crypto-exceptions.txt", text))

    def test_the_documented_entry_is_read_and_comments_and_blank_lines_are_ignored(self):
        entries = self.read(f"# note\n\n{self.LINE}\n")
        self.assertEqual([(e["member"], e["dependency"], e["feature"], e["packages"]) for e in entries],
                         [("pigeon-store", "rusqlite", "bundled-sqlcipher-vendored-openssl", ["openssl-src", "openssl-sys"])])
        self.assertEqual(entries[0]["line"], 3)

    def test_the_real_list_is_read(self):
        entries = m.read_exceptions(Path(m.__file__).parent / "crypto-exceptions.txt")
        self.assertEqual(len(entries), 7)

    def test_an_empty_or_absent_file_is_an_empty_list(self):
        self.assertEqual(self.read(""), [])
        self.assertEqual(m.read_exceptions(self.root / "absent.txt"), [])

    def test_keys_may_come_in_any_order(self):
        self.assertEqual(len(self.read("allow packages=ring feature=noise dependency=libp2p member=pigeon-net\n")), 1)

    def test_every_malformed_line_is_an_error_naming_the_line(self):
        bad = {
            "not a directive": "pigeon-store may use openssl",
            "unknown key": self.LINE + " reason=x",
            "repeated key": self.LINE + " member=pigeon-net",
            "word without equals": self.LINE + " stray",
            "missing key": "allow member=a dependency=b packages=ring",
            "empty value": "allow member= dependency=b feature=c packages=ring",
            "odd value": "allow member=a/b dependency=b feature=c packages=ring",
            "not a toolkit": "allow member=a dependency=b feature=c packages=rustls",
            "package twice": "allow member=a dependency=b feature=c packages=ring,ring",
            "empty package": "allow member=a dependency=b feature=c packages=ring,",
        }
        for name, line in bad.items():
            with self.assertRaises(m.Bad, msg=name) as caught:
                self.read(f"# first\n{line}\n")
            self.assertIn(":2:", str(caught.exception), name)

    def test_the_same_exception_twice_is_an_error(self):
        with self.assertRaises(m.Bad):
            self.read(f"{self.LINE}\n{self.LINE}\n")


class Ways(Fresh):
    """How a member can switch a gateway feature on."""

    def member(self, dependencies=(), features=None):
        return {"dependencies": list(dependencies), "features": features or {}}

    def dep(self, name="rusqlite", features=(), kind=None, rename=None):
        return {"name": name, "features": list(features), "kind": kind, "rename": rename, "req": "*"}

    def test_a_dependency_entry_with_the_feature_counts_in_every_kind(self):
        for kind in (None, "dev", "build"):
            ways = m.enabling_ways(self.member([self.dep(features=["bundled"], kind=kind)]), "rusqlite", "bundled")
            self.assertEqual(len(ways), 1, kind)

    def test_the_features_table_enables_a_feature_in_both_spellings_and_through_a_rename(self):
        package = self.member([self.dep(rename="sql")], {"a": ["rusqlite/bundled"], "b": ["rusqlite?/bundled"], "c": ["sql/bundled"], "d": ["sql?/bundled"], "e": ["other/bundled"], "f": ["sql/other"]})
        ways = m.enabling_ways(package, "rusqlite", "bundled")
        self.assertEqual(len(ways), 2, ways)  # only the key of a renamed entry (`sql`) forwards; `rusqlite/` does not

    def test_a_dependency_without_the_feature_is_not_a_way(self):
        self.assertEqual(m.enabling_ways(self.member([self.dep(features=["other"])]), "rusqlite", "bundled"), [])

    def test_a_features_table_that_is_not_an_object_or_a_list_is_an_error(self):
        with self.assertRaises((AttributeError, m.Bad)):
            m.enabling_ways({"dependencies": [], "features": []}, "rusqlite", "bundled")
        with self.assertRaises(m.Bad):
            m.enabling_ways(self.member([self.dep()], {"a": "rusqlite/bundled"}), "rusqlite", "bundled")


class Lints(Fresh):
    def test_a_lint_written_twice_under_two_spellings_is_an_error(self):
        with self.assertRaises(m.Bad):
            m.lints_of({"rust": {"unsafe-code": "deny", "unsafe_code": "deny"}}, "x")

    def test_spellings_are_read_as_cargo_reads_them(self):
        self.assertEqual(m.lints_of({"rust": {"unsafe-code": "deny"}, "clippy": {"pedantic": {"level": "warn", "priority": -1}}}, "x"),
                         {("rust", "unsafe_code"): "deny", ("clippy", "pedantic"): {"level": "warn", "priority": -1}})


class CargoConfigs(Fresh):
    """Cargo configuration of the tree: no source replacement, no `paths`, no getrandom backend cfg (ADR 0029)."""

    def check(self, relative, text):
        self.write(relative, text)
        m.violations.clear()
        m.check_cargo_configs(self.root)
        return m.violations

    def test_a_harmless_configuration_is_counted_and_passes(self):
        self.assertEqual(self.check(".cargo/config.toml", "[term]\nquiet = false\n"), [])
        self.assertEqual(m.counts["config files"], 1)

    def test_the_backend_cfg_is_refused_in_every_spelling_and_place(self):
        flag = f'"--cfg", "{TOKEN}=\\"custom\\""'
        spellings = {
            "build rustflags": f"[build]\nrustflags = [{flag}]\n",
            "target rustflags": f"[target.wasm32-unknown-unknown]\nrustflags = [{flag}]\n",
            "env RUSTFLAGS": f'[env]\nRUSTFLAGS = "--cfg {TOKEN}=\\"custom\\""\n',
            "unicode escape": '[build]\nrustflags = ["--cfg", "getrandom\\u005fbackend=\\"custom\\""]\n',
            "a key": f'[env]\n{TOKEN} = "x"\n',
            "a comment": f"# {TOKEN}\n[term]\nquiet = false\n",
        }
        for name, text in spellings.items():
            for relative in (".cargo/config.toml", ".cargo/config", "crates/inner/.cargo/config.toml", "a/b/c/.cargo/config"):
                found = self.check(relative, text)
                self.assertEqual(len(found), 1, f"{name} in {relative}: {found}")
                self.assertIn(TOKEN, found[0])
                (self.root / relative).unlink()

    def test_a_source_replacement_and_a_paths_override_are_refused(self):
        for text, key in (('[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "vendor"\n', "source"), ('paths = ["vendor/x"]\n', "paths")):
            found = self.check(".cargo/config.toml", text)
            self.assertEqual(len(found), 1, found)
            self.assertIn(f"sets `{key}`", found[0])
            (self.root / ".cargo/config.toml").unlink()

    def test_no_folder_is_skipped(self):
        for folder in ("node_modules", "target", "fixtures/x", ".hidden"):
            found = self.check(f"{folder}/.cargo/config.toml", f'[env]\nX = "{TOKEN}"\n')
            self.assertEqual(len(found), 1, folder)
            (self.root / folder / ".cargo/config.toml").unlink()

    def test_a_link_that_leaves_the_tree_is_a_finding_and_a_link_inside_is_followed(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "config.toml").write_text(f'[env]\nX = "{TOKEN}"\n')
        (self.root / "a").mkdir()
        (self.root / "a/.cargo").symlink_to(outside.name)
        m.check_cargo_configs(self.root)
        self.assertEqual(len(m.violations), 1)
        self.assertIn("outside the tree", m.violations[0])
        m.violations.clear()
        (self.root / "a/.cargo").unlink()
        self.write("real/.cargo/config.toml", f'[env]\nX = "{TOKEN}"\n')
        (self.root / "b").mkdir()
        (self.root / "b/.cargo").symlink_to(self.root / "real/.cargo")
        m.check_cargo_configs(self.root)
        self.assertEqual(len(m.violations), 2)  # the real folder and the link to it

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root lists any directory")
    def test_a_folder_that_cannot_be_listed_is_an_error_not_a_skip(self):
        (self.root / "sealed").mkdir()
        (self.root / "sealed").chmod(0)
        self.addCleanup((self.root / "sealed").chmod, 0o700)
        with self.assertRaises(m.Bad):
            m.check_cargo_configs(self.root)

    def test_an_unreadable_configuration_is_an_error_not_a_pass(self):
        self.write(".cargo/config.toml", "[build\n")
        with self.assertRaises(m.Bad):
            m.check_cargo_configs(self.root)


class Members(Fresh):
    def test_a_workspace_without_members_is_an_error(self):
        with self.assertRaises(m.Bad):
            m.workspace_members({"packages": [], "workspace_members": []})

    def test_a_member_listed_twice_or_without_an_entry_is_an_error(self):
        one = {"id": "a 0.0.0 (path+file:///a)", "name": "a"}
        with self.assertRaises(m.Bad):
            m.workspace_members({"packages": [one], "workspace_members": [one["id"], one["id"]]})
        with self.assertRaises(m.Bad):
            m.workspace_members({"packages": [], "workspace_members": [one["id"]]})

    def test_a_member_outside_the_table_and_a_table_crate_that_is_not_a_member(self):
        m.check_membership({"pigeon-ghost": {}, "pigeon-proto": {}}, require_all=True)
        found = self.flagged("membership")
        self.assertIn("pigeon-ghost: workspace member is not in the allowed graph", " ".join(found))
        self.assertEqual(len(found), 1 + len(m.ALLOWED_EDGES) - 1)
        m.violations.clear()
        m.check_membership({"pigeon-proto": {}}, require_all=False)
        self.assertEqual(m.violations, [])


class MalformedMetadata(Fresh):
    """The output of `cargo metadata` in a shape the check does not expect ends the run with 2, never with a pass."""

    def run_check(self, metadata_text):
        self.write("Cargo.toml", '[workspace]\nmembers = []\n')
        self.write("Cargo.lock", 'version = 4\n\n[[package]]\nname = "pigeon-proto"\nversion = "0.0.0"\n')
        self.write("metadata.json", metadata_text)
        fake = self.write("fake-cargo", '#!/bin/sh\ncat "$(dirname "$0")/metadata.json"\n')
        fake.chmod(0o755)
        env = {"PATH": "/usr/bin:/bin", "CARGO": str(fake)}
        return subprocess.run([sys.executable, "-I", "-B", m.__file__, "--root", str(self.root)], capture_output=True, text=True, env=env, check=False)

    def package(self, **changes):
        entry = {"id": "a 0.0.0 (path+file:///a)", "name": "pigeon-proto", "version": "0.0.0", "source": None, "dependencies": [],
                 "features": {}, "manifest_path": str(self.root / "crates/proto/Cargo.toml")}
        return {**entry, **changes}

    def test_the_well_formed_shape_passes_so_the_odd_ones_below_fail_for_their_own_reason(self):
        package = self.package()
        run = self.run_check(json.dumps({"packages": [package], "workspace_members": [package["id"]]}))
        self.assertEqual(run.returncode, 0, f"{run.stdout}{run.stderr}")

    def test_every_odd_shape_is_an_error(self):
        dependency = {"name": "serde", "source": None, "kind": None, "rename": None, "optional": False, "features": [],
                      "uses_default_features": True, "target": None, "req": "*", "path": None}
        odd = {
            "dependencies null": self.package(dependencies=None),
            "kind not a string": self.package(dependencies=[{**dependency, "kind": 1}]),
            "rename not a string": self.package(dependencies=[{**dependency, "rename": 5}]),
            "path not a string": self.package(dependencies=[{**dependency, "path": 5}]),
            "name missing": self.package(dependencies=[{key: value for key, value in dependency.items() if key != "name"}]),
            "version missing": {key: value for key, value in self.package().items() if key != "version"},
        }
        for name, package in odd.items():
            text = json.dumps({"packages": [package], "workspace_members": [package["id"]]})
            run = self.run_check(text)
            self.assertEqual(run.returncode, 2, f"{name}: {run.stdout}{run.stderr}")
            self.assertIn("metadata check: error", run.stderr, name)

    def test_cut_off_or_empty_output_is_an_error(self):
        for name, text in {"cut off": '{"packages": [', "empty": "", "no members key": '{"packages": []}', "not an object": "[]"}.items():
            run = self.run_check(text)
            self.assertEqual(run.returncode, 2, f"{name}: {run.stdout}{run.stderr}")


class KeyAdapter(Fresh):
    """The key adapter `pigeon-keys` (ADR 0004): the only member with an edge to the five libsignal packages, in every
    dependency kind. Its doctest row is held by `the_key_adapter_keeps_the_workspace_lints_plus_the_api_forbids_and_no_doctest`
    of tools/guards/tests/metadata_check.rs, on a real fixture workspace."""

    LIBSIGNAL = ("libsignal-protocol", "libsignal-core", "libsignal-account-keys", "signal-crypto", "spqr")

    def member(self, name, dependencies=()):
        folder = name.removeprefix("pigeon-")
        return {"name": name, "dependencies": list(dependencies), "features": {},
                "manifest_path": str(self.root / f"crates/{folder}/Cargo.toml")}

    def dependency(self, name, kind=None):
        return {"name": name, "source": "git+https://github.com/signalapp/libsignal", "kind": kind, "rename": None,
                "optional": False, "features": [], "uses_default_features": True, "target": None, "req": "*", "path": None}

    def test_the_adapter_names_no_other_cryptographic_library_but_subtle(self):
        # `sha2` and `aes-gcm` are RustCrypto crates outside the adapter's list: refused in normal and dev kind; `subtle`
        # is the one non-libsignal library the adapter may name.
        for package, refused in (("sha2", True), ("aes-gcm", True), ("subtle", False)):
            for kind in (None, "dev"):
                m.violations.clear()
                m.check_dependencies({"pigeon-keys": self.member("pigeon-keys", [self.dependency(package, kind)])})
                found = [line for line in self.flagged("crypto") if line.startswith("[crypto] pigeon-keys:") and package in line]
                self.assertEqual(bool(found), refused, f"pigeon-keys -> {package} ({kind}): {m.violations}")

    def test_only_the_adapter_names_a_libsignal_package_in_every_kind(self):
        for package in self.LIBSIGNAL:
            for kind in (None, "dev", "build"):
                m.violations.clear()
                m.check_dependencies({"pigeon-keys": self.member("pigeon-keys", [self.dependency(package, kind)])})
                self.assertEqual([line for line in m.violations if package in line], [], f"pigeon-keys -> {package} ({kind})")
                for name in ("pigeon-crypto", "pigeon-core"):
                    m.violations.clear()
                    m.check_dependencies({name: self.member(name, [self.dependency(package, kind)])})
                    self.assertTrue(any(package in line and name in line for line in m.violations), f"{name} -> {package} ({kind}) passed")


class Exit(unittest.TestCase):
    def test_a_missing_argument_is_an_error(self):
        with self.assertRaises(m.Bad):
            m.main([])
        with self.assertRaises(m.Bad):
            m.main(["--root"])

    def test_the_tables_flag_prints_and_succeeds(self):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(m.main(["--print-tables"]), 0)
        self.assertIn("ALLOWED_EDGES", printed.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=1)
