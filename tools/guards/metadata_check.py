#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The dependency-policy metadata check of `just guards` (spec 2.2, ADR 0004 sections 3, 6, 9, 11).

cargo-deny holds what it can (wrappers, feature sets, sources, duplicates: `deny.toml`). This
script holds the rest, because cargo-deny cannot: it ignores the dependency kind and a rename,
matches exact names (no globs), reads no manifest lints, and has no per-member closure walk.
Python 3 standard library only, run as `python3 -I -B` by the `pigeon-guards` binary, from the
guard crate, never from the tree under check.

  metadata_check.py --root <workspace root> [--require-all-members]
  metadata_check.py --print-tables            (the tables as JSON, for tests/adr_graph.rs)

Exit 0: every rule holds. 1: violations (listed on stderr). 2: malformed or missing input.
"""
import fnmatch, hashlib, json, os, subprocess, sys, tomllib
from collections import deque
from pathlib import Path


def table(text):
    """`name: item item` lines as {name: [items]}."""
    return {k.strip(): v.split() for k, v in (line.split(":") for line in text.strip().splitlines())}


CRYPTO_CRATE, PLATFORM_CRATE, WIN32_CRATE, CODEC_CRATE, FSIO_CRATE, SECRET_BUS_CRATE = "pigeon-crypto", "pigeon-platform", "pigeon-win32", "pigeon-image", "pigeon-fsio", "pigeon-secret-bus"
# The key adapter (ADR 0004 section 3): the only member that names the libsignal packages, in any kind, and of the
# other cryptographic libraries only `subtle`. Its lints table is the workspace one plus the API forbids.
KEYS_CRATE = "pigeon-keys"
LIBSIGNAL_PACKAGES = ("libsignal-protocol", "libsignal-core", "libsignal-account-keys", "signal-crypto", "spqr")
KEYS_CRYPTO_LIBRARIES = LIBSIGNAL_PACKAGES + ("subtle",)
# The primitive layer (ADR 0004 section 3): the same lints table, and of the cryptographic libraries only the hash, MAC, KDF and
# password-hash crates, and `subtle`.
PRIMITIVES_CRATE = "pigeon-crypto-primitives"
API_LEAVES = {KEYS_CRATE: KEYS_CRYPTO_LIBRARIES, PRIMITIVES_CRATE: ("argon2", "hkdf", "hmac", "sha2", "subtle")}
KEYS_EXTRA_LINTS = [("rust", "unnameable_types"), ("rust", "private_interfaces"), ("rust", "private_bounds"), ("clippy", "pub_use")]
EXCEPTIONS_PATH = "tools/guards/crypto-exceptions.txt"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
GETRANDOM_BACKEND = b"getrandom_backend"
ALLOWED_EDGES = table("""
pigeon-proto:
pigeon-platform: pigeon-win32 pigeon-fsio pigeon-secret-bus pigeon-key-protection-charter
pigeon-win32:
pigeon-fsio:
pigeon-secret-bus:
pigeon-image:
pigeon-crypto-base: pigeon-platform
pigeon-keys: pigeon-crypto-base
pigeon-crypto-primitives: pigeon-crypto-base pigeon-keys pigeon-platform
pigeon-crypto: pigeon-proto pigeon-platform pigeon-crypto-base pigeon-node-charter pigeon-store-charter pigeon-directory-charter pigeon-keys pigeon-crypto-primitives pigeon-key-protection-charter
pigeon-store: pigeon-crypto pigeon-proto pigeon-platform pigeon-core pigeon-sqlcipher pigeon-store-charter pigeon-key-protection-charter
pigeon-sqlcipher: pigeon-crypto
pigeon-net: pigeon-proto
pigeon-core: pigeon-crypto pigeon-proto pigeon-image
pigeon-new-device: pigeon-crypto pigeon-proto pigeon-core
pigeon-key-protection: pigeon-core pigeon-crypto pigeon-proto pigeon-store pigeon-platform pigeon-key-protection-charter
pigeon-sdk: pigeon-core pigeon-crypto pigeon-proto pigeon-store pigeon-platform pigeon-new-device pigeon-key-protection pigeon-directory
pigeon-libp2p-client: pigeon-sdk pigeon-core pigeon-crypto pigeon-proto pigeon-net pigeon-platform
pigeon-client: pigeon-sdk pigeon-platform
pigeon-cli: pigeon-sdk pigeon-libp2p-client pigeon-platform
pigeon-sdk-node: pigeon-sdk
pigeon-node: pigeon-proto pigeon-crypto pigeon-net pigeon-platform pigeon-node-charter
pigeon-node-charter:
pigeon-store-charter:
pigeon-key-protection-charter:
pigeon-directory-charter:
pigeon-directory: pigeon-crypto pigeon-directory-charter
pigeon-test-support:
""")
# (crate, dependency, feature): allowed only as a dev-dependency with exactly that feature; "" is no feature.
DEV_ONLY_EDGES = [("pigeon-crypto", "pigeon-crypto", "test-support"), ("pigeon-crypto-primitives", "pigeon-crypto-primitives", "test-support"), ("pigeon-cli", "pigeon-crypto", "test-support"), ("pigeon-client", "pigeon-crypto", "test-support"), ("pigeon-sdk", "pigeon-sdk", "test-support"), ("pigeon-key-protection", "pigeon-key-protection", "test-support"), ("pigeon-secret-bus", "pigeon-secret-bus", "test-support"), ("pigeon-store", "pigeon-store", "test-support"), ("pigeon-sqlcipher", "pigeon-platform", "test-support"), ("pigeon-keys", "pigeon-crypto-primitives", ""), ("pigeon-libp2p-client", "pigeon-store", "")] + [(f"pigeon-{crate}", "pigeon-test-support", "") for crate in ("cli", "crypto", "directory", "fsio", "key-protection", "libp2p-client", "platform", "sdk", "sqlcipher", "store")]
# Test harnesses: a dev-dependency only, so no product build contains them.
TEST_HARNESS = "proptest trybuild wasm-bindgen-test".split()
CRYPTO_PATTERNS = """libsignal-* openmls* libcrux* hpke hpke-rs* snow aes* chacha20* xchacha20* salsa20 xsalsa20poly1305
poly1305 ghash polyval hmac* cipher aead universal-hash crypto_box crypto_secretbox ed25519* x25519* curve25519* ed448* x448
p256 p384 p521 k256 ecdsa elliptic-curve rsa signature ml-kem ml-dsa module-lattice kyber* pqcrypto* secp256k1* sha1* sha-1
sha2* sha3* shake* md5 md-5 blake2* blake3 digest hkdf ripemd keccak tiny-keccak argon2* scrypt pbkdf2 bcrypt crypto-common
crypto-bigint subtle der spki sec1 pkcs* x509* rcgen ring rustls* tokio-rustls hyper-rustls openssl* boring* aws-lc*
native-tls tokio-native-tls sodiumoxide libsodium-sys* wolfssl* mbedtls* botan* nettle* gnutls* bssl* s2n-tls* oqs*
secp256k1-sys blst orion libp2p-noise libp2p-tls""".split()
CODEC_PATTERNS = """image-webp zenwebp webpkit png zune-* jpeg-* flate2 miniz_oxide image webp libwebp* turbojpeg* webp-animation
mozjpeg* lodepng png-* webp-sys gif qoi tiff bmp ravif rav1e avif-* libavif* dav1d* libheif* jpegxl* oxipng pngquant""".split()
TRANSITIVE_CRYPTO_PATTERNS = """openssl* boring* aws-lc* ring wolfssl* mbedtls* botan* nettle* gnutls* bssl* s2n-tls* pqcrypto*
oqs* secp256k1-sys blst native-tls libsodium-sys* sodiumoxide""".split()
# A package whose `links` key names one of these is a toolkit whatever its name (a renamed fork).
TOOLKIT_LINKS = "openssl crypto ssl sqlcipher aws_lc* ring_core* boringssl* wolfssl* mbedtls* sodium*".split()
CRYPTO_ALLOWED_RENAMES = [("rand09", "rand"), ("getrandom02", "getrandom"), ("getrandom03", "getrandom"), ("getrandom04", "getrandom")]
CRYPTO_RAND_SERIES = ("0", "9")  # no other member names rand: the cargo-deny rows of deny.toml (ADR 0013 section 3.8)
WIN32_SYS_FEATURES = """Win32_Foundation Win32_Security Win32_Security_Authorization Win32_Storage_FileSystem Win32_System_Console
Win32_System_Diagnostics_Debug Win32_System_ErrorReporting Win32_System_Kernel Win32_System_SystemInformation
Win32_System_Threading""".split()
WIN32_EXTRA_LINTS = [("clippy", "undocumented_unsafe_blocks"), ("clippy", "multiple_unsafe_ops_per_block")]
# A reviewed copy of a registry crate kept in the repository: every file pinned (sha256sum lines).
VENDORED_PACKAGES = [{"name": "yamux", "version": "0.14.1", "directory": "vendor/yamux", "files": """
ebfd4e8bbb57a0418243279fd0d941b1e630c67c7dc7f11ec9ed4f7f66e89c93  .cargo_vcs_info.json
9101426ac614c0a0db63377608944bab0be6256ad5804c85860b24efb7e8c0e5  Cargo.lock
47a0c4c58c40a901bf6a23b63c5ab984cded75a55adea2447d3c3af803934e4c  Cargo.toml
84d8992bd55a71452c30baf7186758d0cc4df2435e74282d2096e9ebe7f7d486  Cargo.toml.orig
80a5601aa09c1e3e9d6c8544c94e8a86915485c1090f47db099554229d0d7a65  PIGEON-PATCH.md
121d7b744ab82c08aaa58abdd72fe069f5dd554fbc4e158cb64c4df7575a2023  src/chunks.rs
ff2b7ce85b0b79e47f4f946397ed3bcb09f4a2e2b94e3516dfbc92e3d90b4eae  src/connection.rs
7f1fdd37e7cb51a8220f8faeadeabdb1a01cc4656b5d88523bbb8442e75e347c  src/connection/cleanup.rs
659d7433d423c4b6ccc97071587f9c63d57db51fa9bd14c0a1e9d04132da3003  src/connection/closing.rs
793603ab729251e808ab064fe035c1e230016bd4eee7df7c140bb48a875571ea  src/connection/rtt.rs
ac207765b313c2943064b02a9b4794817eebe1fca15ae4243e2b1b5ba58ecca7  src/connection/stream.rs
5b064b9f1fe334098f3d9db54cb8821088a247cebac0c798e0c3f0fba1231711  src/connection/stream/flow_control.rs
9ebcd796001dabcab181f48ab6d8b725be6df16265168ece5fd6517bf51c7255  src/error.rs
b01b0080e2e9ff68e5ca965d47a7e9ad624b8fe538d1baaa76128c9988d45dde  src/frame.rs
29cde8cc50a78dfc7dc6e55a5f46ff3f0218df97d9bca61089a2938361e35480  src/frame/header.rs
695651d7154a3e5dfb57b12ad2bb834485c3d61b0710a735715cd8a3dd92cecd  src/frame/io.rs
5248522bddd45f9363f2435670273da05a4a05a7df4164083427a562d51bf694  src/lib.rs
d9a1a6907eecca411f91f5d29bc061aab9a68a76f8f0207051c2e53c8e275f46  src/tagged_stream.rs"""}]
TABLES = ("ALLOWED_EDGES DEV_ONLY_EDGES TEST_HARNESS CRYPTO_PATTERNS CODEC_PATTERNS TRANSITIVE_CRYPTO_PATTERNS TOOLKIT_LINKS "
          "CRYPTO_ALLOWED_RENAMES WIN32_SYS_FEATURES WIN32_EXTRA_LINTS").split()

violations = []
counts = dict.fromkeys(("members", "declared dependencies", "lock packages", "closure visits", "manifests", "config files"), 0)


class Bad(Exception):
    """Malformed or missing input: exit 2, never a pass."""


def flag(rule, crate, text):
    violations.append(f"[{rule}] {crate}: {text}")


def matches(patterns, name):
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def real(path):
    return os.path.realpath(path)


def read_bytes(path):
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise Bad(f"cannot read {path}: {error}") from error


def read_toml(path):
    try:
        return tomllib.loads(read_bytes(path).decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise Bad(f"{path}: not valid TOML: {error}") from error


def kind_of(dependency):
    kind = dependency.get("kind")
    if kind not in (None, "dev", "build"):
        raise Bad(f"a dependency of `{dependency.get('name')}` has the kind {kind!r}, not null, dev or build")
    return kind or "normal"


def strings(value, what):
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Bad(f"{what} is not a list of strings: {value!r}")
    return value


def cargo_metadata(root):
    command = [os.environ.get("CARGO", "cargo"), "metadata", "--format-version", "1", "--locked", "--offline", "--all-features",
               "--manifest-path", str(root / "Cargo.toml")]
    try:
        run = subprocess.run(command, capture_output=True, text=True, cwd=root, check=False)
    except OSError as error:
        raise Bad(f"cannot run cargo metadata: {error}") from error
    if run.returncode:
        raise Bad(f"cargo metadata failed for {root}:\n{run.stderr}")
    return json.loads(run.stdout)


def workspace_members(metadata):
    by_id = {package["id"]: package for package in metadata["packages"]}
    members, seen = {}, set()
    for ident in metadata["workspace_members"]:
        if ident in seen or ident not in by_id:
            raise Bad(f"workspace member {ident} is listed twice or has no package entry")
        seen.add(ident)
        name = by_id[ident]["name"]
        if name in members:
            raise Bad(f"two workspace members are named {name}")
        members[name] = by_id[ident]
    if not members:
        raise Bad("no workspace members found: nothing to check")
    return members


def check_membership(members, require_all):
    for name in members:
        if name not in ALLOWED_EDGES:
            flag("membership", name, "workspace member is not in the allowed graph (ALLOWED_EDGES of metadata_check.py)")
    for name in ALLOWED_EDGES if require_all else ():
        if name not in members:
            flag("membership", name, "crate of spec 2.1 is not a workspace member")


def series_ok(requirement, series):
    """One `^`, `~` or `=` requirement (or a bare one) inside `series` (major, minor), nothing wider."""
    text = requirement.strip()
    text = next((text[1:] for sign in "^~=" if text.startswith(sign)), text).lstrip()
    parts = text.split(".")
    patch = parts[2].split("-")[0].split("+")[0] if len(parts) > 2 else "0"
    return len(parts) <= 3 and tuple(parts[:2]) == series and patch.isdigit()


def check_dependencies(members):
    directories = {name: real(Path(package["manifest_path"]).parent) for name, package in members.items()}
    for name, package in members.items():
        allowed = ALLOWED_EDGES.get(name, [])
        for dep in package["dependencies"]:
            counts["declared dependencies"] += 1
            dep_name, kind, alias = dep["name"], kind_of(dep), dep.get("rename")
            if not isinstance(dep_name, str) or not isinstance(alias, (str, type(None))):
                raise Bad(f"{name}: a dependency has a name or a rename that is not a string: {dep_name!r}, {alias!r}")
            as_alias = f" (as `{alias}`)" if alias else ""
            if (dep_name in ALLOWED_EDGES or dep_name in members or dep_name.startswith("pigeon-")) and dep_name not in allowed:
                feature = next((f for c, d, f in DEV_ONLY_EDGES if (c, d) == (name, dep_name)), None)
                features = strings(dep["features"], "dependency features")
                if feature is None:
                    flag("direction", name, f"depends on {dep_name} ({kind}), against spec 2.2; allowed: [{', '.join(allowed)}]")
                elif not (kind == "dev" and not dep.get("target") and features == ([feature] if feature else [])):
                    flag("direction", name, f"depends on {dep_name} ({kind}, features [{', '.join(features)}]): ADR 0004 section 9 allows this edge only under [dev-dependencies] with features = {json.dumps([feature] if feature else [])}")
            if dep.get("path") and directories.get(dep_name) != real(dep["path"]):
                flag("path-dep", name, f"path dependency on {dep_name} ({kind}) at {dep['path']}, which is not a workspace member: only members may be path dependencies (no local helpers, no spike code)")
            if dep_name in LIBSIGNAL_PACKAGES and name != KEYS_CRATE:
                flag("key-adapter", name, f"depends on {dep_name}{as_alias} ({kind}); only {KEYS_CRATE} may (ADR 0004 section 3)")
            if name != CRYPTO_CRATE and matches(CRYPTO_PATTERNS, dep_name) and dep_name not in API_LEAVES.get(name, ()):
                flag("crypto", name, f"depends on cryptographic library {dep_name}{as_alias} ({kind}); only {CRYPTO_CRATE} may (spec 2.2)")
            if name != CODEC_CRATE and matches(CODEC_PATTERNS, dep_name):
                flag("codec-dependency", name, f"depends on image-codec library {dep_name}{as_alias} ({kind}); only {CODEC_CRATE} may (ADR 0017 section 4)")
            if dep_name in TEST_HARNESS and kind != "dev":
                flag("test-harness", name, f"depends on test harness {dep_name}{as_alias} ({kind}); only [dev-dependencies] may (ADR 0004 section 6)")
            if name in (CRYPTO_CRATE, KEYS_CRATE) and dep_name == "rand" and not series_ok(dep["req"], CRYPTO_RAND_SERIES):
                flag("crypto-rand", name, f"Cargo.toml: depends on rand `{dep['req']}`{as_alias} ({kind}); ADR 0001 rule 9 lets {CRYPTO_CRATE} name only rand 0.9 (the workspace key `rand09`; one `^`, `~` or `=` requirement in that series)")
            if name in (CRYPTO_CRATE, KEYS_CRATE) and alias and (alias, dep_name) not in CRYPTO_ALLOWED_RENAMES:
                flag("crypto-rename", name, f"Cargo.toml: renames {dep_name} as `{alias}` ({kind}); {CRYPTO_CRATE} may rename only {', '.join(f'`{a}` = {p}' for a, p in CRYPTO_ALLOWED_RENAMES)}: its public-inventory test finds libsignal by crate name, which an alias hides")
            if dep.get("target") and name not in (PLATFORM_CRATE, WIN32_CRATE, FSIO_CRATE, SECRET_BUS_CRATE):
                flag("platform-cfg", name, f"Cargo.toml: target-specific dependency {dep_name} ({kind}) under [target.'{dep['target']}'] (spec 2.2: platform differences go in {PLATFORM_CRATE})")


def tree_digests(directory, prefix=""):
    """`sha256sum` lines of every regular file below `directory`; `non-regular  <path>` for anything else, never followed."""
    found = set()
    try:
        entries = list(os.scandir(directory))
    except OSError as error:
        raise Bad(f"cannot list {directory}: {error}") from error
    for entry in entries:
        shown = prefix + entry.name
        if entry.is_symlink():
            found.add(f"non-regular  {shown}")
        elif entry.is_dir(follow_symlinks=False):
            found |= tree_digests(entry.path, shown + "/")
        elif entry.is_file(follow_symlinks=False):
            found.add(f"{hashlib.sha256(read_bytes(entry.path)).hexdigest()}  {shown}")
        else:
            found.add(f"non-regular  {shown}")
    return found


def vendored_problems(row, root, metadata):
    directory = root / row["directory"]
    bound = [real(Path(p["manifest_path"]).parent) for p in metadata["packages"]
             if (p["name"], p["version"]) == (row["name"], row["version"]) and p.get("source") is None]
    problems = [f"cargo metadata does not bind it to {row['directory']} alone"] if bound != [real(directory)] else []
    listed = set(row["files"].strip().splitlines())
    return problems + [f"the tree and the reviewed list differ at `{line}` (sha256, path)" for line in sorted(tree_digests(directory) ^ listed)]


def check_local_packages(root, members, locked, metadata, require_all):
    local = {(p["name"], p["version"]) for p in locked if "source" not in p}
    for name, package in members.items():
        if (name, package["version"]) not in local:
            raise Bad(f"Cargo.lock does not list workspace member {name} {package['version']} as a local package: the lock is stale")
    for row in VENDORED_PACKAGES:
        if require_all and (row["name"], row["version"]) not in local and (root / row["directory"]).is_dir():
            raise Bad(f"vendored row {row['name']}: its directory has no local package in Cargo.lock; remove one")
    for package in locked:
        key = (package["name"], package["version"])
        if "source" in package or (key[0] in members and members[key[0]]["version"] == key[1]):
            continue
        row = next((r for r in VENDORED_PACKAGES if (r["name"], r["version"]) == key), None)
        if row is None:
            flag("local-package", key[0], f"Cargo.lock: local package {key[0]} {key[1]} (no source) is not a workspace member: a path dependency, [patch] or [replace] entry points at local code that no guard scans")
        for problem in vendored_problems(row, root, metadata) if row else ():
            flag("local-package", key[0], f"Cargo.lock: vendored package {key[0]} {key[1]} at {row['directory']}: {problem}")


def read_exceptions(path):
    """The entries of crypto-exceptions.txt (`allow member=… dependency=… feature=… packages=a,b`); an absent file is empty."""
    entries = []
    if not path.exists():
        return entries
    for number, raw in enumerate(read_bytes(path).decode("utf-8").splitlines(), 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        where = f"{path}:{number}: crypto exception list"
        words = text.split()
        if words[0] != "allow":
            raise Bad(f"{where}: expected `allow member=… dependency=… feature=… packages=…`, found `{text}`")
        keys = {}
        for word in words[1:]:
            key, sign, value = word.partition("=")
            if not sign or key not in ("member", "dependency", "feature", "packages") or key in keys:
                raise Bad(f"{where}: unknown key, repeated key or bad word `{word}`")
            if not value or not all(c.isascii() and (c.isalnum() or c in "-_." or (key == "packages" and c == ",")) for c in value):
                raise Bad(f"{where}: bad value `{value}` for `{key}`")
            keys[key] = value
        if len(keys) != 4:
            raise Bad(f"{where}: missing key(s): {', '.join(k for k in ('member', 'dependency', 'feature', 'packages') if k not in keys)}")
        keys["packages"] = keys["packages"].split(",")
        for package in keys["packages"]:
            if not package or not matches(TRANSITIVE_CRYPTO_PATTERNS, package) or keys["packages"].count(package) > 1:
                raise Bad(f"{where}: `{package}` is not a native cryptographic toolkit the rule walks for, or is listed twice, so there is nothing to allow")
        if any((e["member"], e["dependency"], e["feature"]) == tuple(keys[k] for k in ("member", "dependency", "feature")) for e in entries):
            raise Bad(f"{where}: the same exception is listed twice")
        entries.append({**keys, "line": number, "where": where})
    return entries


def lock_edges(locked):
    edges = []
    for owner in locked:
        targets = []
        for entry in strings(owner.get("dependencies", []), "lock dependencies"):
            name, _, rest = entry.partition(" ")
            version, _, source = rest.partition(" ")
            found = [i for i, p in enumerate(locked) if p["name"] == name and (not version or p["version"] == version)
                     and (not source or p.get("source", "").partition("#")[0] == source.strip("()").partition("#")[0])]
            if len(found) != 1:
                raise Bad(f"Cargo.lock: {owner['name']} {owner['version']} lists the dependency `{entry}`, which names {len(found)} packages")
            targets.append(found[0])
        edges.append(targets)
    return edges


def walk(start, locked, edges, member_ids, gateways, entries, toolkit):
    """Breadth-first closure of one member; states are (package, gateways passed). Returns visits, hits, excused."""
    first = (start, frozenset())
    parents, queue, hits, excused, visits = {first: None}, deque([first]), [], set(), 0
    while queue:
        state = queue.popleft()
        visits += 1
        for target in edges[state[0]]:
            if target in member_ids:
                continue
            entered = state[1] | {i for i, gateway in enumerate(gateways) if target in gateway}
            following = (target, entered)
            if following in parents:
                continue
            parents[following] = state
            if toolkit(target):
                listing = [i for i in entered if locked[target]["name"] in entries[i]["packages"]]
                excused |= {(i, locked[target]["name"]) for i in listing}
                if not listing:
                    path, node = [], following
                    while node:
                        path.append(locked[node[0]]["name"])
                        node = parents[node]
                    hits.append((target, path[::-1]))
                    continue
            queue.append(following)
    return visits, hits, excused


def enabling_ways(package, dependency, feature):
    """How a member enables `feature` of `dependency`: a dependency entry, or a [features] value `key/feature`, `key?/feature`."""
    ways, keys = [], set()
    for dep in package["dependencies"]:
        if dep["name"] == dependency:
            keys.add(dep.get("rename") or dependency)
            if feature in strings(dep["features"], "dependency features"):
                ways.append(f"enables feature `{feature}` of {dependency} ({kind_of(dep)})")
    for name, values in package["features"].items():
        ways += [f"feature `{name}` of [features] enables `{text}` (feature `{feature}` of {dependency})"
                 for text in strings(values, f"features.{name}") if any(text in (f"{k}/{feature}", f"{k}?/{feature}") for k in keys)]
    return ways


def check_transitive(root, members, locked, metadata):
    path = root / EXCEPTIONS_PATH
    entries = read_exceptions(path)
    edges = lock_edges(locked)
    member_ids = {i for i, p in enumerate(locked) if "source" not in p and p["name"] in members}
    links = {(p["name"], p["version"], p.get("source")): p.get("links") for p in metadata["packages"]}

    def toolkit(index):
        package = locked[index]
        link = links.get((package["name"], package["version"], package.get("source")))
        return matches(TRANSITIVE_CRYPTO_PATTERNS, package["name"]) or bool(link and matches(TOOLKIT_LINKS, link))

    gateways = []
    for entry in entries:
        member, where = members.get(entry["member"]), entry["where"]
        if entry["member"] == CRYPTO_CRATE or member is None:
            raise Bad(f"{where}: `{entry['member']}` is not a workspace member, or needs no exception")
        if not any(d["name"] == entry["dependency"] and kind_of(d) == "normal" and entry["feature"] in d["features"] for d in member["dependencies"]):
            raise Bad(f"{where}: {entry['member']} has no normal dependency on `{entry['dependency']}` with the feature `{entry['feature']}` (a dev or build dependency does not count)")
        for package in entry["packages"]:
            if not any(p["name"] == package for p in locked):
                raise Bad(f"{where}: `{package}` is not a package of Cargo.lock")
        start = next((i for i in member_ids if locked[i]["name"] == entry["member"]), None)
        gateway = {t for t in edges[start] if locked[t]["name"] == entry["dependency"] and locked[t].get("source") == CRATES_IO}
        if not gateway:
            raise Bad(f"{where}: the lock entry of {entry['member']} names no crates.io package `{entry['dependency']}` (the gateway must come from {CRATES_IO})")
        gateways.append(gateway)
    used = set()
    for name, package in members.items():
        start = next(i for i in member_ids if locked[i]["name"] == name)
        if name != CODEC_CRATE:  # ADR 0017 section 2.8: no codec library below any other member (the walk never enters pigeon-image)
            _, hits, _ = walk(start, locked, edges, member_ids, [], [], lambda i: matches(CODEC_PATTERNS, locked[i]["name"]))
            for target, route in {locked[t]["name"]: (t, r) for t, r in reversed(hits) if len(r) > 2}.values():  # a direct one is `codec-dependency`
                flag("transitive-codec", name, f"Cargo.lock: image-codec library {locked[target]['name']} {locked[target]['version']} is in the dependency closure ({' -> '.join(route)}); only {CODEC_CRATE} may have one (ADR 0017 section 4)")
        if name == CRYPTO_CRATE:
            continue
        for dependency, feature in dict.fromkeys((e["dependency"], e["feature"]) for e in entries):
            same = [e for e in entries if (e["dependency"], e["feature"]) == (dependency, feature)]
            if all(e["member"] != name for e in same):
                for way in enabling_ways(package, dependency, feature):
                    flag("transitive-crypto", name, f"Cargo.toml: {way}, which links {', '.join(sorted({p for e in same for p in e['packages']}))}; only {', '.join(sorted({e['member'] for e in same}))} may (ADR 0004 section 6, {EXCEPTIONS_PATH})")
        visits, hits, excused = walk(start, locked, edges, member_ids, gateways, entries, toolkit)
        counts["closure visits"] += visits
        used |= {(i, name, package) for i, package in excused}
        for target, route in {locked[t]["name"]: (t, r) for t, r in reversed(hits)}.values():
            flag("transitive-crypto", name, f"Cargo.lock: native cryptographic toolkit {locked[target]['name']} {locked[target]['version']} is in the dependency closure ({' -> '.join(route)}); only {CRYPTO_CRATE} may have one, apart from the entries of {EXCEPTIONS_PATH} (ADR 0004 section 6)")
    for index, entry in enumerate(entries):
        for package in entry["packages"]:
            if (index, entry["member"], package) not in used:
                raise Bad(f"{entry['where']}: `{package}` is not reached below `{entry['dependency']}` from {entry['member']}: the entry is stale (remove it)")


def lint_name(name):
    return name.replace("-", "_")


def lints_of(manifest, where):
    """{(tool, lint): value} of a `lints` table; a name written twice (`unsafe-code`, `unsafe_code`) is an error."""
    flat = {}
    for tool, lints in manifest.items():
        for name, value in lints.items():
            if (tool, lint_name(name)) in flat:
                raise Bad(f"{where}: lint `{tool}::{name}` is set twice")
            flat[(tool, lint_name(name))] = value
    return flat


def check_lints(root, members, root_manifest):
    """ADR 0004 section 11: `unsafe_code` is forbid everywhere but the Win32 leaf; the leaf table differs by the ADR's lines only."""
    if WIN32_CRATE not in members:
        return
    workspace = lints_of(root_manifest.get("workspace", {}).get("lints", {}), "Cargo.toml [workspace.lints]")
    if workspace.get(("rust", "unsafe_code")) != "forbid":
        flag("unsafe-leaf", "(workspace)", "Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`; every member but the Win32 leaf inherits it (ADR 0004 section 11)")
    for name, package in members.items():
        manifest = read_toml(package["manifest_path"])
        counts["manifests"] += 1
        if name not in (WIN32_CRATE, *API_LEAVES) and manifest.get("lints") != {"workspace": True}:
            flag("unsafe-leaf", name, f"Cargo.toml: `lints` is {manifest.get('lints')!r}, not exactly `[lints] workspace = true`: the member would not inherit `unsafe_code = \"forbid\"` (ADR 0004 section 11: only the Win32 leaf has a lints table of its own)")
        if name in API_LEAVES:
            # The workspace table plus the API forbids.
            expected = {**workspace, **{extra: "forbid" for extra in KEYS_EXTRA_LINTS}}
            own = lints_of(manifest.get("lints", {}), f"{name} [lints]") if "workspace" not in manifest.get("lints", {}) else {}
            for key in sorted(expected.keys() | own.keys()):
                if own.get(key) != expected.get(key):
                    flag("key-adapter", name, f"Cargo.toml: lints table differs from the workspace one: `{key[0]}.{key[1]}` is {own.get(key)!r}, expected {expected.get(key)!r} (ADR 0004 section 3: the workspace table plus `forbid` of {', '.join(f'{t}::{n}' for t, n in KEYS_EXTRA_LINTS)})")
        if name == WIN32_CRATE:
            expected = {**workspace, ("rust", "unsafe_code"): "deny", **{extra: "deny" for extra in WIN32_EXTRA_LINTS}}
            own = lints_of(manifest.get("lints", {}), "pigeon-win32 [lints]") if "workspace" not in manifest.get("lints", {}) else {}
            for key in sorted(expected.keys() | own.keys()):
                if own.get(key) != expected.get(key):
                    flag("unsafe-leaf", name, f"Cargo.toml: lints table differs from the workspace one: `{key[0]}.{key[1]}` is {own.get(key)!r}, expected {expected.get(key)!r} (ADR 0004 section 11: `unsafe_code` is `deny`, `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are added, nothing else changes)")
            aliases = {"windows-sys"}
            for dep in members[name]["dependencies"]:
                if dep["name"] == "windows-sys":
                    aliases.add(dep.get("rename") or "windows-sys")
                    if sorted(strings(dep["features"], "features")) != sorted(WIN32_SYS_FEATURES):
                        flag("unsafe-leaf", name, f"Cargo.toml: windows-sys: {kind_of(dep)} dependency has features [{', '.join(sorted(dep['features']))}], the closed list is [{', '.join(sorted(WIN32_SYS_FEATURES))}] (ADR 0004 section 11, WIN32_SYS_FEATURES of metadata_check.py)")
            for feature, values in members[name]["features"].items():
                if any(value.split("/")[0].removesuffix("?").removeprefix("dep:") in aliases for value in strings(values, f"features.{feature}")):
                    flag("unsafe-leaf", name, f"Cargo.toml: windows-sys: feature `{feature}` turns on or forwards to `windows-sys`; the list is closed in the dependency entry (ADR 0004 section 11, WIN32_SYS_FEATURES of metadata_check.py)")


def string_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from string_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from string_values(item)


def inside(root, path):
    return os.path.commonpath([root, real(path)]) == str(root)


def check_key_adapter(members):
    """ADR 0004 section 3: the adapter's library has no doctest, a compilation that may name libsignal outside it; its
    five libsignal dependencies never carry `public = true`, which would make their types part of its API."""
    package = members.get(KEYS_CRATE)
    if package is None:
        return
    for target in package.get("targets", []):
        if "lib" in target.get("kind", []) and target.get("doctest"):
            flag("key-adapter", KEYS_CRATE, "Cargo.toml: the library has `doctest = true`; set `[lib] doctest = false` (ADR 0004 section 3)")
    # The manifest is the one cargo metadata read; a unit fixture that gives metadata alone has none to read.
    manifest = read_toml(package["manifest_path"]) if Path(package["manifest_path"]).exists() else {}
    for table in ("dependencies", "dev-dependencies", "build-dependencies"):
        for key, entry in manifest.get(table, {}).items():
            real_name = entry.get("package", key) if isinstance(entry, dict) else key
            if real_name in LIBSIGNAL_PACKAGES and isinstance(entry, dict) and entry.get("public"):
                flag("key-adapter", KEYS_CRATE, f"Cargo.toml: [{table}] {key} sets `public = true`: a libsignal type would become part of the adapter's API (ADR 0004 section 3)")


def check_cargo_configs(root):
    """Every `.cargo/config(.toml)` of the tree, none skipped: no source replacement, no `paths`, no getrandom backend cfg.
    A link is followed only to a place inside the tree; one that leaves it is a finding."""
    def unreadable(error):
        raise Bad(f"cannot list {error.filename}: {error.strerror}")

    for folder, directories, files in os.walk(root, onerror=unreadable):
        for name in directories + files:
            if name != ".cargo" or not os.path.isdir(os.path.join(folder, name)):
                continue
            for config in ("config", "config.toml"):
                path = os.path.join(folder, name, config)
                where = os.path.relpath(path, root)
                if not os.path.lexists(path):
                    continue
                if not inside(root, path):
                    flag("cargo-config", where, "is a link to a place outside the tree: cargo reads it, the check does not")
                    continue
                counts["config files"] += 1
                raw, parsed = read_bytes(path), read_toml(path)
                if GETRANDOM_BACKEND in raw or any(GETRANDOM_BACKEND.decode() in text for text in string_values(parsed)):
                    flag("cargo-config", where, "names `getrandom_backend`: a getrandom backend cfg swaps the OS random source (ADR 0013 section 3.1, ADR 0029)")
                for key in ("source", "paths"):
                    if key in parsed:
                        flag("cargo-config", where, f"sets `{key}`: a source replacement or paths override keeps the crates.io source ids in the lock while the build compiles local code (ADR 0029)")


def main(arguments):
    if arguments == ["--print-tables"]:
        print(json.dumps({name: globals()[name] for name in TABLES}, indent=1))
        return 0
    require_all = "--require-all-members" in arguments
    rest = [a for a in arguments if a != "--require-all-members"]
    if len(rest) != 2 or rest[0] != "--root":
        raise Bad("usage: metadata_check.py --root <workspace root> [--require-all-members] | --print-tables")
    root = Path(rest[1]).resolve()
    metadata = cargo_metadata(root)
    members = workspace_members(metadata)
    locked = read_toml(root / "Cargo.lock").get("package", [])
    root_manifest = read_toml(root / "Cargo.toml")
    counts["members"], counts["lock packages"] = len(members), len(locked)
    counts["manifests"] += 1
    for package in locked:
        if not isinstance(package.get("name"), str) or not isinstance(package.get("version"), str):
            raise Bad("Cargo.lock: a package without a name or a version")
    check_membership(members, require_all)
    check_dependencies(members)
    check_local_packages(root, members, locked, metadata, require_all)
    check_transitive(root, members, locked, metadata)
    check_lints(root, members, root_manifest)
    check_key_adapter(members)
    check_cargo_configs(root)
    # A real run (--require-all-members) must see every kind of input; a fixture may lack some.
    empty = [name for name, count in counts.items() if count == 0 and (require_all or name in ("members", "lock packages"))]
    if empty:
        raise Bad(f"nothing was checked ({', '.join(empty)}: 0): the run would pass vacuously")
    if violations:
        for line in sorted(set(violations)):
            print(f"metadata check: {line}", file=sys.stderr)
        print(f"metadata check: FAIL - {len(set(violations))} violation(s) of spec 2.2, ADR 0004 in {root}", file=sys.stderr)
        return 1
    print("metadata check: OK - " + ", ".join(f"{count} {name}" for name, count in counts.items()))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Bad, KeyError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as error:
        print(f"metadata check: error: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(2)
