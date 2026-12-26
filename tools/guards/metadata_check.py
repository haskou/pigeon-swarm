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


CRYPTO_CRATE, PLATFORM_CRATE, CODEC_CRATE, FSIO_CRATE, SECRET_BUS_CRATE = "pigeon-crypto", "pigeon-platform", "pigeon-image", "pigeon-fsio", "pigeon-secret-bus"
# The unsafe leaves (ADR 0004 sections 11 and 15): the only members with `unsafe_code = "deny"`.
UNSAFE_LEAVES = ("pigeon-win32", "pigeon-macos")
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
pigeon-platform: pigeon-win32 pigeon-macos pigeon-fsio pigeon-secret-bus pigeon-key-protection-charter
pigeon-win32:
pigeon-macos:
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
pigeon-client: pigeon-sdk pigeon-platform pigeon-libp2p-client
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
DEV_ONLY_EDGES = [("pigeon-crypto", "pigeon-crypto", "test-support"), ("pigeon-crypto-primitives", "pigeon-crypto-primitives", "test-support"), ("pigeon-cli", "pigeon-crypto", "test-support"), ("pigeon-client", "pigeon-crypto", "test-support"), ("pigeon-sdk", "pigeon-sdk", "test-support"), ("pigeon-key-protection", "pigeon-key-protection", "test-support"), ("pigeon-secret-bus", "pigeon-secret-bus", "test-support"), ("pigeon-store", "pigeon-store", "test-support"), ("pigeon-sqlcipher", "pigeon-platform", "test-support"), ("pigeon-keys", "pigeon-crypto-primitives", ""), ("pigeon-libp2p-client", "pigeon-store", ""), ("pigeon-client", "pigeon-proto", "")] + [(f"pigeon-{crate}", "pigeon-test-support", "") for crate in ("cli", "client", "crypto", "directory", "fsio", "key-protection", "libp2p-client", "platform", "sdk", "sqlcipher", "store")]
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
WIN32_EXTRA_LINTS = [("clippy", "undocumented_unsafe_blocks"), ("clippy", "multiple_unsafe_ops_per_block")]
# A reviewed copy of a registry crate kept in the repository: every file pinned (sha256sum lines).
VENDORED_PACKAGES = [{"name": "dioxus-desktop", "version": "0.7.10", "directory": "vendor/dioxus-desktop", "files": """
749f834ed7855783b535f71913cb4b75975ffbf231bf7252e473e8b404017211  .cargo_vcs_info.json
a53fcdd65ad27b54d3910718d22c86986e817946268a791b73fc5329262558ab  Cargo.toml
1799e4c31de6d7d3432dfca396bf96baefbe3338f7b731a7564b93433cf9a1d9  Cargo.toml.orig
73cea1542f5a84474d831f147ae7d74f56b6c5e34b6df155fc58e8bebe177959  PIGEON-PATCH.md
f58eb72f2371c8edd947cb7d1037a777cb427d16048330afb2153aa0bb8afd24  README.md
3ae8ec6a985219643ac26b436231addd344f25b66deb4970ca3d0a5edcba736d  headless_tests/eval.rs
125ac09fc456b7cd77f15a8efcc3996dd7a43df68e0ccfc97e19e5038d694a3d  headless_tests/events.rs
cbffbfe34211231ad2e972138c0a01f9eb2ebd1f75a8d2a6cbfc795c7ef19f38  headless_tests/forms.rs
bee5277806b771fce0737292550cf61340b20afb5286535da8ffbdc0012ce8b5  headless_tests/rendering.rs
01295f717fbb5ea759a19ca4f7e7ff0996a986301350c7b0d71bb2d49d6b2d38  headless_tests/utils.rs
a53d3dd332da3d4e90677deed882135e6f693cbc1a56cb324b87b0e8c5adc2e8  src/android_sync_lock.rs
c136445ff889e6d4d5b5921bbb27a70b8b5254aa644113f04aa6289918c0dce3  src/app.rs
42997a910d2a424126a245384239a6f80b8de70f6e2db0282d22343c6962627e  src/assets.rs
b716dcaeb7a5224f92a90eb297913cd1c2f58a446bfd683cfe09316452f4e214  src/assets/prod.index.html
8379a44bd28fec4bac07edcee5390bbf689efa4e559f20b8d68477f3c0c5b9ee  src/config.rs
dfc3f8b6e1404429cc12052e9e3444c094cf6d6e67c0d1c5a3e84d7275d9563f  src/desktop_context.rs
bf927fc3ee2ee7f8e7bc6cb969ed22d91b60f138a125515876ceb097c418270e  src/document.rs
f14c081e4b8390105e2ea78ae02550d51b6ed1d07714f9e3cfda745cdda0a311  src/edits.rs
078ff8f24168786d200a3721a1a9ee013e161646359777519ed4d8005b958b81  src/element.rs
8d58e742e7a1902c162cfab1fe4cbd295f9067b09d44a00317e5d1315f26b693  src/event_handlers.rs
b43781337b4cc59374755f8a2b02822df23f861c71d9cc3426d5283899d8a397  src/events.rs
dc93e496c9df736ce05846c930cb21f963600ac23622c0550835a9f6604d7dc4  src/file_upload.rs
143204b7f07936bc5ed76d5e07d442eb5e826833eea4dbdabd548aacb2233193  src/hooks.rs
6ce7c9cdb12b07f387224c4e501a086d9385c7b9dbd829876e4faa7b72a259ea  src/input_defaults.rs
71133ad95fdeaba3e616ce96567cfd5f8d86b9aec39de96d594cefc6e79c551b  src/ipc.rs
69e497faec628394d9733bf2719d93700611d4a691989b6861db979610a5d554  src/js/hash.txt
fc39bfae6f037e44dafa80b9e8ec022dd9f76f7a515dd455a30afb3d5966ca85  src/js/native_eval.js
3c577b23a2d5d7f13bfe336f33106304ce8d29167863ba42fc7f87bda8f9b005  src/launch.rs
b92c2baeaff75a7e5f0674dc5d6083d06f2f0e5f206e4223f8dd5f969f54961e  src/lib.rs
50310230dacdb63c6b932687192421b87d5abcf145a96758eb440c2e00fa7cbf  src/malloc_scribble.rs
32b5fdf8b3949f5fa63ffe8924621ac4e1287b5b6a923e65bc8ef470ba71e158  src/menubar.rs
ad288d9ef1f0d633115ad70cb6681227084a4bae178cd0d6ff7c90ea7f15a63a  src/mobile.rs
250437071c64319a3c56ae65bad02813a9fae0ebbdde0f6b32a65781720fe3e7  src/own_page.rs
1474bb58087ec9c98029a9b0a7206126504f3eb3467e0fa7b4d2d38a3753c427  src/protocol.rs
9b4681bede1b940b3a9fa2b5b159b22b775bff048c959915ac97447fa1eb4ce9  src/query.rs
7ca91c02901e2c7986006bd9348ef8b0ed7e0739dffcc4856ff311945815fd7c  src/readme.md
6b6f068590197d7215bbf08fd7fac98430a29f6db4d0f898d8a7a2da4d6cff7d  src/source_rules.rs
12780a5b3bdc0ad30dbe4ff5b39f3a5a4d60ee7ef8727ad3d8efcf6782c5e0f7  src/ts/native_eval.ts
43dd9c237814d3cdcc0f14b3d36d991de9c3ed109b0de74c2a4d94e029b84714  src/waker.rs
27cbb2e1eccb57f680dc5848eb933499d355b67e5ba7a114f601a6dbd6f90fd6  src/webkit_env.rs
9a3db0ba6348230e4f3156b78e794ec3da848e979f58493adec7ae39b5deb9a1  src/webkit_features.rs
6cdfadcb155df50491701a8c4f85cb9d1dd7fc5175bac601bfd5bbcf199bf2a4  src/webkit_sandbox.rs
a0b71e0c1426a7397e39240033cd4d7a4f5897a3811f64a72062d977bfbacee4  src/webview.rs
428b758712399b5ad467837b6a70e83d7c91cb1ca866e952d01632c6edd6a959  src/wiping_alloc.rs
26eb92af35461c63d468b40286c5037be7e18d25cc42b6d976644048a241d6e6  tsconfig.json"""},
                     {"name": "dioxus-interpreter-js", "version": "0.7.10", "directory": "vendor/dioxus-interpreter-js", "files": """
e3f03da6e3ba1622174d7da5640b6f1aaa93c7ff5ae5d09ebd2b7554a4044884  .gitignore
c4c8ee0e2fedb222f621823eb6aeae811f93bc898bb19e0ed28fc13108882ef5  Cargo.lock
20c344a1a35292046d1b8520c70021776a1d25cbdc45616b6ee3fa07364bc64f  Cargo.toml
b7f9d8a6c4d9b52dd94b1c46ca0fc2dcc7f80233399bef5178780522e0093ce2  Cargo.toml.orig
5731d91a231d3955df001af62edfb856fcfa907c75dabc2c770b9759e96cf6dc  NOTES.md
17f860b42aa6811c95dadef40e957c66a6ce02fb84bbfe416883fff6fb62936c  PIGEON-PATCH.md
089e18af1f701ad582c931bff2bde4316e3a0ed734ce77120a8f47cadf30d78c  README.md
98f29f7cdb04fa14b7c5643d2ddf1ff94e40c6075ab0aaf3f8a8bb6f4a79d7b7  src/js/common.js
6c293231887207716fe3f3bdf095a125605c31081562737741fd6a84d179b1ae  src/js/core.js
abd89a46d5260961385130aed0b16c8b8f2297b190c63200ae3bda26406d8fe6  src/js/hash.txt
0659b58e105fbc8e7e97feb8aa123f455520333ae10c326fa37ec0eb4b08e833  src/js/hydrate.js
c5027c0d78fd0f6f5001d33955448a2e05fea2497fe77cebf452cbc7325c0b18  src/js/initialize_streaming.js
2823a7820b21b7c6de49d6ed6f2ddcc4a6dfee158bb0a3648261b34733a5adbc  src/js/native.js
9ef1d21e8c05e91f5dd9e46c8f47ae574185a64497527b687f8fdb9b98045f83  src/js/patch_console.js
5b56995f71fe629934f4ab5eb292d5cfccd9d99037eb9a39ede5078c78db88df  src/js/set_attribute.js
223323db6d50b365736eaca466591fd07c04422a6c50e7f215078877732a0191  src/lib.rs
a8a2ef6939b9360834a326b6eb625affc95e2a2e5aa29cac3b842f0c38af5337  src/ts/.gitignore
46573345dab8e02d481dcbce6b54dc987c6a3c8ca8d4b4064deebb1f13b24991  src/ts/core.ts
6f04551a552436745a4d70db22de5985ac7fe026d0502ff0840624c0e0e87010  src/ts/hydrate.ts
b961e43f9a156e49a650b8fa7022530e38f7a0b95729f80d6704be0f11b5c5d2  src/ts/hydrate_types.ts
5a7c35d25512df5298b72f6eb0e8d4fd64dfe9858520d9cbc25be24ad44886c4  src/ts/initialize_streaming.ts
e6dae46cac552a5c810711437978752ced252007a2aa031ac426250026a36cb0  src/ts/native.ts
1ed33763ad80f98381157191192ed36b574266b06b689265a9e12e94a3a0cea5  src/ts/patch_console.ts
cc05122fa1e3a7a491c6c459bf4331b6bef5f7b9fd6b8c6fc22ff833dc0c4a16  src/ts/serialize.ts
1798e6d22351f80ab207b6f22dd2990d841243b644baada68a042cb676d9c364  src/ts/set_attribute.ts
c09c3daf3627c539d78ae4fe4ee127b6c2571027e51281bcb480498b1b7772dc  src/unified_bindings.rs
61bca156b5205ebb752129b43d7e4f8f7ff7b545e79d6cf3c8b722fdc235c90c  src/write_native_mutations.rs
e7bfd7a2775c60dad2e1eff068fe0f91299906cd0226d025335c704c6c5b728f  tests/e2e.rs
e8d9542903ae1455ec5830ad544e04445255054014b5123ecd3914004c8b5317  tests/serialize.rs
0415d1b0f52628f81e3cf1c878558ee2c5d5127f1740650be5fac27866c91482  tsconfig.json"""},
                     {"name": "libp2p-tls", "version": "0.7.0", "directory": "vendor/libp2p-tls", "files": """
23ac32aed9f645ecbac9a9a394042fb183ef8ca97256823fe8332caa5e660665  .cargo_vcs_info.json
fb6c43a99e1d66fd66068cd557a11740244ff445fba558f96c18189c22be8d64  CHANGELOG.md
74863b48bb549fd4d8dede15ac635b971243cf994b4cd42a6795567663561614  Cargo.lock
8e3e3ad665d7ba37f0220a94479c6533cc61de5c277bde68c7b647d26f76d28b  Cargo.toml
77204142398fa0fe5f0259ed2dac23e8213ac40e4b8556a3629d9ea319c5d887  Cargo.toml.orig
8451d7252243de6f055dcd9eb01b149f6b5d030b21349c505cb5b9b13d410108  PIGEON-PATCH.md
cc2235283eaffd86d75b302f568d08045e32b218a8fb9f7da418cc636bec5c0d  src/certificate.rs
8c5e2c041e87aa40448a119d2315bba4fa599a609d90fa241abe5aa32de80d2c  src/lib.rs
d8d907df516b2c1de1c8131abbfc13083b2b95adee4edc2f48056145f57a9325  src/upgrade.rs
18f4313e6de34a84153ef9b064dee3df6e5f116663bf2bc32d73d499a63ae860  src/verifier.rs
c153e9c186c845b45865be9c3221eba3506ed02c001ac618a612515f5eb5365d  tests/smoke.rs"""},
                     {"name": "muda", "version": "0.17.2", "directory": "vendor/muda", "files": """
8ccc16664ff875fd079b6c44852dc2d4fd2d334565094da9ffe0e84825dbfb54  Cargo.lock
6b4ad53d6b8765cfce7c1def79dadca27eb1048e1d916f09e4a5dc6dad59d199  Cargo.toml
a08e6796c12311f6ad698616172105069cf545d5d458c8d40ca93342c3d9d4b8  Cargo.toml.orig
a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2  LICENSE-APACHE
2ab5537b8c0cb1d475e2145b6a7994b04e7c71e6e5bd836f7f9c47c221a5ad9a  LICENSE-MIT
b99f9d43803f2ac979c50949df630bd8eeaf2fcd1b9fdb9093710d70f5dfb63d  LICENSE.spdx
3ff2a2e50a74c8bee36285e0d84910ccdb7ffa264074bbd3d4f714b0f9d6aba5  PIGEON-PATCH.md
78f304ad16cebeeec63fad7186e768bf9ff61576fbfc9b23f3327398b0dbc439  README.md
74172d10f525ccd1bc19e19d68c0ab65817c6751086c0461b5127d90f998d5ed  src/about_metadata.rs
4d7a1539f43aa184f07ac3e6ecc07ff35fd8ce231e418722d8c4a676165e6ab8  src/accelerator.rs
ae213f7f21d8e8d692bf387217e4ee256c41f2cb3e8d98fbb075cea5ba101bd5  src/builders/check.rs
47ef63a52ae604a223f01499e0a1be45f58079b4f1a1bd6c8628e14aee744f2c  src/builders/icon.rs
a59fef91da37b077fd1974f17388efb54b3e46ad10340e0cd31cf93435b0d346  src/builders/mod.rs
ee59722899c556268f4bcb9780d7f43b706f6a844a706a1bccf6a089f9e961ee  src/builders/normal.rs
2007c17272b20069178230cf708a32d81ae9853214ce66d1b6a22879f5f3ac9c  src/builders/submenu.rs
d6ce02ff15d6c54bc40234a66d0c38eda4564add1760f830433605f041a33ce2  src/error.rs
4e08d14b04cd5213895f8e82949451d21b9c94391d81dc1f7f1724e36a887870  src/icon.rs
87c26bed6d100e38fe16c982dc3377fc53543711d4c1150d2d5fe6d4379ecbc3  src/items/check.rs
f098ceb88f4fa4687db069178dc2266cab21a6a1ff8f947f7532cab6c77bd71d  src/items/icon.rs
989a09d7c03f1e74f6e4ef1e91aba6ca832c58f7468df121fa0550458d5ff686  src/items/mod.rs
5a694b45455153755f534dedcc01db0ac0250e08e7656ece331e6c258c61171d  src/items/normal.rs
19e8a8761492014ced8bbe498022f26341a99b22504f779d7e13e38fa75ff9d9  src/items/predefined.rs
52f96636beac99ff66b6cad5dbcae21350aaf1169d653f39c23be2bdddb5ba13  src/items/submenu.rs
33bbfddd521b839908be0fbaabdfe0f2e63d0fc64393e9e439d0993d1b290157  src/lib.rs
66451aefe353e208e72a421a97cce2bc5e48fca405a9f8553ce0800ff9ee7f9e  src/menu.rs
d57c7c4555f1f4a74b265f19fdf6680faee4fc1c1091fb1a237b03bee115bf6f  src/menu_id.rs
6d82c2e60fe95c21dc28989fb2ac6f9a49f237a263256fc7f7852c293833f93b  src/platform_impl/gtk/accelerator.rs
71fbbf29f2aef2cbd6cebc093cf13a808d7d45dabfb883faa7198c43bb52e893  src/platform_impl/gtk/icon.rs
56fe1c26551cc49165c366d32b96ddc3e72793bb8748b5c401a73fff91f1e716  src/platform_impl/gtk/mod.rs
6228164af683269f067ead2236e942f84bb92475e1ec5dd98630b0a44e4cb232  src/platform_impl/macos/accelerator.rs
ea90c80b91520a615d09de6ad70e133eacaa43e0b7c6b14f872ff3adcaa07258  src/platform_impl/macos/icon.rs
4b09cae5c56aafede22fe93f7c7b8497858aa4c1921faeaab62cc8c06144d726  src/platform_impl/macos/mod.rs
0ac95957495b59039063f27b9172ece51e712c38b292be6685686bbe612c694d  src/platform_impl/macos/util.rs
1dfc1e2e99a1f5c2a48ee520e3184725a8a9ed1a62b467e939f1c7a526465653  src/platform_impl/mod.rs
e354c96211fd17cdfc500d434cc7126d7cb5cb94530a8a5eb3c525f032125e55  src/platform_impl/windows/accelerator.rs
815005327adfbeaa223c6eea8daa7fff543a91c864e677b8d344174ad9478df0  src/platform_impl/windows/dark_menu_bar.rs
9a2d6473a02052e67d1f7ea7300d09031b265ba4b0ba26839b6051f37038ba0e  src/platform_impl/windows/icon.rs
c121d587d8c0b3108812000399aac22eda3713e22f2b1fabc0cd10022b76b416  src/platform_impl/windows/mod.rs
ab18b7d64942437b6906276df2aaaf9bdce0ba0cdbb57811dd9ee4a40cecd6fe  src/platform_impl/windows/util.rs
e46d06c6e67fb073b31a39e4d736146a344037099fc1220ec51e1385a6f1ecbd  src/util.rs"""},
                     {"name": "yamux", "version": "0.14.1", "directory": "vendor/yamux", "files": """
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
          "CRYPTO_ALLOWED_RENAMES WIN32_EXTRA_LINTS").split()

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
            if dep.get("target") and name not in (PLATFORM_CRATE, *UNSAFE_LEAVES, FSIO_CRATE, SECRET_BUS_CRATE):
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
    """ADR 0004 sections 11 and 15: `unsafe_code` is forbid everywhere but the unsafe leaves; a leaf table differs by the ADR's lines only."""
    if not any(leaf in members for leaf in UNSAFE_LEAVES):
        return
    workspace = lints_of(root_manifest.get("workspace", {}).get("lints", {}), "Cargo.toml [workspace.lints]")
    if workspace.get(("rust", "unsafe_code")) != "forbid":
        flag("unsafe-leaf", "(workspace)", "Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`; every member but the unsafe leaves inherits it (ADR 0004 section 11)")
    for name, package in members.items():
        manifest = read_toml(package["manifest_path"])
        counts["manifests"] += 1
        if name not in (*UNSAFE_LEAVES, *API_LEAVES) and manifest.get("lints") != {"workspace": True}:
            flag("unsafe-leaf", name, f"Cargo.toml: `lints` is {manifest.get('lints')!r}, not exactly `[lints] workspace = true`: the member would not inherit `unsafe_code = \"forbid\"` (ADR 0004 section 11: only the unsafe leaves have a lints table of their own)")
        if name in API_LEAVES:
            # The workspace table plus the API forbids.
            expected = {**workspace, **{extra: "forbid" for extra in KEYS_EXTRA_LINTS}}
            own = lints_of(manifest.get("lints", {}), f"{name} [lints]") if "workspace" not in manifest.get("lints", {}) else {}
            for key in sorted(expected.keys() | own.keys()):
                if own.get(key) != expected.get(key):
                    flag("key-adapter", name, f"Cargo.toml: lints table differs from the workspace one: `{key[0]}.{key[1]}` is {own.get(key)!r}, expected {expected.get(key)!r} (ADR 0004 section 3: the workspace table plus `forbid` of {', '.join(f'{t}::{n}' for t, n in KEYS_EXTRA_LINTS)})")
        if name in UNSAFE_LEAVES:
            expected = {**workspace, ("rust", "unsafe_code"): "deny", **{extra: "deny" for extra in WIN32_EXTRA_LINTS}}
            own = lints_of(manifest.get("lints", {}), f"{name} [lints]") if "workspace" not in manifest.get("lints", {}) else {}
            for key in sorted(expected.keys() | own.keys()):
                if own.get(key) != expected.get(key):
                    flag("unsafe-leaf", name, f"Cargo.toml: lints table differs from the workspace one: `{key[0]}.{key[1]}` is {own.get(key)!r}, expected {expected.get(key)!r} (ADR 0004 section 11: `unsafe_code` is `deny`, `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are added, nothing else changes)")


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
