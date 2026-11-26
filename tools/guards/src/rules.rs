// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of spec §2.2, written down as data.
//!
//! Changing anything here changes the architecture: it needs a technical
//! director review (and an ADR when it adds an edge the spec does not name).

/// The only crate allowed to depend directly on cryptographic libraries.
pub const CRYPTO_CRATE: &str = "pigeon-crypto";

/// The only crate allowed to contain platform `cfg` (sources, build script
/// and target-specific dependencies). Every other workspace member is
/// scanned (spec §2.2, handbook: "only `platform` has platform `cfg`").
pub const PLATFORM_CRATE: &str = "pigeon-platform";

/// The one crate that holds every Win32 `unsafe` call (ADR 0004 section 11): the only
/// member whose lints table may differ from the workspace one (`unsafe_code` is `deny`
/// there and `forbid` everywhere else), and, with [`PLATFORM_CRATE`], the only one that may
/// carry platform `cfg`. Its only dependent is `pigeon-platform`.
pub const WIN32_CRATE: &str = "pigeon-win32";

/// The package of the Win32 bindings; only [`WIN32_CRATE`] depends on it, with exactly
/// the features of [`WIN32_SYS_FEATURES`].
pub const WIN32_SYS_PACKAGE: &str = "windows-sys";

/// The closed list of `windows-sys` features of [`WIN32_CRATE`] (ADR 0004 section 11), one
/// per module of the Win32 API the crate calls. A feature is added here, in the manifest
/// and in the ADR in one reviewed change; the guard requires the manifest to carry exactly
/// this list, so a stale entry fails too. Kept sorted.
pub const WIN32_SYS_FEATURES: &[&str] = &[
    "Win32_Foundation",
    "Win32_Security",
    "Win32_Security_Authorization",
    "Win32_Storage_FileSystem",
    "Win32_System_Console",
    "Win32_System_Diagnostics_Debug",
    "Win32_System_ErrorReporting",
    "Win32_System_Kernel",
    "Win32_System_SystemInformation",
    "Win32_System_Threading",
];

/// The lint entries [`WIN32_CRATE`] adds to the workspace table, each at `deny`: every
/// `unsafe` block carries a `// SAFETY:` comment and holds one operation (ADR 0004
/// section 11). The leaf table is the workspace table with `unsafe_code` lowered from
/// `forbid` to `deny` and these entries added, and nothing else.
pub const WIN32_EXTRA_LINTS: &[(&str, &str)] = &[
    ("clippy", "undocumented_unsafe_blocks"),
    ("clippy", "multiple_unsafe_ops_per_block"),
];

/// Whether `name` may contain platform `cfg` (sources, build script, target-specific
/// dependencies): [`PLATFORM_CRATE`] and [`WIN32_CRATE`], whose Windows half only exists
/// under `cfg(windows)`.
#[must_use]
pub fn may_have_platform_cfg(name: &str) -> bool {
    name == PLATFORM_CRATE || name == WIN32_CRATE
}

/// The only crate allowed to depend directly on an image-codec library
/// (ADR 0017 section 4, ADR 0004 section 7): the pure-Rust leaf that decodes
/// and encodes pictures, so no other crate (the node least of all) parses an
/// image.
pub const CODEC_CRATE: &str = "pigeon-image";

/// The feature of [`PLATFORM_CRATE`] that exposes its test doubles
/// (`FixedClock`, `ManualClock`); only `[dev-dependencies]` may enable it
/// (`crates/platform/Cargo.toml`, `[features]`).
pub const PLATFORM_TEST_SUPPORT_FEATURE: &str = "test-support";

/// The feature of [`CRYPTO_CRATE`] that exposes its test-only constructors
/// (`TemporaryIdentity::generate_with_registration_id`); only
/// `[dev-dependencies]` may enable it (`crates/crypto/Cargo.toml`, `[features]`,
/// PS-611).
pub const CRYPTO_TEST_SUPPORT_FEATURE: &str = "test-support";

/// The crate that owns the `test-support` feature of
/// [`SDK_TEST_SUPPORT_FEATURE`].
pub const SDK_CRATE: &str = "pigeon-sdk";

/// The feature of [`SDK_CRATE`] that exposes `Profile::device_for_test`, the
/// device signing key for the integration tests; only `[dev-dependencies]`
/// may enable it (`crates/sdk/Cargo.toml`, `[features]`).
pub const SDK_TEST_SUPPORT_FEATURE: &str = "test-support";

/// Allowed internal edges: `(crate, crates it may depend on)`.
///
/// Every workspace member must appear here; any internal edge not listed
/// fails. The table is ADR 0004 (`docs/adr/0004-crate-graph.md`, section 3,
/// one justification per edge); `tests/adr_graph.rs` fails when the two
/// differ. Spec §2.2 fixes `crypto` ← `core` ← `sdk` ← {`client`, `cli`,
/// `sdk-node`} and `node` → {`proto`, `crypto`, `net`}, never `core` or
/// `sdk`. ADR 0004 adds:
/// - `proto` and `platform` are leaves of the product graph (`platform`'s one edge
///   is to the Win32 leaf `win32`, below); `platform` being a leaf is what keeps
///   `crypto -> platform` acyclic (it may never depend on `crypto`, not even
///   as a dev-dependency, which cargo would accept as a cycle).
/// - `crypto` may use `proto` (signed records) and `platform` (the
///   locked-allocation port of ADR 0001 rule 11, and the `Clock` trait it
///   re-exports).
/// - `store` and `net` are I/O adapters: they may use `crypto`, `proto` and
///   `platform`, never `core` or `sdk`.
/// - `core` has no direct I/O (§2.1): only `crypto`, `proto` and the pure
///   codec leaf `image`; it defines ports as traits, and `sdk` wires the
///   adapters (`store`, `net`, `platform`) into them. It reaches `platform`
///   only through `crypto`.
/// - `image` is a leaf (ADR 0017 section 2.8, ADR 0004 section 7): pure
///   computation on bytes, no internal dependency, and `core` is the only
///   crate with an edge to it, so the node carries no codec.
/// - `client` and `cli` reach everything through `sdk`; platform differences
///   come from `platform` (§2.2). `sdk-node` only translates `sdk` types.
/// - `node` may also use `platform` for process hardening (`harden_process`,
///   PS-017).
/// - `win32` is the one leaf that holds the Win32 `unsafe` calls (ADR 0004 section 11):
///   it depends on no internal crate, and `platform` is its only dependent, so `platform`
///   is a leaf of the product graph apart from this crate. Nothing else reaches it.
/// - `new-device` (ADR 0004 section 12) holds the new-device side of linking, so the
///   invariant "the new device keeps the account secrets in memory until activation" is
///   structural: its edges are `crypto`, `proto`, `core` and `net` (the directory wire
///   types), never `store` and never `platform`, in any dependency kind. Only `sdk` has an
///   edge to it, so `node` (which reaches neither `core` nor `sdk`) never reaches it.
pub const ALLOWED_EDGES: &[(&str, &[&str])] = &[
    ("pigeon-proto", &[]),
    ("pigeon-platform", &["pigeon-win32"]),
    ("pigeon-win32", &[]),
    ("pigeon-image", &[]),
    ("pigeon-crypto", &["pigeon-proto", "pigeon-platform"]),
    (
        "pigeon-store",
        &["pigeon-crypto", "pigeon-proto", "pigeon-platform"],
    ),
    (
        "pigeon-net",
        &["pigeon-crypto", "pigeon-proto", "pigeon-platform"],
    ),
    (
        "pigeon-core",
        &["pigeon-crypto", "pigeon-proto", "pigeon-image"],
    ),
    (
        "pigeon-new-device",
        &["pigeon-crypto", "pigeon-proto", "pigeon-core", "pigeon-net"],
    ),
    (
        "pigeon-sdk",
        &[
            "pigeon-core",
            "pigeon-crypto",
            "pigeon-proto",
            "pigeon-store",
            "pigeon-net",
            "pigeon-platform",
            "pigeon-new-device",
        ],
    ),
    ("pigeon-client", &["pigeon-sdk", "pigeon-platform"]),
    ("pigeon-cli", &["pigeon-sdk", "pigeon-platform"]),
    ("pigeon-sdk-node", &["pigeon-sdk"]),
    (
        "pigeon-node",
        &[
            "pigeon-proto",
            "pigeon-crypto",
            "pigeon-net",
            "pigeon-platform",
        ],
    ),
];

/// Dev-only internal edges: `(crate, dependency, feature)` (ADR 0004 section
/// 9; `tests/adr_graph.rs` fails when the ADR table and this list differ).
///
/// An edge here is not in [`ALLOWED_EDGES`]: it is allowed only as a
/// `[dev-dependencies]` entry that enables exactly `feature` and nothing else
/// (`deps::check_dependency`), so it adds no product edge and the graph
/// properties of [`ALLOWED_EDGES`] stay as they are:
/// - `pigeon-crypto` itself: its integration binaries link the library without
///   `cfg(test)`; the self dev-dependency resolves to the same package, and
///   `test-support` compiles the Argon2 group holder into them.
/// - `pigeon-sdk` itself: the same for its integration binaries, which reach
///   the device key through `Profile::device_for_test` and nothing else.
/// - `pigeon-cli`: its tests open profiles (production Argon2id) through `sdk`,
///   and spec §2.2 gives it no `crypto` edge; a forwarding feature of `sdk` is
///   refused by [`CRYPTO_TEST_SUPPORT_FEATURE`]'s rule, so the dev edge is the
///   one way to reach the feature.
pub const DEV_ONLY_EDGES: &[(&str, &str, &str)] = &[
    (
        "pigeon-crypto",
        "pigeon-crypto",
        CRYPTO_TEST_SUPPORT_FEATURE,
    ),
    ("pigeon-cli", "pigeon-crypto", CRYPTO_TEST_SUPPORT_FEATURE),
    ("pigeon-sdk", SDK_CRATE, SDK_TEST_SUPPORT_FEATURE),
];

/// Package names that count as cryptographic libraries (spec §2.2 list plus
/// the usual neighbours). A trailing `*` matches any suffix.
///
/// Matched against the real package name of a *direct* dependency (a
/// renamed dependency is matched by its package, not its alias). Transitive
/// dependencies do not count: Rust code can only name crates it depends on
/// directly, so a direct-dependency check is exactly "who can call crypto
/// APIs". Counting transitive ones would forbid `libp2p` in `net`/`node`
/// (it pulls `ring`, `ed25519-dalek`, `sha2` for its own transport security)
/// and `SQLCipher` in `store`, which the spec requires.
pub const CRYPTO_PATTERNS: &[&str] = &[
    // Protocol libraries.
    "libsignal-*",
    "openmls*",
    "libcrux*",
    "hpke",
    "hpke-rs*",
    "snow",
    // Ciphers, AEADs and MACs.
    "aes*",
    "chacha20*",
    "xchacha20*",
    "salsa20",
    "xsalsa20poly1305",
    "poly1305",
    "ghash",
    "polyval",
    "hmac*",
    "cipher",
    "aead",
    "universal-hash",
    "crypto_box",
    "crypto_secretbox",
    // Curves, signatures and key exchange.
    "ed25519*",
    "x25519*",
    "curve25519*",
    "ed448*",
    "x448",
    "p256",
    "p384",
    "p521",
    "k256",
    "ecdsa",
    "elliptic-curve",
    "rsa",
    "signature",
    "ml-kem",
    "ml-dsa",
    "kyber*",
    "pqcrypto*",
    "secp256k1*",
    // Hashes and KDFs.
    "sha1*",
    "sha-1",
    "sha2*",
    "sha3*",
    "md5",
    "md-5",
    "blake2*",
    "blake3",
    "digest",
    "hkdf",
    "ripemd",
    "keccak",
    "tiny-keccak",
    "argon2*",
    "scrypt",
    "pbkdf2",
    "bcrypt",
    // Building blocks: constant-time helpers, big integers, key and
    // certificate encodings.
    "crypto-common",
    "crypto-bigint",
    "subtle",
    "der",
    "spki",
    "sec1",
    "pkcs*",
    "x509*",
    "rcgen",
    // Whole-toolkit and TLS libraries.
    "ring",
    "rustls*",
    "tokio-rustls",
    "hyper-rustls",
    "openssl*",
    "boring*",
    "aws-lc*",
    "native-tls",
    "tokio-native-tls",
    "sodiumoxide",
    "libsodium-sys*",
    "wolfssl*",
    "mbedtls*",
    "botan*",
    "nettle*",
    "gnutls*",
    "bssl*",
    "s2n-tls*",
    "pqcrypto*",
    "oqs*",
    "secp256k1-sys",
    "blst",
    "orion",
    // libp2p's transport-security crates: `net`/`node` use them through the
    // `libp2p` facade features, never by name.
    "libp2p-noise",
    "libp2p-tls",
];

/// Package names of image-codec libraries (ADR 0017 section 4): the decoders
/// and encoders of the picture pipeline and the compression crates they bring.
/// Only [`CODEC_CRATE`] may depend on one directly (`Rule::CodecDependency`).
/// A trailing `*` matches any suffix (`libwebp*` is `libwebp`, `libwebp-sys` and
/// `libwebp-sys2`; `turbojpeg*` and `mozjpeg*` take their `-sys` crates). Any
/// other entry is the whole name, so `image` is the `image` crate and not
/// `imagesize` or `image-meta`, `webp` is not `webpki`, and `png-*` (a PNG
/// decoder such as `png-decoder`) does not reach `pngquant-ish`.
///
/// Matched against the real package name of a *direct* dependency, so a
/// renamed entry (`picture = { package = "png" }`) is matched by its package,
/// not its alias. Transitive packages do not count: Rust code names only its
/// direct dependencies, and a codec below a third-party crate (`png` brings
/// `flate2` and `miniz_oxide`) is that crate's business.
pub const CODEC_PATTERNS: &[&str] = &[
    "image-webp",
    "zenwebp",
    "webpkit",
    "png",
    "zune-*",
    "jpeg-*",
    "flate2",
    "miniz_oxide",
    "image",
    "webp",
    "libwebp*",
    "turbojpeg*",
    "webp-animation",
    "mozjpeg*",
    "lodepng",
    "png-*",
    "webp-sys",
    "gif",
    "qoi",
    "tiff",
    "bmp",
    "ravif",
    "rav1e",
    "avif-*",
    "libavif*",
    "dav1d*",
    "libheif*",
    "jpegxl*",
    "oxipng",
    "pngquant",
];

/// Cryptographic toolkits that no crate but [`CRYPTO_CRATE`] may have
/// anywhere in its resolved dependency closure, not only as a direct
/// dependency, apart from the entries of [`CRYPTO_EXCEPTIONS_PATH`] (PS-237;
/// ADR 0004 section 6): the native C toolkits (`openssl*`, `boring*`,
/// `aws-lc*`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`,
/// `bssl*`, `s2n-tls*`, `libsodium-sys*`, `native-tls`, `sodiumoxide`), the
/// post-quantum and curve libraries that are not `RustCrypto` (`pqcrypto*`,
/// `oqs*`, `secp256k1-sys`, `blst`) and `ring` (Rust with a large C and
/// assembly core). The libp2p transport stack brings `ring` and `aws-lc*`;
/// ADR 0004 section 6 accepts them below the `libp2p` facade of `node`, `sdk`
/// and `net` through two entries each, not by leaving them off this list. Every
/// pattern is also in [`CRYPTO_PATTERNS`] (a test checks it). Same pattern
/// syntax as [`CRYPTO_PATTERNS`].
pub const TRANSITIVE_CRYPTO_PATTERNS: &[&str] = &[
    "openssl*",
    "boring*",
    "aws-lc*",
    "ring",
    "wolfssl*",
    "mbedtls*",
    "botan*",
    "nettle*",
    "gnutls*",
    "bssl*",
    "s2n-tls*",
    "pqcrypto*",
    "oqs*",
    "secp256k1-sys",
    "blst",
    "native-tls",
    "libsodium-sys*",
    "sodiumoxide",
];

/// The source of every crates.io package in `Cargo.lock`; a gateway of the
/// allow-list must have it, so a git or path package with the same name is
/// not the gateway (PS-237).
pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// A reviewed copy of a registry crate kept in the repository (SL-RULE-PS1216 R1b): the one local
/// code besides workspace members that the local-package rule admits. No lock checksum pins it, so
/// `files` pins every file (`sha256sum` lines, path relative to `directory`). The row lives with
/// that rule (`deps.rs`): if a later cut of the guards moves or shrinks it, the row moves with it
/// (user decision 2026-11-14). Any edit under `directory` must update the row in a reviewed change.
#[derive(Clone, Copy)]
pub(crate) struct VendoredPackage {
    pub(crate) name: &'static str,
    pub(crate) version: &'static str,
    pub(crate) directory: &'static str,
    pub(crate) files: &'static str,
}

/// The reviewed vendored packages.
pub(crate) const VENDORED_PACKAGES: &[VendoredPackage] = &[VendoredPackage {
    // yamux 0.14.1 plus Y-C and Y-W (SL-HOLD-PS1216, vendor/yamux/PIGEON-PATCH.md); the pristine
    // `.crate` has sha256 4f4e661d6ba6f09a768e31c6f3d88f9fac596ad5d376515d598a37b62d220b34.
    name: "yamux",
    version: "0.14.1",
    directory: "vendor/yamux",
    files: "\
ebfd4e8bbb57a0418243279fd0d941b1e630c67c7dc7f11ec9ed4f7f66e89c93  .cargo_vcs_info.json
9101426ac614c0a0db63377608944bab0be6256ad5804c85860b24efb7e8c0e5  Cargo.lock
47a0c4c58c40a901bf6a23b63c5ab984cded75a55adea2447d3c3af803934e4c  Cargo.toml
84d8992bd55a71452c30baf7186758d0cc4df2435e74282d2096e9ebe7f7d486  Cargo.toml.orig
201dc5c7917f00e63b17278e606b6dd15001f83ae34988aaad6f7aa1538c0720  PIGEON-PATCH.md
a66684ddefa45ecc9b009386f3dc81122fcbccaec5dd4e210f479f4a6ccb70c6  src/chunks.rs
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
2a7ea06a1e716c21c90f3220618dd9762baa6799f2cf8131ffecbf92260b7572  src/lib.rs
d9a1a6907eecca411f91f5d29bc061aab9a68a76f8f0207051c2e53c8e275f46  src/tagged_stream.rs",
}];

/// Where the allow-list of [`TRANSITIVE_CRYPTO_PATTERNS`] exceptions lives,
/// relative to the workspace root (PS-237). An absent file is an empty
/// list; see [`crate::exceptions`] for the format.
pub const CRYPTO_EXCEPTIONS_PATH: &str = "tools/guards/crypto-exceptions.txt";

/// The `rand` package (ADR 0001 rule 9, amendment A3).
pub const RAND_PACKAGE: &str = "rand";

/// The only `rand` series [`CRYPTO_CRATE`] may name, as `(major, minor)`:
/// 0.9, the version libsignal's `generate` and `CryptoRng` signatures take
/// (ADR 0001 rule 9, amendment A3: its `Cargo.toml` never names 0.10).
pub const CRYPTO_RAND_SERIES: (&str, &str) = ("0", "9");

/// The only `rand` series every other crate may name, as `(major, minor)`:
/// 0.10 (ADR 0001 rule 9, amendment A3). The 0.9 of the workspace key
/// `rand09` belongs to [`CRYPTO_CRATE`] alone.
pub const OTHER_RAND_SERIES: (&str, &str) = ("0", "10");

/// The only dependency renames [`CRYPTO_CRATE`] may have, as
/// `(alias, package)`: the workspace key `rand09` for `rand` 0.9 (ADR 0001
/// rule 9, amendment A3). Any other `alias = { package = … }` entry is
/// refused, because `tests/it/public_inventory.rs` of the crate finds libsignal
/// types by the crate name (`libsignal_protocol::…`), which an alias such as
/// `signal = { package = "libsignal-protocol" }` would hide (PS-145).
pub const CRYPTO_ALLOWED_RENAMES: &[(&str, &str)] = &[
    ("rand09", RAND_PACKAGE),
    ("getrandom02", "getrandom"),
    ("getrandom03", "getrandom"),
    ("getrandom04", "getrandom"),
];

/// The clippy lints that carry the crate-local `disallowed-methods` and
/// `disallowed-types` lists (PS-098, ADR 0002 section 2.4): suppressing one
/// silences every entry of the list at once.
pub const GUARDED_LINTS: &[&str] = &["disallowed_methods", "disallowed_types"];

/// Old names of the [`GUARDED_LINTS`] that rustc still accepts as aliases
/// (`(old, current)`): `#[allow(clippy::disallowed_type)]` silences the
/// current lint, and `#[allow(renamed_and_removed_lints)]` hides the rename
/// warning. They count as the lint they stand for.
pub const RENAMED_GUARDED_LINTS: &[(&str, &str)] = &[
    ("disallowed_method", "disallowed_methods"),
    ("disallowed_type", "disallowed_types"),
];

/// The guarded lint that `name` stands for: the lint itself, or one of its
/// old names ([`RENAMED_GUARDED_LINTS`]). A `-` counts as `_`, because
/// rustc accepts `-A clippy::disallowed-types` on the command line.
#[must_use]
pub fn guarded_lint(name: &str) -> Option<&'static str> {
    let name = name.replace('-', "_");
    GUARDED_LINTS
        .iter()
        .copied()
        .find(|lint| *lint == name)
        .or_else(|| {
            RENAMED_GUARDED_LINTS
                .iter()
                .find(|(old, _)| *old == name)
                .map(|(_, current)| *current)
        })
}

/// Whether `name` is one of [`GUARDED_CLIPPY_GROUPS`] (with `-` read as `_`).
#[must_use]
pub fn is_guarded_group(name: &str) -> bool {
    let name = name.replace('-', "_");
    GUARDED_CLIPPY_GROUPS.contains(&name.as_str())
}

/// The cargo feature that compiles the negative-control examples of the
/// `clippy.toml` of a crate in [`NEGATIVE_CONTROL_CRATES`]. They must not
/// compile, so no manifest, script or config outside those crates' own
/// definition may enable it (PS-098); only the crate's
/// `tests/clippy_disallowed.rs` does, on the command line.
pub const NEGATIVE_CONTROL_FEATURE: &str = "lint-negative-controls";

/// The crates whose manifest may define [`NEGATIVE_CONTROL_FEATURE`] and name
/// it in the `required-features` of an `[[example]]`: `pigeon-crypto` (PS-098)
/// and `pigeon-sdk` (PS-816, the fixture of its `clippy.toml` ban of the own
/// list signer). A closed list: a third crate is a reviewed change here. The
/// definition in every crate but `pigeon-crypto` must be exactly
/// `lint-negative-controls = []`, so it cannot pull a dependency or a feature
/// of another crate along.
pub const NEGATIVE_CONTROL_CRATES: &[&str] = &[CRYPTO_CRATE, "pigeon-sdk"];

/// Clippy lint groups that contain a [`GUARDED_LINTS`] lint (both are in
/// `clippy::style`, and `clippy::all` contains `style`). Suppressing a group
/// is refused everywhere: no module has a reason to silence them all.
pub const GUARDED_CLIPPY_GROUPS: &[&str] = &["all", "style"];

/// The rustc group `warnings`, which contains every clippy warning-level lint.
pub const WARNINGS_GROUP: &str = "warnings";

/// Attributes that lower a lint below `deny`: `allow`, `expect` (an
/// unfulfilled `expect` fails, but a fulfilled one suppresses just as `allow`
/// does) and `warn` (which turns the `-D` of a command line into a warning
/// for the item).
pub const SUPPRESSING_ATTRIBUTES: &[&str] = &["allow", "expect", "warn"];

/// The cfg whose negation gates the key adapter's suppression: the audit clippy pass of
/// `just guards` sets it (`--cfg pigeon_keys_audit`) and so sees the adapter without the
/// suppression (PS-796, ADR 0001 PS-785 amendment). It is declared in the root `Cargo.toml`
/// (`unexpected_cfgs`), and the keylint driver refuses it anywhere in `src/keys` but this one
/// attribute.
pub const AUDIT_CFG: &str = "pigeon_keys_audit";

/// `rand` items that are or build a `ThreadRng`, named anywhere outside
/// [`CRYPTO_CRATE`] (ADR 0001 rule 9: `ThreadRng` panics when an OS reseed
/// fails and is not reseeded after fork). `thread_rng` is the pre-0.9 name
/// of `rand::rng`.
pub const THREAD_RNG_NAMES: &[&str] = &["ThreadRng", "thread_rng"];

/// Functions of `rand` 0.9/0.10 that draw from (or seed from) `ThreadRng`
/// (checked against `rand` 0.10.3 `src/lib.rs`): reported when a path that
/// starts at a `rand` crate name reaches one of them, or a `use` imports one.
pub const THREAD_RNG_FUNCTIONS: &[&str] = &[
    "rng",
    "thread_rng",
    "random",
    "random_iter",
    "random_range",
    "random_bool",
    "random_ratio",
    "fill",
    "make_rng",
];

/// Generators that are not the OS CSPRNG whatever their seed (ADR 0001 rule
/// 9, amendment A3 as extended by PS-146 and PS-236): `SmallRng` is a fast
/// non-crypto generator and `StepRng` (`rand` 0.9 `rngs::mock`, deprecated
/// but public) returns a fixed arithmetic sequence; both are exactly named
/// here; the families are matched by prefix in [`NON_OS_RNG_PREFIXES`].
pub const NON_OS_RNG_NAMES: &[&str] = &["SmallRng", "StepRng"];

/// Prefixes of non-cryptographic generator type names (`Xoshiro256PlusPlus`,
/// `Xoroshiro128Plus`; `rand_pcg`'s `Pcg64`, `Pcg64Mcg`, `Lcg64Xsh32`,
/// `Mcg128Xsl64`; `rand_xorshift`'s `XorShiftRng`).
pub const NON_OS_RNG_PREFIXES: &[&str] = &["Xoshiro", "Xoroshiro", "Pcg", "Lcg", "Mcg", "XorShift"];

/// `SeedableRng` constructors whose seed the guard cannot prove comes from
/// the OS, so they are refused wherever they are called: `seed_from_u64` is
/// deterministic, `from_seed` takes bytes of unknown origin and
/// `deserialize_state` restores a stored state. They are
/// matched by name, not by the type before them, so `StdRng`, every
/// `ChaCha*Rng`, an alias of either and a generic `T: SeedableRng` are all
/// covered. The OS-seeded way is `try_from_rng(&mut SysRng)`
/// (`rand_core` 0.10.1 has no `from_os_rng`).
pub const SEED_CONSTRUCTORS: &[&str] = &["seed_from_u64", "from_seed", "deserialize_state"];

/// `SeedableRng` constructors that seed from another generator: fine only
/// when their argument names an OS source ([`OS_RNG_SOURCE`], exactly `&mut SysRng`).
pub const FROM_RNG_CONSTRUCTORS: &[&str] = &["from_rng", "try_from_rng"];

/// The OS CSPRNG type of `rand` 0.10.3, `rand::rngs::SysRng` (there is no
/// `OsRng` in 0.10). [`crate::randscan`] accepts it only as the exact
/// argument `&mut SysRng` or `&mut rand::rngs::SysRng`, and refuses any
/// definition, alias or binding of the name.
pub const OS_RNG_SOURCE: &str = "SysRng";

/// The OS CSPRNG type of `rand` 0.9, `rand09::rngs::OsRng`: what
/// [`OS_RNG_SOURCE`] is for `pigeon-crypto`, the one crate on `rand` 0.9
/// (ADR 0001 rule 9, amendment A3). Accepted and protected exactly like
/// [`OS_RNG_SOURCE`].
pub const CRYPTO_OS_RNG_SOURCE: &str = "OsRng";

/// A file that ADR 0013 section 3.3 approves for drawing from the operating
/// system's generator (PS-242).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawSite {
    /// The workspace crate.
    pub crate_name: &'static str,
    /// The file, relative to the crate directory, with `/` separators.
    pub file: &'static str,
    /// The names of [`OS_GENERATOR_NAMES`] the file may use. No file may use
    /// [`GETRANDOM_PACKAGE`].
    pub names: &'static [&'static str],
}

/// The approved draw sites (ADR 0013 section 3.3 and section 3.8 rules 1 and
/// 4; PS-242). Every other non-test file refuses the names of
/// [`OS_GENERATOR_NAMES`] and `getrandom`. The challenge nonce of the node
/// (row 12) draws through `pigeon_crypto::random::node_challenge_nonce`, so
/// the table holds the one crypto site only; an entry whose file or name
/// vanishes fails `tests/draw_sites.rs`, so the table cannot go stale.
pub const DRAW_SITES: &[DrawSite] = &[
    // The one aborting draw path of the crypto crate (section 3.6).
    DrawSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        names: &["OsRng"],
    },
];

/// The names of the operating system's generator in `rand` 0.9 (`OsRng`) and
/// 0.10 (`SysRng`), including `rand_core`'s own `OsRng`.
pub const OS_GENERATOR_NAMES: &[&str] = &["OsRng", "SysRng"];

/// `SeedableRng` constructors that seed a generator from the operating
/// system without naming `OsRng` or `SysRng`: `from_os_rng` and
/// `try_from_os_rng` (`rand_core` 0.9, so `rand` 0.9) and `from_entropy`
/// (`rand_core` 0.6). They are OS draws that no draw site lists, so they are
/// refused in every non-test file, the sites included (PS-242).
pub const OS_SEEDING_FUNCTIONS: &[&str] = &["from_os_rng", "try_from_os_rng", "from_entropy"];

/// The `getrandom` package, whose crate name and every manifest rename
/// (`getrandom02`, `getrandom03`, `getrandom04`) reach the operating system
/// directly (ADR 0013 section 3.1). No draw site uses it.
pub const GETRANDOM_PACKAGE: &str = "getrandom";

/// The names `file` of `crate_name` may use, or an empty list when it is not
/// an approved draw site. `file` is relative to the crate directory.
#[must_use]
pub fn draw_site_names(crate_name: &str, file: &str) -> &'static [&'static str] {
    DRAW_SITES
        .iter()
        .find(|site| site.crate_name == crate_name && site.file == file)
        .map_or(&[], |site| site.names)
}

/// Package names that `deny.toml` bans as direct dependencies of our crates
/// (PS-146): non-cryptographic generators that must never supply a security
/// value. Three stay allowed below one third-party parent each (see the root
/// `deny.toml`): `fastrand` below `tempfile` (file names), `rand_pcg` below
/// `quinn-proto` and `rand_xorshift` below `proptest`. The others are not in
/// the tree.
pub const BANNED_RNG_PACKAGES: &[&str] = &[
    "fastrand",
    "oorandom",
    "nanorand",
    "rand_pcg",
    "rand_xorshift",
    "rand_xoshiro",
    "rand_isaac",
];

/// The comment, alone on the line before a reported use, that states the
/// value has no security role; a non-empty reason must follow it.
pub const NON_SECURITY_RANDOM_ALLOW: &str = "pigeon-guards: allow(non-security-random):";

/// Whether a `cargo metadata` version requirement admits only versions of
/// `series` (`(major, minor)`): one caret, tilde or exact comparator with
/// that major and minor (`^0.9.4`, `~0.9`, `=0.9.4`; cargo writes a bare
/// `0.9.4` as `^0.9.4`). Anything else, including ranges, `*`, wildcards and
/// several comparators, is refused: the guard does not prove what a wider
/// requirement resolves to.
#[must_use]
pub fn requirement_stays_in_series(requirement: &str, series: (&str, &str)) -> bool {
    let requirement = requirement.trim();
    let version = ['^', '~', '=']
        .iter()
        .find_map(|operator| requirement.strip_prefix(*operator))
        .unwrap_or(requirement)
        .trim_start();
    let parts: Vec<&str> = version.split('.').collect();
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let patch_ok = parts.get(2).is_none_or(|patch| {
        let number = patch.split(['-', '+']).next().unwrap_or_default();
        numeric(number)
    });
    parts.len() <= 3
        && parts.first() == Some(&series.0)
        && parts.get(1) == Some(&series.1)
        && patch_ok
}

/// Identifiers that make a `cfg` predicate platform-specific: any `target_*`
/// key, plus the `unix` and `windows` shorthands.
#[must_use]
pub fn is_platform_cfg_ident(ident: &str) -> bool {
    ident.starts_with("target_") || ident == "unix" || ident == "windows"
}

/// Whether `package` matches one of `patterns` (a name, or a prefix ending
/// in `*`).
fn matches_pattern(patterns: &[&str], package: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .map_or(package == *pattern, |prefix| package.starts_with(prefix))
    })
}

/// Whether `package` is a cryptographic library per [`CRYPTO_PATTERNS`].
#[must_use]
pub fn is_crypto_package(package: &str) -> bool {
    matches_pattern(CRYPTO_PATTERNS, package)
}

/// Whether `package` is an image-codec library per [`CODEC_PATTERNS`].
#[must_use]
pub fn is_codec_package(package: &str) -> bool {
    matches_pattern(CODEC_PATTERNS, package)
}

/// Whether `package` is a native cryptographic toolkit per
/// [`TRANSITIVE_CRYPTO_PATTERNS`].
#[must_use]
pub fn is_transitive_crypto_package(package: &str) -> bool {
    matches_pattern(TRANSITIVE_CRYPTO_PATTERNS, package)
}

/// The crates `member` may depend on, or `None` if `member` is not a known
/// workspace crate.
#[must_use]
pub fn allowed_deps(member: &str) -> Option<&'static [&'static str]> {
    ALLOWED_EDGES
        .iter()
        .find(|(name, _)| *name == member)
        .map(|(_, deps)| *deps)
}

/// The one feature a dev-only edge `member -> dependency` of
/// [`DEV_ONLY_EDGES`] may enable, or `None` when the edge is not dev-only.
#[must_use]
pub fn dev_only_edge_feature(member: &str, dependency: &str) -> Option<&'static str> {
    DEV_ONLY_EDGES
        .iter()
        .find(|(name, target, _)| *name == member && *target == dependency)
        .map(|(_, _, feature)| *feature)
}

/// Whether `name` is one of the crates in [`ALLOWED_EDGES`].
#[must_use]
pub fn is_known_crate(name: &str) -> bool {
    allowed_deps(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::{
        ALLOWED_EDGES, CODEC_CRATE, CRYPTO_CRATE, CRYPTO_RAND_SERIES, CRYPTO_TEST_SUPPORT_FEATURE,
        DEV_ONLY_EDGES, OTHER_RAND_SERIES, PLATFORM_CRATE, SDK_TEST_SUPPORT_FEATURE, WIN32_CRATE,
        WIN32_EXTRA_LINTS, WIN32_SYS_FEATURES, allowed_deps, dev_only_edge_feature, guarded_lint,
        is_codec_package, is_crypto_package, is_guarded_group, is_platform_cfg_ident,
        may_have_platform_cfg, requirement_stays_in_series,
    };
    use std::collections::BTreeSet;

    /// Every crate reachable from `start` through allowed edges.
    fn closure(start: &str) -> BTreeSet<&'static str> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<&str> = allowed_deps(start).unwrap().to_vec();
        while let Some(next) = todo.pop() {
            if seen.insert(next) {
                todo.extend_from_slice(allowed_deps(next).unwrap());
            }
        }
        seen
    }

    #[test]
    fn graph_covers_spec_2_1_crates_and_names_only_known_ones() {
        let names: BTreeSet<_> = ALLOWED_EDGES.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names.len(),
            14,
            "spec §2.1 lists 14 crates (11, `image` of ADR 0017 section 2.8, `win32` of ADR 0004 section 11 and `new-device` of ADR 0004 section 12)"
        );
        for (_, deps) in ALLOWED_EDGES {
            for dep in *deps {
                assert!(names.contains(dep), "unknown crate {dep} in graph");
            }
        }
        assert!(names.contains(CRYPTO_CRATE) && names.contains(PLATFORM_CRATE));
        assert!(names.contains(CODEC_CRATE) && names.contains(WIN32_CRATE));
    }

    #[test]
    fn win32_is_a_leaf_that_only_platform_depends_on() {
        // ADR 0004 section 11: no edge out of `win32`, one edge in (from `platform`), and
        // every other crate reaches it only through `platform`, so none can name it.
        assert_eq!(allowed_deps(WIN32_CRATE), Some(&[] as &[&str]));
        let dependants: Vec<&str> = ALLOWED_EDGES
            .iter()
            .filter(|(_, deps)| deps.contains(&WIN32_CRATE))
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(dependants, [PLATFORM_CRATE]);
        for name in ["pigeon-proto", "pigeon-image", "pigeon-win32"] {
            assert!(!closure(name).contains(WIN32_CRATE), "{name} reaches win32");
        }
        for name in ["pigeon-crypto", "pigeon-store", "pigeon-net", "pigeon-node"] {
            assert!(closure(name).contains(WIN32_CRATE), "{name} reaches win32");
            assert!(!allowed_deps(name).unwrap().contains(&WIN32_CRATE));
        }
    }

    #[test]
    fn new_device_names_no_store_and_no_platform_and_only_sdk_names_it() {
        // ADR 0004 section 12: the state machine of the new device reaches the disk only through
        // ports, so it has no edge to `store` or `platform` (it reaches `platform` through
        // `crypto` and `net`, as `core` does, and cannot name it), and its closure holds no `store`.
        let direct = allowed_deps("pigeon-new-device").unwrap();
        assert_eq!(
            direct,
            ["pigeon-crypto", "pigeon-proto", "pigeon-core", "pigeon-net"]
        );
        for forbidden in [
            "pigeon-store",
            "pigeon-platform",
            "pigeon-sdk",
            "pigeon-node",
        ] {
            assert!(!direct.contains(&forbidden), "new-device names {forbidden}");
        }
        assert!(!closure("pigeon-new-device").contains("pigeon-store"));
        // Only `sdk` has an edge in, so `node` (never `core` or `sdk`) and the layers below reach none.
        let dependants: Vec<&str> = ALLOWED_EDGES
            .iter()
            .filter(|(_, deps)| deps.contains(&"pigeon-new-device"))
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(dependants, ["pigeon-sdk"]);
        for name in ["pigeon-crypto", "pigeon-core", "pigeon-net", "pigeon-node"] {
            assert!(
                !closure(name).contains("pigeon-new-device"),
                "{name} reaches new-device"
            );
        }
        assert!(closure("pigeon-sdk").contains("pigeon-new-device"));
    }

    #[test]
    fn only_platform_and_win32_may_have_platform_cfg() {
        assert!(may_have_platform_cfg(PLATFORM_CRATE) && may_have_platform_cfg(WIN32_CRATE));
        for (name, _) in ALLOWED_EDGES {
            assert_eq!(
                may_have_platform_cfg(name),
                *name == PLATFORM_CRATE || *name == WIN32_CRATE,
                "{name}"
            );
        }
        assert!(!may_have_platform_cfg("pigeon-win32-extra"));
        assert!(!may_have_platform_cfg("win32"));
    }

    #[test]
    fn the_win32_lint_and_feature_lists_have_no_duplicates() {
        let features: BTreeSet<_> = WIN32_SYS_FEATURES.iter().collect();
        assert_eq!(features.len(), WIN32_SYS_FEATURES.len());
        assert!(WIN32_SYS_FEATURES.iter().all(|f| f.starts_with("Win32_")));
        let lints: BTreeSet<_> = WIN32_EXTRA_LINTS.iter().collect();
        assert_eq!(lints.len(), WIN32_EXTRA_LINTS.len());
    }

    #[test]
    fn image_is_a_leaf_that_only_core_depends_on() {
        // ADR 0017 section 2.8, ADR 0004 section 7: no edge out of `image`,
        // one edge in (from `core`), and the node reaches no codec.
        assert_eq!(allowed_deps(CODEC_CRATE), Some(&[] as &[&str]));
        let dependants: Vec<&str> = ALLOWED_EDGES
            .iter()
            .filter(|(_, deps)| deps.contains(&CODEC_CRATE))
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(dependants, ["pigeon-core"]);
        for name in [
            "pigeon-crypto",
            "pigeon-store",
            "pigeon-net",
            "pigeon-node",
            "pigeon-platform",
            "pigeon-proto",
        ] {
            assert!(!closure(name).contains(CODEC_CRATE), "{name} reaches image");
        }
        // `core` is the only crate with a direct edge; `sdk` reaches it through
        // `core` and names `DisplayPng` through core's re-export.
        assert!(closure("pigeon-sdk").contains(CODEC_CRATE));
        assert!(!allowed_deps("pigeon-sdk").unwrap().contains(&CODEC_CRATE));
    }

    #[test]
    fn codec_patterns_match_the_adr_0017_list_and_spare_others() {
        for name in [
            "image-webp",
            "zenwebp",
            "webpkit",
            "png",
            "zune-jpeg",
            "zune-core",
            "jpeg-decoder",
            "flate2",
            "miniz_oxide",
            "image",
            "webp",
            "libwebp",
            "libwebp-sys",
            "libwebp-sys2",
            "webp-animation",
            "turbojpeg",
            "turbojpeg-sys",
            "mozjpeg",
            "mozjpeg-sys",
            "lodepng",
            "png-decoder",
            "png-encoder",
            "webp-sys",
            "gif",
            "qoi",
            "tiff",
            "bmp",
            "ravif",
            "rav1e",
            "avif-serialize",
            "avif-parse",
            "libavif",
            "libavif-sys",
            "dav1d",
            "dav1d-sys",
            "libheif",
            "libheif-rs",
            "libheif-sys",
            "jpegxl",
            "jpegxl-rs",
            "jpegxl-sys",
            "oxipng",
            "pngquant",
        ] {
            assert!(is_codec_package(name), "{name} should be a codec");
        }
        for name in [
            "pigeon-image",
            "pngquant-ish",
            "libp2p",
            "prost",
            "serde",
            "zeroize",
            "zune",
            "jpeg",
            "miniz",
            "image-ish",
            "rusqlite",
            "imagesize",
            "image-meta",
            "webpki",
            "webpki-roots",
            "libweb",
            "webp-anim",
            "turbo",
            "pngquant-cli",
            "gifski",
            "giphy",
            "tiffany",
            "bmpx",
            "qoi-ish",
            "ravif-cli",
            "rav1",
            "avif",
            "dav1",
            "libhei",
            "jpegx",
            "oxipng-ish",
            "webp-syn",
            "lodepng-rs",
        ] {
            assert!(!is_codec_package(name), "{name} should not be a codec");
        }
    }

    #[test]
    fn dev_only_edges_reach_only_a_test_support_feature_and_are_no_product_edge() {
        // ADR 0004 section 9: each dev-only edge names a known crate, targets
        // `pigeon-crypto` or the crate's own `test-support` feature, and is not
        // also a product edge (which would make the dev-only check unreachable).
        assert_eq!(DEV_ONLY_EDGES.len(), 3);
        for (name, target, feature) in DEV_ONLY_EDGES {
            assert!(allowed_deps(name).is_some(), "unknown crate {name}");
            assert!(
                *target == CRYPTO_CRATE || target == name,
                "{name} -> {target}"
            );
            let expected = if *target == CRYPTO_CRATE {
                CRYPTO_TEST_SUPPORT_FEATURE
            } else {
                SDK_TEST_SUPPORT_FEATURE
            };
            assert_eq!(*feature, expected, "{name}");
            assert!(
                !allowed_deps(name).unwrap().contains(target),
                "{name} -> {target} is already a product edge"
            );
        }
    }

    #[test]
    fn dev_only_edges_close_no_cycle_through_product_edges() {
        // `crypto` never reaches a crate that dev-depends on it, so the dev edge
        // cannot close a cycle; the self edge resolves to the same package.
        for (name, target, _) in DEV_ONLY_EDGES {
            if name != target {
                assert!(!closure(target).contains(name), "{target} reaches {name}");
            }
        }
    }

    #[test]
    fn a_dev_only_edge_is_found_by_its_two_ends_only() {
        assert_eq!(
            dev_only_edge_feature("pigeon-cli", "pigeon-crypto"),
            Some("test-support")
        );
        assert_eq!(
            dev_only_edge_feature("pigeon-crypto", "pigeon-crypto"),
            Some("test-support")
        );
        assert_eq!(
            dev_only_edge_feature("pigeon-sdk", "pigeon-sdk"),
            Some("test-support")
        );
        assert_eq!(dev_only_edge_feature("pigeon-sdk", "pigeon-crypto"), None);
        assert_eq!(
            dev_only_edge_feature("pigeon-client", "pigeon-crypto"),
            None
        );
        assert_eq!(dev_only_edge_feature("pigeon-crypto", "pigeon-cli"), None);
        assert_eq!(dev_only_edge_feature("pigeon-cli", "pigeon-core"), None);
    }

    #[test]
    fn graph_is_acyclic() {
        for (name, _) in ALLOWED_EDGES {
            assert!(!closure(name).contains(name), "{name} reaches itself");
        }
    }

    #[test]
    fn graph_follows_spec_2_2_direction() {
        // crypto <- core <- sdk <- {client, cli, sdk-node}
        assert!(
            allowed_deps("pigeon-core")
                .unwrap()
                .contains(&"pigeon-crypto")
        );
        assert!(allowed_deps("pigeon-sdk").unwrap().contains(&"pigeon-core"));
        for top in ["pigeon-client", "pigeon-cli", "pigeon-sdk-node"] {
            assert!(allowed_deps(top).unwrap().contains(&"pigeon-sdk"));
        }
        // Nothing below reaches back up.
        assert!(!closure("pigeon-crypto").contains("pigeon-core"));
        assert!(!closure("pigeon-core").contains("pigeon-sdk"));
        // node: proto, crypto, net (spec §2.2) and platform (ADR 0004);
        // never core or sdk, not even transitively.
        assert_eq!(
            allowed_deps("pigeon-node").unwrap(),
            &[
                "pigeon-proto",
                "pigeon-crypto",
                "pigeon-net",
                "pigeon-platform"
            ]
        );
        let node = closure("pigeon-node");
        assert!(!node.contains("pigeon-core") && !node.contains("pigeon-sdk"));
        // core has no direct I/O: no direct store, net or platform edge, and
        // no path to store or net (platform is reached only through crypto,
        // ADR 0004 decision 5; Rust code can name only direct dependencies).
        let core_direct = allowed_deps("pigeon-core").unwrap();
        for io in ["pigeon-store", "pigeon-net", "pigeon-platform"] {
            assert!(!core_direct.contains(&io), "core depends on {io}");
        }
        let core = closure("pigeon-core");
        for io in ["pigeon-store", "pigeon-net"] {
            assert!(!core.contains(io), "core reaches {io}");
        }
        // proto is a leaf.
        assert_eq!(allowed_deps("pigeon-proto"), Some(&[] as &[&str]));
    }

    #[test]
    fn platform_is_a_leaf_so_crypto_to_platform_closes_no_cycle() {
        // ADR 0004 decisions 1 and 2, amended by section 11: the one edge of `platform` is to
        // the Win32 leaf, which itself depends on nothing.
        assert_eq!(allowed_deps("pigeon-platform"), Some(&["pigeon-win32"][..]));
        assert_eq!(closure("pigeon-platform"), BTreeSet::from(["pigeon-win32"]));
        assert!(
            allowed_deps("pigeon-crypto")
                .unwrap()
                .contains(&"pigeon-platform")
        );
        assert!(!closure("pigeon-crypto").contains("pigeon-crypto"));
    }

    #[test]
    fn crypto_patterns_match_spec_examples_and_spare_others() {
        for name in [
            "libsignal-protocol",
            "openmls",
            "openmls_rust_crypto",
            "aes-gcm",
            "ed25519-dalek",
            "x25519-dalek",
            "curve25519-dalek",
            "argon2",
            "hkdf",
            "hmac",
            "sha2",
            "sha3",
            "blake3",
            "chacha20poly1305",
            "ring",
            "rustls",
            "secp256k1",
            "x509-parser",
            "x509-cert",
            "rcgen",
            "pkcs8",
            "pkcs1",
            "der",
            "spki",
            "sec1",
            "ripemd",
            "keccak",
            "subtle",
            "libp2p-noise",
            "libp2p-tls",
        ] {
            assert!(is_crypto_package(name), "{name} should be crypto");
        }
        for name in [
            "libp2p",
            "serde",
            "zeroize",
            "rand",
            "getrandom",
            "rusqlite",
            "ringbuf",
            "prost",
            "pigeon-crypto",
            "derive_more",
            "derivative",
            "libp2p-tcp",
            "libp2p-identify",
            "subtle-ish",
        ] {
            assert!(!is_crypto_package(name), "{name} should not be crypto");
        }
    }

    #[test]
    fn every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits() {
        for pattern in super::TRANSITIVE_CRYPTO_PATTERNS {
            assert!(
                super::CRYPTO_PATTERNS.contains(pattern),
                "{pattern} is not in CRYPTO_PATTERNS"
            );
        }
        for name in [
            "openssl",
            "openssl-sys",
            "openssl-src",
            "boring-sys",
            "native-tls",
            "ring",
            "aws-lc-rs",
            "aws-lc-sys",
            "wolfssl",
            "mbedtls-sys-auto",
            "botan-sys",
            "nettle-sys",
            "gnutls-sys",
            "bssl-sys",
            "s2n-tls-sys",
            "pqcrypto-kyber",
            "oqs-sys",
            "secp256k1-sys",
            "blst",
            "libsodium-sys-stable",
            "sodiumoxide",
        ] {
            assert!(super::is_transitive_crypto_package(name), "{name}");
            assert!(
                is_crypto_package(name),
                "{name} is not a direct pattern match"
            );
        }
        for name in [
            "rustls",
            "snow",
            "sha2",
            "rusqlite",
            "libsqlite3-sys",
            "pigeon-crypto",
            "ringbuf",
            "blstrs-ish",
            "secp256k1",
            "libp2p-noise",
        ] {
            assert!(!super::is_transitive_crypto_package(name), "{name}");
        }
    }

    #[test]
    fn draw_site_names_come_from_the_table_and_nothing_else_is_approved() {
        use super::{DRAW_SITES, draw_site_names};
        assert_eq!(draw_site_names("pigeon-crypto", "src/random.rs"), ["OsRng"]);
        for (crate_name, file) in [
            ("pigeon-node", "src/nonce_source.rs"),
            ("pigeon-crypto", "src/lib.rs"),
            ("pigeon-sdk", "src/random.rs"),
            ("pigeon-sdk", "src/messenger.rs"),
            ("pigeon-node", "src/messenger.rs"),
            ("pigeon-net", "src/nonce_source.rs"),
        ] {
            assert!(
                draw_site_names(crate_name, file).is_empty(),
                "{crate_name} {file}"
            );
        }
        for site in DRAW_SITES {
            assert!(
                super::is_known_crate(site.crate_name),
                "{}",
                site.crate_name
            );
            assert!(
                !site.file.contains('\\') && !site.file.starts_with('/'),
                "{}",
                site.file
            );
            for name in site.names {
                assert!(super::OS_GENERATOR_NAMES.contains(name), "{name}");
            }
        }
    }

    #[test]
    fn crypto_rand_requirement_admits_only_the_0_9_series() {
        for requirement in [
            "^0.9.4",
            "^0.9",
            "~0.9",
            "~0.9.4",
            "=0.9.4",
            "=0.9",
            "0.9.4",
            "=0.9.4-rc",
        ] {
            assert!(
                requirement_stays_in_series(requirement, CRYPTO_RAND_SERIES),
                "{requirement} should be allowed"
            );
        }
        for requirement in [
            "^0.10.3",
            "0.10",
            "=0.10.0",
            "~0.10",
            "*",
            ">=0.9",
            ">=0.9, <0.11",
            "^0.9, ^0.10",
            "<0.10",
            "^0",
            "~0",
            "0.9.*",
            "0.9.x",
            "^0.9.4.1",
            "",
            "^1.9",
            "^0.90",
        ] {
            assert!(
                !requirement_stays_in_series(requirement, CRYPTO_RAND_SERIES),
                "{requirement} should be refused"
            );
        }
    }

    #[test]
    fn other_rand_requirement_admits_only_the_0_10_series() {
        for requirement in ["0.10", "^0.10.3", "~0.10", "=0.10.3"] {
            assert!(
                requirement_stays_in_series(requirement, OTHER_RAND_SERIES),
                "{requirement} should be allowed"
            );
        }
        for requirement in [
            "0.9",
            "0.1",
            "0.100",
            "0",
            "~0",
            ">=0.10",
            "*",
            "0.10.*",
            ">=0.10, <0.11",
        ] {
            assert!(
                !requirement_stays_in_series(requirement, OTHER_RAND_SERIES),
                "{requirement} should be refused"
            );
        }
    }

    #[test]
    fn platform_cfg_idents() {
        for ident in [
            "target_os",
            "target_arch",
            "target_family",
            "target_env",
            "target_pointer_width",
            "unix",
            "windows",
        ] {
            assert!(is_platform_cfg_ident(ident));
        }
        for ident in ["test", "feature", "debug_assertions", "not", "any", "all"] {
            assert!(!is_platform_cfg_ident(ident));
        }
    }

    #[test]
    fn old_and_hyphenated_lint_names_stand_for_the_lint() {
        for (written, lint) in [
            ("disallowed_types", Some("disallowed_types")),
            ("disallowed_type", Some("disallowed_types")),
            ("disallowed-types", Some("disallowed_types")),
            ("disallowed-type", Some("disallowed_types")),
            ("disallowed_methods", Some("disallowed_methods")),
            ("disallowed_method", Some("disallowed_methods")),
            ("disallowed-methods", Some("disallowed_methods")),
            ("disallowed_names", None),
            ("disallowed_typess", None),
            ("", None),
        ] {
            assert_eq!(guarded_lint(written), lint, "{written}");
        }
        assert!(is_guarded_group("all") && is_guarded_group("style"));
        assert!(!is_guarded_group("pedantic"));
    }
}
