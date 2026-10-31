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

/// Allowed internal edges: `(crate, crates it may depend on)`.
///
/// Every workspace member must appear here; any internal edge not listed
/// fails. The table is ADR 0004 (`docs/adr/0004-crate-graph.md`, section 3,
/// one justification per edge); `tests/adr_graph.rs` fails when the two
/// differ. Spec §2.2 fixes `crypto` ← `core` ← `sdk` ← {`client`, `cli`,
/// `sdk-node`} and `node` → {`proto`, `crypto`, `net`}, never `core` or
/// `sdk`. ADR 0004 adds:
/// - `proto` and `platform` are leaves; `platform` being a leaf is what keeps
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
pub const ALLOWED_EDGES: &[(&str, &[&str])] = &[
    ("pigeon-proto", &[]),
    ("pigeon-platform", &[]),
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
        "pigeon-sdk",
        &[
            "pigeon-core",
            "pigeon-crypto",
            "pigeon-proto",
            "pigeon-store",
            "pigeon-net",
            "pigeon-platform",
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
/// 9, PS-832; `tests/adr_graph.rs` fails when the ADR table and this list
/// differ).
///
/// An edge here is not in [`ALLOWED_EDGES`]: it is allowed only as a
/// `[dev-dependencies]` entry that enables exactly `feature` and nothing else
/// (`deps::check_dependency`), so it adds no product edge and the graph
/// properties of [`ALLOWED_EDGES`] stay as they are. Both edges compile the
/// Argon2 group holder of `pigeon-crypto` (`test-support`) into every test
/// build of the crate, also when it is tested alone with `-p`:
/// - `pigeon-crypto` itself: its integration binaries link the library without
///   `cfg(test)`; cargo resolves the self dev-dependency to the same package.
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
/// refused, because `tests/public_inventory.rs` of the crate finds libsignal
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

/// The cargo feature of `pigeon-crypto` that compiles the negative-control
/// examples of its `clippy.toml`. They must not compile, so no manifest,
/// script or config outside the crate's own definition may enable it
/// (PS-098); only `tests/clippy_disallowed.rs` does, on the command line.
pub const NEGATIVE_CONTROL_FEATURE: &str = "lint-negative-controls";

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

/// Where a [`GUARDED_LINTS`] lint may be suppressed: `(crate, path, lint)`.
/// The path is relative to the crate directory and names a file, or a
/// directory (every file below it).
///
/// - the `kdf` module of `pigeon-crypto` is the one place that builds the
///   Argon2 hasher (`disallowed_types`); the forbidden *methods* (the
///   one-shot API, `fill_memory`, the PHC-string API) stay forbidden there
///   too: ADR 0002 section 2.4 step 4 allocates the matrix with
///   `hash_password_into_with_memory` and its own wiped buffer;
/// - `SystemClock` of `pigeon-platform` is the single `SystemTime::now` call
///   site (ADR 0004 section 4); its `#[expect]` is also the negative control
///   of that crate's `clippy.toml`;
/// - `src/keys` of `pigeon-crypto` is the key adapter (PS-785): the only place
///   that names libsignal key types and calls the libsignal functions that take
///   or return them (`disallowed_types` and `disallowed_methods`). It is pinned
///   by a reviewed digest (`crates/crypto/tests/keys_digest.rs`), and its one
///   suppression is in [`GATED_SUPPRESSION_EXCEPTIONS`], not here;
/// - the reviewed `DeviceList` signers of `pigeon-core` and `pigeon-sdk`
///   (PS-401): `RecordSigner::device_list` and the builders that wrap it are
///   banned in both `clippy.toml` files; each listed file holds a reviewed
///   `#[expect(clippy::disallowed_methods)]` site (the core builders, the SDK
///   revocation, linking step four, recovery, the reconcile and
///   recovery-round join signers and the two test signing helpers);
/// - the keep observation of `pigeon-sdk` (PS-829):
///   `ObservedTransition::observe_kept` applies the intended change of a gated
///   keep, so `crates/sdk/clippy.toml` bans it and its one reviewed
///   `#[expect(clippy::disallowed_methods)]` sits in `Profile::observe_kept`,
///   after the intended change is checked and a removed device is refused.
///
/// A new row needs a technical-director review.
pub const SUPPRESSION_EXCEPTIONS: &[(&str, &str, &str)] = &[
    ("pigeon-crypto", "src/kdf.rs", "disallowed_types"),
    ("pigeon-crypto", "src/kdf", "disallowed_types"),
    ("pigeon-platform", "src/clock.rs", "disallowed_methods"),
    ("pigeon-core", "src/joined_list.rs", "disallowed_methods"),
    ("pigeon-core", "src/linked_list.rs", "disallowed_methods"),
    ("pigeon-core", "src/recovery.rs", "disallowed_methods"),
    ("pigeon-core", "src/registration.rs", "disallowed_methods"),
    ("pigeon-core", "src/revoked_list.rs", "disallowed_methods"),
    (
        "pigeon-sdk",
        "src/linking/existing/step_four/listing.rs",
        "disallowed_methods",
    ),
    (
        "pigeon-sdk",
        "src/identity/reconcile.rs",
        "disallowed_methods",
    ),
    (
        "pigeon-sdk",
        "src/recovery/finish/rounds.rs",
        "disallowed_methods",
    ),
    (
        "pigeon-sdk",
        "src/recovery/listing.rs",
        "disallowed_methods",
    ),
    ("pigeon-sdk", "src/revocation.rs", "disallowed_methods"),
    ("pigeon-sdk", "src/test_signing.rs", "disallowed_methods"),
    ("pigeon-sdk", "tests/support/mod.rs", "disallowed_methods"),
    (
        "pigeon-sdk",
        "src/profile/own_observation.rs",
        "disallowed_methods",
    ),
];

/// The cfg whose negation gates the key adapter's suppression: the audit clippy pass of
/// `just guards` sets it (`--cfg pigeon_keys_audit`) and so sees the adapter without the
/// suppression (PS-796, ADR 0001 PS-785 amendment). It is declared in the root `Cargo.toml`
/// (`unexpected_cfgs`), and the keylint driver refuses it anywhere in `src/keys` but this one
/// attribute.
pub const AUDIT_CFG: &str = "pigeon_keys_audit";

/// Where a [`GUARDED_LINTS`] lint may be suppressed only as a direct argument of
/// `cfg_attr(not(pigeon_keys_audit), ...)`: `(crate, file, lint)`. The key adapter
/// (PS-785) is the only place that names libsignal key types and calls the functions that take or
/// return them, and `src/keys/mod.rs` is the one file that switches the two lints off for it. Any
/// other attribute, in `mod.rs` or in another file of the adapter, is a violation: an
/// unconditional suppression in `mod.rs` would also blind the audit pass, which checks the rows of
/// `clippy.toml` that are not key bans against the adapter.
pub const GATED_SUPPRESSION_EXCEPTIONS: &[(&str, &str, &str)] = &[
    ("pigeon-crypto", "src/keys/mod.rs", "disallowed_types"),
    ("pigeon-crypto", "src/keys/mod.rs", "disallowed_methods"),
];

/// Whether `lint` may be suppressed in `relative_path` of `crate_name` according to
/// [`SUPPRESSION_EXCEPTIONS`], or, when `gated` (the attribute is a direct argument of
/// `cfg_attr(not(pigeon_keys_audit), ...)`), [`GATED_SUPPRESSION_EXCEPTIONS`]. `relative_path`
/// uses `/`.
#[must_use]
pub fn suppression_allowed(crate_name: &str, relative_path: &str, lint: &str, gated: bool) -> bool {
    // Ungated rows name a file or a directory (children match); gated rows name one file and
    // match only that exact path, so `src/keys/mod.rs/x.rs` is never the adapter module file.
    let listed = |rows: &[(&str, &str, &str)], directories: bool| {
        rows.iter()
            .any(|(allowed_crate, allowed_path, allowed_lint)| {
                *allowed_crate == crate_name
                    && *allowed_lint == lint
                    && (relative_path == *allowed_path
                        || (directories
                            && relative_path
                                .strip_prefix(allowed_path)
                                .is_some_and(|rest| rest.starts_with('/'))))
            })
    };
    listed(SUPPRESSION_EXCEPTIONS, true) || (gated && listed(GATED_SUPPRESSION_EXCEPTIONS, false))
}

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
/// [`OS_GENERATOR_NAMES`] and `getrandom`. The sdk and node sites go when
/// PS-239 and PS-240 move them behind the `pigeon-crypto` hedged API; an
/// entry whose file or name vanishes fails
/// `tests/draw_sites.rs`, so the table cannot go stale.
pub const DRAW_SITES: &[DrawSite] = &[
    // The one aborting draw path of the crypto crate (section 3.6).
    DrawSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        names: &["OsRng"],
    },
    // Row 12, the challenge nonce (until PS-240).
    DrawSite {
        crate_name: "pigeon-node",
        file: "src/nonce_source.rs",
        names: &["SysRng"],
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
        DEV_ONLY_EDGES, OTHER_RAND_SERIES, PLATFORM_CRATE, SUPPRESSION_EXCEPTIONS, allowed_deps,
        dev_only_edge_feature, guarded_lint, is_codec_package, is_crypto_package, is_guarded_group,
        is_platform_cfg_ident, requirement_stays_in_series, suppression_allowed,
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
            12,
            "spec §2.1 lists 12 crates (11 and `image`, ADR 0017 section 2.8)"
        );
        for (_, deps) in ALLOWED_EDGES {
            for dep in *deps {
                assert!(names.contains(dep), "unknown crate {dep} in graph");
            }
        }
        assert!(names.contains(CRYPTO_CRATE) && names.contains(PLATFORM_CRATE));
        assert!(names.contains(CODEC_CRATE));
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
    fn dev_only_edges_reach_only_crypto_test_support_and_are_no_product_edge() {
        // ADR 0004 section 9 (PS-832): each dev-only edge targets `pigeon-crypto`
        // for its `test-support` feature, names a known crate, and is not also a
        // product edge (which would make the dev-only check unreachable).
        assert_eq!(DEV_ONLY_EDGES.len(), 2);
        for (name, target, feature) in DEV_ONLY_EDGES {
            assert!(allowed_deps(name).is_some(), "unknown crate {name}");
            assert_eq!(*target, CRYPTO_CRATE, "{name}");
            assert_eq!(*feature, CRYPTO_TEST_SUPPORT_FEATURE, "{name}");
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
        // ADR 0004 decisions 1 and 2.
        assert_eq!(allowed_deps("pigeon-platform"), Some(&[] as &[&str]));
        assert!(closure("pigeon-platform").is_empty());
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
        assert_eq!(
            draw_site_names("pigeon-node", "src/nonce_source.rs"),
            ["SysRng"]
        );
        for (crate_name, file) in [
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
    fn the_kdf_module_of_crypto_may_suppress_the_types_list_only() {
        for path in ["src/kdf.rs", "src/kdf/mod.rs", "src/kdf/memory/wipe.rs"] {
            assert!(
                suppression_allowed("pigeon-crypto", path, "disallowed_types", false),
                "{path}"
            );
            assert!(
                !suppression_allowed("pigeon-crypto", path, "disallowed_methods", false),
                "{path}"
            );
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

    #[test]
    fn nothing_else_of_crypto_may_suppress() {
        for path in [
            "src/lib.rs",
            "src/kdfx.rs",
            "src/kdf_helpers.rs",
            "src/other/kdf.rs",
            "src/seed.rs",
            "tests/kdf.rs",
            "examples/forbidden_calls.rs",
            "kdf.rs",
            "src",
            "src/keys.rs",
            "src/keysx/curve.rs",
            "src/other/keys/curve.rs",
            "tests/keys/curve.rs",
            "keys/curve.rs",
        ] {
            for gated in [false, true] {
                assert!(
                    !suppression_allowed("pigeon-crypto", path, "disallowed_types", gated),
                    "{path}"
                );
                assert!(
                    !suppression_allowed("pigeon-crypto", path, "disallowed_methods", gated),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn the_exceptions_belong_to_their_crate_and_their_lint() {
        assert!(suppression_allowed(
            "pigeon-platform",
            "src/clock.rs",
            "disallowed_methods",
            false
        ));
        assert!(!suppression_allowed(
            "pigeon-platform",
            "src/clock.rs",
            "disallowed_types",
            false
        ));
        assert!(!suppression_allowed(
            "pigeon-platform",
            "src/lib.rs",
            "disallowed_methods",
            false
        ));
        assert!(!suppression_allowed(
            "pigeon-node",
            "src/kdf.rs",
            "disallowed_types",
            false
        ));
        assert!(!suppression_allowed(
            "pigeon-crypto",
            "src/clock.rs",
            "disallowed_methods",
            false
        ));
        assert!(!suppression_allowed(
            "pigeon-crypto",
            "src/kdf.rs",
            "clippy::all",
            false
        ));
    }

    #[test]
    fn the_key_adapter_module_file_may_suppress_both_lints_only_gated_by_the_audit_cfg() {
        // PS-785 / PS-796: `src/keys/mod.rs` only, both lints, only as a direct argument of
        // `cfg_attr(not(pigeon_keys_audit), ...)`.
        for lint in ["disallowed_types", "disallowed_methods"] {
            assert!(suppression_allowed(
                "pigeon-crypto",
                "src/keys/mod.rs",
                lint,
                true
            ));
            assert!(
                !suppression_allowed("pigeon-crypto", "src/keys/mod.rs", lint, false),
                "an ungated allow in mod.rs would blind the audit pass"
            );
        }
        for path in [
            "src/keys/curve.rs",
            "src/keys/a/b.rs",
            "src/keys/mod.rs/x.rs",
        ] {
            for lint in ["disallowed_types", "disallowed_methods"] {
                for gated in [false, true] {
                    assert!(
                        !suppression_allowed("pigeon-crypto", path, lint, gated),
                        "{path}"
                    );
                }
            }
        }
        assert!(!suppression_allowed(
            "pigeon-crypto",
            "src/keys/mod.rs",
            "clippy::all",
            true
        ));
        assert!(!suppression_allowed(
            "pigeon-core",
            "src/keys/mod.rs",
            "disallowed_types",
            true
        ));
    }

    /// The reviewed `DeviceList` signer files of PS-401, as a closed list: a
    /// row widened to a directory or added without review fails here.
    const DEVICE_LIST_SIGNER_ROWS: &[(&str, &str)] = &[
        ("pigeon-core", "src/joined_list.rs"),
        ("pigeon-core", "src/linked_list.rs"),
        ("pigeon-core", "src/recovery.rs"),
        ("pigeon-core", "src/registration.rs"),
        ("pigeon-core", "src/revoked_list.rs"),
        ("pigeon-sdk", "src/linking/existing/step_four/listing.rs"),
        ("pigeon-sdk", "src/identity/reconcile.rs"),
        ("pigeon-sdk", "src/recovery/finish/rounds.rs"),
        ("pigeon-sdk", "src/recovery/listing.rs"),
        ("pigeon-sdk", "src/revocation.rs"),
        ("pigeon-sdk", "src/test_signing.rs"),
        ("pigeon-sdk", "tests/support/mod.rs"),
    ];

    /// The reviewed caller of `ObservedTransition::observe_kept` (PS-829), the
    /// one row of the two crates that is not a `DeviceList` signer.
    const KEEP_OBSERVATION_ROW: (&str, &str) = ("pigeon-sdk", "src/profile/own_observation.rs");

    #[test]
    fn the_device_list_signer_rows_allow_only_their_file_and_the_methods_lint() {
        let rows_of_the_two_crates: Vec<(&str, &str)> = SUPPRESSION_EXCEPTIONS
            .iter()
            .filter(|(krate, _, _)| matches!(*krate, "pigeon-core" | "pigeon-sdk"))
            .map(|(krate, path, _)| (*krate, *path))
            .collect();
        let mut expected = DEVICE_LIST_SIGNER_ROWS.to_vec();
        expected.push(KEEP_OBSERVATION_ROW);
        assert_eq!(rows_of_the_two_crates, expected);
        // Ungated rows hold in both modes: a gated call site may use them too, and
        // nothing here is refused only when gated.
        for (krate, path, gated) in expected
            .iter()
            .flat_map(|(krate, path)| [(krate, path, false), (krate, path, true)])
        {
            assert!(
                suppression_allowed(krate, path, "disallowed_methods", gated),
                "{krate} {path} may suppress the methods lint"
            );
            assert!(
                !suppression_allowed(krate, path, "disallowed_types", gated),
                "{krate} {path} may not suppress the types lint"
            );
            assert!(
                !suppression_allowed(krate, path, "clippy::all", gated),
                "{krate} {path} may not suppress a group"
            );
            let other = if *krate == "pigeon-core" {
                "pigeon-sdk"
            } else {
                "pigeon-core"
            };
            if !DEVICE_LIST_SIGNER_ROWS.contains(&(other, path)) {
                assert!(
                    !suppression_allowed(other, path, "disallowed_methods", gated),
                    "{path} is not a row of {other}"
                );
            }
            for sibling in ["src/lib.rs", "src/revocation/tests.rs", "tests/other.rs"] {
                if !DEVICE_LIST_SIGNER_ROWS.contains(&(krate, sibling)) {
                    assert!(
                        !suppression_allowed(krate, sibling, "disallowed_methods", gated),
                        "{krate} {sibling} is a sibling, not a row"
                    );
                }
            }
        }
    }

    /// The keep observation row (PS-829) names one file: its test directory and
    /// the record keeps beside it may not observe a carrier.
    #[test]
    fn the_keep_observation_row_allows_only_its_own_file() {
        let (krate, path) = KEEP_OBSERVATION_ROW;
        for gated in [false, true] {
            assert!(suppression_allowed(
                krate,
                path,
                "disallowed_methods",
                gated
            ));
            for neighbour in [
                "src/profile/own_observation/tests.rs",
                "src/profile/own_observation/tests/keep.rs",
                "src/profile/own_records/offered_keys.rs",
                "src/profile.rs",
            ] {
                assert!(
                    !suppression_allowed(krate, neighbour, "disallowed_methods", gated),
                    "{neighbour} is not the keep observation file"
                );
            }
        }
    }
}
