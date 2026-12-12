// SPDX-License-Identifier: AGPL-3.0-only
//! The exact-version pin table of `Rule::ClippyBans` (ADR 0012 section
//! 2.8 condition 10), read from the packages of `Cargo.lock`.

use super::LockedPackage;

/// Where a pinned package must come from, so a path or git package that
/// borrows the name and the version is not mistaken for the reviewed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinSource {
    /// The crates.io registry.
    CratesIo,
    /// Exactly this `source` string of `Cargo.lock`.
    Exact(&'static str),
}

/// One reviewed pin: the versions of a package that `Cargo.lock` may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinRow {
    /// Package name.
    pub package: &'static str,
    /// Every locked version, sorted as `Cargo.lock` writes them. A package
    /// locked at two versions (`digest` 0.10 and 0.11) lists both.
    pub versions: &'static [&'static str],
    /// Where the package comes from.
    pub source: PinSource,
}

const LIBSIGNAL_SOURCE: &str = "git+https://github.com/signalapp/libsignal?rev=b2a5c30f3245c1bcad04b27b1e752a38321c793d#b2a5c30f3245c1bcad04b27b1e752a38321c793d";

/// The packages that carry an all-methods or generated clippy entry set, at
/// the versions whose methods were read (ADR 0012 section 2.8
/// condition 10). A set that bans "every method of X" is only as complete as
/// the version it was read from: a new upstream method would be callable
/// unread. A bump therefore fails `Rule::ClippyBans` until the person who
/// bumps has read the new version's methods against the entries (and the
/// generated block) and changed the row here.
///
/// `argon2` and `password-hash` carry the five method entries of ADR 0002
/// section 2.4 (`hash_password_into`, `fill_memory` and the three `password_hash`
/// trait methods), read at 0.5.3 and 0.5.0. `ml-dsa`, `signature` and
/// `crypto-common` carry the hand-read set of ADR 0012 section 2.8 condition 6.
/// `digest`, `sha2`, `hkdf`, `hmac`, `rand`, `rand_core`, `getrandom`, `tokio`,
/// `web-sys` and `libsignal-protocol` are pinned ahead of the generated entry sets that later rows add,
/// so no entry set lands over an unpinned version. `libsignal-core` and `libsignal-protocol` are pinned
/// at the reviewed git revision, which only the key adapter crate `pigeon-keys` depends on: a bump of
/// either fails until this table is reviewed again. `libc`, `rustix` and
/// `rand_pcg` carry the operating-system entry points and the generator
/// constructors of the randomness bans (ADR 0013 section 3.1 rule 4), read at
/// these versions.
pub const REVIEWED_PINS: &[PinRow] = &[
    // The entry points of the `zbus` rows of
    // `crates/platform/clippy.toml` were read at these versions.
    PinRow {
        package: "zbus",
        versions: &["6.2.1"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "zruntime",
        versions: &["0.2.2"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "argon2",
        versions: &["0.5.3"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "crypto-common",
        versions: &["0.1.7", "0.2.2"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "digest",
        versions: &["0.10.7", "0.11.3"],
        source: PinSource::CratesIo,
    },
    // 0.1.16 (below `rand` 0.7.3 and `rand_core` 0.5.1), and `rand` 0.7.3 and 0.8.8, `rand_core`
    // 0.5.1 and `rand_pcg` 0.2.1 in the rows below, are the build-time perfect-hash generator of
    // `phf_generator` below the crates.io `wry` 0.53.5 for `target_os = "android"`, under
    // `pigeon-client` (ADR 0004 section 6 item 6); no member names them. Read against
    // tools/guards/clippy-bans.toml at these versions: `getrandom::getrandom` (0.1),
    // `rand::thread_rng`, `rand::rngs::mock::StepRng` (0.7, 0.8), `rand::rngs::EntropyRng` (0.7) and
    // `rand_core::SeedableRng::from_entropy` (0.5) have no entry that reaches these versions;
    // `rand::random`, `rand::rngs::ThreadRng`, `rand_core::OsRng` (re-exported as
    // `rand::rngs::OsRng`), the other `SeedableRng` methods and the `rand_pcg` constructors have
    // entries for every version. The gap is closed by the `[[bans.deny]]` wrapper rows of
    // `deny.toml` (no member may depend on `rand`, `rand_core`, `getrandom` or `rand_pcg` but those
    // listed there), not by entries: no member source can name these versions.
    PinRow {
        package: "getrandom",
        versions: &["0.1.16", "0.2.17", "0.3.4", "0.4.3"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "hkdf",
        versions: &["0.13.0"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "hmac",
        versions: &["0.13.0"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "libc",
        versions: &["0.2.191"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "libsignal-core",
        versions: &["0.1.0"],
        source: PinSource::Exact(LIBSIGNAL_SOURCE),
    },
    PinRow {
        package: "libsignal-protocol",
        versions: &["0.1.0"],
        source: PinSource::Exact(LIBSIGNAL_SOURCE),
    },
    PinRow {
        package: "ml-dsa",
        versions: &["0.1.1"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "password-hash",
        versions: &["0.5.0"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "rand",
        versions: &["0.7.3", "0.8.8", "0.9.5", "0.10.3"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "rand_core",
        versions: &["0.5.1", "0.6.4", "0.9.5", "0.10.1"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "rand_pcg",
        versions: &["0.2.1", "0.10.2"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "rustix",
        versions: &["0.38.44", "1.1.6"],
        source: PinSource::CratesIo,
    },
    // 0.10.9 is the hasher of `wry` 0.53.5 (a content security policy script, a dependency for
    // `target_os = "android"` only), below `pigeon-client` (ADR 0004 section 6 item 6); no member names it (`[crypto]` of metadata_check.py). Read against
    // tools/guards/clippy-bans.toml at that version: no `[[ban]]` entry and no generated set names a
    // `sha2` path (the pin goes ahead of the sets, as for 0.11.1); `digest` 0.10.7 and
    // `crypto-common` 0.1.7 below it carry their own rows above.
    PinRow {
        package: "sha2",
        versions: &["0.10.9", "0.11.1"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "signature",
        versions: &["3.0.0"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "tokio",
        versions: &["1.54.1"],
        source: PinSource::CratesIo,
    },
    PinRow {
        package: "web-sys",
        versions: &["0.3.85"],
        source: PinSource::CratesIo,
    },
];

/// What differs between the locked packages and the reviewed `table`, one
/// line per problem: a package locked at other versions than its row, from
/// another source, or a row whose package is gone from the lock.
#[must_use]
pub fn pin_violations(packages: &[LockedPackage], table: &[PinRow]) -> Vec<String> {
    let mut problems = Vec::new();
    for row in table {
        let locked: Vec<&LockedPackage> = packages
            .iter()
            .filter(|package| package.name == row.package)
            .collect();
        if locked.is_empty() {
            problems.push(format!(
                "`{}` has a row in the reviewed pin table (tools/guards/src/lockfile/pins.rs) but is not locked: remove the row",
                row.package
            ));
            continue;
        }
        let mut versions: Vec<&str> = locked
            .iter()
            .map(|package| package.version.as_str())
            .collect();
        versions.sort_unstable();
        let mut reviewed: Vec<&str> = row.versions.to_vec();
        reviewed.sort_unstable();
        if versions != reviewed {
            problems.push(format!(
                "`{}` is locked at {}, but the reviewed pin is {}: read the new version's methods against the clippy entries and generated sets of `{}` (tools/guards/clippy-bans.toml), then change the row in tools/guards/src/lockfile/pins.rs (ADR 0012 section 2.8 condition 10)",
                row.package,
                versions.join(" and "),
                reviewed.join(" and "),
                row.package
            ));
        }
        for package in locked {
            let expected = match row.source {
                PinSource::CratesIo => crate::rules::CRATES_IO_SOURCE,
                PinSource::Exact(source) => source,
            };
            if package.source.as_deref() != Some(expected) {
                problems.push(format!(
                    "`{}` {} comes from {}, not from the reviewed source {expected}",
                    package.name,
                    package.version,
                    package.source.as_deref().unwrap_or("a local path")
                ));
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests;
