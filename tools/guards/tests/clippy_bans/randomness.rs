// SPDX-License-Identifier: AGPL-3.0-only
//! The randomness bans (ADR 0013 section 3.8): every spelling of a banned randomness item is reported
//! once by the real clippy, the generator types of the draw-site scan are the type entries of the list,
//! and the fixtures load exactly the `rand`, `rand_core` and `getrandom` versions of the repository lock.

use crate::fixture::{Scratch, fixture_root, prepare, real_list, repository_root, run_clippy};
use pigeon_guards::clippybans::{Hit, Lint};
use pigeon_guards::random_sites::GENERATOR_TYPES;
use std::collections::BTreeSet;
use std::fs;

/// The packages of the randomness bans whose locked versions the fixtures must load.
const RANDOMNESS_PACKAGES: [&str; 6] = [
    "rand",
    "rand_core",
    "getrandom",
    "rand_pcg",
    "rustix",
    "libc",
];

/// The thirteen public paths of the generator census (ADR 0013 section 3.1 rule 9): every path of the direct
/// dependencies of `pigeon-crypto` that resolves to `OsRng`, `SysRng`, `ThreadRng` or `StepRng`, written with the
/// package names of `rand-spellings/Cargo.toml` (`rand09` is `rand` 0.9). The census recipe (`just census`) holds the
/// defining packages against the type rows both ways; each path here has a spelling file that names the type through
/// it, and the real rows report it (`every_spelling_of_a_randomness_ban_is_reported`), so a path loses its row only
/// with a red test.
const GENERATOR_CENSUS: [&str; 13] = [
    "argon2::password_hash::rand_core::OsRng",
    "hkdf::hmac::digest::common::getrandom::SysRng",
    "hmac::digest::common::getrandom::SysRng",
    "ml_dsa::common::getrandom::SysRng",
    "ml_dsa::signature::digest::common::getrandom::SysRng",
    "p256::elliptic_curve::common::getrandom::SysRng",
    "rand09::prelude::ThreadRng",
    "rand09::rngs::mock::StepRng",
    "rand09::rngs::ThreadRng",
    "rand09::rngs::OsRng",
    "rand09::rand_core::OsRng",
    "sha2::digest::common::getrandom::SysRng",
    "shake::digest::common::getrandom::SysRng",
];

/// The census packages whose exact pins the fixture manifest must hold at a locked version.
const CENSUS_PACKAGES: [&str; 8] = [
    "argon2",
    "crypto-common",
    "hkdf",
    "hmac",
    "ml-dsa",
    "p256",
    "sha2",
    "shake",
];

/// The fixture manifests that pin the packages above; the other members load them through
/// `deps/randomness-versions`.
const PINNING_MANIFESTS: [&str; 3] = [
    "workspace/bans/Cargo.toml",
    "workspace/rand-spellings/Cargo.toml",
    "deps/randomness-versions/Cargo.toml",
];

/// `(file stem under spellings, path of its single hit)` of `rand-spellings.txt`.
fn randomness_spellings() -> Vec<(String, String)> {
    let text = fs::read_to_string(fixture_root().join("rand-spellings.txt"))
        .expect("the list of randomness spellings");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (file, path) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("a row is `<file> <path>`: {line}"));
            (file.to_owned(), path.to_owned())
        })
        .collect()
}

/// True for a hit in the spelling `file`: its own file, or a file of the folder of the same name
/// (`include!`).
fn in_spelling(hit: &Hit, file: &str) -> bool {
    hit.package == "rand-spellings"
        && (hit.file.ends_with(&format!("src/spellings/{file}.rs"))
            || hit.file.contains(&format!("src/spellings/{file}/")))
}

#[test]
fn every_spelling_of_a_randomness_ban_is_reported() {
    let spellings = randomness_spellings();
    let directory = fixture_root().join("workspace/rand-spellings/src/spellings");
    let on_disk: BTreeSet<String> = fs::read_dir(&directory)
        .expect("the spellings directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .path()
                .file_stem()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let listed: BTreeSet<String> = spellings.iter().map(|(file, _)| file.clone()).collect();
    assert_eq!(
        on_disk, listed,
        "rand-spellings.txt and the spellings directory differ"
    );
    let scratch = Scratch::new("rand-spellings");
    prepare(&scratch.workspace(), &real_list(), &[], &[]);

    let (success, run, stderr) = run_clippy(
        &scratch.workspace(),
        &["--package", "rand-spellings", "--all-targets"],
    );

    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "an entry is unusable: {:?}",
        run.config_warnings
    );
    for (file, path) in &spellings {
        let hits: Vec<&str> = run
            .hits
            .iter()
            .filter(|hit| in_spelling(hit, file))
            .map(|hit| hit.path.as_str())
            .collect();
        assert_eq!(
            hits,
            [path.as_str()],
            "the spelling in {file} must be reported once, as `{path}`"
        );
    }
    let stray: Vec<&str> = run
        .hits
        .iter()
        .filter(|hit| hit.package == "rand-spellings")
        .filter(|hit| !spellings.iter().any(|(file, _)| in_spelling(hit, file)))
        .map(|hit| hit.file.as_str())
        .collect();
    assert!(stray.is_empty(), "hits outside the spellings: {stray:?}");
}

#[test]
fn every_path_of_the_generator_census_is_named_by_a_spelling_that_the_rows_report() {
    let directory = fixture_root().join("workspace/rand-spellings/src/spellings");
    let sources: Vec<String> = fs::read_dir(&directory)
        .expect("the spellings directory")
        .map(|entry| fs::read_to_string(entry.expect("directory entry").path()).unwrap_or_default())
        .collect();
    for path in GENERATOR_CENSUS {
        let owners = sources
            .iter()
            .filter(|source| source.contains(path))
            .count();
        assert!(
            owners >= 1,
            "the census path `{path}` is named by no spelling file: the real rows are not shown to report it"
        );
    }
    let census_files = sources
        .iter()
        .filter(|source| source.contains("Generator census"))
        .count();
    assert_eq!(
        census_files, 10,
        "the ten spelling files that the census adds (the other three paths are the older spellings)"
    );
}

#[test]
fn the_census_dependencies_of_the_fixture_are_pinned_at_locked_versions() {
    let lock = fs::read_to_string(repository_root().join("Cargo.lock")).expect("the lock");
    let manifest = fs::read_to_string(fixture_root().join("workspace/rand-spellings/Cargo.toml"))
        .expect("manifest");
    for name in CENSUS_PACKAGES {
        let locked = locked_versions(&lock, name);
        let pinned = pinned_versions(&manifest, name);
        assert_eq!(
            pinned.len(),
            1,
            "{name} must carry one exact `=x.y.z` pin: {pinned:?}"
        );
        assert!(
            pinned.is_subset(&locked),
            "the fixture pins `{name}` at {pinned:?}, which the repository lock does not hold ({locked:?})"
        );
    }
}

#[test]
fn the_generator_types_and_the_type_entries_of_the_list_are_the_same_set() {
    let entries: BTreeSet<String> = real_list()
        .bans
        .iter()
        .filter(|ban| ban.kind.lint() == Lint::Types)
        .filter(|ban| ["rand", "rand_core", "getrandom"].contains(&ban.package.as_str()))
        .map(|ban| ban.path.clone())
        .collect();
    let generators: BTreeSet<String> = GENERATOR_TYPES
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    assert_eq!(
        generators, entries,
        "GENERATOR_TYPES (src/random_sites.rs) and the randomness type entries of the ban list differ: a type the scans name must be banned by name too, and the other way round"
    );
}

/// The versions of `name` that `lock` pins, from its `[[package]]` blocks.
fn locked_versions(lock: &str, name: &str) -> BTreeSet<String> {
    let mut versions = BTreeSet::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block
                .lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix(" = \""))
                .and_then(|rest| rest.strip_suffix('"'))
        };
        if field("name") == Some(name) {
            versions.extend(field("version").map(str::to_owned));
        }
    }
    versions
}

/// The versions the `=x.y.z` pins of a manifest name for the package `name` (a rename key or not).
fn pinned_versions(manifest: &str, name: &str) -> BTreeSet<String> {
    manifest
        .lines()
        .filter(|line| {
            line.contains(&format!("package = \"{name}\""))
                || line.starts_with(&format!("{name} = "))
        })
        .filter_map(|line| {
            let rest = match line.strip_prefix(&format!("{name} = \"=")) {
                Some(rest) => rest,
                None => line.split("version = \"=").nth(1)?,
            };
            Some(rest.split('"').next()?.to_owned())
        })
        .collect()
}

#[test]
fn the_fixture_pins_are_the_versions_of_the_repository_lock() {
    let root_lock = fs::read_to_string(repository_root().join("Cargo.lock")).expect("the lock");
    for name in RANDOMNESS_PACKAGES {
        let locked = locked_versions(&root_lock, name);
        assert!(!locked.is_empty(), "{name} is not in the repository lock");
        for manifest in PINNING_MANIFESTS {
            let text = fs::read_to_string(fixture_root().join(manifest)).expect("manifest");
            let pinned = pinned_versions(&text, name);
            assert!(
                pinned.is_subset(&locked),
                "{manifest} pins a version of `{name}` that the repository lock does not hold: {pinned:?} against {locked:?}"
            );
        }
        let all_pinned: BTreeSet<String> = PINNING_MANIFESTS
            .iter()
            .flat_map(|manifest| {
                let text = fs::read_to_string(fixture_root().join(manifest)).expect("manifest");
                pinned_versions(&text, name)
            })
            .collect();
        assert_eq!(
            all_pinned, locked,
            "the fixture pins of `{name}` and the versions of the repository lock differ: the fixtures must load every locked version"
        );
    }
}
