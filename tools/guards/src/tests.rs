// SPDX-License-Identifier: AGPL-3.0-only
//! Silent-pass cases of [`check_metadata`]: malformed or empty input is an
//! error, never a pass; plus the rules on hand-built metadata.

use super::{Error, Options, Report, Rule, check_metadata};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// A scratch workspace directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("pigeon-guards-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(std::fs::canonicalize(path).unwrap())
    }

    fn root(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_string(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

/// Writes crate `name` under `root` with `files` and returns its package
/// entry (version `0.0.0`, one lib target at `src/lib.rs`).
fn crate_package(root: &Path, name: &str, files: &[(&str, &str)]) -> Value {
    let directory = root.join(name);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("Cargo.toml"), "[package]\n").unwrap();
    for (relative, body) in files {
        let path = directory.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    json!({
        "id": format!("path+file://{}#{name}@0.0.0", path_string(&directory)),
        "name": name,
        "version": "0.0.0",
        "manifest_path": path_string(&directory.join("Cargo.toml")),
        "dependencies": [],
        "features": {},
        "targets": [{"name": name, "kind": ["lib"], "src_path": path_string(&directory.join("src/lib.rs"))}],
    })
}

fn lib_crate(root: &Path, name: &str, body: &str) -> Value {
    crate_package(root, name, &[("src/lib.rs", body)])
}

fn proto(root: &Path) -> Value {
    lib_crate(root, "pigeon-proto", "//! ok\n")
}

/// Writes `Cargo.lock` with `locked` (name, version, source) entries.
fn write_lock(root: &Path, locked: &[(&str, &str, Option<&str>)]) {
    let mut text = String::from("version = 4\n");
    for (name, version, source) in locked {
        write!(
            text,
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
        )
        .unwrap();
        if let Some(source) = source {
            writeln!(text, "source = \"{source}\"").unwrap();
        }
    }
    std::fs::write(root.join("Cargo.lock"), text).unwrap();
}

/// Metadata for `packages` (all members) rooted at `root`, with a lock that
/// lists exactly the members.
fn workspace(root: &Path, packages: &[Value]) -> Value {
    let locked: Vec<(&str, &str, Option<&str>)> = packages
        .iter()
        .map(|package| {
            (
                package["name"].as_str().unwrap_or("?"),
                package["version"].as_str().unwrap_or("?"),
                None,
            )
        })
        .collect();
    write_lock(root, &locked);
    std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
    let ids: Vec<Value> = packages
        .iter()
        .map(|package| package["id"].clone())
        .collect();
    json!({"workspace_members": ids, "packages": packages, "workspace_root": path_string(root)})
}

fn check(metadata: &Value) -> Result<Report, Error> {
    check_metadata(metadata, &Options::default())
}

fn error(metadata: &Value) -> Error {
    match check(metadata) {
        Ok(report) => panic!("expected an error, got a report: {:?}", report.violations),
        Err(error) => error,
    }
}

fn violations(metadata: &Value) -> Vec<String> {
    check(metadata)
        .unwrap()
        .violations
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Metadata with one valid `pigeon-proto`, changed by `edit`.
fn proto_with(scratch: &Scratch, edit: impl FnOnce(&mut Value)) -> Value {
    let mut package = proto(scratch.root());
    let mut metadata = workspace(scratch.root(), &[package.clone()]);
    edit(&mut package);
    metadata["packages"] = json!([package]);
    metadata
}

fn is_missing(error: &Error, name: &str) -> bool {
    matches!(error, Error::MissingField { field, .. } if field == name)
}

fn is_wrong_type(error: &Error, name: &str) -> bool {
    matches!(error, Error::WrongFieldType { field, .. } if field == name)
}

#[test]
fn baseline_metadata_passes() {
    let scratch = Scratch::new("baseline");
    let report = check(&workspace(scratch.root(), &[proto(scratch.root())])).unwrap();
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert_eq!(report.members, ["pigeon-proto"]);
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.locked_packages_checked, 1);
}

#[test]
fn empty_workspace_is_an_error() {
    let metadata = json!({"workspace_members": [], "packages": [], "workspace_root": "/"});
    assert!(matches!(error(&metadata), Error::NoMembers));
}

#[test]
fn missing_workspace_members_is_an_error() {
    assert!(is_missing(
        &error(&json!({"packages": []})),
        "workspace_members"
    ));
}

#[test]
fn packages_that_are_not_an_array_are_an_error() {
    let metadata = json!({"workspace_members": ["x"], "packages": {}});
    assert!(is_missing(&error(&metadata), "packages"));
}

#[test]
fn member_id_that_is_not_a_string_is_an_error() {
    let metadata = json!({"workspace_members": [5], "packages": []});
    assert!(is_wrong_type(&error(&metadata), "workspace_members"));
}

#[test]
fn member_id_without_a_package_entry_is_an_error() {
    let scratch = Scratch::new("lonely");
    let metadata = json!({"workspace_members": ["ghost"], "packages": [proto(scratch.root())]});
    assert!(matches!(error(&metadata), Error::MemberPackageCount(id) if id == "ghost"));
}

#[test]
fn member_id_listed_twice_is_an_error() {
    let scratch = Scratch::new("twice");
    let package = proto(scratch.root());
    let metadata =
        json!({"workspace_members": [package["id"], package["id"]], "packages": [package]});
    assert!(matches!(error(&metadata), Error::DuplicateMemberId(_)));
}

#[test]
fn member_with_two_package_entries_is_an_error() {
    let scratch = Scratch::new("duppkg");
    let package = proto(scratch.root());
    let metadata = json!({"workspace_members": [package["id"]], "packages": [package, package]});
    assert!(matches!(error(&metadata), Error::MemberPackageCount(_)));
}

#[test]
fn duplicate_member_names_are_an_error() {
    let scratch = Scratch::new("dupnames");
    let first = proto(scratch.root());
    let mut second = lib_crate(scratch.root(), "other", "//! ok\n");
    second["name"] = json!("pigeon-proto");
    let metadata = workspace(scratch.root(), &[first, second]);
    assert!(matches!(error(&metadata), Error::DuplicateMemberName(name) if name == "pigeon-proto"));
}

#[test]
fn name_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("badname");
    let metadata = proto_with(&scratch, |package| package["name"] = json!(5));
    assert!(is_missing(&error(&metadata), "name"));
}

#[test]
fn missing_version_is_an_error() {
    let scratch = Scratch::new("noversion");
    let metadata = proto_with(&scratch, |package| {
        package.as_object_mut().unwrap().remove("version");
    });
    assert!(is_missing(&error(&metadata), "version"));
}

#[test]
fn null_dependencies_are_an_error() {
    let scratch = Scratch::new("nulldeps");
    let metadata = proto_with(&scratch, |package| package["dependencies"] = json!(null));
    assert!(is_missing(&error(&metadata), "dependencies"));
}

#[test]
fn dependency_kind_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("badkind");
    let metadata = proto_with(&scratch, |package| {
        package["dependencies"] = json!([{"name": "serde", "kind": 1}]);
    });
    assert!(is_wrong_type(&error(&metadata), "kind"));
}

#[test]
fn dependency_path_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("badpath");
    let metadata = proto_with(&scratch, |package| {
        package["dependencies"] = json!([{"name": "serde", "path": ["x"]}]);
    });
    assert!(is_wrong_type(&error(&metadata), "path"));
}

#[test]
fn dependency_without_a_name_is_an_error() {
    let scratch = Scratch::new("noname");
    let metadata = proto_with(&scratch, |package| {
        package["dependencies"] = json!([{"kind": null}]);
    });
    assert!(is_missing(&error(&metadata), "name"));
}

#[test]
fn member_without_targets_is_an_error() {
    let scratch = Scratch::new("notargets");
    let metadata = proto_with(&scratch, |package| package["targets"] = json!([]));
    assert!(matches!(error(&metadata), Error::NoTargets { .. }));
}

#[test]
fn target_without_a_source_path_is_an_error() {
    let scratch = Scratch::new("nosrcpath");
    let metadata = proto_with(&scratch, |package| {
        package["targets"] = json!([{"name": "x", "kind": ["lib"]}]);
    });
    assert!(is_missing(&error(&metadata), "src_path"));
}

#[test]
fn target_kind_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("badtargetkind");
    let metadata = proto_with(&scratch, |package| {
        package["targets"][0]["kind"] = json!([1]);
    });
    assert!(is_wrong_type(&error(&metadata), "kind"));
}

#[test]
fn missing_crate_directory_is_an_error() {
    let scratch = Scratch::new("nodir");
    let missing = path_string(&scratch.root().join("missing/Cargo.toml"));
    let metadata = proto_with(&scratch, |package| {
        package["manifest_path"] = json!(missing);
    });
    assert!(matches!(
        error(&metadata),
        Error::Io {
            action: super::FileAction::OpenCrateDirectory,
            ..
        }
    ));
}

#[test]
fn crate_without_rust_files_is_an_error() {
    let scratch = Scratch::new("norust");
    let empty = crate_package(scratch.root(), "pigeon-sdk", &[("README.md", "no code\n")]);
    let metadata = workspace(scratch.root(), &[empty]);
    assert!(matches!(error(&metadata), Error::NoRustFiles { .. }));
}

#[test]
fn missing_target_source_is_an_error() {
    let scratch = Scratch::new("nosrc");
    let mut package = crate_package(
        scratch.root(),
        "pigeon-proto",
        &[("src/other.rs", "//! ok\n")],
    );
    package["targets"][0]["src_path"] =
        json!(path_string(&scratch.root().join("pigeon-proto/src/lib.rs")));
    let metadata = workspace(scratch.root(), &[package]);
    assert!(matches!(
        error(&metadata),
        Error::Io {
            action: super::FileAction::Read,
            ..
        }
    ));
}

#[test]
fn missing_workspace_root_is_an_error() {
    let scratch = Scratch::new("noroot");
    let mut metadata = workspace(scratch.root(), &[proto(scratch.root())]);
    metadata.as_object_mut().unwrap().remove("workspace_root");
    assert!(is_missing(&error(&metadata), "workspace_root"));
}

#[test]
fn missing_lock_file_is_an_error() {
    let scratch = Scratch::new("nolock");
    let metadata = workspace(scratch.root(), &[proto(scratch.root())]);
    std::fs::remove_file(scratch.root().join("Cargo.lock")).unwrap();
    assert!(matches!(
        error(&metadata),
        Error::Io {
            action: super::FileAction::Read,
            ..
        }
    ));
}

#[test]
fn malformed_lock_file_is_an_error() {
    let scratch = Scratch::new("badlock");
    let metadata = workspace(scratch.root(), &[proto(scratch.root())]);
    std::fs::write(
        scratch.root().join("Cargo.lock"),
        "[[package]]\nname = \"x\"\n",
    )
    .unwrap();
    assert!(matches!(
        error(&metadata),
        Error::MalformedLock { line: 1, .. }
    ));
}

#[test]
fn member_missing_from_the_lock_is_an_error() {
    let scratch = Scratch::new("stalelock");
    let metadata = workspace(scratch.root(), &[proto(scratch.root())]);
    write_lock(scratch.root(), &[("pigeon-proto", "0.1.0", None)]);
    assert!(matches!(error(&metadata), Error::MemberNotInLock { .. }));
}

#[test]
fn local_package_that_is_not_a_member_is_a_violation() {
    let scratch = Scratch::new("patched");
    let metadata = workspace(scratch.root(), &[proto(scratch.root())]);
    write_lock(
        scratch.root(),
        &[
            ("pigeon-proto", "0.0.0", None),
            ("serde", "1.0.0", None),
            (
                "sha2",
                "0.10.9",
                Some("registry+https://github.com/rust-lang/crates.io-index"),
            ),
        ],
    );
    let found = violations(&metadata);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with("[local-package] serde: Cargo.lock:7: local package serde 1.0.0"),
        "{found:#?}"
    );
}

#[test]
fn unknown_member_is_a_violation() {
    let scratch = Scratch::new("unknown");
    let extra = lib_crate(scratch.root(), "pigeon-extra", "//! ok\n");
    let report = check(&workspace(scratch.root(), &[proto(scratch.root()), extra])).unwrap();
    let pairs: Vec<_> = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    assert_eq!(pairs, [(Rule::Membership, "pigeon-extra")]);
}

#[test]
fn platform_cfg_is_allowed_only_in_platform() {
    let scratch = Scratch::new("platform");
    let body = "#[cfg(unix)]\nfn f() {}\n";
    let mut platform = lib_crate(scratch.root(), "pigeon-platform", body);
    platform["dependencies"] = json!([{"name": "libc", "kind": null, "target": "cfg(unix)"}]);
    let mut store = lib_crate(scratch.root(), "pigeon-store", body);
    store["dependencies"] = json!([{"name": "libc", "kind": "build", "target": "cfg(unix)"}]);
    let found = violations(&workspace(scratch.root(), &[platform, store]));
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found
            .iter()
            .all(|text| text.starts_with("[platform-cfg] pigeon-store:")),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|text| text.contains("libc (build) under [target.'cfg(unix)']"))
    );
    assert!(
        found
            .iter()
            .any(|text| text.contains("src/lib.rs:1: platform cfg `#[cfg(unix)]`"))
    );
}

/// A crate with `build.rs` as its build script (a `custom-build` target).
fn crate_with_build_script(root: &Path, name: &str, build_script: &str) -> Value {
    let mut package = crate_package(
        root,
        name,
        &[("src/lib.rs", "//! ok\n"), ("build.rs", build_script)],
    );
    let source = path_string(&root.join(name).join("build.rs"));
    package["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "build-script-build", "kind": ["custom-build"], "src_path": source}));
    package
}

#[test]
fn a_platform_build_script_may_probe_the_target_and_another_crates_may_not() {
    // Moved here from the `pass` fixture, whose platform crate used to hold
    // this build script: a build script now needs a row of the generated-code
    // rule (PS-376), which no fixture workspace crate but `pigeon-proto` has.
    let probe = "fn main() {\n    if std::env::var(\"CARGO_CFG_TARGET_OS\").as_deref() == Ok(\"linux\") {\n        println!(\"cargo::rustc-cfg=linux_like\");\n    }\n}\n";
    let scratch = Scratch::new("platform-build");
    let platform = crate_with_build_script(scratch.root(), "pigeon-platform", probe);
    let store = crate_with_build_script(scratch.root(), "pigeon-store", probe);
    let found = violations(&workspace(scratch.root(), &[platform, store]));
    let probes: Vec<&String> = found
        .iter()
        .filter(|text| text.starts_with("[platform-cfg]"))
        .collect();
    assert_eq!(probes.len(), 2, "{found:#?}");
    assert!(
        probes
            .iter()
            .all(|text| text.starts_with("[platform-cfg] pigeon-store: build.rs:")),
        "{found:#?}"
    );
}

#[test]
fn path_dependency_must_be_a_member() {
    let scratch = Scratch::new("pathdep");
    let package = proto(scratch.root());
    let helper = scratch.root().join("helper");
    std::fs::create_dir_all(&helper).unwrap();
    let mut core = lib_crate(scratch.root(), "pigeon-core", "//! ok\n");
    core["dependencies"] = json!([
        {"name": "pigeon-proto", "path": path_string(&scratch.root().join("pigeon-proto"))},
        {"name": "helper", "path": path_string(&helper)},
        // Same name as a member, different directory.
        {"name": "pigeon-proto", "kind": "dev", "path": path_string(&helper)},
    ]);
    let found = violations(&workspace(scratch.root(), &[package, core]));
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].starts_with("[path-dep] pigeon-core: path dependency on helper (normal)"));
    assert!(found[1].starts_with("[path-dep] pigeon-core: path dependency on pigeon-proto (dev)"));
}

#[test]
fn target_outside_crate_dir_is_a_violation() {
    let scratch = Scratch::new("target");
    let mut package = proto(scratch.root());
    std::fs::write(
        scratch.root().join("shared.rs"),
        "#[cfg(windows)]\nfn f() {}\n",
    )
    .unwrap();
    package["targets"] = json!([
        package["targets"][0].clone(),
        {"name": "tool", "kind": ["bin"], "src_path": path_string(&scratch.root().join("pigeon-proto/../shared.rs"))},
    ]);
    let report = check(&workspace(scratch.root(), &[package])).unwrap();
    let found: Vec<String> = report.violations.iter().map(ToString::to_string).collect();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].contains("[source-scope] pigeon-proto: target `tool` (bin)"),
        "{found:#?}"
    );
    assert_eq!(
        report.files_scanned, 1,
        "the outside file is reported, not scanned"
    );
}

#[test]
fn module_files_follow_rustc_directory_rules() {
    // Each file holds a platform cfg, so a file the guard reaches shows up.
    let cfg = "#[cfg(unix)]\nfn f() {}\n";
    let scratch = Scratch::new("modtree");
    let sdk = crate_package(
        scratch.root(),
        "pigeon-sdk",
        &[
            ("src/lib.rs", "mod foo;\n#[path = \"p/q.rs\"] mod q;\n"),
            // Non-mod.rs file: plain submodules in foo/, inline #[path] in
            // the module directory, top-level #[path] next to the file.
            (
                "src/foo.rs",
                "mod bar;\nmod a { #[path = \"x.rs\"] mod x; }\n#[path = \"t\"] mod b { #[path = \"y.rs\"] mod y; }\n#[path = \"z.rs\"] mod z;\n",
            ),
            ("src/foo/bar.rs", cfg),
            ("src/foo/a/x.rs", cfg),
            ("src/t/y.rs", cfg),
            ("src/z.rs", cfg),
            // A #[path] file owns its directory.
            ("src/p/q.rs", "mod m;\n"),
            ("src/p/m.rs", cfg),
        ],
    );
    let found = violations(&workspace(scratch.root(), &[sdk]));
    let files: Vec<&str> = found
        .iter()
        .filter_map(|text| text.strip_prefix("[platform-cfg] pigeon-sdk: "))
        .map(|text| text.split(':').next().unwrap_or_default())
        .collect();
    assert_eq!(
        files,
        [
            "src/foo/a/x.rs",
            "src/foo/bar.rs",
            "src/p/m.rs",
            "src/t/y.rs",
            "src/z.rs"
        ],
        "{found:#?}"
    );
    assert_eq!(found.len(), 5, "{found:#?}");
}

#[test]
fn module_reference_to_a_missing_file_is_a_violation() {
    let scratch = Scratch::new("missingmod");
    let sdk = crate_package(
        scratch.root(),
        "pigeon-sdk",
        &[(
            "src/lib.rs",
            "mod gone;\n#[path = \"nowhere.rs\"] mod nowhere;\ninclude!(\"absent.rs\");\n",
        )],
    );
    let found = violations(&workspace(scratch.root(), &[sdk]));
    assert_eq!(found.len(), 3, "{found:#?}");
    assert!(
        found
            .iter()
            .all(|text| text.contains("names no existing file")),
        "{found:#?}"
    );
}

#[test]
fn inline_module_in_a_block_of_a_non_mod_rs_file_is_a_violation() {
    let scratch = Scratch::new("blockmod");
    let sdk = crate_package(
        scratch.root(),
        "pigeon-sdk",
        &[
            ("src/lib.rs", "mod foo;\n"),
            (
                "src/foo.rs",
                "fn f() { mod a { #[path = \"x.rs\"] mod x; } }\n",
            ),
        ],
    );
    let found = violations(&workspace(scratch.root(), &[sdk]));
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].contains("src/foo.rs:1: #[path] mod: inline `mod a` inside a block"),
        "{found:#?}"
    );
}

/// Metadata with one `pigeon-crypto` whose only dependency is `dependency`.
fn crypto_with_dependency(scratch: &Scratch, dependency: Value) -> Value {
    let mut crypto = lib_crate(scratch.root(), "pigeon-crypto", "//! ok\n");
    crypto["dependencies"] = Value::Array(vec![dependency]);
    workspace(scratch.root(), &[crypto])
}

#[test]
fn crypto_rand_dependency_without_a_requirement_is_an_error() {
    let scratch = Scratch::new("randnoreq");
    let metadata = crypto_with_dependency(&scratch, json!({"name": "rand"}));
    assert!(is_missing(&error(&metadata), "req"));
}

#[test]
fn crypto_rand_requirement_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("randreqtype");
    let metadata = crypto_with_dependency(&scratch, json!({"name": "rand", "req": 9}));
    assert!(is_missing(&error(&metadata), "req"));
}

#[test]
fn crypto_rand_requirement_must_stay_in_0_9() {
    let scratch = Scratch::new("randreq");
    for (requirement, allowed) in [
        ("^0.9.4", true),
        ("~0.9", true),
        ("*", false),
        (">=0.9", false),
    ] {
        let metadata = crypto_with_dependency(
            &scratch,
            json!({"name": "rand", "rename": "rand09", "req": requirement}),
        );
        let found = violations(&metadata);
        assert_eq!(found.is_empty(), allowed, "{requirement}: {found:?}");
        if !allowed {
            assert!(
                found[0].starts_with("[crypto-rand] pigeon-crypto: Cargo.toml: depends on rand"),
                "{found:?}"
            );
        }
    }
}

#[test]
fn crypto_rename_is_allowed_only_for_rand09_of_rand() {
    let scratch = Scratch::new("cryptorename");
    for (package, alias, allowed) in [
        ("rand", "rand09", true),
        ("getrandom", "getrandom02", true),
        ("getrandom", "getrandom03", true),
        ("getrandom", "getrandom04", true),
        ("getrandom", "random", false),
        // Each allowed alias belongs to its own package: not across.
        ("rand", "getrandom02", false),
        ("getrandom", "rand09", false),
        ("libsignal-protocol", "getrandom03", false),
        ("rand", "rng", false),
        // The allowed alias on another package is not the allowed rename.
        ("libsignal-protocol", "rand09", false),
        ("libsignal-protocol", "signal", false),
    ] {
        let metadata = crypto_with_dependency(
            &scratch,
            json!({"name": package, "rename": alias, "req": "^0.9.4"}),
        );
        let found = violations(&metadata);
        assert_eq!(found.is_empty(), allowed, "{package} as {alias}: {found:?}");
        if !allowed {
            assert!(
                found[0].starts_with(&format!(
                    "[crypto-rename] pigeon-crypto: Cargo.toml: renames {package} as `{alias}`"
                )),
                "{found:?}"
            );
        }
    }
}

#[test]
fn crypto_rename_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("cryptorenametype");
    let metadata =
        crypto_with_dependency(&scratch, json!({"name": "serde", "rename": 7, "req": "^1"}));
    assert!(is_wrong_type(&error(&metadata), "rename"));
}

#[test]
fn security_random_reports_every_member_crypto_included() {
    let scratch = Scratch::new("securityrandom");
    let body = "pub fn f() -> u64 { rand::random() }\n";
    let crypto = lib_crate(scratch.root(), "pigeon-crypto", body);
    let node = lib_crate(scratch.root(), "pigeon-node", body);
    let found = violations(&workspace(scratch.root(), &[crypto, node]));
    assert_eq!(found.len(), 2, "{found:?}");
    for crate_name in ["pigeon-crypto", "pigeon-node"] {
        let prefix = format!("[security-random] {crate_name}: src/lib.rs:1: `rand::random`");
        assert!(
            found.iter().any(|text| text.starts_with(&prefix)),
            "{crate_name}: {found:?}"
        );
    }
}

#[test]
fn security_random_skips_test_targets_and_cfg_test_modules_only() {
    let scratch = Scratch::new("securitytests");
    let draw = "pub fn f() -> u64 { rand::random() }\n";
    let mut node = crate_package(
        scratch.root(),
        "pigeon-node",
        &[
            ("src/lib.rs", "#[cfg(test)]\nmod unit;\nmod helper;\n"),
            ("src/unit.rs", draw),
            ("src/helper.rs", draw),
            ("tests/it.rs", draw),
            ("tests/data/loose.rs", draw),
            ("benches/b.rs", draw),
        ],
    );
    let directory = scratch.root().join("pigeon-node");
    node["targets"] = json!([
        {"name": "pigeon-node", "kind": ["lib"], "src_path": path_string(&directory.join("src/lib.rs"))},
        {"name": "it", "kind": ["test"], "src_path": path_string(&directory.join("tests/it.rs"))},
        {"name": "b", "kind": ["bench"], "src_path": path_string(&directory.join("benches/b.rs"))},
    ]);
    let found = violations(&workspace(scratch.root(), &[node]));
    let files: Vec<&str> = found
        .iter()
        .map(|text| text.split(':').nth(1).unwrap_or_default().trim())
        .collect();
    assert_eq!(files, ["benches/b.rs", "src/helper.rs"], "{found:?}");
}

/// Metadata with `pigeon-platform` (features `platform_features`) and
/// `pigeon-store` holding `dependencies` and `features`.
fn platform_and_store(
    scratch: &Scratch,
    platform_features: Value,
    dependencies: Value,
    store_features: Value,
) -> Value {
    let mut platform = lib_crate(scratch.root(), "pigeon-platform", "//! ok\n");
    platform["features"] = platform_features;
    let mut store = lib_crate(scratch.root(), "pigeon-store", "//! ok\n");
    store["dependencies"] = dependencies;
    store["features"] = store_features;
    workspace(scratch.root(), &[platform, store])
}

fn platform_dependency(kind: &Value, features: &[&str], uses_default_features: bool) -> Value {
    json!({
        "name": "pigeon-platform", "req": "*", "kind": kind,
        "features": features, "uses_default_features": uses_default_features,
    })
}

#[test]
fn platform_test_support_is_reported_for_normal_and_build_but_not_dev() {
    let scratch = Scratch::new("tsKinds");
    for (kind, reported) in [
        (Value::Null, true),
        (json!("build"), true),
        (json!("dev"), false),
    ] {
        let metadata = platform_and_store(
            &scratch,
            json!({"test-support": []}),
            json!([platform_dependency(&kind, &["test-support"], false)]),
            json!({}),
        );
        let found = violations(&metadata);
        assert_eq!(found.len(), usize::from(reported), "{kind}: {found:?}");
    }
}

#[test]
fn platform_features_that_enable_test_support_are_reported_transitively() {
    let scratch = Scratch::new("tsTransitive");
    let metadata = platform_and_store(
        &scratch,
        json!({"test-support": [], "sim": ["test-support"], "deep": ["sim"], "other": []}),
        json!([
            platform_dependency(&Value::Null, &["deep"], false),
            platform_dependency(&json!("build"), &["other"], false),
        ]),
        json!({}),
    );
    let found = violations(&metadata);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("enables pigeon-platform feature `deep` (normal)"),
        "{found:?}"
    );
}

#[test]
fn platform_default_feature_reaching_test_support_is_reported_unless_turned_off() {
    let scratch = Scratch::new("tsDefault");
    for (uses_default, reported) in [(true, true), (false, false)] {
        let metadata = platform_and_store(
            &scratch,
            json!({"test-support": [], "default": ["test-support"]}),
            json!([platform_dependency(&Value::Null, &[], uses_default)]),
            json!({}),
        );
        assert_eq!(violations(&metadata).len(), usize::from(reported));
    }
}

#[test]
fn platform_test_support_forwarded_by_a_feature_is_reported_for_every_spelling() {
    let scratch = Scratch::new("tsForward");
    for forward in [
        "pigeon-platform/test-support",
        "pigeon-platform?/test-support",
    ] {
        let metadata = platform_and_store(
            &scratch,
            json!({"test-support": []}),
            json!([platform_dependency(&Value::Null, &[], false)]),
            json!({"fast": [forward], "unrelated": ["pigeon-platform/other"]}),
        );
        let found = violations(&metadata);
        assert_eq!(found.len(), 1, "{forward}: {found:?}");
        assert!(found[0].contains("feature `fast` forwards"), "{found:?}");
    }
}

#[test]
fn platform_test_support_check_fails_loudly_on_malformed_entries() {
    let scratch = Scratch::new("tsMalformed");
    let metadata = platform_and_store(
        &scratch,
        json!({"test-support": []}),
        json!([{"name": "pigeon-platform", "req": "*", "uses_default_features": true}]),
        json!({}),
    );
    assert!(is_missing(&error(&metadata), "features"));
    let metadata = platform_and_store(
        &scratch,
        json!({"test-support": []}),
        json!([{"name": "pigeon-platform", "req": "*", "features": []}]),
        json!({}),
    );
    assert!(is_missing(&error(&metadata), "uses_default_features"));
    let metadata = platform_and_store(
        &scratch,
        json!({"test-support": "yes"}),
        json!([]),
        json!({}),
    );
    assert!(matches!(error(&metadata), Error::WrongFieldType { .. }));
}

#[test]
fn platform_test_support_is_allowed_inside_the_platform_crate_itself() {
    let scratch = Scratch::new("tsSelf");
    let mut platform = lib_crate(scratch.root(), "pigeon-platform", "//! ok\n");
    platform["features"] = json!({"test-support": [], "sim": ["pigeon-platform/test-support"]});
    let metadata = workspace(scratch.root(), &[platform]);
    let found = violations(&metadata);
    assert_eq!(found.len(), 0, "{found:?}");
}

/// Metadata with `pigeon-crypto` (features `crypto_features`) and
/// `pigeon-core` holding `dependencies` and `features` (PS-611).
fn crypto_and_core(
    scratch: &Scratch,
    crypto_features: Value,
    dependencies: Value,
    core_features: Value,
) -> Value {
    let mut crypto = lib_crate(scratch.root(), "pigeon-crypto", "//! ok\n");
    crypto["features"] = crypto_features;
    let mut core = lib_crate(scratch.root(), "pigeon-core", "//! ok\n");
    core["dependencies"] = dependencies;
    core["features"] = core_features;
    workspace(scratch.root(), &[crypto, core])
}

fn crypto_dependency(kind: &Value, features: &[&str], uses_default_features: bool) -> Value {
    json!({
        "name": "pigeon-crypto", "req": "*", "kind": kind,
        "features": features, "uses_default_features": uses_default_features,
    })
}

#[test]
fn crypto_test_support_is_reported_for_normal_and_build_but_not_dev() {
    let scratch = Scratch::new("cryptoTsKinds");
    for (kind, reported) in [
        (Value::Null, true),
        (json!("build"), true),
        (json!("dev"), false),
    ] {
        let metadata = crypto_and_core(
            &scratch,
            json!({"test-support": []}),
            json!([crypto_dependency(&kind, &["test-support"], false)]),
            json!({}),
        );
        let found = violations(&metadata);
        assert_eq!(found.len(), usize::from(reported), "{kind}: {found:?}");
    }
}

#[test]
fn crypto_test_support_is_reported_through_a_feature_and_a_forward() {
    let scratch = Scratch::new("cryptoTsForward");
    let metadata = crypto_and_core(
        &scratch,
        json!({"test-support": [], "sim": ["test-support"]}),
        json!([crypto_dependency(&Value::Null, &["sim"], false)]),
        json!({"fast": ["pigeon-crypto/test-support"]}),
    );
    let found = violations(&metadata);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found
            .iter()
            .any(|line| line.contains("enables pigeon-crypto feature `sim` (normal)")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|line| line.contains("feature `fast` forwards `pigeon-crypto/test-support`")),
        "{found:?}"
    );
}

#[test]
fn crypto_test_support_is_allowed_inside_the_crypto_crate_itself() {
    let scratch = Scratch::new("cryptoTsSelf");
    let mut crypto = lib_crate(scratch.root(), "pigeon-crypto", "//! ok\n");
    crypto["features"] = json!({"test-support": [], "sim": ["pigeon-crypto/test-support"]});
    let metadata = workspace(scratch.root(), &[crypto]);
    let found = violations(&metadata);
    assert_eq!(found.len(), 0, "{found:?}");
}

#[test]
fn both_guarded_crates_are_reported_independently() {
    let scratch = Scratch::new("bothTs");
    let mut platform = lib_crate(scratch.root(), "pigeon-platform", "//! ok\n");
    platform["features"] = json!({"test-support": []});
    let mut crypto = lib_crate(scratch.root(), "pigeon-crypto", "//! ok\n");
    crypto["features"] = json!({"test-support": []});
    // `pigeon-store` may depend on both guarded crates (ADR 0004).
    let mut store = lib_crate(scratch.root(), "pigeon-store", "//! ok\n");
    store["dependencies"] = json!([
        platform_dependency(&Value::Null, &["test-support"], false),
        crypto_dependency(&Value::Null, &["test-support"], false),
    ]);
    store["features"] = json!({});
    let metadata = workspace(scratch.root(), &[platform, crypto, store]);
    let found = violations(&metadata);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found
            .iter()
            .any(|line| line.starts_with("[platform-test-support]")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|line| line.starts_with("[crypto-test-support]")),
        "{found:?}"
    );
}
