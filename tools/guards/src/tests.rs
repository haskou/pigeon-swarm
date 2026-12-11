// SPDX-License-Identifier: AGPL-3.0-only
//! Silent-pass cases of [`check_metadata`]: malformed or empty input is an
//! error, never a pass; plus the rules on hand-built metadata.

use super::{Error, Options, Report, check_metadata};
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
    // Only a scratch tree under the temporary directory becomes a repository.
    if let Some(root) = metadata["workspace_root"].as_str().map(Path::new)
        && root.starts_with(std::env::temp_dir())
        && root.is_dir()
    {
        crate::git_tree::init_and_add(root);
    }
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
fn null_dependencies_are_an_error() {
    let scratch = Scratch::new("nulldeps");
    let metadata = proto_with(&scratch, |package| package["dependencies"] = json!(null));
    assert!(is_missing(&error(&metadata), "dependencies"));
}

#[test]
fn dependency_kind_that_is_not_a_string_is_an_error() {
    let scratch = Scratch::new("badkind");
    let metadata = zeta_and_user(
        &scratch,
        json!({"test-support": []}),
        json!([{"name": "pigeon-zeta", "kind": 1}]),
        json!({}),
    );
    assert!(is_wrong_type(&error(&metadata), "kind"));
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
fn a_tracked_file_that_cannot_be_read_is_an_error() {
    let scratch = Scratch::new("nosrc");
    let package = crate_package(
        scratch.root(),
        "pigeon-proto",
        &[("src/other.rs", "//! ok\n")],
    );
    let metadata = workspace(scratch.root(), &[package]);
    crate::git_tree::init_and_add(scratch.root());
    std::fs::remove_file(scratch.root().join("pigeon-proto/src/other.rs")).unwrap();
    assert!(matches!(
        check_metadata(&metadata, &Options::default()).unwrap_err(),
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
fn platform_cfg_is_allowed_only_in_platform() {
    let scratch = Scratch::new("platform");
    let body = "#[cfg(unix)]\nfn f() {}\n";
    let platform = lib_crate(scratch.root(), "pigeon-platform", body);
    let store = lib_crate(scratch.root(), "pigeon-store", body);
    let found = violations(&workspace(scratch.root(), &[platform, store]));
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0]
            .starts_with("[platform-cfg] pigeon-store: src/lib.rs:1: platform cfg `#[cfg(unix)]`"),
        "{found:#?}"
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
    // rule, which no fixture workspace crate but `pigeon-proto` has.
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
fn security_random_skips_the_tests_folder_and_test_roots_only() {
    let scratch = Scratch::new("securitytests");
    let draw = "pub fn f() -> u64 { rand::random() }\n";
    let mut node = crate_package(
        scratch.root(),
        "pigeon-node",
        &[
            // A file reached only through `#[cfg(test)] mod` is non-test: it is scanned.
            ("src/lib.rs", "#[cfg(test)]\nmod unit;\nmod helper;\n"),
            ("src/unit.rs", draw),
            ("src/helper.rs", draw),
            ("tests/it.rs", draw),
            ("tests/data/loose.rs", draw),
            ("benches/b.rs", draw),
            ("examples/e.rs", draw),
        ],
    );
    let directory = scratch.root().join("pigeon-node");
    node["targets"] = json!([
        {"name": "pigeon-node", "kind": ["lib"], "src_path": path_string(&directory.join("src/lib.rs"))},
        {"name": "it", "kind": ["test"], "src_path": path_string(&directory.join("tests/it.rs"))},
        {"name": "e", "kind": ["bench"], "src_path": path_string(&directory.join("examples/e.rs"))},
    ]);
    let found = violations(&workspace(scratch.root(), &[node]));
    let files: Vec<&str> = found
        .iter()
        .map(|text| text.split(':').nth(1).unwrap_or_default().trim())
        .collect();
    // `benches/` and a bench target root are product code for this rule.
    assert_eq!(
        files,
        [
            "benches/b.rs",
            "examples/e.rs",
            "src/helper.rs",
            "src/unit.rs"
        ],
        "{found:?}"
    );
}

#[test]
fn a_tracked_file_that_no_module_reaches_is_scanned() {
    // The planted file is `.planted` in the fixture so that no scan reads it there.
    let planted = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/bad-sources/crates/sdk/src/orphan.rs.planted"
    ))
    .unwrap();
    let scratch = Scratch::new("orphan");
    let sdk = crate_package(
        scratch.root(),
        "pigeon-sdk",
        &[("src/lib.rs", "//! ok\n"), ("src/orphan.rs", &planted)],
    );
    let metadata = workspace(scratch.root(), &[sdk]);
    crate::git_tree::init_and_add(scratch.root());
    let report = check_metadata(&metadata, &Options::default()).unwrap();
    let found: Vec<&str> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == crate::Rule::ClippyCfg)
        .map(|violation| violation.detail.as_str())
        .collect();
    assert_eq!(found.len(), 1, "{:?}", report.violations);
    assert!(found[0].starts_with("src/orphan.rs:5:"), "{found:?}");
}

#[test]
fn a_tracked_symbolic_link_and_a_gitlink_under_a_member_are_source_scope_violations() {
    let scratch = Scratch::new("links");
    let sdk = lib_crate(scratch.root(), "pigeon-sdk", "//! ok\n");
    let metadata = workspace(scratch.root(), &[sdk]);
    std::os::unix::fs::symlink("lib.rs", scratch.root().join("pigeon-sdk/src/link.rs")).unwrap();
    crate::git_tree::init_and_add(scratch.root());
    // The gitlink names no directory on disk, so it is added after the last `git add --all`.
    crate::git_tree::git(
        scratch.root(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,0123456789abcdef0123456789abcdef01234567,pigeon-sdk/vendored",
        ],
    );
    let found: Vec<String> = check_metadata(&metadata, &Options::default())
        .unwrap()
        .violations
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        found,
        [
            "[source-scope] pigeon-sdk: pigeon-sdk/src/link.rs: a tracked symbolic link (the guard does not follow links)",
            "[source-scope] pigeon-sdk: pigeon-sdk/vendored: a tracked gitlink (the guard cannot see files of another repository)",
        ]
    );
}

#[test]
fn a_scan_root_without_a_usable_git_listing_is_an_error_and_never_a_pass() {
    let body = "pub fn f() -> u64 { rand::random() }\n";
    let outside = Scratch::new("nogit");
    let metadata = workspace(
        outside.root(),
        &[lib_crate(outside.root(), "pigeon-node", body)],
    );
    let not_a_repository = check_metadata(&metadata, &Options::default()).unwrap_err();
    assert!(
        matches!(not_a_repository, Error::TrackedFiles { .. }),
        "{not_a_repository}"
    );

    let broken = Scratch::new("brokengit");
    let metadata = workspace(
        broken.root(),
        &[lib_crate(broken.root(), "pigeon-node", body)],
    );
    crate::git_tree::init_and_add(broken.root());
    std::fs::remove_file(broken.root().join(".git/HEAD")).unwrap();
    let failed = check_metadata(&metadata, &Options::default()).unwrap_err();
    assert!(matches!(failed, Error::TrackedFiles { .. }), "{failed}");

    let empty = Scratch::new("emptygit");
    let metadata = workspace(
        empty.root(),
        &[lib_crate(empty.root(), "pigeon-node", body)],
    );
    crate::git_tree::git(empty.root(), &["init", "--quiet"]);
    let nothing = check_metadata(&metadata, &Options::default()).unwrap_err();
    assert!(
        matches!(&nothing, Error::TrackedFiles { reason, .. } if reason.contains("no file")),
        "{nothing}"
    );
}

#[test]
fn an_untracked_file_is_not_scanned_and_the_same_file_tracked_is() {
    let scratch = Scratch::new("untracked");
    let node = lib_crate(scratch.root(), "pigeon-node", "//! ok\n");
    let metadata = workspace(scratch.root(), &[node]);
    crate::git_tree::init_and_add(scratch.root());
    let draw = scratch.root().join("pigeon-node/src/draw.rs");
    std::fs::write(&draw, "pub fn f() -> u64 { rand::random() }\n").unwrap();
    let untracked = check_metadata(&metadata, &Options::default()).unwrap();
    assert_eq!(untracked.violations, []);
    let tracked = violations(&metadata);
    assert_eq!(tracked.len(), 1, "{tracked:?}");
    assert!(tracked[0].starts_with("[security-random] pigeon-node: src/draw.rs:1:"));
}

#[test]
fn an_include_the_guard_cannot_place_stays_a_source_scope_violation() {
    let scratch = Scratch::new("unplaced");
    let sdk = crate_package(
        scratch.root(),
        "pigeon-sdk",
        &[(
            "src/lib.rs",
            "include!(m!());\nuse std::include as pull;\n#[path = concat!(\"a\", \"b\")]\nmod c;\n#[path = concat!(\"a\", \"b\")]\nmod outer {\n    mod x;\n}\n",
        )],
    );
    let found = violations(&workspace(scratch.root(), &[sdk]));
    assert_eq!(found.len(), 4, "{found:#?}");
    for (line, form) in [
        (1, "include!: argument `m!()`"),
        (2, "`include` named without `!`"),
        (3, "#[path] mod: `#[path]` value"),
        (
            7,
            "mod: inside an inline module whose `#[path]` is not a string literal",
        ),
    ] {
        let prefix = format!("[source-scope] pigeon-sdk: src/lib.rs:{line}: {form}");
        assert!(
            found.iter().any(|text| text.starts_with(&prefix)),
            "{prefix}: {found:#?}"
        );
    }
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

/// A `cargo metadata` entry on the member `name`; the rule reads no `uses_default_features`.
fn member_dependency(name: &str, kind: &Value, features: &[&str]) -> Value {
    json!({"name": name, "req": "*", "kind": kind, "features": features})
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
            json!([member_dependency(
                "pigeon-platform",
                &kind,
                &["test-support"]
            )]),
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
            member_dependency("pigeon-platform", &Value::Null, &["deep"]),
            member_dependency("pigeon-platform", &json!("build"), &["other"]),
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
fn a_guarded_crate_whose_default_reaches_test_support_is_reported_on_itself() {
    let scratch = Scratch::new("tsDefault");
    for (platform_features, reported) in [
        (json!({"test-support": []}), false),
        (
            json!({"test-support": [], "default": ["test-support"]}),
            true,
        ),
        (
            json!({"test-support": [], "sim": ["test-support"], "default": ["sim"]}),
            true,
        ),
        (
            json!({"test-support": [], "default": ["other"], "other": []}),
            false,
        ),
    ] {
        // The store has no entry that names the feature: only the crate's own `default` is red.
        let metadata = platform_and_store(
            &scratch,
            platform_features.clone(),
            json!([member_dependency("pigeon-platform", &Value::Null, &[])]),
            json!({}),
        );
        let found = violations(&metadata);
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{platform_features}: {found:?}"
        );
        if reported {
            assert!(
                found[0].starts_with(
                    "[platform-test-support] pigeon-platform: Cargo.toml: its `default` feature enables `test-support`"
                ),
                "{found:?}"
            );
        }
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
            json!([member_dependency("pigeon-platform", &Value::Null, &[])]),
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
/// `pigeon-core` holding `dependencies` and `features`.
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
            json!([member_dependency("pigeon-crypto", &kind, &["test-support"])]),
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
        json!([member_dependency("pigeon-crypto", &Value::Null, &["sim"])]),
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
        member_dependency("pigeon-platform", &Value::Null, &["test-support"]),
        member_dependency("pigeon-crypto", &Value::Null, &["test-support"]),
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

/// A pair of members, `pigeon-zeta` (features `zeta_features`) and `pigeon-user`
/// (`dependencies`, `user_features`), neither named by any rule.
fn zeta_and_user(
    scratch: &Scratch,
    zeta_features: Value,
    dependencies: Value,
    user_features: Value,
) -> Value {
    let mut zeta = lib_crate(scratch.root(), "pigeon-zeta", "//! ok\n");
    zeta["features"] = zeta_features;
    let mut user = lib_crate(scratch.root(), "pigeon-user", "//! ok\n");
    user["dependencies"] = dependencies;
    user["features"] = user_features;
    workspace(scratch.root(), &[zeta, user])
}

#[test]
fn a_crate_without_the_feature_is_not_guarded() {
    let scratch = Scratch::new("tsNoFeature");
    let metadata = zeta_and_user(
        &scratch,
        json!({"other": []}),
        json!([member_dependency("pigeon-zeta", &Value::Null, &["other"])]),
        json!({"fast": ["pigeon-zeta/other"]}),
    );
    assert_eq!(violations(&metadata), Vec::<String>::new());
}

#[test]
fn a_feature_that_enables_a_guarded_crates_test_support_is_still_reported() {
    let scratch = Scratch::new("tsChainEnabler");
    // `pigeon-user` forwards from its own `test-support`, which passes; a normal entry that
    // turns `test-support` of `pigeon-user` on is the one that is reported.
    let mut zeta = lib_crate(scratch.root(), "pigeon-zeta", "//! ok\n");
    zeta["features"] = json!({"test-support": []});
    let mut user = lib_crate(scratch.root(), "pigeon-user", "//! ok\n");
    user["dependencies"] = json!([member_dependency("pigeon-zeta", &Value::Null, &[])]);
    user["features"] = json!({"test-support": ["pigeon-zeta/test-support"]});
    let mut app = lib_crate(scratch.root(), "pigeon-app", "//! ok\n");
    app["dependencies"] = json!([{
        "name": "pigeon-user", "req": "*", "kind": Value::Null,
        "features": ["test-support"], "uses_default_features": false,
    }]);
    app["features"] = json!({});
    let metadata = workspace(scratch.root(), &[zeta, user, app]);
    let found = violations(&metadata);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("[user-test-support] pigeon-app:"),
        "{found:?}"
    );
}
