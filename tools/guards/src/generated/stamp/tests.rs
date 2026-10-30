// SPDX-License-Identifier: AGPL-3.0-only
use super::{Fields, Inputs, compute, problems};
use std::path::Path;

const METADATA: &str = r#"{
  "packages": [
    {"id": "dig 1.0.0", "name": "dig", "version": "1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"id": "app 0.1.0", "name": "app", "version": "0.1.0", "source": null}
  ],
  "resolve": {"nodes": [
    {"id": "dig 1.0.0", "features": ["alloc", "std"]},
    {"id": "app 0.1.0", "features": []}
  ]}
}"#;

fn crates() -> Vec<String> {
    vec![
        "app 0.1.0 path".to_owned(),
        "dig 1.0.0 crates.io".to_owned(),
    ]
}

fn fields(metadata: &str, nightly: &str, files: &[(String, Vec<u8>)]) -> Fields {
    compute(&Inputs {
        crates_read: &crates(),
        std_dependents: &[],
        std_unread: &[],
        toolchain: "1.99.1",
        nightly,
        tool_files: files,
        metadata,
    })
    .expect("computes")
}

fn files(text: &str) -> Vec<(String, Vec<u8>)> {
    vec![("gen.rs".to_owned(), text.as_bytes().to_vec())]
}

#[test]
fn the_stamp_lists_the_resolved_features_of_every_crate_read() {
    let stamp = fields(METADATA, "2026-10-01", &files("a"));
    assert_eq!(stamp.features, ["app 0.1.0: ", "dig 1.0.0: alloc,std"]);
    assert!(stamp.locked.starts_with("2 sha256:"), "{}", stamp.locked);
}

#[test]
fn the_same_inputs_give_the_same_stamp() {
    let one = fields(METADATA, "2026-10-01", &files("a"));
    assert_eq!(one, fields(METADATA, "2026-10-01", &files("a")));
    assert_eq!(problems(&one, &one), Vec::<String>::new());
}

#[test]
fn a_feature_change_without_regeneration_is_reported() {
    let recorded = fields(METADATA, "2026-10-01", &files("a"));
    let changed = METADATA.replace(
        "[\"alloc\", \"std\"]",
        "[\"alloc\", \"std\", \"rand_core\"]",
    );
    let fresh = fields(&changed, "2026-10-01", &files("a"));
    let found = problems(&recorded, &fresh);
    assert!(
        found
            .iter()
            .any(|message| message.contains("dig 1.0.0: alloc,rand_core,std")
                && message.contains("a feature changed")),
        "{found:?}"
    );
}

#[test]
fn an_edited_stamp_is_reported_field_by_field() {
    let fresh = fields(METADATA, "2026-10-01", &files("a"));
    let mut edited = fresh.clone();
    edited.nightly = "2026-09-01".to_owned();
    edited.toolchain = "1.98.0".to_owned();
    edited.format_version = 60;
    edited.tool_sha = "sha256:0".to_owned();
    edited.locked = "1 sha256:0".to_owned();
    let found = problems(&edited, &fresh);
    for name in [
        "toolchain",
        "nightly",
        "format-version",
        "tool-sha",
        "locked",
    ] {
        assert!(
            found
                .iter()
                .any(|message| message.contains(&format!("{name} = "))),
            "{name} missing from {found:?}"
        );
    }
}

#[test]
fn a_changed_generator_file_changes_the_tool_sha() {
    let one = fields(METADATA, "2026-10-01", &files("a"));
    let other = fields(METADATA, "2026-10-01", &files("b"));
    assert_ne!(one.tool_sha, other.tool_sha);
    assert!(
        problems(&one, &other)
            .iter()
            .any(|message| message.contains("tool-sha"))
    );
}

#[test]
fn a_crate_missing_from_the_metadata_is_an_error_not_a_skip() {
    let error = compute(&Inputs {
        crates_read: &["ghost 1.0.0 crates.io".to_owned()],
        std_dependents: &[],
        std_unread: &[],
        toolchain: "1.99.1",
        nightly: "2026-10-01",
        tool_files: &files("a"),
        metadata: METADATA,
    })
    .expect_err("refused");
    assert!(
        error.contains("no package `ghost 1.0.0 crates.io`"),
        "{error}"
    );
}

#[test]
fn metadata_without_the_resolved_graph_is_refused() {
    let error = compute(&Inputs {
        crates_read: &crates(),
        std_dependents: &[],
        std_unread: &[],
        toolchain: "1.99.1",
        nightly: "2026-10-01",
        tool_files: &files("a"),
        metadata: r#"{"packages": []}"#,
    })
    .expect_err("refused");
    assert!(error.contains("resolve.nodes"), "{error}");
}

#[test]
fn the_generator_files_skip_test_files_and_include_the_wrapper() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let names: Vec<String> = super::tool_files(&root)
        .expect("reads")
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert!(names.contains(&"tools/guards/clippy-sets-rustdoc.sh".to_owned()));
    assert!(names.contains(&"tools/guards/src/generated/stamp.rs".to_owned()));
    assert!(
        names
            .iter()
            .all(|name| !name.ends_with("tests.rs") && !name.ends_with("testsupport.rs"))
    );
    assert!(
        names.iter().all(|name| !name.contains("/tests/")),
        "a folder of test modules is no generator file: editing a test must not force a regeneration"
    );
    assert!(
        names.iter().all(|name| !name.ends_with("/inventory.rs")),
        "the reviewed inventory is read by the stable rule only: a reviewed row must not force a regeneration"
    );
    assert!(
        names.contains(&"tools/guards/src/generated/dependents.rs".to_owned()),
        "the gate and the lists it computes are part of what a regeneration records"
    );
}
