// SPDX-License-Identifier: AGPL-3.0-only
use super::manifest_text;

const LOCK: &str = r#"version = 4

[[package]]
name = "dig"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"
dependencies = [
 "leaf",
]

[[package]]
name = "leaf"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"

[[package]]
name = "unrelated"
version = "9.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cc"
"#;

const METADATA: &str = r#"{
  "packages": [
    {"id": "dig 1.0.0", "name": "dig", "version": "1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"id": "leaf 0.2.0", "name": "leaf", "version": "0.2.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"id": "unrelated 9.0.0", "name": "unrelated", "version": "9.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"}
  ],
  "resolve": {"nodes": [
    {"id": "dig 1.0.0", "features": ["default", "std"]},
    {"id": "leaf 0.2.0", "features": ["wasm_js"]},
    {"id": "unrelated 9.0.0", "features": ["x"]}
  ]}
}"#;

#[test]
fn every_crate_of_the_closure_is_pinned_with_the_features_cargo_resolved_for_it() {
    let text = manifest_text(LOCK, METADATA, "dig", "1.0.0", "").expect("manifest");
    assert!(
        text.contains("dig_1_0_0 = { package = \"dig\", version = \"=1.0.0\", default-features = false, features = [\"std\"] }"),
        "{text}"
    );
    assert!(
        text.contains("leaf_0_2_0 = { package = \"leaf\", version = \"=0.2.0\", default-features = false, features = [\"wasm_js\"] }"),
        "a transitive crate keeps the feature the workspace switched on: {text}"
    );
    assert!(!text.contains("unrelated"), "{text}");
}

#[test]
fn the_extra_features_go_on_the_package_only() {
    let text = manifest_text(LOCK, METADATA, "dig", "1.0.0", "fs,process").expect("manifest");
    assert!(
        text.contains("features = [\"fs\", \"process\", \"std\"]"),
        "{text}"
    );
    assert!(!text.contains("\"fs\"] }\nleaf"), "{text}");
}

#[test]
fn a_build_metadata_version_makes_a_valid_dependency_key() {
    let lock = LOCK.replace("\"0.2.0\"", "\"0.2.0+wasi-0.2.1\"");
    let metadata = METADATA
        .replace("leaf 0.2.0", "leaf 0.2.0+wasi-0.2.1")
        .replace("\"0.2.0\"", "\"0.2.0+wasi-0.2.1\"");
    let text = manifest_text(&lock, &metadata, "dig", "1.0.0", "").expect("manifest");
    assert!(
        text.contains("leaf_0_2_0_wasi_0_2_1 = { package = \"leaf\""),
        "{text}"
    );
}

#[test]
fn a_crate_with_no_feature_switched_on_is_not_pinned() {
    let lock = LOCK.replace(" \"leaf\",\n", " \"leaf\",\n \"bare\",\n").replace(
        "[[package]]\nname = \"leaf\"",
        "[[package]]\nname = \"bare\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"dd\"\n\n[[package]]\nname = \"leaf\"",
    );
    let metadata = METADATA.replace(
        "{\"id\": \"unrelated 9.0.0\", \"name\"",
        "{\"id\": \"bare 0.1.0\", \"name\": \"bare\", \"version\": \"0.1.0\", \"source\": \"registry+https://github.com/rust-lang/crates.io-index\"},\n    {\"id\": \"unrelated 9.0.0\", \"name\"",
    ).replace(
        "{\"id\": \"unrelated 9.0.0\", \"features\"",
        "{\"id\": \"bare 0.1.0\", \"features\": [\"default\"]},\n    {\"id\": \"unrelated 9.0.0\", \"features\"",
    );
    assert!(
        lock.contains("name = \"bare\"") && lock.contains(" \"bare\","),
        "{lock}"
    );
    assert!(metadata.contains("bare 0.1.0"), "{metadata}");
    let text = manifest_text(&lock, &metadata, "dig", "1.0.0", "").expect("manifest");
    assert!(!text.contains("bare"), "{text}");
    assert!(text.contains("leaf_0_2_0"), "{text}");
}

#[test]
fn a_package_the_lock_does_not_hold_is_refused() {
    let error = manifest_text(LOCK, METADATA, "dig", "9.9.9", "").expect_err("refused");
    assert!(error.to_string().contains("not locked"), "{error}");
}

#[test]
fn a_crate_from_another_source_than_crates_io_is_refused() {
    let lock = LOCK.replace(
        "name = \"leaf\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"",
        "name = \"leaf\"\nversion = \"0.2.0\"\nsource = \"git+https://example.invalid/leaf?rev=abc#abc\"",
    );
    let error = manifest_text(&lock, METADATA, "dig", "1.0.0", "").expect_err("refused");
    assert!(error.to_string().contains("crates.io"), "{error}");
}
