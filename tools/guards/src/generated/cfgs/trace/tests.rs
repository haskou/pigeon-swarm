// SPDX-License-Identifier: AGPL-3.0-only
use super::conjuncts;
use crate::generated::cfgs::Predicate;

const SPAN: &str = "/rustc/abc/library/std/src/os/mod.rs:70:10: 77:2 (#0)";

#[test]
fn an_any_of_name_values_becomes_predicate_text() {
    let attr = format!(
        "#[attr = CfgTrace([Any([NameValue {{ name: \"unix\", value: None, span: {SPAN} }},\nNameValue {{ name: \"target_os\", value: Some(\"wasi\"), span: {SPAN} }}, NameValue {{ name: \"doc\", value: None, span: {SPAN} }}], {SPAN})])]"
    );
    let found = conjuncts(&attr).expect("reads");
    assert_eq!(found, [r#"any(unix, target_os = "wasi", doc)"#]);
    let predicate = Predicate::parse(&found[0]).expect("parses");
    assert!(
        predicate
            .holds_on("x86_64-unknown-linux-gnu")
            .expect("decides")
    );
    assert!(
        !predicate
            .holds_on("x86_64-pc-windows-msvc")
            .expect("decides"),
        "the doc build is not the target"
    );
}

#[test]
fn not_all_and_bool_are_read() {
    let attr = format!(
        "#[attr = CfgTrace([All([Not(NameValue {{ name: \"windows\", value: None, span: {SPAN} }}, {SPAN}), Bool(true, {SPAN})], {SPAN})])]"
    );
    assert_eq!(
        conjuncts(&attr).expect("reads"),
        ["all(not(windows), all())"]
    );
}

#[test]
fn another_attribute_or_an_unknown_shape_is_an_error() {
    assert!(conjuncts("#[doc(cfg(unix))]").is_err());
    assert!(conjuncts("#[attr = CfgTrace([Weird(1)])]").is_err());
    assert!(conjuncts("#[attr = CfgTrace([NameValue { name: \"unix\", value: Maybe }])]").is_err());
}
