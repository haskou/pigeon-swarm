// SPDX-License-Identifier: AGPL-3.0-only
use super::{ARRAY_KEYS, CRATE_MARKER, parse, render_array};

fn file(methods: &str, types: &str) -> String {
    format!(
        "# header\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\n\n{methods}{types}"
    )
}

fn rendered() -> String {
    file(
        &render_array(
            ARRAY_KEYS.0,
            &[("a::b", "why b"), ("a::c", "why c")],
            &[("std::time::SystemTime::now".to_owned(), "clock".to_owned())],
        ),
        &render_array(ARRAY_KEYS.1, &[("a::T", "why T")], &[]),
    )
}

fn reason(text: &str) -> String {
    parse(text).expect_err("must be rejected").reason
}

#[test]
fn a_rendered_file_is_read_back_split_at_the_marker() {
    let config = parse(&rendered()).unwrap();
    assert_eq!(config.allow_unwrap_in_tests, Some(true));
    assert_eq!(config.allow_expect_in_tests, Some(true));
    let shared: Vec<&str> = config
        .methods
        .shared
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(shared, ["a::b", "a::c"]);
    assert_eq!(config.methods.own.len(), 1);
    assert_eq!(config.methods.own[0].reason, "clock");
    assert!(config.methods.has_marker && config.types.has_marker);
    assert_eq!(config.types.shared.len(), 1);
    assert_eq!(config.types.own, []);
}

#[test]
fn allow_invalid_is_read_so_the_rule_can_report_it() {
    let text = rendered().replace(
        "{ path = \"a::b\", reason = \"why b\" }",
        "{ path = \"a::b\", reason = \"why b\", allow-invalid = true }",
    );
    let config = parse(&text).unwrap();
    assert!(config.methods.shared[0].allow_invalid);
    assert!(!config.methods.shared[1].allow_invalid);
}

#[test]
fn an_unknown_root_key_is_refused() {
    let text = rendered().replace(
        "allow-unwrap-in-tests",
        "msrv = \"1.99\"\nallow-unwrap-in-tests",
    );
    assert!(reason(&text).contains("unknown key `msrv`"));
}

#[test]
fn another_disallowed_list_is_refused() {
    let text = format!("{}disallowed-names = [\n]\n", rendered());
    assert!(reason(&text).contains("unknown key `disallowed-names`"));
}

#[test]
fn a_root_key_or_array_given_twice_is_refused() {
    let doubled = rendered().replace(
        "allow-expect-in-tests = true\n",
        "allow-expect-in-tests = true\nallow-expect-in-tests = true\n",
    );
    assert!(reason(&doubled).contains("given twice"));
    let twice = format!("{}{}", rendered(), render_array(ARRAY_KEYS.0, &[], &[]));
    assert!(reason(&twice).contains("given twice"));
}

#[test]
fn an_entry_over_several_lines_is_refused() {
    let text = rendered().replace(
        "  { path = \"a::b\", reason = \"why b\" },\n",
        "  { path = \"a::b\",\n    reason = \"why b\" },\n",
    );
    assert!(reason(&text).contains("one entry"));
}

#[test]
fn an_entry_key_other_than_path_reason_and_allow_invalid_is_refused() {
    let text = rendered().replace(
        "reason = \"why b\" }",
        "reason = \"why b\", replacement = \"x\" }",
    );
    assert!(reason(&text).contains("unknown entry key `replacement`"));
}

#[test]
fn an_entry_without_a_reason_is_refused() {
    let text = rendered().replace(", reason = \"why b\"", "");
    assert!(reason(&text).contains("needs both"));
}

#[test]
fn a_second_marker_is_refused() {
    let text = rendered().replace(
        "  { path = \"std::time",
        &format!("{CRATE_MARKER}\n  {{ path = \"std::time"),
    );
    assert!(reason(&text).contains("given twice"));
}

#[test]
fn a_marker_outside_an_array_is_refused() {
    assert!(reason(&format!("{CRATE_MARKER}\n")).contains("outside an array"));
}

#[test]
fn an_unclosed_array_is_refused() {
    let text = rendered();
    let cut = text.rfind("]\n").expect("a closing bracket");
    assert!(reason(&text[..cut]).contains("never closed"));
}

#[test]
fn a_file_without_a_marker_reports_it_missing_instead_of_failing_to_read() {
    let text = file(
        "disallowed-methods = [\n  { path = \"a::b\", reason = \"r\" },\n]\n",
        "",
    );
    let config = parse(&text).unwrap();
    assert!(!config.methods.has_marker);
    assert_eq!(config.methods.shared.len(), 1);
    assert!(!config.types.present);
}

#[test]
fn a_non_boolean_root_key_is_refused() {
    assert!(reason("allow-unwrap-in-tests = 1\n").contains("true or false"));
}

#[test]
fn a_quote_inside_a_reason_is_refused() {
    let text = rendered().replace("why b", "why \\\"b");
    assert!(parse(&text).is_err());
}
