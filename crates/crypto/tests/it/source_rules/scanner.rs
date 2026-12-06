// SPDX-License-Identifier: AGPL-3.0-only
//! The scanner blanks comments and literals without moving code or lines.

use super::source_scan::code_only;

#[test]
fn comments_and_literals_are_blanked_without_moving_code_or_lines() {
    let source = "a // c\nb /* x\ny */ c \"s//t\" 'q' r#\"u\"v\"# <'a> br\"\\\" cr#\"w\"#";
    let blanked = code_only(source);
    assert_eq!(blanked.lines().count(), source.lines().count());
    assert_eq!(
        blanked.len(),
        source.len(),
        "same width, only spaces differ"
    );
    assert!(blanked.starts_with("a     \nb"));
    assert!(blanked.contains("\"    \""), "string content blanked");
    assert!(blanked.contains("' '"), "char content blanked");
    assert!(blanked.contains("<'a>"), "a lifetime is code");
    assert!(!blanked.contains('u'), "raw string content blanked");
    assert!(
        blanked.ends_with("br\" \" cr#\" \"#"),
        "byte and C raw strings are raw strings too: {blanked:?}"
    );
}
