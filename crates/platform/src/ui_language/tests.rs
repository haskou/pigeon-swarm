// SPDX-License-Identifier: AGPL-3.0-only
use super::preferred_ui_languages;

#[cfg(not(target_os = "macos"))]
#[test]
fn off_macos_the_list_is_empty() {
    assert_eq!(preferred_ui_languages(), Vec::<String>::new());
}

#[cfg(target_os = "macos")]
#[test]
fn on_macos_the_call_returns_within_the_bounds() {
    // The names belong to the user of this Mac: none is printed or compared.
    let names = preferred_ui_languages();

    assert!(names.len() <= pigeon_macos::language::MAX_NAMES);
    assert!(
        names
            .iter()
            .all(|name| name.len() <= pigeon_macos::language::MAX_NAME_BYTES)
    );
}
