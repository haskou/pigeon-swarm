// SPDX-License-Identifier: AGPL-3.0-only
use super::{check_unsourced, modules_of, unsourced};

const LINUX: &str = "x86_64-unknown-linux-gnu";
const ANDROID: &str = "aarch64-linux-android";
const MACOS_ARM: &str = "aarch64-apple-darwin";
const MACOS_INTEL: &str = "x86_64-apple-darwin";
const WINDOWS: &str = "x86_64-pc-windows-msvc";
const WEB: &str = "wasm32-unknown-unknown";

fn owned(triples: &[&str]) -> Vec<String> {
    triples.iter().map(|triple| (*triple).to_owned()).collect()
}

#[test]
fn a_triple_uses_the_module_of_its_system_and_of_its_family() {
    assert_eq!(
        modules_of(LINUX).expect("known"),
        ["std::os::linux", "std::os::unix"]
    );
    assert_eq!(
        modules_of(ANDROID).expect("known"),
        ["std::os::android", "std::os::unix"]
    );
    assert_eq!(
        modules_of(MACOS_ARM).expect("known"),
        ["std::os::macos", "std::os::unix"]
    );
}

#[test]
fn windows_names_its_module_once_and_the_browser_needs_none() {
    assert_eq!(modules_of(WINDOWS).expect("known"), ["std::os::windows"]);
    assert_eq!(modules_of(WEB).expect("known"), Vec::<&str>::new());
}

#[test]
fn a_triple_outside_the_matrix_has_no_modules() {
    assert!(modules_of("riscv64gc-unknown-linux-gnu").is_err());
}

#[test]
fn nothing_is_unsourced_when_the_json_shows_every_module() {
    let value = unsourced(&owned(&[LINUX, WINDOWS, WEB]), |_| true).expect("known");
    assert_eq!(value, "none");
}

#[test]
fn each_missing_module_lists_the_triples_that_need_it() {
    let json_has = |module: &str| {
        matches!(
            module,
            "std::os::linux" | "std::os::unix" | "std::os::windows"
        )
    };
    let value = unsourced(
        &owned(&[LINUX, ANDROID, MACOS_ARM, MACOS_INTEL, WINDOWS, WEB]),
        json_has,
    )
    .expect("known");
    assert_eq!(
        value,
        format!("std::os::android [{ANDROID}]; std::os::macos [{MACOS_ARM},{MACOS_INTEL}]")
    );
}

#[test]
fn a_well_formed_value_for_a_std_block_is_accepted() {
    let triples = owned(&[LINUX, ANDROID]);
    assert!(check_unsourced("std", "none", &triples).is_ok());
    assert!(check_unsourced("std", &format!("std::os::android [{ANDROID}]"), &triples).is_ok());
}

#[test]
fn a_package_block_cannot_claim_a_missing_platform_module() {
    let triples = owned(&[ANDROID]);
    let error = check_unsourced("tokio", &format!("std::os::android [{ANDROID}]"), &triples)
        .expect_err("refused");
    assert!(error.contains("package block"), "{error}");
}

#[test]
fn a_value_that_names_another_module_or_triple_than_the_block_needs_is_refused() {
    let triples = owned(&[LINUX]);
    for value in [
        format!("std::os::android [{LINUX}]"),
        format!("std::os::linux [{ANDROID}]"),
        "std::os::linux".to_owned(),
        format!("std::os::linux [{LINUX}"),
    ] {
        assert!(check_unsourced("std", &value, &triples).is_err(), "{value}");
    }
}

#[test]
fn the_shown_list_covers_exactly_the_modules_the_pinned_json_has() {
    use super::{SHOWN, shown_matches, universe};
    assert!(shown_matches(|module| SHOWN.contains(&module)).is_ok());
    assert!(universe().expect("known").len() > SHOWN.len());
}

#[test]
fn a_module_the_json_gained_or_lost_makes_the_shown_list_stale() {
    use super::shown_matches;
    let gained = shown_matches(|_| true).expect_err("android is not listed");
    assert!(gained.contains("`std::os::android` is present"), "{gained}");
    let lost = shown_matches(|module| module != "std::os::linux").expect_err("linux is listed");
    assert!(lost.contains("`std::os::linux` is absent"), "{lost}");
}

#[test]
fn a_std_value_edited_to_none_is_refused_when_a_triple_needs_an_unshown_module() {
    use super::recompute_unsourced;
    let triples = owned(&[LINUX, ANDROID]);
    let honest = format!("std::os::android [{ANDROID}]");
    assert!(recompute_unsourced("std", &honest, &triples).is_ok());
    let edited = recompute_unsourced("std", "none", &triples).expect_err("hand edit");
    assert!(edited.contains("std::os::android"), "{edited}");
}

#[test]
fn a_value_that_hides_or_invents_a_triple_is_refused() {
    use super::recompute_unsourced;
    let triples = owned(&[LINUX, ANDROID, MACOS_ARM]);
    let fewer = format!("std::os::android [{ANDROID}]");
    assert!(recompute_unsourced("std", &fewer, &triples).is_err());
    assert!(recompute_unsourced("std", "none", &owned(&[LINUX, WINDOWS, WEB])).is_ok());
}

#[test]
fn a_package_block_recomputes_to_none() {
    use super::recompute_unsourced;
    assert!(recompute_unsourced("tokio", "none", &owned(&[ANDROID])).is_ok());
    assert!(recompute_unsourced("tokio", "std::os::linux [x]", &owned(&[LINUX])).is_err());
}
