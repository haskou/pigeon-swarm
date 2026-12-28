// SPDX-License-Identifier: AGPL-3.0-only
//! The chip: four kinds, with and without an icon.

use dioxus::prelude::*;

use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::IconName;
use crate::test_probes::{msg, render};

#[test]
fn a_chip_without_an_icon_is_its_label() {
    let html =
        render(|| rsx! { Chip { kind: ChipKind::Info, label: msg("End-to-end encrypted") } });
    assert_eq!(
        html,
        "<span class=\"chip info\">End-to-end encrypted</span>"
    );
}

#[test]
fn each_kind_has_its_class() {
    let kinds = [
        (ChipKind::Ok, "chip ok"),
        (ChipKind::Warn, "chip warn"),
        (ChipKind::Info, "chip info"),
        (ChipKind::Line, "chip line"),
    ];
    for (kind, class) in kinds {
        let html = render(move || rsx! { Chip { kind, label: msg("Password only") } });
        assert_eq!(
            html,
            format!("<span class=\"{class}\">Password only</span>")
        );
    }
}

#[test]
fn the_list_of_kinds_holds_every_kind_once() {
    let classes: std::collections::BTreeSet<_> =
        ChipKind::ALL.iter().map(|kind| kind.class()).collect();
    assert_eq!(classes.len(), 4);
}

#[test]
fn a_chip_with_an_icon_draws_it_before_the_label() {
    let html = render(|| {
        rsx! { Chip { kind: ChipKind::Line, label: msg("System login"), icon: IconName::Lock } }
    });
    assert!(
        html.starts_with("<span class=\"chip line\"><svg class=\"icon icon-13\""),
        "{html}"
    );
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Lock.path())),
        "{html}"
    );
    assert!(html.ends_with("</svg>System login</span>"), "{html}");
}
