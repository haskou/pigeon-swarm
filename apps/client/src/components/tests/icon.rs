// SPDX-License-Identifier: AGPL-3.0-only
//! The icon: one path, hidden from assistive technology, sized by a class.

use dioxus::prelude::*;

use crate::components::icon::{Icon, IconName, IconSize};
use crate::test_probes::render;

#[test]
fn an_icon_is_one_path_on_the_grid_of_the_design() {
    let html = render(|| rsx! { Icon { name: IconName::Check, size: IconSize::Px24 } });
    assert_eq!(
        html,
        "<svg class=\"icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
         <path d=\"M5 12.5 l4.5 4.5 9.5-9.5\"></path></svg>"
    );
}

#[test]
fn every_icon_has_path_data_of_its_own() {
    let mut seen = std::collections::BTreeSet::new();
    for name in IconName::ALL {
        let path = name.path();
        assert!(path.starts_with('M'), "{name:?}: {path}");
        assert!(seen.insert(path), "{name:?} repeats a path");
    }
    assert_eq!(seen.len(), IconName::ALL.len());
    assert_eq!(seen.len(), 23);
}

#[test]
fn the_icons_of_the_shell_are_the_paths_of_the_design() {
    // `design/client/_nest/icons.py`, word for word.
    assert_eq!(IconName::Back.path(), "M19 12H5M12 19l-7-7 7-7");
    assert_eq!(IconName::Plus.path(), "M5 12h14M12 5v14");
    assert_eq!(IconName::More.path(), "M5 12h.01M12 12h.01M19 12h.01");
    assert_eq!(
        IconName::Sliders.path(),
        "M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"
    );
    assert_eq!(
        IconName::Panel.path(),
        "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-14a2 2 0 0 1 2 -2z M15 3v18"
    );
    assert_eq!(
        IconName::Send.path(),
        "M22 2 l-7 20-4-9-9-4 20-7zM22 2 11 13"
    );
    assert_eq!(
        IconName::Retry.path(),
        "M23 4v6h-6M1 20v-6h6 M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.600 4.400A9 9 0 0 0 20.500 15"
    );
    assert_eq!(
        IconName::Clock.path(),
        "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M12 6v6l4 2"
    );
    assert_eq!(
        IconName::Globe.path(),
        "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"
    );
    assert_eq!(
        IconName::Inbox.path(),
        "M22 12h-6l-2 3h-4l-2-3H2 M5.500 5.100 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.500-6.900A2 2 0 0 0 16.800 4H7.200a2 2 0 0 0-1.700 1.100z"
    );
    assert_eq!(
        IconName::User.path(),
        "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M8 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0z"
    );
    assert_eq!(
        IconName::Link.path(),
        "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"
    );
}

#[test]
fn every_icon_draws_its_own_path() {
    for name in IconName::ALL {
        let html = render(move || rsx! { Icon { name, size: IconSize::Px17 } });
        assert!(html.contains(&format!("d=\"{}\"", name.path())), "{html}");
        assert!(html.contains("aria-hidden=\"true\""), "{html}");
    }
}

#[test]
fn each_size_has_its_class() {
    let sizes = [
        (IconSize::Px13, "icon icon-13"),
        (IconSize::Px14, "icon icon-14"),
        (IconSize::Px16, "icon icon-16"),
        (IconSize::Px17, "icon icon-17"),
        (IconSize::Px20, "icon icon-20"),
        (IconSize::Px22, "icon icon-22"),
        (IconSize::Px24, "icon"),
        (IconSize::Px28, "icon icon-28"),
    ];
    for (size, class) in sizes {
        let html = render(move || rsx! { Icon { name: IconName::Lock, size } });
        assert!(html.contains(&format!("class=\"{class}\"")), "{html}");
    }
}

#[test]
fn an_icon_carries_no_colour_and_no_style_of_its_own() {
    for name in IconName::ALL {
        let html = render(move || rsx! { Icon { name, size: IconSize::Px24 } });
        assert!(!html.contains("style="), "{html}");
        assert!(!html.contains("stroke="), "{html}");
        assert!(!html.contains("fill="), "{html}");
    }
}
