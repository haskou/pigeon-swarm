// SPDX-License-Identifier: AGPL-3.0-only
//! The own name of a profile: the name it holds, or none for one that draws
//! nothing.

use crate::port::chat::ContactName;
use crate::port::doubles::chat::profile;

#[test]
fn a_profile_whose_name_draws_nothing_has_no_name() {
    for blank in ["", " \u{3000}", "\u{200b}", "\u{2800}\u{2800}", "\u{00ad}"] {
        let view = profile(blank, "a bio");
        assert_eq!(view.own_name(), None, "{blank:?}");
        assert!(view.name.is_empty(), "{blank:?}");
    }
}

#[test]
fn a_profile_whose_name_draws_something_has_it_as_it_is_written() {
    let written = "\u{2800}Ada\u{00ad}";
    let view = profile(written, "");
    assert_eq!(
        view.own_name(),
        Some(ContactName::chosen(written.to_owned()))
    );
    assert!(!view.name.is_empty());
}
