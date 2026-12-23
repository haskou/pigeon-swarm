// SPDX-License-Identifier: AGPL-3.0-only
//! The end mark: what it draws, and the one yes or no it gives.

use std::cell::RefCell;
use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::end_mark::EndMark;
use crate::test_probes::{Page, visible};

#[test]
fn the_mark_is_empty_and_hidden_from_assistive_technology() {
    let html = Page::open(|| rsx! { EndMark { onseen: |_| {} } }).html();
    assert_eq!(html, "<div class=\"end-mark\" aria-hidden=\"true\"></div>");
}

#[test]
fn the_mark_says_whether_it_is_in_view_and_no_more() {
    let said = Rc::new(RefCell::new(Vec::new()));
    let mut page = Page::open({
        let said = Rc::clone(&said);
        move || {
            let said = Rc::clone(&said);
            rsx! { EndMark { onseen: move |in_view| said.borrow_mut().push(in_view) } }
        }
    });
    page.send("visible", 0, visible(true));
    page.send("visible", 0, visible(false));
    assert_eq!(*said.borrow(), [true, false]);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["visible"]
    );
}
