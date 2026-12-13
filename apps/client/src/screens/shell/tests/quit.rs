// SPDX-License-Identifier: AGPL-3.0-only
//! The quit, wiring half: dropping the page drops the chat backend, and no
//! call reaches it after that. The real backend stops its runtime and closes
//! the account in its drop (`tests/chat_backend.rs`).

use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::texts::{CatalogueHandle, provide_texts};
use crate::port::chat::ChatBackend;
use crate::port::doubles::chat::{ChatDouble, ChatScript};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellScreen};
use crate::test_probes::catalogue;

#[component]
fn Window() -> Element {
    let _ = provide_texts(use_context::<CatalogueHandle>().0);
    rsx! {
        ShellScreen { tier: None }
    }
}

#[test]
fn closing_the_window_drops_the_chat_backend_and_calls_nothing_after() {
    let double = ChatDouble::new(ChatScript {
        hold: true,
        ..ChatScript::opened()
    });
    let record = double.drop_record();
    let log = double.call_log();
    let port: Rc<dyn ChatBackend> = Rc::new(double);
    let mut page = VirtualDom::new(Window)
        .with_root_context(ChatHandle(port))
        .with_root_context(OffsetHandle::utc())
        .with_root_context(catalogue());
    page.rebuild_in_place();
    // The tasks of the shell run, as the window runs them after the first draw.
    page.mark_dirty(ScopeId::APP);
    page.render_immediate_to_vec();
    assert!(!record.dropped.get());
    assert!(!log.borrow().is_empty(), "the shell opened the account");
    drop(page);
    assert!(record.dropped.get(), "the page kept the chat backend alive");
    assert_eq!(log.borrow().len(), record.calls_at_drop.get());
}
