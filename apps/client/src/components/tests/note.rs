// SPDX-License-Identifier: AGPL-3.0-only
//! The notice: three kinds, each with its icon, a title and a sentence.

use dioxus::prelude::*;

use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind};
use crate::test_probes::{msg, render};

fn note(kind: NoteKind) -> String {
    render(move || {
        rsx! { Note { kind, title: msg("Keep it offline"), text: msg("Do not take a photo.") } }
    })
}

#[test]
fn an_info_notice_has_the_info_icon() {
    let html = note(NoteKind::Info);
    assert!(
        html.starts_with("<div class=\"note info\" role=\"note\">"),
        "{html}"
    );
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Info.path())),
        "{html}"
    );
}

#[test]
fn a_warning_notice_has_the_alert_icon() {
    let html = note(NoteKind::Warn);
    assert!(
        html.starts_with("<div class=\"note warn\" role=\"note\">"),
        "{html}"
    );
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Alert.path())),
        "{html}"
    );
}

#[test]
fn a_danger_notice_has_the_alert_icon() {
    let html = note(NoteKind::Danger);
    assert!(
        html.starts_with("<div class=\"note danger\" role=\"note\">"),
        "{html}"
    );
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Alert.path())),
        "{html}"
    );
}

#[test]
fn a_notice_shows_its_title_and_its_sentence() {
    for kind in NoteKind::ALL {
        let html = note(kind);
        assert!(
            html.contains("<p class=\"note-title\">Keep it offline</p>"),
            "{html}"
        );
        assert!(
            html.contains("<p class=\"note-text\">Do not take a photo.</p>"),
            "{html}"
        );
        assert!(html.contains("class=\"icon icon-17\""), "{html}");
    }
}

#[test]
fn a_notice_is_no_live_region() {
    for kind in NoteKind::ALL {
        let html = note(kind);
        assert!(!html.contains("aria-live"), "{html}");
        assert!(!html.contains("role=\"alert\""), "{html}");
        assert!(!html.contains("role=\"status\""), "{html}");
    }
}
