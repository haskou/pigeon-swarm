// SPDX-License-Identifier: AGPL-3.0-only
//! The window of a refused start, for each notice in both languages.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use dioxus::prelude::*;

use super::{CLOSE_FORM, StartRefusalView};
use crate::start_refusal::{RefusalForm, RefusalNotice, StartRefusal, form};
use crate::test_probes::{
    Page, assert_name_shows_text, assert_takes_nothing_from_outside, catalogue, classes_of,
    has_rule_for, user, without_comments,
};
use crate::text::{Language, UserText};

/// A path with markup, an escape, a line break and an override of the
/// direction.
const HOSTILE: &str = "/home/<script>planted()</script>\u{1b}[2J\n\u{202e}adb\u{2069}/p";

/// [`HOSTILE`] as the page must hold it: escaped, no control character, no
/// direction control.
const HARMLESS: &str = "/home/&#60;script&#62;planted()&#60;/script&#62;\u{fffd}[2J\u{fffd}adb/p";

/// The page of `notice` in `language`.
fn page(notice: RefusalNotice, language: Language) -> Page {
    Page::open_in(catalogue().0, language, move || {
        let notice = notice.clone();
        rsx! {
            StartRefusalView { notice, on_close: move |()| {} }
        }
    })
}

/// The path of a refusal, made ready by the code that makes a real notice.
fn cleaned(path: &str) -> UserText {
    let refusal = StartRefusal::InUse {
        folder: PathBuf::from(path),
    };
    match form(&refusal) {
        RefusalForm::Window(RefusalNotice::InUse(shown)) => shown,
        other => panic!("not the notice of a folder in use: {other:?}"),
    }
}

/// A notice, and its sentence in English and in Spanish with `{}` for the path.
type Row = (fn(UserText) -> RefusalNotice, &'static str, &'static str);

const ROWS: [Row; 10] = [
    (
        RefusalNotice::InUse,
        "Pigeon Swarm is already running with this profile folder: {}. Use the window that is open. If you see none, wait a moment and open the app again.",
        "Pigeon Swarm ya está en marcha con esta carpeta de perfil: {}. Usa la ventana que está abierta. Si no ves ninguna, espera un momento y vuelve a abrir la aplicación.",
    ),
    (
        RefusalNotice::LockBroken,
        "Pigeon Swarm could not use the file client.lock in {}. No account was opened. Check that the disk is not full or read-only and that the file is yours.",
        "Pigeon Swarm no pudo usar el archivo client.lock de {}. No se abrió ninguna cuenta. Comprueba que el disco no esté lleno ni sea de solo lectura y que el archivo sea tuyo.",
    ),
    (
        RefusalNotice::NotPrivate,
        "Pigeon Swarm did not open the profile folder, because another user of this computer may be able to read or change {}. No account was opened. Use a private folder of your own, or ask the person who manages this computer.",
        "Pigeon Swarm no abrió la carpeta de perfil, porque otro usuario de este equipo podría leer o cambiar {}. No se abrió ninguna cuenta. Usa una carpeta privada tuya o pregunta a la persona que administra este equipo.",
    ),
    (
        RefusalNotice::AccessNotChecked,
        "Pigeon Swarm did not open the profile folder, because it could not check who has access to {}. No account was opened. Use a private folder of your own, or ask the person who manages this computer.",
        "Pigeon Swarm no abrió la carpeta de perfil, porque no pudo comprobar quién tiene acceso a {}. No se abrió ninguna cuenta. Usa una carpeta privada tuya o pregunta a la persona que administra este equipo.",
    ),
    (
        RefusalNotice::SecondName,
        "Pigeon Swarm did not open the profile folder, because a file in it has a second name on this disk: {}. A copy or backup program can make one, and so can a person who had access to the folder. No account was opened. Do not delete the file: your account may need it. Close every other program that uses this folder, then open the app again.",
        "Pigeon Swarm no abrió la carpeta de perfil, porque un archivo que hay en ella tiene un segundo nombre en este disco: {}. Puede crearlo un programa de copias, y también una persona que haya tenido acceso a la carpeta. No se abrió ninguna cuenta. No borres el archivo: tu cuenta puede necesitarlo. Cierra cualquier otro programa que use esta carpeta y vuelve a abrir la aplicación.",
    ),
    (
        RefusalNotice::Leftover,
        "Pigeon Swarm could not remove a temporary file that an earlier setup left in the profile folder: {}. No account was opened. Check that the disk and the folder are not read-only, then open the app again.",
        "Pigeon Swarm no pudo quitar un archivo temporal que una configuración anterior dejó en la carpeta de perfil: {}. No se abrió ninguna cuenta. Comprueba que el disco y la carpeta no sean de solo lectura y vuelve a abrir la aplicación.",
    ),
    (
        RefusalNotice::LinkOrFile,
        "There is a link or a file where the profile folder should be: {}. Pigeon Swarm does not follow it. No account was opened.",
        "Hay un enlace o un archivo en el lugar de la carpeta de perfil: {}. Pigeon Swarm no lo sigue. No se abrió ninguna cuenta.",
    ),
    (
        RefusalNotice::NoAccess,
        "Pigeon Swarm could not make or open the profile folder: {}. No account was opened. Check that its disk is connected and not full.",
        "Pigeon Swarm no pudo crear ni abrir la carpeta de perfil: {}. No se abrió ninguna cuenta. Comprueba que su disco esté conectado y no esté lleno.",
    ),
    (
        |_| RefusalNotice::NoBase,
        "The system gave no usable place for the profile folder. If XDG_DATA_HOME is set, it must be a full path. No account was opened.",
        "El sistema no dio un lugar válido para la carpeta de perfil. Si XDG_DATA_HOME está definida, debe ser una ruta completa. No se abrió ninguna cuenta.",
    ),
    (
        RefusalNotice::Settings,
        "The file settings.toml in {} cannot be used. Pigeon Swarm did not change it. No account was opened. Correct it, then open the app again.",
        "El archivo settings.toml de {} no se puede usar. Pigeon Swarm no lo cambió. No se abrió ninguna cuenta. Corrígelo y vuelve a abrir la aplicación.",
    ),
];

#[test]
fn each_window_says_its_sentence_in_both_languages_with_a_hostile_path_as_text() {
    for (notice, english, spanish) in ROWS {
        for (language, sentence, close) in [
            (Language::ENGLISH, english, "Close"),
            (Language::SPANISH, spanish, "Cerrar"),
        ] {
            let html = page(notice(cleaned(HOSTILE)), language).html();

            let drawn = sentence.replace("{}", &format!("<bdi>{HARMLESS}</bdi>"));
            assert!(
                html.contains(&format!("<p class=\"gate-text field-text\">{drawn}</p>")),
                "{drawn}\nis not in\n{html}"
            );
            assert!(html.contains(&format!(">{close}</button>")), "{html}");
            assert_eq!(html.matches("<button").count(), 1, "{html}");
            assert!(
                html.contains("<h1 class=\"gate-title\">Pigeon Swarm</h1>"),
                "{html}"
            );
            for raw in ["<script", "\u{1b}", "\n", "\u{202e}", "\u{2069}"] {
                assert!(!html.contains(raw), "{raw:?} in {html}");
            }
        }
    }
}

#[test]
fn a_path_brings_no_markup_into_the_window() {
    assert_name_shows_text(|text| {
        page(RefusalNotice::NoAccess(user(text)), Language::ENGLISH).html()
    });
}

#[test]
fn the_window_listens_for_the_submit_of_its_one_button_and_for_nothing_else() {
    let page = page(RefusalNotice::NoBase, Language::ENGLISH);

    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["submit"]
    );
    assert_takes_nothing_from_outside(&page.html());
}

#[test]
fn the_button_closes_the_window_once_and_the_page_does_not_navigate() {
    let closed = Rc::new(Cell::new(0));
    let mut page = Page::open({
        let closed = Rc::clone(&closed);
        move || {
            let closed = Rc::clone(&closed);
            rsx! {
                StartRefusalView {
                    notice: RefusalNotice::NoBase,
                    on_close: move |()| closed.set(closed.get() + 1),
                }
            }
        }
    });
    assert_eq!(closed.get(), 0);

    assert!(page.submit(CLOSE_FORM, &[]), "the navigation is stopped");

    assert_eq!(closed.get(), 1);
}

#[test]
fn every_class_of_the_window_has_a_rule_in_the_style_sheet() {
    let sheet = without_comments(include_str!("../../../assets/app.css"));
    let html = page(RefusalNotice::InUse(user("/p")), Language::ENGLISH).html();
    for class in classes_of(&html) {
        assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
    }
}
