// SPDX-License-Identifier: AGPL-3.0-only
//! Where the line of a copied node ID is drawn, and its words in the two
//! languages.

use super::{NodeBox, NodeCopy};
use crate::model::shell::Op;
use crate::port::first_run::NodeId;
use crate::port::public_copy::NotCopied;
use crate::text::copied::CopyAnswer;
use crate::text::first_run::node as key;
use crate::text::shell::nodes as nodes_key;
use crate::text::{Key, NoArgs};

fn id(text: &str) -> NodeId {
    NodeId::new(text.to_owned())
}

/// The press of the saved box, with the number 4.
fn pressed() -> NodeCopy {
    NodeCopy::pressed(NodeBox::Saved, id("12D3KooWOne"), Op::new(4))
}

#[test]
fn nothing_is_said_while_the_write_runs() {
    let line = pressed().line(NodeBox::Saved, &id("12D3KooWOne"));
    assert_eq!(line, CopyAnswer::Nothing);
}

#[test]
fn the_line_is_only_under_the_box_that_was_pressed_with_the_same_id() {
    let nothing = CopyAnswer::Nothing;
    for (answer, line) in [
        (Ok(()), CopyAnswer::Copied),
        (Err(NotCopied), CopyAnswer::NotCopied),
    ] {
        let copy = pressed()
            .answered(Op::new(4), answer)
            .expect("the answer of this press");
        for place in NodeBox::ALL {
            let expected = if place == NodeBox::Saved {
                line
            } else {
                nothing
            };
            assert_eq!(copy.line(place, &id("12D3KooWOne")), expected, "{place:?}");
            assert_eq!(copy.line(place, &id("12D3KooWTwo")), nothing, "{place:?}");
        }
    }
}

#[test]
fn a_press_takes_the_answer_with_its_number_once() {
    let copy = pressed();
    assert_eq!(copy.answered(Op::new(3), Ok(())), None);
    assert_eq!(copy.answered(Op::new(5), Ok(())), None);
    let answered = copy.answered(Op::new(4), Ok(())).expect("its answer");
    assert_eq!(answered.answered(Op::new(4), Err(NotCopied)), None);
}

/// The message with the id `id` in the catalogue `source`.
fn said(source: &str, key: Key<NoArgs>) -> &str {
    let name = key.id();
    source
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn the_words_are_the_signed_ones_in_both_languages() {
    const EN: [&str; 2] = [
        include_str!("../../../messages/en/first-run.ftl"),
        include_str!("../../../messages/en/shell.ftl"),
    ];
    const ES: [&str; 2] = [
        include_str!("../../../messages/es/first-run.ftl"),
        include_str!("../../../messages/es/shell.ftl"),
    ];
    for (file, key, english, spanish) in [
        (0, key::COPY, "Copy", "Copiar"),
        (0, key::COPIED, "Copied", "Copiado"),
        (
            0,
            key::NOT_COPIED,
            "Not copied. Select the whole ID and copy it with the keyboard.",
            "No se ha copiado. Selecciona el ID completo y cópialo con el teclado.",
        ),
        (0, key::COPY_ID, "Copy node ID", "Copiar ID del nodo"),
        (
            1,
            nodes_key::COPY_SAVED_ID,
            "Copy saved node ID",
            "Copiar ID del nodo guardado",
        ),
        (
            1,
            nodes_key::COPY_ANSWERED_ID,
            "Copy node ID that answered",
            "Copiar ID del nodo que respondió",
        ),
        (
            1,
            nodes_key::COPY_NEW_ID,
            "Copy new node ID",
            "Copiar ID del nodo nuevo",
        ),
    ] {
        assert_eq!(said(EN[file], key), english);
        assert_eq!(said(ES[file], key), spanish);
    }
}

#[test]
fn every_box_has_its_label_and_the_spoken_name_that_says_it() {
    let saved = (nodes_key::SAVED_ID, nodes_key::COPY_SAVED_ID);
    let answered = (nodes_key::ANSWERED_ID, nodes_key::COPY_ANSWERED_ID);
    for (place, said) in [
        (NodeBox::Reached, (key::ID_LABEL, key::COPY_ID)),
        (NodeBox::Saved, saved),
        (NodeBox::Answered, answered),
        (NodeBox::QuestionSaved, saved),
        (
            NodeBox::QuestionNew,
            (nodes_key::NEW_ID, nodes_key::COPY_NEW_ID),
        ),
    ] {
        assert_eq!((place.label(), place.copy_name()), said, "{place:?}");
    }
}
