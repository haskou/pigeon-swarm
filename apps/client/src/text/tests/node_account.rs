// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a node that does not have the account, letter for letter in
//! both languages: each of them is fixed.

use crate::test_probes::{english, spanish};
use crate::text::node_account::{GROUPS, account as key};
use crate::text::{Key, NoArgs};

/// Each key with its English and its Spanish text.
const fn fixed() -> [(Key<NoArgs>, &'static str, &'static str); 17] {
    [
        (
            key::ASKING,
            "Before it saves this node, Pigeon Swarm asks this node whether it has your account. This can take up to a minute. Nothing is saved while it asks.",
            "Antes de guardar este nodo, Pigeon Swarm le pregunta si tiene tu cuenta. Puede tardar hasta un minuto. Mientras pregunta, no se guarda nada.",
        ),
        (
            key::REFUSED_TITLE,
            "This node says it does not have your account",
            "Este nodo dice que no tiene tu cuenta",
        ),
        (
            key::REFUSED_TEXT,
            "Nothing was changed. With this node, new people could not find you or write to you, and messages from your contacts would keep going to the node you use now. Moving an account to another node is not possible yet, so keep using the node that has it.",
            "No se ha cambiado nada. Con este nodo, la gente nueva no podría encontrarte ni escribirte, y los mensajes de tus contactos seguirían yendo al nodo que usas ahora. Todavía no se puede mover una cuenta a otro nodo, así que sigue usando el nodo que la tiene.",
        ),
        (
            key::QUESTION_TITLE,
            "Use this node without your account?",
            "¿Usar este nodo sin tu cuenta?",
        ),
        (
            key::QUESTION_NOT_WORKING,
            "This node says it does not have your account, and the node you use now is not working for you. If it may come back, wait for it.",
            "Este nodo dice que no tiene tu cuenta, y el nodo que usas ahora no te está funcionando. Si puede volver, espera.",
        ),
        (
            key::QUESTION_NOT_KNOWN,
            "This node says it does not have your account. If you know the node you used before, choose that one.",
            "Este nodo dice que no tiene tu cuenta. Si sabes qué nodo usabas antes, elige ese.",
        ),
        (
            key::QUESTION_NEITHER,
            "This node says it does not have your account, and neither does the node you use now.",
            "Este nodo dice que no tiene tu cuenta, y el nodo que usas ahora tampoco la tiene.",
        ),
        (
            key::QUESTION_TEXT,
            "If this node takes new accounts, you can write to some of your contacts with it, but they may not see that the message is from you, and most of their answers will not reach you. If it does not, you cannot write to anyone.",
            "Si este nodo acepta cuentas nuevas, con él puedes escribir a algunos de tus contactos, pero puede que no vean que el mensaje es tuyo, y la mayoría de sus respuestas no te llegarán. Si no las acepta, no puedes escribir a nadie.",
        ),
        (
            key::QUESTION_MORE,
            "New people cannot find you or write to you, and your recovery seed cannot restore your account from this node. Nothing on this device is deleted, and you can choose another node later.",
            "La gente nueva no puede encontrarte ni escribirte, y tu semilla de recuperación no puede restaurar tu cuenta desde este nodo. No se borra nada de este dispositivo, y puedes elegir otro nodo más adelante.",
        ),
        (
            key::QUESTION_BOX,
            "I understand that most messages will not reach me",
            "Entiendo que la mayoría de los mensajes no me llegarán",
        ),
        (
            key::QUESTION_USE,
            "Use this node anyway",
            "Usar este nodo de todos modos",
        ),
        (
            key::UNCHECKED_TITLE,
            "Your account could not be checked",
            "No se pudo comprobar tu cuenta",
        ),
        (
            key::UNCHECKED_TEXT,
            "Pigeon Swarm could not finish the check of your account, so it did not save the node. Try again.",
            "Pigeon Swarm no pudo terminar la comprobación de tu cuenta, así que no guardó el nodo. Inténtalo de nuevo.",
        ),
        (
            key::MISSING_TITLE,
            "Your node says it does not have your account",
            "Tu nodo dice que no tiene tu cuenta",
        ),
        (
            key::MISSING_TEXT,
            "New people cannot find you or write to you through this node, and messages from your contacts may not reach you. If the node you used before still works, choose it again in Settings, Nodes.",
            "La gente nueva no puede encontrarte ni escribirte a través de este nodo, y puede que no te lleguen los mensajes de tus contactos. Si el nodo que usabas antes todavía funciona, vuelve a elegirlo en Ajustes, Nodos.",
        ),
        (
            key::CLOSED_TITLE,
            "Your node takes no new accounts",
            "Tu nodo no acepta cuentas nuevas",
        ),
        (
            key::CLOSED_TEXT,
            "It did not open an inbox for you, so you cannot send or receive messages. Ask its owner, or choose the node that has your account in Settings, Nodes.",
            "No abrió una bandeja de entrada para ti, así que no puedes enviar ni recibir mensajes. Pregunta a su propietario, o elige en Ajustes, Nodos el nodo que tiene tu cuenta.",
        ),
    ]
}

#[test]
fn the_words_are_fixed_letter_for_letter_in_both_languages_and_there_is_no_other() {
    for (key, in_english, in_spanish) in fixed() {
        assert_eq!(english().plain(key).to_string(), in_english);
        assert_eq!(spanish().plain(key).to_string(), in_spanish);
    }
    let keys: usize = GROUPS.iter().map(|group| group.len()).sum();
    assert_eq!(keys, fixed().len());
}

#[test]
fn a_missing_answer_never_says_that_the_node_does_not_have_the_account() {
    for key in [key::UNCHECKED_TITLE, key::UNCHECKED_TEXT] {
        let (said, dicho) = (
            english().plain(key).to_string(),
            spanish().plain(key).to_string(),
        );
        assert!(!said.contains("not have"), "{said}");
        assert!(!dicho.contains("no tiene"), "{dicho}");
    }
}

#[test]
fn what_a_node_said_is_said_as_its_word_and_not_as_a_fact() {
    for key in [
        key::REFUSED_TITLE,
        key::QUESTION_NOT_WORKING,
        key::QUESTION_NOT_KNOWN,
        key::QUESTION_NEITHER,
        key::MISSING_TITLE,
    ] {
        assert!(english().plain(key).to_string().contains(" node says "));
        assert!(spanish().plain(key).to_string().contains(" nodo dice "));
    }
}
