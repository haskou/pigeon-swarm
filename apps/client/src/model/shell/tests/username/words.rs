// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the own username that say what a node and other people may see.
//! Each states a limit of what the app knows, so they are held letter for
//! letter in both languages.

/// The sources of the messages in English.
const ENGLISH: &str = concat!(
    include_str!("../../../../../messages/en/username.ftl"),
    include_str!("../../../../../messages/en/shell.ftl"),
    include_str!("../../../../../messages/en/first-run.ftl")
);

/// The sources of the messages in Spanish.
const SPANISH: &str = concat!(
    include_str!("../../../../../messages/es/username.ftl"),
    include_str!("../../../../../messages/es/shell.ftl"),
    include_str!("../../../../../messages/es/first-run.ftl")
);

/// The English words: the id of the message and its text.
const IN_ENGLISH: [(&str, &str); 23] = [
    (
        "first-run-names-body",
        "You can change both names later in the settings, in My account.",
    ),
    (
        "shell-home-not-published-title",
        "No username published from this device",
    ),
    (
        "username-full-text",
        "The second part comes from your account. It is extremely hard for anyone else to get this same full username, but only the safety number proves who someone is.",
    ),
    (
        "username-published-by-name-text",
        "People who use your node can now find you by the name { $name }.",
    ),
    (
        "username-published-full-text",
        "People who use your node and have your full username can now find you.",
    ),
    (
        "username-keep-text",
        "Only this device renews it, while Pigeon Swarm is open and unlocked. Open the app here at least once every four weeks. If you do not, people may stop finding you until you open it again.",
    ),
    (
        "username-renamed-text",
        "People can no longer add you with your old username, so give them the new one. Your contacts stay.",
    ),
    (
        "username-withdraw-note",
        "For up to three months, someone who looks up this username may still see that it was yours and that you withdrew it.",
    ),
    (
        "username-rename-note",
        "For up to three months, someone who looks up your old username may still see that it was yours and that you withdrew it. The second part of your full username stays the same. Your contacts stay. You can change your username again after 24 hours.",
    ),
    (
        "username-waiting-text",
        "Until it does, what people find may differ from what you chose. Pigeon Swarm sends it again by itself while it is open and unlocked. If you were changing your username, open this page again later: the new one may not be published yet.",
    ),
    (
        "username-key-full-text",
        "Your node cannot list one more account named { $name }. Choose another name, or let people find you only with your full username. Your full username may already be published.",
    ),
    (
        "username-newer-held-text",
        "Another of your devices may have changed your username, or the date or time on this device is wrong. Check both, then try again. Part of the change may already be published.",
    ),
    (
        "username-none-title",
        "This device has no published username to change",
    ),
    (
        "shell-account-handle-none",
        "No username published from this device",
    ),
    (
        "shell-home-not-published-text",
        "This device has no published username. People can still add you with your contact card.",
    ),
    (
        "username-not-admitted-title",
        "Your node did not take this change",
    ),
    (
        "username-not-admitted-text",
        "Your node takes no new accounts now, or it does not serve this network. The name you chose is not the reason. Ask the owner of the node, or use another node. Your full username may already be published.",
    ),
    (
        "username-name-kept-title",
        "Your node does not allow this name",
    ),
    (
        "username-name-kept-text",
        "Nobody can publish { $name } on this node now. Choose another name.",
    ),
    (
        "username-not-accepted-text",
        "Something in the change did not pass the checks of your node. Try again. If that does not help, ask the owner of the node. Part of the change may already be published.",
    ),
    (
        "username-time-refused-text",
        "Check that the date and time on this device are right, then try again. If that does not help, ask the owner of the node. Part of the change may already be published.",
    ),
    (
        "username-withdraw-kept-title",
        "Your username may still be found",
    ),
    (
        "username-withdraw-kept-text",
        "Your node did not take back { $name }, because it does not allow this name now. People may still find you by it for up to three months. Ask the owner of the node.",
    ),
];

/// The Spanish words: the id of the message and its text.
const IN_SPANISH: [(&str, &str); 23] = [
    (
        "first-run-names-body",
        "Puedes cambiar los dos nombres más adelante en los ajustes, en Mi cuenta.",
    ),
    (
        "shell-home-not-published-title",
        "Ningún nombre de usuario publicado desde este dispositivo",
    ),
    (
        "username-full-text",
        "La segunda parte sale de tu cuenta. Es extremadamente difícil que otra persona consiga este mismo nombre de usuario completo, pero solo el número de seguridad demuestra quién es alguien.",
    ),
    (
        "username-published-by-name-text",
        "Quien use tu mismo nodo ya puede encontrarte por el nombre { $name }.",
    ),
    (
        "username-published-full-text",
        "Quien use tu mismo nodo y tenga tu nombre de usuario completo ya puede encontrarte.",
    ),
    (
        "username-keep-text",
        "Solo este dispositivo lo renueva, mientras Pigeon Swarm está abierto y desbloqueado. Abre la aplicación aquí al menos una vez cada cuatro semanas. Si no lo haces, puede que la gente deje de encontrarte hasta que la abras de nuevo.",
    ),
    (
        "username-renamed-text",
        "La gente ya no puede añadirte con tu nombre de usuario anterior, así que dale el nuevo. Tus contactos se quedan.",
    ),
    (
        "username-withdraw-note",
        "Durante un máximo de tres meses, quien busque este nombre de usuario aún puede ver que era tuyo y que lo retiraste.",
    ),
    (
        "username-rename-note",
        "Durante un máximo de tres meses, quien busque tu nombre de usuario anterior aún puede ver que era tuyo y que lo retiraste. La segunda parte de tu nombre de usuario completo no cambia. Tus contactos se quedan. Puedes volver a cambiar tu nombre de usuario pasadas 24 horas.",
    ),
    (
        "username-waiting-text",
        "Hasta que lo haga, lo que encuentra la gente puede ser distinto de lo que elegiste. Pigeon Swarm lo envía otra vez por su cuenta mientras está abierto y desbloqueado. Si estabas cambiando tu nombre de usuario, abre esta página de nuevo más tarde: puede que el nuevo aún no esté publicado.",
    ),
    (
        "username-key-full-text",
        "Tu nodo no puede incluir otra cuenta con el nombre { $name }. Elige otro nombre, o deja que la gente te encuentre solo con tu nombre de usuario completo. Puede que tu nombre de usuario completo ya esté publicado.",
    ),
    (
        "username-newer-held-text",
        "Puede que otro de tus dispositivos cambiara tu nombre de usuario, o que la fecha o la hora de este dispositivo no sean correctas. Comprueba las dos cosas y vuelve a intentarlo. Puede que una parte del cambio ya esté publicada.",
    ),
    (
        "username-none-title",
        "Este dispositivo no tiene ningún nombre de usuario publicado que cambiar",
    ),
    (
        "shell-account-handle-none",
        "Ningún nombre de usuario publicado desde este dispositivo",
    ),
    (
        "shell-home-not-published-text",
        "Este dispositivo no tiene ningún nombre de usuario publicado. La gente aún puede añadirte con tu tarjeta de contacto.",
    ),
    (
        "username-not-admitted-title",
        "Tu nodo no aceptó este cambio",
    ),
    (
        "username-not-admitted-text",
        "Tu nodo no acepta ahora cuentas nuevas, o no da servicio a esta red. El nombre que elegiste no es el motivo. Pregunta al propietario del nodo o usa otro nodo. Puede que tu nombre de usuario completo ya esté publicado.",
    ),
    ("username-name-kept-title", "Tu nodo no permite este nombre"),
    (
        "username-name-kept-text",
        "Nadie puede publicar ahora { $name } en este nodo. Elige otro nombre.",
    ),
    (
        "username-not-accepted-text",
        "Algo del cambio no pasó las comprobaciones de tu nodo. Vuelve a intentarlo. Si no sirve, pregunta al propietario del nodo. Puede que una parte del cambio ya esté publicada.",
    ),
    (
        "username-time-refused-text",
        "Comprueba que la fecha y la hora de este dispositivo son correctas y vuelve a intentarlo. Si no sirve, pregunta al propietario del nodo. Puede que una parte del cambio ya esté publicada.",
    ),
    (
        "username-withdraw-kept-title",
        "Puede que aún te encuentren por tu nombre de usuario",
    ),
    (
        "username-withdraw-kept-text",
        "Tu nodo no retiró { $name }, porque ahora no permite este nombre. Puede que la gente aún te encuentre por él durante un máximo de tres meses. Pregunta al propietario del nodo.",
    ),
];

#[test]
fn the_words_that_state_what_people_may_find_are_kept_letter_for_letter() {
    for (source, texts) in [(ENGLISH, IN_ENGLISH), (SPANISH, IN_SPANISH)] {
        for (id, text) in texts {
            let line = format!("{id} = {text}");
            assert_eq!(
                source.lines().filter(|held| *held == line).count(),
                1,
                "{id}"
            );
        }
    }
}

#[test]
fn both_languages_state_the_same_messages() {
    let ids = |texts: [(&'static str, &'static str); 23]| texts.map(|(id, _)| id);
    assert_eq!(ids(IN_ENGLISH), ids(IN_SPANISH));
}
