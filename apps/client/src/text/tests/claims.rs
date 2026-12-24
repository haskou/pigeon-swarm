// SPDX-License-Identifier: AGPL-3.0-only
//! What no text of the app may claim: that the devices of an account show the
//! same messages (this version does not, and says so), and what a removed
//! device cannot know: who removed it, whether its messages were read, or what
//! became of the account.

use crate::test_probes::english;
use crate::text::first_run::unlock::{
    REMOVED_TEXT as UNLOCK_REMOVED_TEXT, REMOVED_TITLE as UNLOCK_REMOVED_TITLE,
};
use crate::text::shell::chat::{
    OTHER_DEVICES, SEND_DEVICE_REMOVED_TEXT, SEND_DEVICE_REMOVED_TITLE,
};
use crate::text::shell::notice::{OPEN_DEVICE_REMOVED_TEXT, OPEN_DEVICE_REMOVED_TITLE};
use crate::text::{Language, notices, removed};

/// Words that would claim that the devices hold the same messages, in every
/// language of the client.
const CLAIMS: [&str; 4] = ["sync", "sincron", "all your messages", "todos tus mensajes"];

/// Starts of the words that would say when it changes.
const DATES: [&str; 17] = [
    "soon", "later", "next", "version", "will", "tomorrow", "week", "month", "year", "pronto",
    "adelante", "próxim", "versión", "será", "mañana", "semana", "año",
];

/// Whether `text` says when something happens: in digits, or in a word that
/// starts as one of [`DATES`].
fn says_when(text: &str) -> bool {
    let text = text.to_lowercase();
    text.chars().any(char::is_numeric)
        || text
            .split(|letter: char| !letter.is_alphabetic())
            .any(|word| DATES.iter().any(|date| word.starts_with(date)))
}

/// The lines of the message file `file` that hold a claim. Its comments are
/// not texts of the app.
fn claims_in(file: &str) -> Vec<String> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_lowercase)
        .filter(|line| CLAIMS.iter().any(|claim| line.contains(claim)))
        .collect()
}

#[test]
fn no_text_of_the_app_says_that_the_devices_hold_the_same_messages() {
    for &language in Language::ALL {
        assert!(!language.files().is_empty(), "{language:?}");
        for file in language.files() {
            assert_eq!(claims_in(file), Vec::<String>::new(), "{language:?}");
        }
    }
}

#[test]
fn the_search_for_a_claim_finds_one_in_each_language() {
    // The control of the test above.
    for planted in [
        "a = Your devices are Synchronised.",
        "a = You see all your messages here.",
        "a = Tus dispositivos están sincronizados.",
        "a = Aquí ves todos tus mensajes.",
    ] {
        assert_eq!(claims_in(planted).len(), 1, "{planted}");
    }
    assert_eq!(claims_in("# A comment about sync."), Vec::<String>::new());
}

#[test]
fn the_text_about_the_other_devices_gives_no_date() {
    for &language in Language::ALL {
        let text = english().in_language(language).plain(OTHER_DEVICES);
        assert!(!says_when(&text.to_string()), "{text}");
    }
}

#[test]
fn the_search_for_a_date_finds_one_in_words_and_one_in_digits_in_each_language() {
    // The control of the test above.
    for planted in [
        "They are shown here in a month.",
        "They are shown here from 2027.",
        "Se muestran aquí a partir de mañana.",
        "Se muestran aquí a partir de 2027.",
    ] {
        assert!(says_when(planted), "{planted}");
    }
}

/// Parts of a sentence that would say that messages were read, who removed the
/// device, or that the account is gone, in every language of the client.
const NOT_KNOWN: [&str; 24] = [
    "were read",
    "was read",
    "been read",
    "have read",
    "nobody read",
    "removed by",
    "removed it",
    "removed this device",
    "you removed",
    "account was deleted",
    "account was closed",
    "deleted account",
    "se leyeron",
    "se han leído",
    "ha leído tus",
    "nadie ha",
    "quitado por",
    "has quitado",
    "ha quitado",
    "quitaste",
    "la cuenta se eliminó",
    "la cuenta se borró",
    "se eliminó tu cuenta",
    "se borró tu cuenta",
];

/// The parts of [`NOT_KNOWN`] that `text` holds.
fn not_known_in(text: &str) -> Vec<&'static str> {
    let text = text.to_lowercase();
    NOT_KNOWN
        .into_iter()
        .filter(|claim| text.contains(claim))
        .collect()
}

/// The words of the message `id` in `language`, with every plural form.
fn words_of(language: Language, id: &str) -> String {
    let start = format!("{id} =");
    let lines: Vec<&str> = language
        .files()
        .iter()
        .flat_map(|file| file.lines())
        .skip_while(|line| !line.starts_with(&start))
        .enumerate()
        .take_while(|(place, line)| *place == 0 || line.starts_with(' '))
        .map(|(_, line)| line.trim())
        .collect();
    assert!(!lines.is_empty(), "{id} in {language:?}");
    lines.join(" ").replacen(&start, "", 1)
}

#[test]
fn no_text_of_a_removed_device_says_who_removed_it_or_what_was_read() {
    let groups = notices::GROUPS.iter().chain(removed::GROUPS);
    let own: Vec<_> = groups.flat_map(|group| group.iter()).collect();
    assert!(own.len() > 8, "{}", own.len());
    for &language in Language::ALL {
        let texts = english().in_language(language);
        // The two files hold nothing but texts about the devices.
        for id in own.iter().map(|key| key.id) {
            let words = words_of(language, id);
            assert_eq!(not_known_in(&words), Vec::<&str>::new(), "{words}");
        }
        for key in [
            OPEN_DEVICE_REMOVED_TITLE,
            SEND_DEVICE_REMOVED_TITLE,
            SEND_DEVICE_REMOVED_TEXT,
        ] {
            let text = texts.plain(key).to_string();
            assert_eq!(not_known_in(&text), Vec::<&str>::new(), "{text}");
        }
    }
}

#[test]
fn the_search_for_what_is_not_known_finds_one_of_each_in_each_language() {
    // The control of the test above.
    for planted in [
        "Your messages were read.",
        "This device was removed by another device.",
        "Your account was deleted.",
        "Se leyeron tus mensajes.",
        "Este dispositivo fue quitado por otra persona.",
        "Se eliminó tu cuenta.",
    ] {
        assert_eq!(not_known_in(planted).len(), 1, "{planted}");
    }
}

/// Parts of a sentence that a notice about the own devices cannot know, or
/// that would calm a person who should not be calm, in every language of the
/// client. A whole word stands between spaces.
const NO_NOTICE_SAYS: [&str; 46] = [
    "someone added",
    "added by",
    "changed by",
    "added on",
    "just now",
    "at once",
    "hacked",
    "hacker",
    "attacker",
    " safe ",
    " secure ",
    " secured ",
    "in good hands",
    "blocked",
    "revoked",
    "stopped",
    "no changes",
    "account deleted",
    "account was deleted",
    "messages were",
    "messages have",
    "nothing left",
    "no longer has access",
    "we told",
    "were told",
    "was reported",
    "alguien añadió",
    "añadido por",
    "cambiado por",
    "se añadió el",
    "ahora mismo",
    "de inmediato",
    "hackea",
    "atacante",
    " a salvo ",
    " segura ",
    " seguro ",
    "bloquead",
    "revocad",
    "detenid",
    "no hay cambios",
    "cuenta eliminada",
    "tus mensajes",
    "no salió nada",
    "ya no tiene acceso",
    "avisamos",
];

/// The parts of [`NO_NOTICE_SAYS`] that `text` holds.
fn said_wrongly_in(text: &str) -> Vec<&'static str> {
    let words: Vec<String> = text
        .to_lowercase()
        .split_whitespace()
        .map(|word| word.trim_matches(|c: char| !c.is_alphanumeric()).to_owned())
        .collect();
    let text = format!(" {} ", words.join(" "));
    NO_NOTICE_SAYS
        .into_iter()
        .filter(|claim| text.contains(claim))
        .collect()
}

#[test]
fn no_text_of_a_notice_makes_a_forbidden_claim() {
    let own: Vec<_> = notices::GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .collect();
    assert_eq!(own.len(), 58);
    // Its words are that the old account is NOT stopped.
    let allowed = notices::guide::OLD_TITLE.id();
    for &language in Language::ALL {
        for id in own.iter().map(|key| key.id).filter(|id| *id != allowed) {
            let words = words_of(language, id);
            assert_eq!(said_wrongly_in(&words), Vec::<&str>::new(), "{id}: {words}");
        }
        for key in [
            UNLOCK_REMOVED_TITLE,
            UNLOCK_REMOVED_TEXT,
            OPEN_DEVICE_REMOVED_TITLE,
            OPEN_DEVICE_REMOVED_TEXT,
        ] {
            let text = english().in_language(language).plain(key).to_string();
            assert_eq!(said_wrongly_in(&text), Vec::<&str>::new(), "{text}");
            assert_eq!(not_known_in(&text), Vec::<&str>::new(), "{text}");
        }
    }
}

#[test]
fn the_one_text_allowed_by_name_says_that_the_old_account_goes_on() {
    let title = |language| {
        english()
            .in_language(language)
            .plain(notices::guide::OLD_TITLE)
            .to_string()
    };
    assert_eq!(title(Language::DEFAULT), "Your old account is not stopped");
    assert_eq!(title(Language::SPANISH), "Tu cuenta anterior sigue activa");
}

/// Parts of a sentence about things that the app does not have or that no guide
/// can promise: a history stored outside the devices, a button or a step that
/// makes the account, communities, nodes and networks that a person runs, the
/// removal of a device, and a seed typed into the guide.
const NO_GUIDE_SAYS: [&str; 18] = [
    "and its history",
    "choosing a node",
    "your communities",
    "invite",
    "reclaim",
    "administrator",
    "home node",
    "remove any device",
    "type your",
    "enter your",
    "y su historial",
    "elegir un nodo",
    "tus comunidades",
    "invitación",
    "administra",
    "quita cualquier dispositivo",
    "escribe tu",
    "introduce tu",
];

/// The parts of [`NO_GUIDE_SAYS`] that `text` holds.
fn not_true_in(text: &str) -> Vec<&'static str> {
    let text = text.to_lowercase();
    NO_GUIDE_SAYS
        .into_iter()
        .filter(|claim| text.contains(claim))
        .collect()
}

#[test]
fn the_guide_for_an_exposed_seed_says_only_what_the_app_can_do() {
    for &language in Language::ALL {
        for key in notices::guide::ALL {
            let words = words_of(language, key.id);
            assert_eq!(
                not_true_in(&words),
                Vec::<&str>::new(),
                "{}: {words}",
                key.id
            );
        }
    }
    // The control: each part is found.
    for claim in NO_GUIDE_SAYS {
        let planted = format!("The guide says: {claim}.");
        assert!(not_true_in(&planted).contains(&claim), "{claim}");
    }
}

#[test]
fn the_guide_names_the_way_to_a_new_account_and_what_the_seed_still_allows() {
    let guide = [
        (
            Language::ENGLISH,
            [
                "Close Pigeon Swarm and run the line. In the window that opens, choose “Create \
                 a new account” and write down the new seed. Do not restore or link your old \
                 account: that would use the same seed again.",
                "Keep the line with your path, and start Pigeon Swarm with it every time. \
                 Without it, also with a double click, Pigeon Swarm opens its usual folder, \
                 which can hold your old account. If you see “Create a new account” again, the \
                 path is not the same: close the window and check it.",
                "Whoever has the seed can still use your old account and message your contacts as \
                 you.",
                "Tell your contacts outside Pigeon Swarm, give them your new contact card and \
                 compare the safety number with each one.",
            ],
        ),
        (
            Language::SPANISH,
            [
                "Cierra Pigeon Swarm y ejecuta la línea. En la ventana que se abre, elige \
                 «Crear una cuenta nueva» y apunta la semilla nueva. No restaures ni vincules \
                 tu cuenta anterior: usarías otra vez la misma semilla.",
                "Guarda la línea con tu ruta y abre Pigeon Swarm siempre con ella. Sin ella, \
                 también con un doble clic, Pigeon Swarm abre su carpeta habitual, donde puede \
                 estar tu cuenta anterior. Si vuelves a ver «Crear una cuenta nueva», la ruta \
                 no es la misma: cierra la ventana y compruébala.",
                "Quien tenga la semilla todavía puede usar tu cuenta anterior y escribir a tus \
                 contactos en tu nombre.",
                "Avisa a tus contactos fuera de Pigeon Swarm, dales tu nueva tarjeta de contacto y \
                 compara el número de seguridad con cada uno.",
            ],
        ),
    ];
    for (language, sentences) in guide {
        let texts = english().in_language(language);
        let [new, again, old, check] = sentences;
        let said = |key| texts.plain(key).to_string();
        // The two that send the person out of the app and back are pinned whole.
        assert_eq!(said(notices::guide::HOW_NEW), new);
        assert_eq!(said(notices::guide::HOW_AGAIN), again);
        for (key, start) in [
            (notices::guide::OLD_TEXT, old),
            (notices::guide::CHECK_TEXT, check),
        ] {
            assert!(said(key).starts_with(start), "{}", said(key));
        }
    }
}

#[test]
fn the_search_for_a_forbidden_claim_finds_one_of_each_in_each_language() {
    // The control of the test above.
    for planted in [
        "Your account is safe.",
        "The other device was blocked.",
        "Someone added a device.",
        "This device was added on 4 May.",
        "There are no changes.",
        "Tu cuenta está a salvo.",
        "El otro dispositivo está bloqueado.",
        "Alguien añadió un dispositivo.",
        "Se añadió el 4 de mayo.",
        "No hay cambios.",
    ] {
        assert_eq!(said_wrongly_in(planted).len(), 1, "{planted}");
    }
    // A plural form is searched as well as the first line of a message.
    assert!(words_of(Language::DEFAULT, "notices-more").contains("more changes wait"));
}

/// Words that would say when a message was written or sent, in every language of
/// the client.
const NOT_TOLD: [&str; 6] = ["written", "wrote", "sent", "escrit", "escribi", "enviad"];

/// The messages of `file` that draw a time, or stand beside one, and hold a word
/// of [`NOT_TOLD`]. The time of a received message is that of its arrival.
fn times_that_claim_more(file: &str) -> Vec<String> {
    let mut claims = Vec::new();
    let mut message = "";
    for line in file.lines().filter(|line| !line.starts_with('#')) {
        if let Some((name, _)) = line.split_once(" =").filter(|_| !line.starts_with(' ')) {
            message = name;
        }
        let of_time = message.contains("-time-") || message.contains("-received-");
        let line = line.to_lowercase();
        if of_time && NOT_TOLD.iter().any(|word| line.contains(word)) {
            claims.push(line);
        }
    }
    claims
}

#[test]
fn no_time_of_a_message_is_called_written_or_sent() {
    for &language in Language::ALL {
        for file in language.files() {
            assert_eq!(
                times_that_claim_more(file),
                Vec::<String>::new(),
                "{language:?}"
            );
        }
        // The control: the messages it looks at are in the files.
        for name in ["requests-received-today =", "shell-time-clock ="] {
            let found = language.files().iter().any(|file| file.contains(name));
            assert!(found, "{language:?}: {name}");
        }
    }
    for planted in [
        "requests-received-today = Written today,",
        "shell-time-day =\n    Sent on { $day }",
        "requests-received-on = Enviada el",
        "shell-time-yesterday = Escrito ayer",
    ] {
        assert_eq!(times_that_claim_more(planted).len(), 1, "{planted}");
    }
}
