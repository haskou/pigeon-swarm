// SPDX-License-Identifier: AGPL-3.0-only
//! Rules of the client that are checked by reading its source.
//!
//! Each rule is a fact a reviewer would otherwise check by hand on every
//! change. The scan reads `src/**` and `assets/app.css` under the manifest
//! directory, with line comments taken out of the Rust files and block comments
//! out of the style sheet. It is lexical: it sees a word, not what the compiler
//! makes of it, so a rule names words that have no other use in this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// One Rust file of `src`: its path from `src`, with `/` between the parts,
/// its text as written, and its text without line comments.
struct Source {
    path: String,
    text: String,
    code: String,
}

/// Every `.rs` file under `src`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn sources() -> Vec<Source> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    assert!(files.len() > 20, "the scan found too few files: {files:?}");
    files
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(&file)
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", file.display()));
            let path = file
                .strip_prefix(&root)
                .unwrap_or_else(|error| panic!("{} is outside src: {error}", file.display()))
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let code = text.lines().map(code_of).collect::<Vec<_>>().join("\n");
            Source { path, text, code }
        })
        .collect()
}

#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn collect(folder: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(folder)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", folder.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("cannot read an entry of {}: {error}", folder.display()))
            .path();
        if path.is_dir() {
            collect(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

/// A line without its line comment. A `//` inside a string literal is kept.
fn code_of(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    let mut previous = '\0';
    for (at, character) in line.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
        } else if character == '"' && previous != '\'' {
            in_string = true;
        } else if character == '/' && previous == '/' {
            return &line[..at - 1];
        }
        previous = character;
    }
    line
}

/// The style sheet without its comments.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn style_sheet() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/app.css");
    let css = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let mut out = String::new();
    let mut rest = css.as_str();
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = rest[start..]
            .find("*/")
            .map_or("", |end| &rest[start + end + 2..]);
    }
    out.push_str(rest);
    out
}

fn is_word_part(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// `true` when `code` holds `word` as a whole word.
fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + word.len()..].chars().next();
        !before.is_some_and(is_word_part) && !after.is_some_and(is_word_part)
    })
}

/// `true` when `code` sets the attribute or the prop `name`: the word, an
/// optional closing quote, then a colon that is not a path separator.
fn sets_attribute(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        if before.is_some_and(is_word_part) {
            return false;
        }
        let rest = code[at + name.len()..].trim_start_matches('"').trim_start();
        rest.starts_with(':') && !rest.starts_with("::")
    })
}

/// The files that hold `found`, for the failure message.
fn offenders(sources: &[Source], found: impl Fn(&Source) -> bool) -> Vec<&str> {
    sources
        .iter()
        .filter(|source| found(source))
        .map(|source| source.path.as_str())
        .collect()
}

/// Every event attribute of `dioxus-html` 0.7.10, and `onbeforeinput`, which
/// the page script also serializes. The page script sends data
/// with an event only once an element listens for its kind, so the kinds the
/// client listens for are a closed list: the four in [`ALLOWED_EVENTS`].
const EVENT_ATTRIBUTES: &[&str] = &[
    "onabort",
    "onanimationend",
    "onanimationiteration",
    "onanimationstart",
    "onauxclick",
    "onbeforeinput",
    "onbeforetoggle",
    "onblur",
    "oncancel",
    "oncanplay",
    "oncanplaythrough",
    "onchange",
    "onclick",
    "oncompositionend",
    "oncompositionstart",
    "oncompositionupdate",
    "oncontextmenu",
    "oncopy",
    "oncut",
    "ondblclick",
    "ondoubleclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragexit",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "ondurationchange",
    "onemptied",
    "onencrypted",
    "onended",
    "onerror",
    "onfocus",
    "onfocusin",
    "onfocusout",
    "ongotpointercapture",
    "oninput",
    "oninvalid",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onloadeddata",
    "onloadedmetadata",
    "onloadstart",
    "onlostpointercapture",
    "onmounted",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onpaste",
    "onpause",
    "onplay",
    "onplaying",
    "onpointercancel",
    "onpointerdown",
    "onpointerenter",
    "onpointerleave",
    "onpointermove",
    "onpointerout",
    "onpointerover",
    "onpointerup",
    "onprogress",
    "onratechange",
    "onreset",
    "onresize",
    "onscroll",
    "onscrollend",
    "onseeked",
    "onseeking",
    "onselect",
    "onselectionchange",
    "onselectstart",
    "onstalled",
    "onsubmit",
    "onsuspend",
    "ontimeupdate",
    "ontoggle",
    "ontouchcancel",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitionend",
    "onvisible",
    "onvolumechange",
    "onwaiting",
    "onwheel",
];

/// The kinds of event a page of the client may listen for.
const ALLOWED_EVENTS: [&str; 4] = ["onsubmit", "ontoggle", "oncopy", "oncut"];

#[test]
fn the_client_listens_only_for_submit_toggle_copy_and_cut() {
    let sources = sources();
    for name in EVENT_ATTRIBUTES {
        if ALLOWED_EVENTS.contains(name) {
            continue;
        }
        let found = offenders(&sources, |source| sets_attribute(&source.code, name));
        assert!(found.is_empty(), "{name} is set in {found:?}");
    }
}

#[test]
fn the_allowed_kinds_are_in_use_so_the_scan_sees_listeners() {
    // The control of the rule above: the scan does find the attributes it allows.
    let sources = sources();
    for name in ALLOWED_EVENTS {
        let found = offenders(&sources, |source| sets_attribute(&source.code, name));
        assert!(!found.is_empty(), "the scan does not see {name}");
    }
}

#[test]
fn no_file_writes_a_text_style_attribute() {
    let sources = sources();
    let found = offenders(&sources, |source| sets_attribute(&source.code, "style"));
    assert!(found.is_empty(), "a style attribute is set in {found:?}");
}

#[test]
fn no_file_sets_markup_or_runs_script_from_text() {
    let sources = sources();
    for word in ["dangerous_inner_html", "eval"] {
        let found = offenders(&sources, |source| has_word(&source.code, word));
        assert!(found.is_empty(), "{word} is in {found:?}");
    }
}

#[test]
fn an_address_attribute_is_set_only_where_it_is_a_constant_of_the_program() {
    let sources = sources();
    let links = offenders(&sources, |source| sets_attribute(&source.code, "href"));
    assert_eq!(
        links,
        ["app.rs"],
        "href is the link of the two style sheets"
    );
    let images = offenders(&sources, |source| sets_attribute(&source.code, "src"));
    assert_eq!(images, ["components/logo.rs"], "src is the embedded logo");
    for name in ["srcset", "action", "formaction", "ping", "poster"] {
        let found = offenders(&sources, |source| sets_attribute(&source.code, name));
        assert!(found.is_empty(), "{name} is set in {found:?}");
    }
}

/// `true` for a file that must stay plain Rust: no type of the UI runtime.
fn is_plain_rust(path: &str) -> bool {
    path.starts_with("model/")
        || path.starts_with("port/")
        || [
            "model.rs",
            "port.rs",
            "secret.rs",
            "driver.rs",
            "shell_driver.rs",
            "args.rs",
            "card.rs",
        ]
        .contains(&path)
        || path.starts_with("secret/")
        || path.starts_with("driver/")
        || path.starts_with("shell_driver/")
        || path.starts_with("args/")
        || path.starts_with("card/")
}

#[test]
fn the_plain_rust_modules_do_not_name_the_ui_runtime() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        is_plain_rust(&source.path) && source.code.contains("dioxus")
    });
    assert!(found.is_empty(), "dioxus is named in {found:?}");
    assert!(
        sources.iter().any(|source| is_plain_rust(&source.path)),
        "the scan sees no plain Rust module"
    );
}

/// `true` for a file of the shell model, the chat port or the shell driver.
fn is_shell_core(path: &str) -> bool {
    path == "model/shell.rs"
        || path.starts_with("model/shell/")
        || path == "port/chat.rs"
        || path.starts_with("port/chat/")
        || path == "shell_driver.rs"
        || path.starts_with("shell_driver/")
}

#[test]
fn the_shell_model_the_chat_port_and_the_shell_driver_name_no_runtime_and_no_library() {
    let sources = sources();
    for word in ["dioxus", "pigeon_sdk", "tokio"] {
        let found = offenders(&sources, |source| {
            is_shell_core(&source.path) && has_word(&source.code, word)
        });
        assert!(found.is_empty(), "{word} is named in {found:?}");
    }
    assert!(
        sources
            .iter()
            .filter(|source| is_shell_core(&source.path))
            .count()
            >= 6,
        "the scan sees too few files of the shell"
    );
}

#[test]
fn an_account_key_is_made_only_by_the_backend_the_test_double_and_its_own_tests() {
    // The key a chat row stands for comes from the account library, never from the page.
    let sources = sources();
    for call in [
        "AccountKey::new(",
        "AccountHex::new(",
        "HistoryPosition::new(",
        "SendRef::new(",
    ] {
        let found = offenders(&sources, |source| {
            source.code.contains(call)
                && !source.path.starts_with("backend/")
                && !source.path.starts_with("port/doubles/")
                && source.path != "port/chat/tests.rs"
        });
        assert!(found.is_empty(), "{call} is called in {found:?}");
    }
}

/// `code` without any white space, so a call split over lines is seen whole.
fn squeezed(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn the_stored_contact_list_is_a_marker_until_the_library_reads_it() {
    // The account library has no read of the stored contact list yet (PS-1815): no source
    // names a page of it, and the read of the list carries the marker of that card.
    let sources = sources();
    for name in [
        "contact_list(",
        "ContactListPage",
        "ContactRow",
        "ContactTrustState",
        "ContactListChanged",
    ] {
        let found = offenders(&sources, |source| source.code.contains(name));
        assert!(found.is_empty(), "{name} is named in {found:?}");
    }
    let calls = sources
        .iter()
        .find(|source| source.path == "backend/chat/calls.rs")
        .unwrap_or_else(|| panic!("backend/chat/calls.rs is missing"));
    assert!(
        calls
            .text
            .contains("// TODO(PS-1815): the stored contact list"),
        "the read of the contact list has no marker"
    );
    let side = sources
        .iter()
        .find(|source| source.path == "screens/shell/side.rs")
        .unwrap_or_else(|| panic!("screens/shell/side.rs is missing"));
    assert!(
        side.text
            .contains("// TODO(PS-1815): the contacts of earlier sessions."),
        "the side column has no marker of the stored contact list"
    );
}

#[test]
fn no_card_is_made_of_a_contact_and_a_held_contact_waits_for_its_target() {
    // Ruling G1: a card made on this device from a contact never reaches send, accept or
    // resend_queued. The library makes no target of a held contact yet (PS-1837): no source
    // names one, and the confirm and the profile fetch of a contact with no card it issued
    // carry the marker of that card. The conversation sends and resends in one place, only
    // with a card the contact issued itself, read from a pasted card and kept by the add
    // flow.
    let sources = sources();
    let found = offenders(&sources, |source| source.code.contains("target_of_contact"));
    assert!(found.is_empty(), "target_of_contact is named in {found:?}");
    let calls = sources
        .iter()
        .find(|source| source.path == "backend/chat/calls.rs")
        .unwrap_or_else(|| panic!("backend/chat/calls.rs is missing"));
    assert_eq!(
        calls
            .text
            .matches("// TODO(PS-1837): the messaging target of a held contact, for its ")
            .count(),
        2,
        "the confirm and the profile fetch of a held contact carry the marker"
    );
    let found = offenders(&sources, |source| source.code.contains("ContactCard::new("));
    assert!(found.is_empty(), "a contact card is made in {found:?}");
    for call in [".accept(", ".send(&"] {
        let found = offenders(&sources, |source| {
            source.path.starts_with("backend/chat") && squeezed(&source.code).contains(call)
        });
        assert!(found.is_empty(), "{call} is called in {found:?}");
    }
    let talk = "backend/chat/talk.rs";
    for call in ["handle.send(", ".resend_queued("] {
        let found = offenders(&sources, |source| {
            squeezed(&source.code).contains(call) && source.path != talk
        });
        assert!(found.is_empty(), "{call} is called in {found:?}");
        assert!(
            sources
                .iter()
                .any(|source| source.path == talk && squeezed(&source.code).contains(call)),
            "{call} is not in {talk}"
        );
    }
    // The text a send takes is made only where the send is.
    let found = offenders(&sources, |source| {
        source.code.contains("OutgoingText::new(")
            && source.path != talk
            && source.path != "backend/chat/mapping/tests.rs"
    });
    assert!(found.is_empty(), "an outgoing text is made in {found:?}");
    let talk_code = sources
        .iter()
        .find(|source| source.path == talk)
        .map_or_else(
            || panic!("{talk} is missing"),
            |source| squeezed(&source.code),
        );
    for name in [
        "target_of_contact",
        "MessagingTarget",
        "ContactCard::new(",
        "ContactCard::decode(",
    ] {
        assert!(!talk_code.contains(name), "{talk} names {name}");
    }
    assert!(
        talk_code.contains("card_for_send(&session.cards,"),
        "{talk} takes its card elsewhere than the cards the contacts issued"
    );
    // The cards the contacts issued are kept by the add flow alone.
    let found = offenders(&sources, |source| {
        squeezed(&source.code).contains("cards.insert(") && source.path != "backend/chat/adding.rs"
    });
    assert!(found.is_empty(), "a card is kept in {found:?}");
}

#[test]
fn each_call_of_the_add_flow_has_one_home_in_the_backend() {
    // A pasted card is read by the library in one place, the own card is made in one, the
    // confirm and the fetch of a profile take a target in one (ruling G1), and a typed number
    // reaches the library in one.
    let sources = sources();
    for (call, home) in [
        ("ContactCard::decode(", "backend/chat/card_text.rs"),
        (".contact_card(", "backend/chat/adding.rs"),
        (".search_usernames(", "backend/chat/adding.rs"),
        (".add_contact(", "backend/chat/adding.rs"),
        (".add_contact_from_entry(", "backend/chat/adding.rs"),
        (".confirm_senders(", "backend/chat/calls.rs"),
        (".fetch_contact_profile(", "backend/chat/calls.rs"),
        (".verify_contact(", "backend/chat/trust.rs"),
        (".reconfirm_contact(", "backend/chat/trust.rs"),
        ("TypedSafetyNumber::new(", "backend/chat/trust.rs"),
    ] {
        let found = offenders(&sources, |source| {
            source.code.contains(call) && source.path != home
        });
        assert!(found.is_empty(), "{call} is called in {found:?}");
        assert!(
            sources
                .iter()
                .any(|source| source.path == home && source.code.contains(call)),
            "{call} is not in {home}"
        );
    }
}

#[test]
fn the_copy_of_the_own_card_is_heard_and_never_stopped() {
    // The shell hears `copy` on the own card only, to say "Copied"; the copy is the webview's.
    let sources = sources();
    let found = offenders(&sources, |source| {
        source.path.starts_with("screens/shell")
            && (source.code.contains("oncopy") || source.code.contains("oncut"))
            && source.path != "screens/shell/card_column.rs"
    });
    assert!(found.is_empty(), "the shell hears copy in {found:?}");
    let column = sources
        .iter()
        .find(|source| source.path == "screens/shell/card_column.rs")
        .unwrap_or_else(|| panic!("the card column is not a file of the client"));
    assert!(column.code.contains("oncopy"));
    assert!(!column.code.contains("prevent_default"));
}

#[test]
fn untrusted_text_is_isolated_by_the_one_component_that_draws_it() {
    let sources = sources();
    let untrusted = sources
        .iter()
        .find(|source| source.path == "components/untrusted.rs")
        .unwrap_or_else(|| panic!("components/untrusted.rs is missing"));
    assert!(
        untrusted.code.contains("bdi {"),
        "no bdi in the untrusted text"
    );
    assert!(
        untrusted.code.contains("dir: \"auto\""),
        "no dir auto in a message"
    );
}

#[test]
fn the_account_library_is_named_only_by_the_backend_and_the_guards() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "pigeon_sdk")
            && !source.path.starts_with("backend/")
            && source.path != "backend.rs"
            && source.path != "startup.rs"
    });
    assert!(found.is_empty(), "pigeon_sdk is named in {found:?}");
}

#[test]
fn the_transport_adapter_is_named_only_by_the_connector() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "pigeon_libp2p_client") && source.path != "backend/connector.rs"
    });
    assert!(
        found.is_empty(),
        "pigeon_libp2p_client is named in {found:?}"
    );
    let found = offenders(&sources, |source| {
        has_word(&source.code, "libp2p") && source.path != "backend/connector.rs"
    });
    assert!(found.is_empty(), "libp2p is named in {found:?}");
}

#[test]
fn the_async_runtime_is_named_only_by_the_backend() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "tokio")
            && !source.path.starts_with("backend/")
            && source.path != "backend.rs"
    });
    assert!(found.is_empty(), "tokio is named in {found:?}");
}

#[test]
fn the_components_name_no_model_port_or_backend() {
    let sources = sources();
    for word in [
        "pigeon_sdk",
        "crate::model",
        "crate::port",
        "crate::driver",
        "crate::secret",
        "crate::backend",
        "crate::screens",
    ] {
        let found = offenders(&sources, |source| {
            source.path.starts_with("components/")
                && !source.path.starts_with("components/tests/")
                && source.code.contains(word)
        });
        assert!(found.is_empty(), "{word} is named in {found:?}");
    }
}

/// The types that hold the text of a secret outside the backend.
const SECRET_HOLDERS: [&str; 3] = ["SecretText", "PasswordEntry", "Carried"];

#[test]
fn the_text_of_a_secret_is_read_only_by_the_backend() {
    // `SecretText` gives its text through these two calls and no other. The
    // scan cannot tell whose `as_str()` a call is, so a file that names a
    // type that holds a secret makes neither call on anything.
    let sources = sources();
    for call in ["as_bytes()", "as_str()"] {
        let found = offenders(&sources, |source| {
            source.code.contains(call)
                && SECRET_HOLDERS
                    .iter()
                    .any(|holder| has_word(&source.code, holder))
                && !source.path.starts_with("backend/")
                && !source.path.starts_with("secret/")
                && source.path != "secret.rs"
        });
        assert!(found.is_empty(), "{call} is called in {found:?}");
    }
}

#[test]
fn the_group_asked_and_the_account_number_are_made_only_by_a_backend() {
    let sources = sources();
    for constructor in ["GroupAsked::new", "AccountNumber::new"] {
        let found = offenders(&sources, |source| {
            source.code.contains(constructor)
                && !source.path.starts_with("backend/")
                && source.path != "port/doubles.rs"
        });
        assert!(found.is_empty(), "{constructor} is called in {found:?}");
    }
}

// Why not REUSE alone: `REUSE.toml` gives `apps/**` a copyright and no licence, so REUSE
// lint accepts any SPDX licence in a client file; this rule pins the crate's own licence.
#[test]
fn every_file_starts_with_the_licence_line() {
    let sources = sources();
    // REUSE-IgnoreStart: the expected first line, not this file's licence.
    let found = offenders(&sources, |source| {
        !source
            .text
            .starts_with("// SPDX-License-Identifier: AGPL-3.0-only\n")
    });
    // REUSE-IgnoreEnd
    assert!(found.is_empty(), "no licence line in {found:?}");
}

// `unsafe` is not scanned here: the workspace lint `unsafe_code = "forbid"`, which the
// client inherits through `[lints] workspace = true`, refuses it in the compiler.
#[test]
fn no_file_branches_on_the_platform() {
    let sources = sources();
    for word in [
        "cfg(target",
        "cfg!(",
        "cfg_attr(target",
        "target_os",
        "target_family",
    ] {
        let found = offenders(&sources, |source| source.code.contains(word));
        assert!(found.is_empty(), "{word} is in {found:?}");
    }
}

// Why not clippy `allow_attributes`: the client inherits the workspace lints table and cannot
// add a lint of its own, and the workspace table would refuse the 285 `allow` sites of the
// other crates; the `lint-suppression` guard covers only the key lints.
#[test]
fn no_file_lowers_a_lint_with_allow() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        source.code.contains("#[allow(") || source.code.contains("#![allow(")
    });
    assert!(found.is_empty(), "an allow attribute is in {found:?}");
}

#[test]
fn the_style_sheet_holds_no_colour_literal() {
    let css = style_sheet();
    for forbidden in ["#", "rgb(", "rgba(", "hsl(", "hsla("] {
        assert!(
            !css.contains(forbidden),
            "{forbidden:?} is in assets/app.css"
        );
    }
}

#[test]
fn the_style_sheet_loads_nothing() {
    let css = style_sheet();
    for forbidden in ["url(", "@import", "@font-face"] {
        assert!(
            !css.contains(forbidden),
            "{forbidden:?} is in assets/app.css"
        );
    }
}

/// The files that may name the place of the seed node: the root of the flow,
/// which owns it, the handler, which fills and empties it, and its own file.
const SEED_SLOT_FILES: [&str; 3] = [
    "screens/first_run.rs",
    "screens/first_run/handlers.rs",
    "screens/first_run/seed_slot.rs",
];

#[test]
fn the_place_of_the_seed_node_is_reached_only_by_the_root_of_the_flow() {
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "SeedSlot")
            && !SEED_SLOT_FILES.contains(&source.path.as_str())
            && !source.path.starts_with("screens/first_run/tests/")
    });
    assert!(found.is_empty(), "SeedSlot is named in {found:?}");
    // It is no context value: the root gives the context one value, the two
    // callbacks of the flow, and nothing asks the context for the place.
    let root = sources
        .iter()
        .find(|source| source.path == "screens/first_run.rs")
        .unwrap_or_else(|| panic!("the root of the flow is not a file of the client"));
    assert_eq!(root.code.matches("use_context_provider(").count(), 1);
    assert!(root.code.contains("use_context_provider(|| flow)"));
    let found = offenders(&sources, |source| {
        source.code.contains("SeedSlot>>()") || source.code.contains("<SeedSlot>()")
    });
    assert!(found.is_empty(), "the context is asked for it in {found:?}");
}

#[test]
fn the_models_have_no_catch_all_arm() {
    let sources = sources();
    let root = sources
        .iter()
        .find(|source| source.path == "model.rs")
        .unwrap_or_else(|| panic!("the models are not a module of the client"));
    // The lint refuses `_` and a name that binds the rest, in the whole tree.
    assert!(
        root.code
            .contains("#![deny(clippy::wildcard_enum_match_arm)]"),
        "the lint is not in force in model.rs"
    );
    let found = offenders(&sources, |source| {
        (source.path == "model.rs" || source.path.starts_with("model/"))
            && source.code.lines().any(|line| {
                let line = line.trim_start();
                line.starts_with("_ =>") || line.starts_with("_ if ") || line.contains("| _ =>")
            })
    });
    assert!(found.is_empty(), "a catch-all arm is in {found:?}");
    assert!(
        sources
            .iter()
            .any(|source| source.path.starts_with("model/")),
        "the scan sees no model file"
    );
}

#[test]
fn the_binary_installs_the_panic_hook_right_after_the_process_guards() {
    let sources = sources();
    let main = sources
        .iter()
        .find(|source| source.path == "main.rs")
        .unwrap_or_else(|| panic!("the binary is not a file of the client"));
    let place = |call: &str| {
        main.code
            .find(call)
            .unwrap_or_else(|| panic!("main does not call {call}"))
    };
    let guards = place("startup::secure_process()");
    let hook = place("startup::install_panic_hook()");
    let arguments = place("args::parse(");
    let backend = place("pigeon_client::backend::start(");
    assert!(guards < hook, "the hook comes before the guards");
    assert!(hook < arguments, "the arguments are read before the hook");
    assert!(
        arguments < backend,
        "the backend starts before the arguments"
    );
    // Nothing else installs or takes a hook.
    let found = offenders(&sources, |source| {
        (source.code.contains("set_hook(") || source.code.contains("take_hook("))
            && source.path != "startup.rs"
    });
    assert!(found.is_empty(), "a panic hook is set in {found:?}");
}

#[test]
fn the_binary_wipes_every_block_it_frees() {
    // A freed block keeps the text of a shown seed or a typed secret until it is handed out
    // again (docs/security/desktop-client.md section 5.1); the allocator of the copy zeroes it.
    let sources = sources();
    let main = sources
        .iter()
        .find(|source| source.path == "main.rs")
        .unwrap_or_else(|| panic!("the binary is not a file of the client"));
    assert!(
        main.code.contains(
            "#[global_allocator]\nstatic ALLOCATOR: dioxus_desktop::WipeOnFree = dioxus_desktop::WipeOnFree::system();"
        ),
        "the binary does not declare the wiping allocator"
    );
    let found = offenders(&sources, |source| {
        source.code.contains("global_allocator") && source.path != "main.rs"
    });
    assert!(
        found.is_empty(),
        "another allocator is declared in {found:?}"
    );
}

#[test]
fn the_binary_has_the_system_allocator_wipe_freed_blocks_before_it_reads_its_arguments() {
    // Freed Foundation objects of the system webview hold event bodies and edit batches; the
    // copy starts the process again with the switch of the system allocator set.
    let sources = sources();
    let main = sources
        .iter()
        .find(|source| source.path == "main.rs")
        .unwrap_or_else(|| panic!("the binary is not a file of the client"));
    let place = |call: &str| {
        main.code
            .find(call)
            .unwrap_or_else(|| panic!("main does not call {call}"))
    };
    let hook = place("startup::install_panic_hook()");
    let scribble = place(
        "if let Err(error) = dioxus_desktop::scribble_freed_memory() {\n        return refuse(&error);\n    }",
    );
    let arguments = place("args::parse(");
    assert!(hook < scribble, "the restart comes before the panic hook");
    assert!(
        scribble < arguments,
        "the arguments are read before the restart"
    );
}

#[test]
fn a_line_comment_is_taken_out_and_a_string_is_kept() {
    assert_eq!(code_of("let a = 1; // onclick: no"), "let a = 1; ");
    assert_eq!(
        code_of("let a = \"dioxus://index\"; // b"),
        "let a = \"dioxus://index\"; "
    );
    assert_eq!(code_of("/// a doc line"), "");
    assert_eq!(code_of("let quote = '\"'; // c"), "let quote = '\"'; ");
    assert_eq!(code_of("no comment here"), "no comment here");
}

#[test]
fn an_attribute_is_seen_as_a_name_and_as_a_quoted_name() {
    assert!(sets_attribute("button { onclick: move |_| {} }", "onclick"));
    assert!(sets_attribute("button { \"onclick\": \"x()\" }", "onclick"));
    assert!(sets_attribute("div { style : \"color: red\" }", "style"));
    assert!(!sets_attribute("let onclick_count = 1;", "onclick"));
    assert!(!sets_attribute("use style::Sheet;", "style"));
    assert!(!sets_attribute("fn restyle(a: u8) {}", "style"));
    assert!(!sets_attribute("div { class: \"note\" }", "style"));
}

#[test]
fn a_word_is_seen_only_as_a_whole_word() {
    assert!(has_word("unsafe { }", "unsafe"));
    assert!(has_word("document::eval(text)", "eval"));
    assert!(!has_word("let evaluated = 1;", "eval"));
    assert!(!has_word("retrieval", "eval"));
}

/// The paths of the hand-written webview block of `clippy.toml`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn webview_bans() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("clippy.toml");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read clippy.toml: {error}"));
    let start = text
        .find("# ---- webview bans: begin")
        .unwrap_or_else(|| panic!("the webview block begins"));
    let end = text
        .find("# ---- webview bans: end ----")
        .unwrap_or_else(|| panic!("the webview block ends"));
    text[start..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("{ path = \""))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_webview_block_bans_every_switch_the_client_must_not_flip() {
    let bans = webview_bans();
    for path in [
        "dioxus_desktop::Config::with_custom_head",
        "dioxus_desktop::Config::with_custom_index",
        "dioxus_desktop::Config::with_custom_protocol",
        "dioxus_desktop::Config::with_asynchronous_custom_protocol",
        "dioxus_desktop::Config::with_custom_event_handler",
        "dioxus_desktop::Config::with_navigation_handler",
        "dioxus_desktop::Config::with_disable_context_menu",
        "dioxus_desktop::Config::with_content_security_policy",
        "dioxus_desktop::Config::with_resource_directory",
        "dioxus_desktop::Config::with_data_directory",
        "dioxus_desktop::Config::with_disable_drag_drop_handler",
        "dioxus_desktop::Config::with_menu",
        "dioxus_desktop::DesktopService::new_window",
        "dioxus_desktop::DesktopService::print",
        "dioxus_desktop::DesktopService::register_asset_handler",
        "dioxus_desktop::DesktopService::create_wry_event_handler",
        "dioxus_desktop::use_asset_handler",
        "dioxus_desktop::use_wry_event_handler",
        "dioxus_desktop::tao::window::Window::set_content_protection",
    ] {
        assert!(bans.iter().any(|ban| ban == path), "{path} is not banned");
    }
}

/// The paths of the hand-written block of form and read bans of `clippy.toml`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn form_and_read_bans() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("clippy.toml");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read clippy.toml: {error}"));
    let start = text
        .find("# ---- form and read bans: begin")
        .unwrap_or_else(|| panic!("the form and read block begins"));
    let end = text
        .find("# ---- form and read bans: end ----")
        .unwrap_or_else(|| panic!("the form and read block ends"));
    text[start..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("{ path = \""))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// The paths banned below the crate-specific marker of `clippy.toml`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn crate_bans() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("clippy.toml");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read clippy.toml: {error}"));
    let start = text
        .find("# ---- crate-specific entries: edit only below this line ----")
        .unwrap_or_else(|| panic!("the crate marker of disallowed-methods"));
    let end = start + text[start..].find("\n]").unwrap_or(text.len() - start);
    text[start..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("{ path = \""))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_calls_ruling_g1_limits_are_banned_by_path_and_allowed_at_each_reviewed_call() {
    // Ruling G1, by the resolved path, so a rebound handle or a call in the form
    // `Handle::send(&handle, ..)` cannot slip past a text pattern: send, accept and
    // resend_queued take only a card the contact issued. The library makes no target of a
    // held contact yet (PS-1837), so no ban names one: a ban of a path that does not resolve
    // is a clippy warning.
    let bans = crate_bans();
    for path in [
        "pigeon_sdk::handle::Handle::send",
        "pigeon_sdk::handle::Handle::accept",
        "pigeon_sdk::handle::Handle::resend_queued",
    ] {
        assert!(bans.iter().any(|ban| ban == path), "{path} is not banned");
    }
    assert!(
        !bans.iter().any(|ban| ban.contains("target_of_contact")),
        "a ban names the target of a held contact, which the library does not make (PS-1837)"
    );
    // Each allowed call carries one expect naming the ruling, in the one reviewed file.
    let sources = sources();
    let expect = "expect(clippy::disallowed_methods,reason=\"rulingG1";
    let count = |path: &str| {
        sources
            .iter()
            .filter(|source| source.path == path)
            .map(|source| squeezed(&source.code).matches(expect).count())
            .sum::<usize>()
    };
    assert_eq!(count("backend/chat/talk.rs"), 2, "send and resend_queued");
    assert_eq!(
        count("backend/chat/calls.rs"),
        0,
        "no target of a held contact is asked for (PS-1837)"
    );
    let found = offenders(&sources, |source| {
        squeezed(&source.code).contains(expect) && source.path != "backend/chat/talk.rs"
    });
    assert!(found.is_empty(), "a G1 call is allowed in {found:?}");
}

#[test]
fn the_form_and_read_bans_hold_every_accessor() {
    // Every accessor of a form event that builds an unwiped String of the typed text, and
    // every read of a file. `values()` stays: its copy goes into a wiping SecretText.
    let bans = form_and_read_bans();
    for path in [
        "dioxus::prelude::FormData::value",
        "dioxus::prelude::FormData::valid",
        "dioxus::prelude::FormData::parsed",
        "dioxus::prelude::FormData::checked",
        "dioxus::prelude::FormData::get",
        "dioxus::prelude::FormData::get_first",
        "dioxus::prelude::FormData::parsed_values",
        "std::fs::read",
        "std::fs::read_to_string",
        "std::fs::read_dir",
        "std::fs::read_link",
        "std::fs::File::open",
        "std::path::Path::read_dir",
        "std::path::Path::read_link",
        "tokio::fs::read",
        "tokio::fs::read_to_string",
        "tokio::fs::read_dir",
        "tokio::fs::read_link",
        "tokio::fs::File::open",
        "tokio::fs::OpenOptions::open",
    ] {
        assert!(bans.iter().any(|ban| ban == path), "{path} is not banned");
    }
    // `Debug` and `PartialEq` of a form event build or compare the typed text and cannot be
    // banned by path: only the readers of `forms.rs` and the handlers name `FormData`, and no
    // file formats or compares one. The shell has the same three files: its root hands the
    // form to its handlers, which read it through its `forms.rs`.
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "FormData")
            && !matches!(
                source.path.as_str(),
                "screens/first_run.rs"
                    | "screens/first_run/handlers.rs"
                    | "screens/first_run/forms.rs"
                    | "screens/shell.rs"
                    | "screens/shell/handlers.rs"
                    | "screens/shell/forms.rs"
            )
            && !source.path.starts_with("test_probes")
            && !source.path.contains("/tests/")
            && !source.path.ends_with("/tests.rs")
    });
    assert!(found.is_empty(), "FormData is named in {found:?}");
    for source in sources
        .iter()
        .filter(|source| has_word(&source.code, "FormData"))
    {
        for line in source.code.lines().filter(|line| line.contains("form")) {
            assert!(
                !line.contains("{form:?}") && !line.contains("{:?}"),
                "{}: {line}",
                source.path
            );
            assert!(
                !line.contains("form ==") && !line.contains("== form"),
                "{}: {line}",
                source.path
            );
        }
    }
}

#[test]
fn the_client_reads_the_environment_only_in_its_start_up_guard() {
    // Docs/security/desktop-client.md rule 36: a switch that exists will be set. The one read
    // of the client is the refusal of the switches of the webview; `SSLKEYLOGFILE` is read by
    // the platform crate, `MallocScribble` by the runtime copy.
    let sources = sources();
    let mut reads = Vec::new();
    for source in &sources {
        for line in source.code.lines() {
            if ["env::var", "var_os", "env!(", "option_env!", "env::vars"]
                .iter()
                .any(|needle| line.contains(needle))
            {
                reads.push(format!("{}: {}", source.path, line.trim()));
            }
        }
    }
    assert_eq!(
        reads,
        ["startup.rs: refuse_switches(|name| std::env::var_os(name))?;"]
    );
}

#[test]
fn the_client_launches_one_window() {
    let sources = sources();
    let launches: Vec<&str> = sources
        .iter()
        .flat_map(|source| {
            source
                .code
                .matches("launch_virtual_dom")
                .map(|_| source.path.as_str())
        })
        .collect();
    assert_eq!(launches, ["app.rs"]);
    for word in [
        "new_window",
        "launch_virtual_dom_blocking",
        "with_as_child_window",
    ] {
        let found = offenders(&sources, |source| source.code.contains(word));
        assert!(found.is_empty(), "{word} is in {found:?}");
    }
}

/// No inspector in the release binary (rule 9): the features the build resolves for the crates
/// that own the web inspector switch. `wry` compiles the switch (`developerExtrasEnabled`,
/// `setInspectable`) only under `debug_assertions` or its `devtools` feature; the copy of
/// `dioxus-desktop` sets `devtools = false` in every profile, and its own `devtools` feature
/// enables nothing.
#[test]
fn the_build_resolves_no_inspector_feature() {
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "-p",
            "pigeon-client",
            "-e",
            "normal,features",
            "--prefix",
            "none",
            "-f",
            "{p} [{f}]",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap_or_else(|error| panic!("cannot run cargo tree: {error}"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8_lossy(&output.stdout);
    let mut seen = Vec::new();
    for line in tree.lines() {
        let name = line.split(' ').next().unwrap_or_default();
        if !["wry", "dioxus-desktop", "dioxus"].contains(&name) || line.contains(" feature \"") {
            continue;
        }
        let features = line
            .rsplit_once('[')
            .map(|(_, rest)| {
                rest.trim_end_matches(']')
                    .trim_end_matches(" (*)")
                    .trim_end_matches(']')
            })
            .unwrap_or_default();
        for forbidden in ["devtools", "desktop", "logger"] {
            assert!(
                !features.split(',').any(|feature| feature == forbidden),
                "{name} resolves the feature {forbidden}: {line}"
            );
        }
        seen.push(name.to_owned());
    }
    for name in ["wry", "dioxus-desktop", "dioxus"] {
        assert!(
            seen.iter().any(|held| held == name),
            "{name} is not in the tree"
        );
    }
}

/// Where logs go (rules 32 and 33): the client installs no subscriber and no logger, so every
/// line of the runtime and of the libraries is dropped, and it opens no log file. The capped
/// subscriber of rule 33 replaces this when it is built (PS-1817).
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads the files of the crate it checks; the client itself reads no file (clippy.toml, form and read bans)"
)]
#[test]
fn the_client_installs_no_log_sink() {
    let sources = sources();
    for word in [
        "tracing_subscriber",
        "set_global_default",
        "set_default",
        "set_logger",
        "set_boxed_logger",
        "env_logger",
        "oslog",
        "syslog",
        "tracing_appender",
    ] {
        let found = offenders(&sources, |source| has_word(&source.code, word));
        assert!(found.is_empty(), "{word} is in {found:?}");
    }
    let manifest = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .unwrap_or_else(|error| panic!("cannot read the manifest: {error}"));
    for crate_name in [
        "tracing-subscriber",
        "env_logger",
        "tracing-appender",
        "oslog",
        "syslog",
    ] {
        assert!(
            !manifest
                .lines()
                .any(|line| line.trim_start().starts_with(crate_name)),
            "the client depends on {crate_name}"
        );
    }
}
