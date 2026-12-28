// SPDX-License-Identifier: AGPL-3.0-only
//! Rules of the client that are checked by reading its source.
//!
//! Each rule is a fact a reviewer would otherwise check by hand on every
//! change. The scan reads `src/**` and `assets/app.css` under the manifest
//! directory, with line comments taken out of the Rust files and block comments
//! out of the style sheet. It is lexical: it sees a word, not what the compiler
//! makes of it, so a rule names words that have no other use in this crate.

use std::path::{Path, PathBuf};

use pigeon_test_support::files;

/// The style sheet, as written.
const APP_CSS: &str = include_str!("../assets/app.css");

/// The lint configuration of the crate, as written.
const CLIPPY_TOML: &str = include_str!("../clippy.toml");

/// The property file of the Mac app, as written.
const INFO_PLIST: &str = include_str!("../macos/Info.plist");

/// The manifest of the crate, as written.
const MANIFEST: &str = include_str!("../Cargo.toml");

/// One Rust file of `src`: its path from `src`, with `/` between the parts,
/// its text as written, and its text without line comments.
struct Source {
    path: String,
    text: String,
    code: String,
}

/// Every `.rs` file under `src`.
fn sources() -> Vec<Source> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    assert!(files.len() > 20, "the scan found too few files: {files:?}");
    files
        .into_iter()
        .map(|file| {
            let text = files::read_to_string(&file)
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

fn collect(folder: &Path, files: &mut Vec<PathBuf>) {
    let entries = files::read_dir(folder)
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
fn style_sheet() -> String {
    let mut out = String::new();
    let mut rest = APP_CSS;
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
/// optional closing quote, then a colon that is not a path separator; or the
/// word alone in a list of attributes (`a { href }`), which sets it from a
/// variable of the same name.
fn sets_attribute(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = &code[..at];
        if before.chars().next_back().is_some_and(is_word_part) {
            return false;
        }
        let after = &code[at + name.len()..];
        let rest = after.trim_start_matches('"').trim_start();
        let valued = rest.starts_with(':') && !rest.starts_with("::");
        let alone =
            before.trim_end().ends_with(['{', ',']) && after.trim_start().starts_with([',', '}']);
        valued || alone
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
/// client listens for are a closed list: the six in [`ALLOWED_EVENTS`].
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
const ALLOWED_EVENTS: [&str; 6] = [
    "onsubmit",
    "ontoggle",
    "oncopy",
    "oncut",
    "onkeydown",
    "onvisible",
];

/// The one file that may set `onkeydown`: the dialog and the Escape scope. The
/// page script of the copy sends only the Escape key, and this is where Escape
/// is heard.
const KEY_DOWN_FILE: &str = "components/dialog.rs";

/// The one file that may set `onvisible`: the end mark of a conversation and
/// the empty mark of its message field, two empty elements that each read one
/// yes or no from the event.
const VISIBLE_FILE: &str = "components/end_mark.rs";

/// The kinds of event that one file may listen for, and that file.
const HELD_EVENTS: [(&str, &str); 2] = [("onkeydown", KEY_DOWN_FILE), ("onvisible", VISIBLE_FILE)];

/// The files of `sources` that set `name` and are not `file`.
fn set_outside<'a>(sources: &'a [Source], name: &str, file: &str) -> Vec<&'a str> {
    offenders(sources, |source| {
        source.path != file && sets_attribute(&source.code, name)
    })
}

#[test]
fn the_client_listens_only_for_submit_toggle_copy_cut_the_key_of_a_dialog_and_the_end_mark() {
    let sources = sources();
    for name in EVENT_ATTRIBUTES {
        if ALLOWED_EVENTS.contains(name) {
            continue;
        }
        let found = offenders(&sources, |source| sets_attribute(&source.code, name));
        assert!(found.is_empty(), "{name} is set in {found:?}");
    }
    for (name, file) in HELD_EVENTS {
        let found = set_outside(&sources, name, file);
        assert!(found.is_empty(), "{name} is set in {found:?}");
    }
}

/// A source of the client with the text `code`.
fn planted(path: &str, code: &str) -> Source {
    Source {
        path: path.to_owned(),
        text: code.to_owned(),
        code: code.to_owned(),
    }
}

#[test]
fn a_held_event_planted_in_a_screen_fails_the_rule_and_its_own_file_may_hold_it() {
    // The control of the rule above: the scan sees such a listener where it is
    // not allowed, and lets its one file have it.
    for (name, file) in HELD_EVENTS {
        let line = format!("div {{ {name}: move |event| {{ event.stop_propagation(); }} }}");
        for path in [
            "screens/shell/planted.rs",
            "screens/first_run/planted.rs",
            "components/field.rs",
        ] {
            let sources = [planted(path, &line)];
            assert_eq!(set_outside(&sources, name, file), [path], "{name}");
        }
        assert_eq!(
            set_outside(&[planted(file, &line)], name, file),
            Vec::<&str>::new()
        );
        assert!(
            sources()
                .iter()
                .any(|source| source.path == file && sets_attribute(&source.code, name)),
            "{file} no longer sets {name}, so the rule above checks nothing"
        );
    }
}

/// The script the page runs in the webview, from the vendored copy of the
/// interpreter: the compiled script, and the TypeScript it is made from.
const NATIVE_SCRIPT: &str = include_str!("../../../vendor/dioxus-interpreter-js/src/js/native.js");
const NATIVE_SOURCE: &str = include_str!("../../../vendor/dioxus-interpreter-js/src/ts/native.ts");

/// `true` when `handler`, the text of `handleEvent` from its definition on,
/// starts with `check` and serializes the event only after it: every key
/// event but Escape ends before any request. White space does not matter.
fn drops_every_key_but_escape(handler: &str, check: &str) -> bool {
    let handler = squeezed(handler);
    let check = squeezed(check);
    let Some((_, body)) = handler.split_once('{') else {
        return false;
    };
    body.starts_with(&check)
        && body
            .find("serializeEvent(")
            .is_some_and(|at| at >= check.len())
}

/// The text of `script` from the definition `definition` of `handleEvent` on.
fn from_definition<'a>(script: &'a str, definition: &str) -> &'a str {
    let at = script
        .find(definition)
        .unwrap_or_else(|| panic!("no {definition} in the script"));
    &script[at..]
}

/// What the compiled script and the TypeScript source start `handleEvent`
/// with, and where each defines it.
const COMPILED_DEFINITION: &str = "handleEvent(event,name,bubbles){";
const COMPILED_CHECK: &str = "if(event instanceof KeyboardEvent&&event.key!==\"Escape\")return;";
const SOURCE_DEFINITION: &str = "handleEvent(event: Event, name: string, bubbles: boolean) {";
const SOURCE_CHECK: &str =
    "if (event instanceof KeyboardEvent && event.key !== \"Escape\") { return; }";

#[test]
fn the_page_script_sends_no_key_but_escape() {
    // Why: the listeners of a bubbling event sit on the root, so a key listener
    // of the dialog or of an Escape scope would carry every key typed in a
    // secret field (rule 15 of the security rules of the desktop client).
    let compiled = from_definition(NATIVE_SCRIPT, COMPILED_DEFINITION);
    assert!(drops_every_key_but_escape(compiled, COMPILED_CHECK));
    let source = NATIVE_SOURCE
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let typed = from_definition(&source, SOURCE_DEFINITION);
    assert!(drops_every_key_but_escape(typed, SOURCE_CHECK));
}

#[test]
fn a_page_script_that_lets_another_key_through_fails_the_rule() {
    // The control of the rule above: three scripts that send a key they must
    // not, and the one that does not.
    let sends = "handleEvent(event,name,bubbles){let target=event.target,contents=serializeEvent(event,target);}";
    assert!(
        !drops_every_key_but_escape(sends, COMPILED_CHECK),
        "no check"
    );
    let late = "handleEvent(event,name,bubbles){let contents=serializeEvent(event,target);if(event instanceof KeyboardEvent&&event.key!==\"Escape\")return;}";
    assert!(
        !drops_every_key_but_escape(late, COMPILED_CHECK),
        "check after serialize"
    );
    let enter = "handleEvent(event,name,bubbles){if(event instanceof KeyboardEvent&&event.key!==\"Enter\")return;let contents=serializeEvent(event,target);}";
    assert!(
        !drops_every_key_but_escape(enter, COMPILED_CHECK),
        "another key"
    );
    let good = "handleEvent(event,name,bubbles){if(event instanceof KeyboardEvent&&event.key!==\"Escape\")return;let contents=serializeEvent(event,target);}";
    assert!(
        drops_every_key_but_escape(good, COMPILED_CHECK),
        "the control passes"
    );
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
        "href is the link of the three style sheets"
    );
    let images = offenders(&sources, |source| sets_attribute(&source.code, "src"));
    assert_eq!(images, ["components/logo.rs"], "src is the embedded logo");
    for name in ["srcset", "action", "formaction", "ping", "poster"] {
        let found = offenders(&sources, |source| sets_attribute(&source.code, name));
        assert!(found.is_empty(), "{name} is set in {found:?}");
    }
}

#[test]
fn an_address_planted_with_the_name_alone_fails_the_rule() {
    // The control of the rule above, for the short form of an attribute.
    let line = "let href = bio.text(); rsx! { a { href } }";
    let sources = [planted("screens/shell/planted.rs", line)];
    let found = offenders(&sources, |source| sets_attribute(&source.code, "href"));
    assert_eq!(found, ["screens/shell/planted.rs"]);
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
            "text.rs",
        ]
        .contains(&path)
        || path.starts_with("secret/")
        || path.starts_with("driver/")
        || path.starts_with("shell_driver/")
        || path.starts_with("args/")
        || path.starts_with("card/")
        || path.starts_with("text/")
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
        "RowKey::new(",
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
fn a_page_of_the_stored_contact_list_is_read_in_the_backend_and_nowhere_else() {
    // A page of the library names the contacts of the person and has no `Debug` or `Clone`: the
    // backend turns each row into a line of the client at once, so no model, screen or port
    // type holds a page, a row or a cursor of the library.
    let sources = sources();
    for name in [
        "contact_list(",
        "ContactListPage",
        "ContactRow",
        "ContactTrustState",
        "ContactListCursor",
    ] {
        let found = offenders(&sources, |source| {
            source.code.contains(name) && !source.path.starts_with("backend/chat/")
        });
        assert!(found.is_empty(), "{name} is named in {found:?}");
    }
    let found = offenders(&sources, |source| {
        source.code.contains("contact_list(") && source.path != "backend/chat/list.rs"
    });
    assert!(found.is_empty(), "the list is read in {found:?}");
}

#[test]
fn no_card_is_made_of_a_contact_and_every_contact_is_written_to_at_its_target() {
    // A card made on this device from a contact never reaches send, accept or
    // resend_queued, and no card is a target. Every call to the nodes of a contact takes the
    // target the library makes of it, asked for in one place, the send file. The conversation
    // sends and resends in that place too.
    let sources = sources();
    let talk = "backend/chat/talk.rs";
    let found = offenders(&sources, |source| {
        source.code.contains("target_of_contact") && source.path != talk
    });
    assert!(found.is_empty(), "target_of_contact is named in {found:?}");
    let found = offenders(&sources, |source| {
        source.code.contains("MessagingTarget") && source.path != talk
    });
    assert!(found.is_empty(), "a messaging target is named in {found:?}");
    let found = offenders(&sources, |source| {
        squeezed(&source.code).contains("MessagingTarget::from(")
    });
    assert!(found.is_empty(), "a card is made a target in {found:?}");
    let found = offenders(&sources, |source| source.code.contains("ContactCard::new("));
    assert!(found.is_empty(), "a contact card is made in {found:?}");
    let found = offenders(&sources, |source| {
        source.path.starts_with("backend/chat") && squeezed(&source.code).contains(".send(&")
    });
    assert!(found.is_empty(), ".send(& is called in {found:?}");
    // A message request is accepted in one file, which reads the state of its sender first.
    let found = offenders(&sources, accepts_out_of_place);
    assert!(found.is_empty(), ".accept( is called in {found:?}");
    assert!(
        sources
            .iter()
            .any(|source| source.path == REQUEST_ACCEPTER
                && squeezed(&source.code).contains(".accept(")),
        ".accept( is not in {REQUEST_ACCEPTER}"
    );
    for call in [
        "handle.send(",
        "handle.send_unsent(",
        "handle.keep_text(",
        ".resend_queued(",
    ] {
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
    assert!(
        !talk_code.contains("ContactCard::new("),
        "{talk} names ContactCard::new"
    );
    assert!(
        talk_code.contains(".target_of_contact(account,roles)"),
        "{talk} asks for no target"
    );
}

/// The message requests, the one place of the backend that accepts one.
const REQUEST_ACCEPTER: &str = "backend/chat/requests.rs";

/// `true` when `source` is a backend file of the chats that accepts a message
/// request and is not the one that may.
fn accepts_out_of_place(source: &Source) -> bool {
    source.path.starts_with("backend/chat")
        && squeezed(&source.code).contains(".accept(")
        && source.path != REQUEST_ACCEPTER
}

#[test]
fn a_request_accepted_in_a_second_file_is_found_and_the_one_home_is_not() {
    // The control of the rule above: the same call in any other file is an offender.
    let source = |path: &str, code: &str| Source {
        path: path.to_owned(),
        text: code.to_owned(),
        code: code.to_owned(),
    };
    let planted = "session.handle.message_requests().accept(&target, None, now).await";
    for path in [
        "backend/chat.rs",
        "backend/chat/talk.rs",
        "backend/chat/inbox.rs",
        "backend/chat/requests/tests.rs",
        "backend/chat/requests/accept.rs",
    ] {
        assert!(accepts_out_of_place(&source(path, planted)), "{path}");
        assert!(
            accepts_out_of_place(&source(path, "requests\n    . accept (&target)")),
            "{path}"
        );
        assert!(!accepts_out_of_place(&source(
            path,
            "requests.delete(&target)"
        )));
    }
    assert!(!accepts_out_of_place(&source(REQUEST_ACCEPTER, planted)));
}

#[test]
fn each_call_of_the_add_flow_has_one_home_in_the_backend() {
    // A pasted card text is read by the library in one place, the own card is made in one, the
    // confirm and the fetch of a profile take a target in one, the account held for the bytes of a
    // card or of an entry is asked for in one, and a typed number reaches the library in one.
    let sources = sources();
    for (call, home) in [
        ("ContactCard::from_text(", "backend/chat/adding.rs"),
        (".contact_card(", "backend/chat/adding.rs"),
        (".search_usernames(", "backend/chat/adding.rs"),
        (".add_contact(", "backend/chat/adding.rs"),
        (".add_contact_from_entry(", "backend/chat/adding.rs"),
        (".held_account_of_claim(", "backend/chat/list.rs"),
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

/// The one line by which `text/names.rs` names the account library: a pure rule
/// over one character, with no handle and no state.
const BLANK_RULE: &str = "use pigeon_sdk::draws_nothing;";

/// `true` for a file that names the account library and may not: every file but
/// the backend and the guards. `text/names.rs` may hold [`BLANK_RULE`] and no
/// second mention of the library.
fn names_the_library_out_of_place(source: &Source) -> bool {
    let code = if source.path == "text/names.rs" {
        source.code.replacen(BLANK_RULE, "", 1)
    } else {
        source.code.clone()
    };
    has_word(&code, "pigeon_sdk")
        && !source.path.starts_with("backend/")
        && source.path != "backend.rs"
        && source.path != "startup.rs"
}

#[test]
fn the_account_library_is_named_only_by_the_backend_the_guards_and_the_rule_of_a_blank_name() {
    let sources = sources();
    let found = offenders(&sources, names_the_library_out_of_place);
    assert!(found.is_empty(), "pigeon_sdk is named in {found:?}");
}

#[test]
fn a_second_item_of_the_library_beside_the_rule_of_a_blank_name_is_found() {
    let names = "text/names.rs";
    let allowed = planted(names, BLANK_RULE);
    assert!(!names_the_library_out_of_place(&allowed));
    for code in [
        format!("{BLANK_RULE}\nuse pigeon_sdk::Handle;\n"),
        format!("{BLANK_RULE}\n{BLANK_RULE}\n"),
        format!("{BLANK_RULE}\nfn hex() {{ pigeon_sdk::lowercase_hex(&[]); }}\n"),
        "use pigeon_sdk::{Handle, draws_nothing};\n".to_owned(),
        "use pigeon_sdk::*;\n".to_owned(),
    ] {
        let source = planted(names, &code);
        assert!(names_the_library_out_of_place(&source), "{code}");
    }
    // The line is allowed in that one file.
    for path in ["text/shell.rs", "port/chat.rs", "components/avatar.rs"] {
        let source = planted(path, BLANK_RULE);
        assert!(names_the_library_out_of_place(&source), "{path}");
    }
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
const SECRET_HOLDERS: [&str; 6] = [
    "SecretText",
    "PasswordEntry",
    "ChangeEntry",
    "Carried",
    "ShellCarried",
    "Asked",
];

#[test]
fn the_text_of_a_secret_is_read_only_by_the_backend() {
    // `SecretText` gives its text through these three calls and no other. The
    // scan cannot tell whose `as_str()` a call is, so a file that names a
    // type that holds a secret makes none of these calls on anything.
    let sources = sources();
    for call in ["as_bytes()", "as_str()", "wiping_text()"] {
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

/// The words that bring serialization into a file: the derive or the trait, the
/// library and its two companions.
const SERIALIZATION_WORDS: [&str; 4] = ["Serialize", "serde", "serde_json", "serde_derive"];

/// `true` when `code` names serialization.
fn names_serialization(code: &str) -> bool {
    SERIALIZATION_WORDS.iter().any(|word| has_word(code, word))
}

/// `true` when a manifest line declares a dependency on a serialization crate.
fn declares_serialization(line: &str) -> bool {
    let line = line.trim_start();
    SERIALIZATION_WORDS
        .iter()
        .any(|word| line.starts_with(&format!("{word} ")) || line.starts_with(&format!("{word}=")))
}

#[test]
fn the_client_serializes_nothing_so_no_secret_can_be_serialized() {
    // The secret holders derive no `Serialize` and the crate has no serializer
    // to derive it from: a later `serde` edge or derive turns this rule red.
    let sources = sources();
    let found = offenders(&sources, |source| names_serialization(&source.code));
    assert!(found.is_empty(), "serialization is named in {found:?}");
    assert!(
        !MANIFEST.lines().any(declares_serialization),
        "the client depends on a serialization crate"
    );
}

#[test]
fn the_serialization_rule_sees_a_derive_a_path_an_impl_and_a_manifest_line() {
    assert!(names_serialization("#[derive(Serialize)]"));
    assert!(names_serialization("use serde::Serialize;"));
    assert!(names_serialization("impl Serialize for Carried {}"));
    assert!(names_serialization("use dioxus::re::serde_json;"));
    assert!(!names_serialization("struct SerializedFormData;"));
    assert!(declares_serialization("serde = { version = \"1\" }"));
    assert!(declares_serialization("serde_json = \"1\""));
    assert!(declares_serialization("serde={ workspace = true }"));
    // The `toml` line names the feature `serde`, not a dependency on it.
    assert!(!declares_serialization(
        "toml = { version = \"1\", features = [\"serde\"] }"
    ));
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
    // It is no context value: the root gives the context the two callbacks of
    // the flow and the memory of the focus of its dialogs, and nothing asks the
    // context for the place.
    let root = sources
        .iter()
        .find(|source| source.path == "screens/first_run.rs")
        .unwrap_or_else(|| panic!("the root of the flow is not a file of the client"));
    assert_eq!(root.code.matches("use_context_provider(").count(), 2);
    assert!(root.code.contains("use_context_provider(|| flow)"));
    assert!(root.code.contains("use_context_provider(|| focus)"));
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
    let guards = place("secure_start()");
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
        "if let Err(error) = dioxus_desktop::scribble_freed_memory() {\n        return refuse(&StartRefusal::Allocator(error), None);\n    }",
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
fn an_attribute_is_seen_as_a_name_as_a_quoted_name_and_alone() {
    assert!(sets_attribute("button { onclick: move |_| {} }", "onclick"));
    assert!(sets_attribute("button { \"onclick\": \"x()\" }", "onclick"));
    assert!(sets_attribute("div { style : \"color: red\" }", "style"));
    assert!(sets_attribute("a { href }", "href"));
    assert!(sets_attribute("a { class: \"x\",\n    href,\n}", "href"));
    assert!(sets_attribute("a { href, \"text\" }", "href"));
    assert!(!sets_attribute("a { href_of }", "href"));
    assert!(!sets_attribute("a { {href(page)} }", "href"));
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

/// The paths of the hand-written block of `clippy.toml` named `block` (its markers read
/// `# ---- <block> bans: begin` and `# ---- <block> bans: end ----`).
fn block_bans(block: &str) -> Vec<String> {
    let begin = format!("# ---- {block} bans: begin");
    let end = format!("# ---- {block} bans: end ----");
    let text = CLIPPY_TOML;
    let start = text
        .find(&begin)
        .unwrap_or_else(|| panic!("the {block} block begins"));
    let stop = text
        .find(&end)
        .unwrap_or_else(|| panic!("the {block} block ends"));
    text[start..stop]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("{ path = \""))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_webview_block_bans_every_switch_the_client_must_not_flip() {
    let bans = block_bans("webview");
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
        "dioxus_desktop::Config::with_exits_when_last_window_closes",
        "dioxus_desktop::Config::with_close_behaviour",
        "dioxus_desktop::DesktopService::set_close_behavior",
    ] {
        assert!(bans.iter().any(|ban| ban == path), "{path} is not banned");
    }
}

/// The paths banned below the crate-specific marker of `clippy.toml`.
fn crate_bans() -> Vec<String> {
    let text = CLIPPY_TOML;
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
fn the_card_constructor_is_banned_by_path_and_no_call_is_allowed_by_a_suppression() {
    // The client builds no contact card, by the resolved path, so a rebound name or a call
    // in the form `ContactCard::new(..)` of another path cannot slip past a text pattern.
    // The send family takes a typed target, so no call of it needs a suppression either.
    let bans = crate_bans();
    assert!(
        bans.iter()
            .any(|ban| ban == "pigeon_sdk::contact_card::ContactCard::new"),
        "ContactCard::new is not banned"
    );
    assert!(
        bans.iter()
            .any(|ban| ban == "pigeon_sdk::contact_card::ContactCard::decode"),
        "ContactCard::decode is not banned: a card is read from its text only"
    );
    let sources = sources();
    let found = offenders(&sources, |source| {
        squeezed(&source.code).contains("clippy::disallowed_methods")
    });
    assert!(found.is_empty(), "a banned call is allowed in {found:?}");
}

#[test]
fn the_exit_ban_is_a_crate_entry() {
    // The exit rule is held by the compiler's lint, below the crate marker, not by prose.
    assert_eq!(block_bans("exit"), ["std::process::exit"]);
    assert!(
        crate_bans().iter().any(|ban| ban == "std::process::exit"),
        "std::process::exit is not below the crate marker of disallowed-methods"
    );
}

#[test]
fn the_opening_bans_are_crate_entries() {
    // Every way to open a profile or to start a session that does not read the state of the
    // first publication. A row that goes away fails here; a path that names nothing fails the
    // test of the workspace configuration in `tools/guards/tests/clippy_bans.rs`.
    let bans = [
        "pigeon_sdk::handle::Handle::spawn",
        "pigeon_sdk::messenger::Messenger::new",
        "pigeon_sdk::profile::Profile::open_existing_in",
        "pigeon_sdk::profile::Profile::open_existing_anyway_in",
        "pigeon_sdk::profile::Profile::open_or_create",
        "pigeon_sdk::profile::Profile::open_or_create_in",
        "pigeon_sdk::profile::Profile::open_or_create_as_device_in",
    ];
    assert_eq!(block_bans("opening"), bans);
    let below_the_marker = crate_bans();
    for ban in bans {
        assert!(
            below_the_marker.iter().any(|row| row == ban),
            "{ban} is not below the crate marker of disallowed-methods"
        );
    }
}

/// A folder of this test run under the build's own test folder, made empty and removed with
/// the guard. It is made by hand so that this test unit loads no crate of the random generator.
struct ProbeFolder(PathBuf);

impl ProbeFolder {
    fn new() -> Self {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("exit-ban-probe-{}-{number}", std::process::id()));
        // A folder left by a killed run with the same process number must not stay.
        let _ = files::remove_dir_all(&path);
        files::create_dir_all(&path)
            .unwrap_or_else(|error| panic!("no probe folder {}: {error}", path.display()));
        Self(path)
    }
}

impl Drop for ProbeFolder {
    fn drop(&mut self) {
        let _ = files::remove_dir_all(&self.0);
    }
}

/// What clippy says about a one-file crate whose `main.rs` is `main_source`, under the
/// `clippy.toml` of this crate.
fn clippy_report_of(main_source: &str) -> String {
    let folder = ProbeFolder::new();
    let crate_dir = folder.0.as_path();
    files::create_dir(crate_dir.join("src"))
        .unwrap_or_else(|error| panic!("no source folder: {error}"));
    // The empty `[workspace]` table keeps the probe out of any workspace above the folder.
    for (name, text) in [
        (
            "Cargo.toml",
            "[package]\nname = \"exit-ban-probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n"
                .to_owned(),
        ),
        ("clippy.toml", CLIPPY_TOML.to_owned()),
        ("src/main.rs", main_source.to_owned()),
    ] {
        files::write(crate_dir.join(name), text)
            .unwrap_or_else(|error| panic!("cannot write {name}: {error}"));
    }
    let output = std::process::Command::new(env!("CARGO"))
        .args(["clippy", "--offline", "--color", "never"])
        .current_dir(crate_dir)
        .env("CARGO_TARGET_DIR", crate_dir.join("target"))
        .output()
        .unwrap_or_else(|error| panic!("cannot run cargo clippy: {error}"));
    let report = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        report.contains("Finished") || report.contains("disallowed"),
        "clippy did not run over the probe: {report}"
    );
    report
}

/// How clippy names a call of `std::process::exit` that the entry refuses.
const EXIT_REFUSAL: &str = "use of a disallowed method `std::process::exit`";

/// Every spelling of a call of `std::process::exit` that the entry must refuse, each a whole
/// `main.rs`: the full path, a `use ... as` rename, the module path after `use std::process`,
/// and the function taken as a value.
const EXIT_SPELLINGS: [(&str, &str); 4] = [
    ("full path", "fn main() {\n    std::process::exit(0);\n}\n"),
    (
        "use as rename",
        "use std::process::exit as leave;\n\nfn main() {\n    leave(0);\n}\n",
    ),
    (
        "module path",
        "use std::process;\n\nfn main() {\n    process::exit(0);\n}\n",
    ),
    (
        "function value",
        "fn main() {\n    let leave: fn(i32) -> ! = std::process::exit;\n    leave(0);\n}\n",
    ),
];

#[test]
fn a_process_exit_is_refused_by_clippy_in_every_spelling() {
    // Negative control of the exit entry: clippy resolves the name by its definition, so each
    // spelling is named once; an entry that names nothing reachable shows here.
    for (spelling, source) in EXIT_SPELLINGS {
        let report = clippy_report_of(source);
        assert_eq!(
            report.matches(EXIT_REFUSAL).count(),
            1,
            "{spelling}: {report}"
        );
        assert!(
            report.contains("SQLCipher and OpenSSL"),
            "{spelling}: {report}"
        );
    }
}

#[test]
fn a_main_that_only_returns_is_not_refused_by_clippy() {
    // The positive twin of the control above: same crate, same file, no call.
    let report =
        clippy_report_of("fn main() {\n    let _code = std::process::ExitCode::SUCCESS;\n}\n");
    assert!(!report.contains("disallowed method"), "{report}");
}

#[test]
fn the_form_and_read_bans_hold_every_accessor() {
    // Every accessor of a form event that builds an unwiped String of the typed text, and
    // every read of a file. `values()` stays: its copy goes into a wiping SecretText.
    let bans = block_bans("form and read");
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
    ] {
        assert!(bans.iter().any(|ban| ban == path), "{path} is not banned");
    }
    // `Debug` and `PartialEq` of a form event build or compare the typed text and cannot be
    // banned by path: only the readers of `forms.rs` and the handlers name `FormData`, and no
    // file formats or compares one. The shell has the same three files: its root hands the
    // form to its handlers, which read it through its `forms.rs`. The root of a removed device
    // has one form, with a password, and reads it through the `forms.rs` of the first run.
    let sources = sources();
    let found = offenders(&sources, |source| {
        has_word(&source.code, "FormData")
            && !matches!(
                source.path.as_str(),
                "screens/first_run.rs"
                    | "screens/first_run/handlers.rs"
                    | "screens/first_run/forms.rs"
                    | "screens/removed.rs"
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
    // Docs/security/desktop-client.md rule 36: a switch that exists will be set. The reads of
    // the client are the refusal of the switches of the webview and the locale of the start,
    // both in `startup.rs`; `SSLKEYLOGFILE` is read by the platform crate, `MallocScribble` by
    // the runtime copy.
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
    // The second read is the locale of the system, which picks the start language among
    // the ones the client ships; it is never shown, kept or sent.
    assert_eq!(
        reads,
        [
            "startup.rs: refuse_switches(|name| std::env::var_os(name))?;",
            "startup.rs: start_language_from(saved, |name| std::env::var(name).ok())",
        ]
    );
}

/// The files that read, check and write the settings of a profile. No other
/// file holds a rule of the settings file.
const SETTINGS_FILES: [&str; 2] = ["model/settings.rs", "backend/settings.rs"];

/// The lines of `code` that name a `cfg` and are not the one declaration of
/// the unit tests of the file (`#[cfg(test)]` directly before `mod tests;`).
fn conditional_lines(code: &str) -> Vec<String> {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("cfg"))
        .filter(|(at, line)| {
            let declares_tests =
                **line == "#[cfg(test)]" && lines.get(at + 1) == Some(&"mod tests;");
            !declares_tests
        })
        .map(|(_, line)| (*line).to_owned())
        .collect()
}

#[test]
fn no_setting_is_set_by_the_environment_or_by_a_test_only_path() {
    // Docs/security/desktop-client.md rule 21: no environment variable sets or overrides a
    // setting, and no build that exists only for tests gives a value another one would not.
    // The environment reads of the whole client are pinned by the rule above; here the files
    // of the settings hold no conditional compilation but the declaration of their tests.
    let sources = sources();
    for path in SETTINGS_FILES {
        let source = sources
            .iter()
            .find(|source| source.path == path)
            .unwrap_or_else(|| panic!("{path} is not in the scan"));
        assert_eq!(
            conditional_lines(&source.code),
            Vec::<String>::new(),
            "{path}"
        );
        assert!(
            source.code.contains("#[cfg(test)]\nmod tests;"),
            "{path} no longer declares its tests the one way the scan knows"
        );
    }
}

#[test]
fn a_test_only_path_in_the_settings_is_found_and_the_declaration_of_the_tests_is_not() {
    // The control of the rule above, on planted text.
    let declaration = "fn load() {}\n\n#[cfg(test)]\nmod tests;\n";
    assert_eq!(conditional_lines(declaration), Vec::<String>::new());
    for planted in [
        "#[cfg(test)]\nfn default_budget() -> u32 { 5 }\n",
        "#[cfg(test)]\nmod tests;\n#[cfg(test)]\nconst PAGE: u32 = 5;\n",
        "let page = if cfg!(test) { 5 } else { 50 };\n",
        "#[cfg_attr(test, derive(Default))]\nstruct Settings;\n",
        "#[cfg(not(test))]\nfn size() -> u32 { 50 }\n",
        "#[cfg(test)]\n\nmod tests;\n",
    ] {
        assert!(!conditional_lines(planted).is_empty(), "{planted:?}");
    }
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

/// `true` when the source `path` is the log set-up: `logging.rs` and its tests.
fn is_log_setup(path: &str) -> bool {
    path == "logging.rs" || path.starts_with("logging/")
}

/// `true` when `source` names the subscriber crate outside the log set-up, or
/// installs the global subscriber outside `main.rs`.
fn names_a_log_sink_out_of_place(source: &Source) -> bool {
    (!is_log_setup(&source.path) && has_word(&source.code, "tracing_subscriber"))
        || (source.path != "main.rs" && has_word(&source.code, "set_global_default"))
}

/// Where logs go (rules 32 and 33): the one subscriber is built in `logging.rs`
/// and installed in `main.rs`, over stderr, so no other module names the
/// subscriber crate or installs a subscriber. The other sinks are held by
/// `deny.toml` (the crates) and `clippy.toml` (the calls that install a
/// subscriber or a logger). This test holds the two rules a ban cannot: a ban
/// on `tracing::subscriber::set_global_default` would also refuse `main.rs`,
/// because the workspace forbids silencing a ban, and the subscriber crate
/// cannot be banned because `logging.rs` builds the subscriber with it.
#[test]
fn the_subscriber_is_built_in_the_log_set_up_and_installed_in_main() {
    let sources = sources();
    let found = offenders(&sources, names_a_log_sink_out_of_place);
    assert!(found.is_empty(), "a log sink is named in {found:?}");
}

#[test]
fn the_log_rule_sees_a_subscriber_named_outside_its_module() {
    let planted = |path: &str, code: &str| Source {
        path: path.to_owned(),
        text: code.to_owned(),
        code: code.to_owned(),
    };
    for (path, code) in [
        ("screens/shell.rs", "use tracing_subscriber::fmt;"),
        (
            "app.rs",
            "tracing::subscriber::set_global_default(subscriber);",
        ),
        // Each allowed place does not allow the other's word.
        ("main.rs", "use tracing_subscriber::fmt;"),
        (
            "logging.rs",
            "tracing::subscriber::set_global_default(subscriber);",
        ),
    ] {
        assert!(
            names_a_log_sink_out_of_place(&planted(path, code)),
            "{path}: {code}"
        );
    }
    // The places that are allowed: the log set-up names its crate and `main.rs`
    // installs the one subscriber.
    for (path, code) in [
        ("logging.rs", "use tracing_subscriber::fmt;"),
        (
            "logging/tests.rs",
            "use tracing_subscriber::fmt::MakeWriter;",
        ),
        (
            "main.rs",
            "tracing::subscriber::set_global_default(subscriber)",
        ),
        ("main.rs", "let logging = logging::subscriber(stderr);"),
    ] {
        assert!(
            !names_a_log_sink_out_of_place(&planted(path, code)),
            "{path}: {code}"
        );
    }
}

/// The keys of a property file with which macOS may end the app at once, with no
/// close of the account.
const ENDS_WITH_NO_CLOSE: [&str; 2] = [
    "NSSupportsSuddenTermination",
    "NSSupportsAutomaticTermination",
];

/// The keys of [`ENDS_WITH_NO_CLOSE`] that the property file `plist` does not
/// set to false. Block comments are no part of the file.
fn ends_with_no_close(plist: &str) -> Vec<&'static str> {
    let mut text = String::new();
    let mut rest = plist;
    while let Some((before, comment)) = rest.split_once("<!--") {
        text.push_str(before);
        rest = comment.split_once("-->").map_or("", |(_, after)| after);
    }
    text.push_str(rest);
    ENDS_WITH_NO_CLOSE
        .into_iter()
        .filter(|key| {
            text.split_once(&format!("<key>{key}</key>"))
                .is_some_and(|(_, value)| !value.trim_start().starts_with("<false/>"))
        })
        .collect()
}

#[test]
fn macos_never_ends_the_app_without_its_ordered_close() {
    assert!(INFO_PLIST.contains("<key>CFBundleIdentifier</key>"));
    assert_eq!(ends_with_no_close(INFO_PLIST), [] as [&str; 0]);
}

#[test]
fn a_property_file_that_lets_macos_end_the_app_is_found() {
    for key in ENDS_WITH_NO_CLOSE {
        let with = |value: &str| {
            let planted = format!("<key>{key}</key>\n\t{value}\n</dict>");
            let plist = INFO_PLIST.replacen("</dict>", &planted, 1);
            assert_ne!(plist, INFO_PLIST);
            ends_with_no_close(&plist)
        };
        assert_eq!(with("<true/>"), [key]);
        assert_eq!(with("<true></true>"), [key]);
        assert_eq!(with("<false/>"), [] as [&str; 0]);
        assert_eq!(with("<!-- not set --><true/>"), [key]);
    }
}
