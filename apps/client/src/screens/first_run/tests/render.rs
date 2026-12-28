// SPDX-License-Identifier: AGPL-3.0-only
//! Render tests of the first-run flow: every state, and every variant that
//! changes what a state shows. The texts are those of `strings`; a test names
//! the text it expects by its constant, and the frame around it by its markup.

use std::collections::BTreeSet;

use super::{
    CHARACTER_SEVEN, CREATE_FAULTS, LEFTOVERS, NAMES_FAULTS, NODE, NUMBER, PUBLISH_FAULTS, Run,
    SEED_FAULTS, SEED_HISTORIES, SESSION_FAULTS, TIERS, UNSENDABLE, check, create_failed, created,
    entry, every_state, gate, names, node_fault, node_form, node_reached, node_step,
    not_all_removed, not_confirmed, opened, other_address, protect, protect_notices,
    protect_without_key_store, ready, ready_at, ready_named, say, unfinished_states, unsendable,
    with_node,
};
use crate::app::{ASSETS, STYLESHEET_PATH};
use crate::model::first_run::finishing::{WayOn, can_start_again, offers_lower_tier, way_on};
use crate::model::first_run::strings::{self, NotBuilt, Notice, Tone};
use crate::model::first_run::{
    CameFrom, CheckNotes, Existing, Finishing, MismatchStep, Names, NamesPhase, NamesProgress,
    NodeFor, NodePhase, NodeStep, Protect, ProtectForm, ProtectNotice, ReadyFor, ReadyPhase,
    Restore, Reveal, SeedGate, SeedHistory, SeedShown, Session, Setup, Stage, Welcome,
};
use crate::model::shell::strings::username::held_chip;
use crate::model::username_words;
use crate::port::chat::Findable;
use crate::port::doubles::chat::own_name;
use crate::port::doubles::{
    PLANTED_CHECK_LETTERS, PLANTED_NODE_ID, Script, different_node, group, node_address,
    reached_node,
};
use crate::port::first_run::{
    CreateFault, IdOrigin, LowerTierChoice, MemorySize, NamesFault, NodeId, NodeRefusal,
    OpenAppFault, ProtectRefusal, PublishFault, ReachedNode, RestoreFault, RestoreLeft, Tier,
    Unsendable,
};
use crate::port::username::{NameRefused, NodeFault, TypedName, UsernameFault};
use crate::screens::first_run::handlers::Control;
use crate::secret::PasswordRefusal;
use crate::test_probes::{
    Region, assert_takes_nothing_from_outside, classes_of, declarations, escaped, has_rule_for,
    marked_parts, regions_of, rule_body, without_comments,
};
use crate::text::first_run as keys;
use crate::text::look::Line;
use crate::text::shell::account::HANDLE_LABEL;
use crate::text::username::page::FULL_LABEL;
use crate::text::{Language, Texts};

/// The markup of the flow at `stage` with `session`.
fn draw(stage: Stage, session: Session) -> String {
    Run::at(stage, session).html()
}

/// [`draw`] in `language`.
fn draw_in(language: Language, stage: Stage, session: Session) -> String {
    let catalogue = crate::test_probes::catalogue().0;
    Run::in_language(stage, session, Script::all_good(), catalogue, language).html()
}

/// How the markup of the flow starts: its root and the top row.
const TOP: &str = "<div id=\"first-run\" class=\"flow\"><div class=\"top-row\">";

/// Where the top row ends and the room of the screen starts: the development
/// notice closes, then the top row, then the stage and its window open.
const ROOM: &str = "</p></div><div class=\"stage\"><main class=\"window\">";

/// How the markup of the flow ends: the window closes, then the stage, then
/// the root.
const FRAME_END: &str = "</main></div></div>";

/// The top row of `html`: the part between [`TOP`] and [`ROOM`].
fn top_row(html: &str) -> Option<&str> {
    let rest = html.strip_prefix(TOP)?;
    rest.find(ROOM).map(|end| &rest[..end])
}

/// The screen of `html`: the part after the first [`ROOM`].
fn screen(html: &str) -> Option<&str> {
    html.strip_prefix(TOP)?
        .split_once(ROOM)
        .map(|(_, screen)| screen)
}

/// Whether the screen of `html` starts with `inside`, right after the frame.
fn opens_with(html: &str, inside: &str) -> bool {
    screen(html).is_some_and(|screen| screen.starts_with(inside))
}

/// The markup of a notice box.
fn note(notice: Notice) -> String {
    let class = match notice.tone {
        Tone::Info => "note info",
        Tone::Warn => "note warn",
        Tone::Danger => "note danger",
    };
    format!("<div class=\"{class}\" role=\"note\">")
}

/// The words of a notice, as its box holds them.
fn words(notice: Notice) -> String {
    format!(
        "<p class=\"note-title\">{}</p><p class=\"note-text\">{}</p>",
        escaped(&say(notice.title)),
        escaped(&say(notice.text))
    )
}

/// Checks that `html` shows `notice` in a box of its tone.
fn assert_notice(html: &str, notice: Notice) {
    assert!(html.contains(&words(notice)), "{notice:?} not in {html}");
    let at = html.find(&words(notice)).unwrap_or_default();
    let before = &html[..at];
    let opened = before.rfind("<div class=\"note ").unwrap_or_default();
    assert!(
        before[opened..].starts_with(&note(notice)),
        "{notice:?} in {html}"
    );
}

/// The step line `text`.
fn step_line(text: &str) -> String {
    format!("<p class=\"step-line\">{text}</p>")
}

/// The title `text`, left aligned.
fn title(text: &str) -> String {
    format!("<h1 class=\"gate-title\">{}</h1>", escaped(text))
}

/// The sentence `text` under a title, left aligned.
fn body(text: &str) -> String {
    format!("<p class=\"gate-text\">{}</p>", escaped(text))
}

/// The button of the empty form of `control`.
fn action(kind: &str, control: Control, label: &str) -> String {
    format!(
        "<button type=\"submit\" class=\"button {kind}\" form=\"{}\">{label}</button>",
        control.form()
    )
}

/// The main button of a form with fields: it sits inside its form.
fn main_button(label: &str) -> String {
    format!("<button type=\"submit\" class=\"button primary\">{label}</button>")
}

/// The empty form of `control`.
fn empty_form(control: Control) -> String {
    format!(
        "<form id=\"{}\" class=\"action-form\"></form>",
        control.form()
    )
}

/// The parts that are not built, by what they are.
fn parts_of(parts: &[NotBuilt]) -> BTreeSet<String> {
    parts.iter().map(|part| say(part.what)).collect()
}

/// Checks that `html` has the marker of `part`, with its words.
fn assert_marker(html: &str, part: NotBuilt) {
    assert!(
        html.contains(&format!("aria-label=\"Not built yet: {}\"", say(part.what))),
        "{} not in {html}",
        say(part.what)
    );
    assert!(html.contains("Not built yet"), "{html}");
}

/// The forms of `html`, by id.
fn forms(html: &str) -> BTreeSet<&str> {
    html.split("<form id=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

/// The forms of `controls`, by id.
fn forms_of(controls: &[Control]) -> BTreeSet<&'static str> {
    controls.iter().map(|control| control.form()).collect()
}

/// The style sheet of the page, without its comments.
pub(super) fn sheet() -> String {
    let asset = ASSETS
        .iter()
        .find(|asset| asset.path == STYLESHEET_PATH)
        .expect("the style sheet is a file of the page");
    without_comments(std::str::from_utf8(asset.bytes).expect("a style sheet is UTF-8 text"))
}

// ---- welcome -------------------------------------------------------------------

#[test]
fn welcome_is_the_narrow_card_with_the_logo_and_the_two_ways_in() {
    let html = draw(Stage::Welcome(Welcome::Idle), Session::new());
    assert!(
        opens_with(&html, "<section class=\"gate gate-460\">"),
        "{html}"
    );
    assert!(
        html.contains("<div class=\"hero\"><img class=\"logo\" src=\"/logo.png\""),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<h1 class=\"gate-title centered\">{}</h1>",
            "Welcome to Pigeon Swarm"
        )),
        "{html}"
    );
    // The two ways in come right after the text, with no label between them.
    assert!(
        html.contains(&format!(
            "<p class=\"gate-text centered\">{}</p><div class=\"choices\">",
            "Private messages and communities, run by the people who use them."
        )),
        "{html}"
    );
    assert!(!html.contains("class=\"chip"), "{html}");
    let create = html
        .find("class=\"button primary wide\" form=\"welcome-create\">Create a new account</button>")
        .expect("the main button");
    let existing = html
        .find(
            "class=\"button neutral wide\" form=\"welcome-existing\">I already have an account</button>",
        )
        .expect("the second button");
    assert!(create < existing, "{html}");
    assert_eq!(html.matches("<button").count(), 2, "{html}");
    assert_eq!(
        forms(&html),
        forms_of(&[Control::WelcomeCreate, Control::WelcomeExisting])
    );
    assert!(html.contains(&empty_form(Control::WelcomeCreate)), "{html}");
    assert!(
        html.contains(&empty_form(Control::WelcomeExisting)),
        "{html}"
    );
    // No step line, no way back, no field, and no notice before a press.
    assert!(!html.contains("step-line"), "{html}");
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("<input"), "{html}");
    assert!(!html.contains("class=\"note "), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
}

#[test]
fn welcome_has_its_main_button_off_while_the_folder_is_looked_at() {
    let html = draw(Stage::Welcome(Welcome::Starting), Session::new());
    assert!(
        html.contains(
            "class=\"button primary wide\" form=\"welcome-create\" disabled=true>Create a new account</button>"
        ),
        "{html}"
    );
    assert!(
        html.contains("class=\"button neutral wide\" form=\"welcome-existing\">"),
        "{html}"
    );
}

#[test]
fn welcome_says_that_the_last_setup_did_not_finish_and_keeps_both_ways_in() {
    let html = draw(Stage::Welcome(Welcome::Interrupted), Session::new());
    assert_notice(&html, strings::welcome::INTERRUPTED);
    assert!(
        html.contains("form=\"welcome-create\">Create a new account</button>"),
        "{html}"
    );
    assert!(html.contains("form=\"welcome-existing\">"), "{html}");
}

#[test]
fn welcome_says_that_this_system_makes_no_account() {
    let html = draw(Stage::Welcome(Welcome::TargetRefused), Session::new());
    assert_notice(&html, strings::welcome::TARGET_REFUSED_NOTICE);
    // The two ways in stay, and the main button can be pressed again.
    assert!(
        html.contains("form=\"welcome-create\">Create a new account</button>"),
        "{html}"
    );
    assert!(html.contains("form=\"welcome-existing\">"), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
}

// ---- I already have an account ---------------------------------------------------

#[test]
fn existing_account_offers_the_seed_and_shows_the_link_as_not_built() {
    let html = draw(Stage::ExistingAccount(Existing::Choosing), Session::new());
    assert!(opens_with(&html, "<section class=\"gate\">"), "{html}");
    assert!(
        html.contains(&title("Add your account to this device")),
        "{html}"
    );
    assert!(
        html.contains(&body("Choose how to bring your account here.")),
        "{html}"
    );
    for (form, state, row_title, row_text) in [
        (
            "existing-link",
            " aria-disabled=\"true\" aria-describedby=\"existing-link-marker\"",
            "Link with another device",
            "Scan a code with a device where you are already signed in. Nothing to type.",
        ),
        (
            "existing-restore",
            "",
            "Restore with your recovery seed",
            "Use the 16 groups you wrote down when you made your account, with or without the check letters. Choose this if you no longer have another device.",
        ),
    ] {
        assert!(
            html.contains(&format!(
                "<button type=\"submit\" class=\"choice-row\" form=\"{form}\"{state}>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<span class=\"choice-title\">{row_title}</span><span class=\"choice-text\">{row_text}</span>"
            )),
            "{html}"
        );
    }
    assert!(
        html.contains(
            "</button><span class=\"todo-marker\" id=\"existing-link-marker\" role=\"note\""
        ),
        "{html}"
    );
    assert_marker(&html, strings::LINK_DEVICE);
    assert!(
        html.contains(&action("ghost", Control::ExistingBack, "Back")),
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[
            Control::ExistingBack,
            Control::ExistingLink,
            Control::ExistingRestore
        ])
    );
    assert_eq!(marked_parts(&html), parts_of(&[strings::LINK_DEVICE]));
    assert!(!html.contains("step-line"), "{html}");
    assert!(!html.contains("<input"), "{html}");
}

// ---- choose a node ---------------------------------------------------------------

#[test]
fn node_asks_for_the_name_and_port() {
    let html = draw(node_step("", None), Session::new());
    assert!(opens_with(&html, "<section class=\"gate\">"), "{html}");
    assert!(html.contains(&step_line("Step 1 of 5")), "{html}");
    assert!(html.contains(&title("Choose a node")), "{html}");
    assert!(
        html.contains(&body(
            "A node keeps your encrypted messages for you. Your account does not belong to it."
        )),
        "{html}"
    );
    assert!(
        html.contains("<form id=\"node-connect\" class=\"stack\"><div class=\"field\">"),
        "{html}"
    );
    assert!(
        html.contains(
            "<label class=\"field-label\" for=\"field-node-address\">Node name and port</label>"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<input id=\"field-node-address\" class=\"field-input\" type=\"text\" name=\"node-address\" placeholder=\"mynode.example.org:2049\" initial_value=\"\" required=true aria-describedby=\"help-node-address\"/>"
        ),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<p class=\"field-help\" id=\"help-node-address\">{}</p>",
            "The owner of the node can give you the name and port. You can also paste the long address with the node ID."
        )),
        "{html}"
    );
    assert!(
        html.contains(&action("ghost", Control::NodeBack, "Back")),
        "{html}"
    );
    assert!(html.contains(&main_button("Connect")), "{html}");
    assert_eq!(
        forms(&html),
        forms_of(&[Control::NodeConnect, Control::NodeBack])
    );
    // The part "Found on your network" of the design, as a panel: the one part
    // of this step that is not built.
    assert_marker(&html, strings::NODE_DISCOVERY);
    assert!(
        html.contains(&format!(
            "<div class=\"todo-panel\" role=\"note\" tabindex=\"0\" aria-label=\"Not built yet: {}\">",
            say(strings::NODE_DISCOVERY.what)
        )),
        "{html}"
    );
    assert_eq!(marked_parts(&html), parts_of(&[strings::NODE_DISCOVERY]));
}

#[test]
fn node_has_its_button_busy_while_the_node_is_reached() {
    let html = draw(
        Stage::Node(NodeStep {
            form: node_form(NODE, NodePhase::Checking),
            purpose: NodeFor::NewAccount,
        }),
        Session::new(),
    );
    assert!(html.contains("Checking the node"), "{html}");
    assert!(!html.contains(&main_button("Connect")), "{html}");
    assert!(
        html.contains(&format!("initial_value=\"{NODE}\"")),
        "{html}"
    );
}

#[test]
fn node_says_why_an_address_was_refused_and_keeps_what_was_typed() {
    for refusal in [NodeRefusal::Malformed, NodeRefusal::NoPeerId] {
        let html = draw(
            node_step("not an address", Some(refusal.clone())),
            Session::new(),
        );
        assert!(
            html.contains("class=\"stack\"><div class=\"field error\">"),
            "{html}"
        );
        assert!(html.contains("initial_value=\"not an address\""), "{html}");
        let strings::node::Feedback::Help(help) = strings::node::feedback(&refusal) else {
            panic!("{refusal:?} has no help under the field");
        };
        assert!(
            html.contains(&format!(
                "<p class=\"field-help\" id=\"help-node-address\">{}</p>",
                say(help)
            )),
            "{html}"
        );
        assert!(!html.contains("class=\"note "), "{html}");
        assert!(
            !html.contains("The owner of the node can give you the name and port."),
            "{html}"
        );
    }
}

#[test]
fn node_says_in_a_box_why_a_node_was_not_reached_or_not_saved() {
    for refusal in [
        NodeRefusal::Name,
        NodeRefusal::Port,
        NodeRefusal::NoAddress,
        NodeRefusal::Refused,
        NodeRefusal::Unreachable,
        NodeRefusal::DifferentNode(different_node("12D3KooWNamedNode", "12D3KooWAnsweredNode")),
        NodeRefusal::LookupFailed,
        NodeRefusal::DestinationRefused,
        NodeRefusal::ConnectionRefused,
        NodeRefusal::IdChanged,
        NodeRefusal::NotSaved,
    ] {
        let html = draw(node_step(NODE, Some(refusal.clone())), Session::new());
        let strings::node::Feedback::Notice(notice) = strings::node::feedback(&refusal) else {
            panic!("{refusal:?} has no notice");
        };
        assert_eq!(notice.tone, Tone::Danger, "{refusal:?}");
        assert_notice(&html, notice);
        // A save that failed says nothing against the address.
        assert_eq!(
            html.contains("<div class=\"field error\">"),
            refusal != NodeRefusal::NotSaved,
            "{refusal:?}: {html}"
        );
        assert!(html.contains(&main_button("Connect")), "{html}");
        // The node that was refused is never shown as one that answered.
        assert!(
            !html.contains(&format!("form=\"{}\"", Control::NodeUse.form())),
            "{html}"
        );
        assert!(!html.contains("12D3KooWAnsweredNode"), "{html}");
    }
}

#[test]
fn node_that_a_full_list_has_no_room_for_says_so_with_no_title_and_no_folder() {
    let html = draw(node_step(NODE, Some(NodeRefusal::ListFull)), Session::new());
    assert!(
        html.contains("Four nodes are already saved on this device. Use one of them."),
        "{html}"
    );
    assert!(html.contains("class=\"note warn\""), "{html}");
    assert!(!html.contains("note-title"), "{html}");
    assert!(!html.contains("folder"), "{html}");
    assert!(!html.contains("class=\"field error\""), "{html}");
}

#[test]
fn node_that_answered_shows_its_name_and_port_and_the_whole_id_to_compare() {
    let html = draw(node_reached(NODE), Session::new());
    assert!(html.contains(&title("Choose a node")), "{html}");
    assert!(html.contains("Reached"), "{html}");
    assert!(html.contains(&escaped(NODE)), "{html}");
    // The id is not named before: the whole id is shown, in groups of four.
    assert!(html.contains("12D3 KooW D3ec kifW"), "{html}");
    assert!(html.contains("Use this node"), "{html}");
    assert!(
        html.contains(&action("primary", Control::NodeUse, "Use this node")),
        "{html}"
    );
    assert!(
        html.contains(&action("ghost", Control::NodeBack, "Back")),
        "{html}"
    );
    // No field and no marker: the node is shown, not asked for.
    assert!(!html.contains("<input"), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
    assert_eq!(
        forms(&html),
        forms_of(&[Control::NodeIdCopy, Control::NodeUse, Control::NodeBack])
    );
}

#[test]
fn node_with_an_id_named_before_shows_only_the_end_of_it() {
    for origin in [IdOrigin::Typed, IdOrigin::Saved] {
        let node = ReachedNode::new(
            node_address(NODE),
            NODE.to_owned(),
            NodeId::new(PLANTED_NODE_ID.to_owned()),
            origin,
            false,
        );
        let html = draw(
            Stage::Node(NodeStep {
                form: node_form(NODE, NodePhase::Reached(node)),
                purpose: NodeFor::NewAccount,
            }),
            Session::new(),
        );
        assert!(html.contains("Ends in …JU5SA"), "{origin:?}: {html}");
        assert!(!html.contains("12D3 KooW D3ec kifW"), "{origin:?}: {html}");
        assert!(
            html.contains(&escaped(&say(strings::node::reached_text(origin)))),
            "{origin:?}: {html}"
        );
    }
}

#[test]
fn node_says_what_its_owner_can_see_in_the_words_of_the_kind_of_host() {
    let by_name = draw(node_reached(NODE), Session::new());
    let by_number = draw(
        Stage::Node(NodeStep {
            form: node_form(
                NODE,
                NodePhase::Reached(ReachedNode::new(
                    node_address(NODE),
                    NODE.to_owned(),
                    NodeId::new(PLANTED_NODE_ID.to_owned()),
                    IdOrigin::Learned,
                    false,
                )),
            ),
            purpose: NodeFor::NewAccount,
        }),
        Session::new(),
    );
    assert!(
        by_name.contains(&escaped(&say(keys::node::SEE_TEXT))),
        "{by_name}"
    );
    assert!(
        by_number.contains(&escaped(&say(keys::node::SEE_TEXT_ADDRESS))),
        "{by_number}"
    );
    assert_ne!(by_name, by_number);
}

#[test]
fn node_that_is_saved_has_its_button_busy() {
    let html = draw(
        Stage::Node(NodeStep {
            form: node_form(NODE, NodePhase::Saving(reached_node(NODE))),
            purpose: NodeFor::NewAccount,
        }),
        Session::new(),
    );
    assert!(
        html.contains("form=\"node-use\" disabled=true>Use this node</button>"),
        "{html}"
    );
}

// ---- protect this device ---------------------------------------------------------

#[test]
fn protect_asks_for_the_password_twice() {
    let html = draw(protect(None), with_node());
    assert!(html.contains(&step_line("Step 2 of 5")), "{html}");
    assert!(html.contains(&title("Protect this device")), "{html}");
    assert!(
        html.contains("<form id=\"protect-continue\" class=\"stack\">"),
        "{html}"
    );
    for (name, label) in [
        ("password", "Password"),
        ("password-repeat", "Repeat password"),
    ] {
        assert!(
            html.contains(&format!(
                "<label class=\"field-label\" for=\"field-{name}\">{label}</label>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<input id=\"field-{name}\" class=\"field-input secret\" type=\"password\" name=\"{name}\""
            )),
            "{html}"
        );
    }
    assert!(html.contains("placeholder=\"Type it again\""), "{html}");
    assert!(
        html.contains(&format!(
            "<p class=\"field-help\" id=\"help-password\">{}</p>",
            "Use a long password. A few random words work well. Spaces count, also at the start and at the end."
        )),
        "{html}"
    );
    assert!(!html.contains("id=\"help-password-repeat\""), "{html}");
    assert!(!html.contains("type=\"text\""), "{html}");
    assert_eq!(html.matches(">Show</summary>").count(), 2, "{html}");
    assert!(html.contains("aria-label=\"Show password\""), "{html}");
    assert!(
        html.contains("aria-label=\"Show repeated password\""),
        "{html}"
    );
    assert!(
        html.contains(&action("ghost", Control::ProtectBack, "Back")),
        "{html}"
    );
    assert!(html.contains(&main_button("Continue")), "{html}");
    assert!(!html.contains("class=\"note "), "{html}");
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
    // No level was offered: no chip. The banner and the notice of a level
    // belong to the profile that exists, never to an offer.
    assert!(!html.contains("class=\"level\""), "{html}");
    assert!(!html.contains("tier-banner"), "{html}");
    assert!(
        !html.contains(&say(strings::SYSTEM_LOGIN_NOTICE.title)),
        "{html}"
    );
}

#[test]
fn protect_shows_the_level_the_device_offers_in_a_chip() {
    for (tier, kind, label) in [
        (Tier::Hardware, "ok", "Hardware-protected"),
        (Tier::SystemLogin, "line", "System login"),
        (Tier::PasswordOnly, "warn", "Password only"),
        (Tier::Unrecognised, "warn", "Not known"),
    ] {
        let html = draw(protect(None), with_node().offered_tier_set(tier));
        assert!(
            html.contains(&format!(
                "<div class=\"level\"><span class=\"chip {kind}\">"
            )),
            "{tier:?}: {html}"
        );
        assert!(
            html.contains(&format!("{label}</span></div>")),
            "{tier:?}: {html}"
        );
        assert_eq!(html.matches("class=\"chip ").count(), 1, "{tier:?}: {html}");
        // The chip sits between the title and the fields.
        let at = |needle: &str| html.find(needle).unwrap_or_else(|| panic!("no {needle}"));
        assert!(
            at("class=\"gate-title\"") < at("class=\"level\"")
                && at("class=\"level\"") < at("id=\"field-password\""),
            "{tier:?}: {html}"
        );
    }
}

#[test]
fn protect_offers_no_choice_of_no_password_whatever_the_device_offers() {
    // The unlock without a password is offered only where hardware enforces
    // the presence of the person, and this client has no way to make such a
    // profile: no state of the step offers it.
    for tier in TIERS {
        let html = draw(protect(None), with_node().offered_tier_set(tier));
        assert!(!html.contains("radio"), "{tier:?}: {html}");
        assert!(!html.contains("fingerprint"), "{tier:?}: {html}");
        assert!(!html.contains("No password"), "{tier:?}: {html}");
        assert!(html.contains("id=\"field-password\""), "{tier:?}: {html}");
        assert!(
            html.contains("id=\"field-password-repeat\""),
            "{tier:?}: {html}"
        );
    }
}

#[test]
fn a_store_that_stops_answering_after_the_offer_leaves_no_level_chip_on_the_step() {
    use crate::model::first_run::{Event, FirstRun, ProtectEvent};
    let mut flow = FirstRun::at(
        Stage::Protect(Protect::Checking),
        with_node().offered_tier_set(Tier::SystemLogin),
    );
    // The chip is there while the offer stands.
    assert!(draw(flow.stage().clone(), flow.session().clone()).contains("class=\"level\""),);
    let _ = flow.apply(Event::Protect(ProtectEvent::PasswordSet(Err(
        ProtectRefusal::KeyStoreTemporary,
    ))));
    let html = draw(flow.stage().clone(), flow.session().clone());
    assert!(!html.contains("class=\"level\""), "{html}");
    assert!(html.contains("Use password only instead"), "{html}");
}

#[test]
fn protect_is_off_while_the_offer_is_read() {
    let reading = draw(Stage::Protect(Protect::Reading), with_node());
    let checking = draw(Stage::Protect(Protect::Checking), with_node());
    assert_eq!(reading, checking);
    assert_eq!(reading.matches("class=\"field disabled\"").count(), 2);
    assert!(!reading.contains("class=\"level\""), "{reading}");
}

#[test]
fn protect_places_each_notice_where_it_belongs() {
    use strings::protect::Placed;
    for notice in protect_notices() {
        let html = draw(protect(Some(notice)), with_node());
        match strings::protect::notice(notice) {
            Placed::Note(note) => {
                assert_notice(&html, note);
                assert!(
                    !html.contains("class=\"field error\""),
                    "{notice:?}: {html}"
                );
            }
            Placed::PasswordHelp(help) => {
                assert!(
                    html.contains(&format!(
                        "<p class=\"field-help\" id=\"help-password\">{}</p>",
                        say(help)
                    )),
                    "{notice:?}: {html}"
                );
                assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
                assert!(!html.contains("Use a long password. A few random words work well. Spaces count, also at the start and at the end."), "{html}");
            }
            Placed::RepeatHelp(help) => {
                assert!(
                    html.contains(&format!(
                        "<p class=\"field-help\" id=\"help-password-repeat\">{}</p>",
                        say(help)
                    )),
                    "{notice:?}: {html}"
                );
                assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
                assert!(html.contains("Use a long password. A few random words work well. Spaces count, also at the start and at the end."), "{html}");
            }
            Placed::CharacterHelp(position) => {
                let help = crate::test_probes::english().words(
                    crate::text::first_run::protect::CHARACTER_HELP,
                    &strings::protect::character(position),
                );
                assert!(
                    html.contains(&format!(
                        "<p class=\"field-help\" id=\"help-password\">{help}</p>"
                    )),
                    "{notice:?}: {html}"
                );
                assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
            }
            Placed::MemoryShort(_) => {
                assert!(html.contains("class=\"note warn\""), "{notice:?}: {html}");
                assert!(
                    !html.contains("class=\"field error\""),
                    "{notice:?}: {html}"
                );
            }
        }
        // The page writes no text into a field: a password that stays is only in
        // the webview.
        assert!(!html.contains(" value=\""), "{notice:?}: {html}");
        assert!(!html.contains("initial_value"), "{notice:?}: {html}");
    }
}

#[test]
fn a_refused_character_is_named_by_its_place_and_never_shown() {
    let html = draw(
        protect(Some(ProtectNotice::Refused(
            ProtectRefusal::PasswordCharacter(CHARACTER_SEVEN),
        ))),
        with_node(),
    );
    assert!(
        html.contains(
            "<p class=\"field-help\" id=\"help-password\">Character 7 may not work on your other devices. Choose a different one.</p>"
        ),
        "{html}"
    );
    // Both fields stay empty and Continue stays on: the next submit is the retry.
    assert!(!html.contains(" value=\""), "{html}");
    assert!(html.contains(&main_button("Continue")), "{html}");
    assert!(!html.contains("disabled"), "{html}");
}

#[test]
fn a_password_that_is_too_short_is_refused_after_the_submit_with_continue_on() {
    let html = draw(
        protect(Some(ProtectNotice::Refused(
            ProtectRefusal::PasswordTooShort,
        ))),
        with_node(),
    );
    assert!(
        html.contains(
            "<p class=\"field-help\" id=\"help-password\">This password is too short. Add more characters or more words.</p>"
        ),
        "{html}"
    );
    assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
    assert!(!html.contains(" value=\""), "{html}");
    assert!(html.contains(&main_button("Continue")), "{html}");
    assert!(!html.contains("disabled"), "{html}");
}

#[test]
fn a_creation_without_memory_asks_for_the_password_again_and_offers_retry_only() {
    let short = ProtectNotice::Refused(ProtectRefusal::MemoryShort {
        needed: MemorySize::bytes(1_500_000_000),
        available: MemorySize::bytes(250_000_000),
    });
    for notice in [short, ProtectNotice::Refused(ProtectRefusal::AllocFailed)] {
        let html = draw(protect(Some(notice)), with_node());
        assert!(html.contains(&main_button("Retry")), "{notice:?}: {html}");
        assert!(
            !html.contains(&main_button("Continue")),
            "{notice:?}: {html}"
        );
        assert!(
            html.contains(&action("ghost", Control::ProtectBack, "Back")),
            "{notice:?}: {html}"
        );
        assert!(
            html.contains(
                "Retry asks for your password again. It is cleared as soon as you send it."
            ),
            "{notice:?}: {html}"
        );
        // Creating is no unlock attempt: nothing offers Try anyway.
        assert!(!html.contains("Try anyway"), "{notice:?}: {html}");
        assert!(
            !html.contains(Control::UnlockTryAnyway.form()),
            "{notice:?}: {html}"
        );
        // The fields are new and empty; the help is the ordinary one.
        assert!(!html.contains(" value=\""), "{notice:?}: {html}");
        assert_eq!(html.matches("class=\"field error\"").count(), 0, "{html}");
    }
    let html = draw(protect(Some(short)), with_node());
    assert!(html.contains("class=\"note warn\""), "{html}");
    assert!(
        html.contains("Not enough free memory to set your password"),
        "{html}"
    );
    assert!(
        html.contains("Setting your password needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."),
        "{html}"
    );
    let html = draw(
        protect(Some(ProtectNotice::Refused(ProtectRefusal::AllocFailed))),
        with_node(),
    );
    assert!(html.contains("class=\"note danger\""), "{html}");
    assert!(
        html.contains("Your computer could not give Pigeon Swarm enough memory"),
        "{html}"
    );
}

#[test]
fn protect_gives_the_focus_to_the_field_to_correct_and_to_no_field_after_the_backend() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for notice in protect_notices() {
            let field = match notice {
                ProtectNotice::NotSent(PasswordRefusal::Mismatch) => Some("password-repeat"),
                ProtectNotice::NotSent(PasswordRefusal::EdgeSpace | PasswordRefusal::Breaks(_)) => {
                    Some("password")
                }
                ProtectNotice::Refused(_) => None,
            };
            let html = draw_in(language, protect(Some(notice)), with_node());
            let asking: Vec<&str> = html
                .split('<')
                .filter(|tag| tag.contains(" autofocus=true"))
                .collect();
            assert_eq!(asking.len(), usize::from(field.is_some()), "{asking:?}");
            if let (Some(field), [tag]) = (field, &asking[..]) {
                let input = format!("input id=\"field-{field}\"");
                assert!(tag.starts_with(&input), "{notice:?}: {tag}");
            }
        }
    }
}

#[test]
fn protect_offers_the_lower_level_only_while_the_key_store_cannot_answer() {
    for notice in protect_notices() {
        let html = draw(protect(Some(notice)), with_node());
        let lower = action(
            "ghost",
            Control::ProtectLowerAsk,
            "Use password only instead",
        );
        if notice == ProtectNotice::Refused(ProtectRefusal::KeyStoreTemporary) {
            assert!(html.contains(&lower), "{html}");
            assert!(html.contains(&main_button("Try again")), "{html}");
            assert!(!html.contains(">Back</button>"), "{html}");
        } else {
            assert!(!html.contains(&lower), "{notice:?}: {html}");
            let main = if notice.asks_for_the_password_again() {
                "Retry"
            } else {
                "Continue"
            };
            assert!(html.contains(&main_button(main)), "{notice:?}: {html}");
            assert!(
                html.contains(&action("ghost", Control::ProtectBack, "Back")),
                "{html}"
            );
        }
        // Nothing lowers the protection without the question.
        assert!(!html.contains("role=\"dialog\""), "{notice:?}: {html}");
    }
}

#[test]
fn protect_shows_a_field_only_when_the_person_asked() {
    for (password, repeat) in [(true, false), (false, true), (true, true)] {
        let html = draw(
            Stage::Protect(Protect::Editing(ProtectForm {
                notice: None,
                reveal: Reveal { password, repeat },
                dialog: false,
            })),
            with_node(),
        );
        for (name, shown) in [("password", password), ("password-repeat", repeat)] {
            let kind = if shown { "text" } else { "password" };
            assert!(
                html.contains(&format!(
                    "class=\"field-input secret\" type=\"{kind}\" name=\"{name}\""
                )),
                "{html}"
            );
        }
        let hides = usize::from(password) + usize::from(repeat);
        assert_eq!(html.matches(">Hide</summary>").count(), hides, "{html}");
        assert_eq!(html.matches(">Show</summary>").count(), 2 - hides, "{html}");
        // The opt-outs of a secret field stay when it shows its text.
        assert_eq!(html.matches("autocomplete=\"off\"").count(), 2, "{html}");
        assert_eq!(html.matches("spellcheck=\"false\"").count(), 2, "{html}");
        assert_eq!(html.matches("data-1p-ignore=\"true\"").count(), 2, "{html}");
    }
}

#[test]
fn protect_asks_before_it_lowers_the_protection() {
    let html = draw(protect_without_key_store(true), with_node());
    assert!(
        html.contains("<div class=\"dialog-layer\" tabindex=\"-1\">"),
        "{html}"
    );
    assert!(!html.contains("dialog-layer opaque"), "{html}");
    assert!(
        html.contains(&format!(
            "<h2 class=\"dialog-title\" id=\"dialog-title\">{}</h2>",
            "Use password only?"
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<div class=\"dialog-body\"><p>{}</p></div>",
            "If the key store still does not answer, your password alone will protect this account. Use a long password."
        )),
        "{html}"
    );
    // The safe answer has the focus; the close button and the backdrop give it too.
    assert!(
        html.contains(
            "<button type=\"submit\" class=\"button neutral\" form=\"protect-lower-cancel\" autofocus=true>Cancel</button>"
        ),
        "{html}"
    );
    assert!(
        html.contains(&action(
            "primary",
            Control::ProtectLowerConfirm,
            "Use password only"
        )),
        "{html}"
    );
    assert_eq!(
        html.matches("form=\"protect-lower-cancel\"").count(),
        3,
        "{html}"
    );
    assert_eq!(
        html.matches("form=\"protect-lower-confirm\"").count(),
        1,
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[
            Control::ProtectContinue,
            Control::ProtectBack,
            Control::ProtectLowerAsk,
            Control::ProtectLowerCancel,
            Control::ProtectLowerConfirm,
        ])
    );
}

#[test]
fn protect_is_off_while_the_backend_checks_the_password() {
    let html = draw(Stage::Protect(Protect::Checking), with_node());
    assert_eq!(
        html.matches("class=\"field disabled\"").count(),
        2,
        "{html}"
    );
    assert_eq!(html.matches(" disabled=true").count(), 4, "{html}");
    assert!(
        html.contains(
            "<button type=\"submit\" class=\"button primary\" disabled=true>Continue</button>"
        ),
        "{html}"
    );
    assert!(
        html.contains("class=\"button ghost\" form=\"protect-back\" disabled=true>Back</button>"),
        "{html}"
    );
    // A field that is off has no Show control.
    assert!(!html.contains("<details"), "{html}");
}

// ---- the recovery seed -----------------------------------------------------------

#[test]
fn the_gate_says_what_the_seed_is_and_shows_none() {
    let html = draw(gate(), with_node());
    assert!(
        opens_with(
            &html,
            "<div class=\"escape-scope\" tabindex=\"-1\" autofocus=true><section class=\"gate\">"
        ),
        "{html}"
    );
    assert!(html.contains(&step_line("Step 3 of 5")), "{html}");
    assert!(html.contains(&title("Your recovery seed")), "{html}");
    assert!(html.contains(&body("This is the only way to get your account back if you lose all your devices. We cannot recover it for you, and nobody else can.")), "{html}");
    for point in strings::seed::GATE_POINTS {
        assert!(
            html.contains(&format!(
                "<span class=\"bullet-text\">{}</span>",
                say(point)
            )),
            "{html}"
        );
    }
    assert!(
        html.contains(&format!(
            "<div class=\"for-assistive\"><p>{}</p><p>{}</p></div>",
            say(strings::seed::SCREEN_READER.title),
            say(strings::seed::SCREEN_READER.text)
        )),
        "{html}"
    );
    assert!(
        html.contains(&action("ghost", Control::SeedGateCancel, "Cancel setup")),
        "{html}"
    );
    assert!(
        html.contains(&action("primary", Control::SeedShow, "Show my seed")),
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[Control::SeedGateCancel, Control::SeedShow])
    );
    assert!(!html.contains("class=\"note "), "{html}");
    assert!(!html.contains("seed-grid"), "{html}");
    assert!(!html.contains("seed-chars"), "{html}");
    assert!(!html.contains(">Back<"), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
}

#[test]
fn the_gate_says_what_happened_to_an_earlier_seed() {
    for history in SEED_HISTORIES {
        let html = draw(gate(), with_node().seed_history_set(history));
        match strings::seed::history(history) {
            Some(notice) => assert_notice(&html, notice),
            None => assert!(!html.contains("class=\"note "), "{history:?}: {html}"),
        }
    }
    assert!(strings::seed::history(SeedHistory::First).is_none());
    assert!(strings::seed::history(SeedHistory::Discarded).is_some());
    assert!(strings::seed::history(SeedHistory::Interrupted).is_some());
    assert!(strings::seed::history(SeedHistory::LeftAtUnlock).is_some());
}

#[test]
fn the_gate_says_why_no_seed_was_shown() {
    for fault in SEED_FAULTS {
        let html = draw(
            Stage::SeedGate(SeedGate::Idle { fault: Some(fault) }),
            with_node(),
        );
        assert_notice(&html, strings::seed::fault(fault));
        assert!(
            html.contains(&action("primary", Control::SeedShow, "Show my seed")),
            "{html}"
        );
        assert!(!html.contains("seed-grid"), "{html}");
    }
}

/// Checks the question that stops the setup, with the forms of its answers.
fn assert_stop_question(html: &str, keep: Control, stop: Control) {
    assert!(
        html.contains("<div class=\"dialog-layer opaque\" tabindex=\"-1\">"),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<h2 class=\"dialog-title\" id=\"dialog-title\">{}</h2>",
            "Stop setting up your account?"
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<div class=\"dialog-body\"><p>{}</p></div>",
            "The seed on this screen will be discarded and cannot be shown again. If you start again, you get a new seed."
        )),
        "{html}"
    );
    assert!(
        html.contains(&action("neutral", stop, "Stop setup")),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<button type=\"submit\" class=\"button primary\" form=\"{}\" autofocus=true>Keep going</button>",
            keep.form()
        )),
        "{html}"
    );
    // The close button and the backdrop keep going.
    assert_eq!(
        html.matches(&format!("form=\"{}\"", keep.form())).count(),
        3,
        "{html}"
    );
    assert_eq!(
        html.matches(&format!("form=\"{}\"", stop.form())).count(),
        1,
        "{html}"
    );
    assert!(html.contains(&empty_form(keep)), "{html}");
    assert!(html.contains(&empty_form(stop)), "{html}");
}

#[test]
fn the_gate_asks_before_it_stops_the_setup() {
    let html = draw(
        Stage::SeedGate(SeedGate::CancelAsked { fault: None }),
        with_node(),
    );
    assert_stop_question(&html, Control::SeedGateKeepGoing, Control::SeedGateStop);
    assert!(!html.contains("seed-grid"), "{html}");
}

#[test]
fn the_seed_is_shown_as_sixteen_groups_in_the_wide_card() {
    let html = Run::with_seed_shown(with_node()).html();
    assert!(
        opens_with(
            &html,
            "<div class=\"seed-stage\"><div class=\"escape-scope\" tabindex=\"-1\" autofocus=true><section class=\"gate gate-600\">"
        ),
        "{html}"
    );
    assert!(html.contains(&step_line("Step 3 of 5")), "{html}");
    assert!(html.contains(&title("Your recovery seed")), "{html}");
    assert_notice(&html, strings::seed::KEEP_OFFLINE);
    assert!(
        !html.contains(&say(strings::seed::NEW_SEED.title)),
        "{html}"
    );
    assert!(
        html.contains(&body(
            "Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase."
        )),
        "{html}"
    );
    assert!(
        html.contains("<div class=\"seed\"><ol class=\"seed-grid\">"),
        "{html}"
    );
    assert_eq!(
        html.matches("<li class=\"seed-group\" tabindex=\"0\"")
            .count(),
        16,
        "{html}"
    );
    let planted = "abcdefghijklmnop"
        .chars()
        .zip(PLANTED_CHECK_LETTERS.chars());
    for (number, (letter, check)) in (1..=16).zip(planted) {
        let data = letter.to_string().repeat(4);
        assert!(
            html.contains(&format!(
                "<span class=\"seed-number\" aria-hidden=\"true\">{number}</span><span class=\"seed-text\" aria-hidden=\"true\"><span class=\"seed-chars\">{data}</span><span class=\"seed-check\">{check}</span></span></li>"
            )),
            "group {number} in {html}"
        );
    }
    // A screen reader hears each group one character at a time, and then its
    // check letter, named as such.
    for label in [
        "Group 1: a, a, a, a, check letter: q",
        "Group 11: k, k, k, k, check letter: zero",
        "Group 12: letter l, letter l, letter l, letter l, check letter: one",
        "Group 15: letter o, letter o, letter o, letter o, check letter: four",
    ] {
        assert!(
            html.contains(&format!("aria-label=\"{label}\"")),
            "{label} in {html}"
        );
    }
    assert!(
        html.contains(
            "</p><p class=\"check-letters\">The letter or digit in the box after each group is its check letter. Write it down too: it helps find a copying mistake. The seed works with or without these letters.</p><div class=\"seed\">"
        ),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<p class=\"look-alikes\">{}</p>",
            "0 is the number zero and o is a letter. 1 is the number one and l is a letter."
        )),
        "{html}"
    );
    assert!(
        html.contains(
            "<input class=\"checkbox-input\" type=\"checkbox\" name=\"written-down\" value=\"yes\" required=true/>"
        ),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<span class=\"checkbox-label\">{}</span>",
            "I have written down all 16 groups in order. I know this screen cannot be shown again."
        )),
        "{html}"
    );
    assert!(
        html.contains(&action("ghost", Control::SeedShownCancel, "Cancel setup")),
        "{html}"
    );
    assert!(html.contains(&main_button("Continue")), "{html}");
    assert_eq!(
        forms(&html),
        forms_of(&[Control::SeedContinue, Control::SeedShownCancel])
    );
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("covered"), "{html}");
    assert_takes_nothing_from_outside(&html);
}

#[test]
fn a_seed_after_an_earlier_one_says_that_it_is_new() {
    for history in [SeedHistory::Discarded, SeedHistory::Interrupted] {
        let html = Run::with_seed_shown(with_node().seed_history_set(history)).html();
        assert_notice(&html, strings::seed::NEW_SEED);
        assert!(
            !html.contains(&say(strings::seed::KEEP_OFFLINE.title)),
            "{html}"
        );
    }
}

#[test]
fn the_question_over_the_seed_covers_it() {
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.press(Control::SeedShownCancel));
    let html = run.html();
    assert!(
        opens_with(&html, "<div class=\"seed-stage covered\">"),
        "{html}"
    );
    assert_stop_question(&html, Control::SeedShownKeepGoing, Control::SeedShownStop);
    let sheet = sheet();
    assert!(
        sheet.contains(".seed-stage.covered {\n  display: none;\n}"),
        "the covered seed is not drawn"
    );
    assert!(
        sheet.contains(".dialog-layer.opaque {\n  background: var(--bg-rail);\n}"),
        "the layer over a seed lets nothing through"
    );
}

/// The seed cannot be selected, copied by a select-all or dragged out
/// (SEC-03): its node carries the class `seed`, and the rule of that class
/// turns selection and dragging off. Nothing inside it turns selection back on.
#[test]
fn the_shown_seed_cannot_be_selected_or_dragged() {
    let html = Run::with_seed_shown(with_node()).html();
    assert!(
        html.contains("<div class=\"seed\"><ol class=\"seed-grid\">"),
        "the seed is drawn inside the node of the class seed: {html}"
    );
    let sheet = sheet();
    assert_declares(
        &rule(&sheet, ".seed"),
        &[
            "-webkit-user-select: none",
            "user-select: none",
            "-webkit-user-drag: none",
        ],
        ".seed",
    );
    for selector in [
        ".seed-grid",
        ".seed-group",
        ".seed-number",
        ".seed-text",
        ".seed-chars",
        ".seed-check",
    ] {
        let rule = rule(&sheet, selector);
        assert_sets_none(&rule, &["user-select", "-webkit-user-select"], selector);
    }
}

/// The check letter is set apart by a box of its own and a gap (SEC-03), not by
/// a colour: it is drawn in the colour of the group.
#[test]
fn the_check_letter_stands_in_a_box_of_its_own() {
    let sheet = sheet();
    assert_declares(
        &rule(&sheet, ".seed-text"),
        &["display: flex", "gap: 5px"],
        ".seed-text",
    );
    let boxed = rule(&sheet, ".seed-check");
    assert_declares(
        &boxed,
        &["box-shadow: inset 0 0 0 1px var(--border-field)"],
        ".seed-check",
    );
    assert_sets_none(&boxed, &["color", "background"], ".seed-check");
}

#[test]
fn the_seed_screen_shows_no_seed_that_was_not_revealed() {
    // A state alone never brings a seed on screen: only the press of "Show my
    // seed" does, through the backend.
    let html = draw(
        Stage::SeedShown(SeedShown::Shown {
            group: group(7),
            new_seed: false,
        }),
        with_node(),
    );
    assert!(html.contains("<div class=\"seed\"></div>"), "{html}");
    assert!(!html.contains("seed-chars"), "{html}");
}

// ---- check your notes ------------------------------------------------------------

#[test]
fn check_asks_for_one_group_and_warns_before_the_answer() {
    let html = draw(check(), with_node());
    assert!(html.contains(&step_line("Step 4 of 5")), "{html}");
    assert!(html.contains(&title("Check your notes")), "{html}");
    assert!(
        html.contains(&body(
            "Type group 7 of the seed you wrote down. The seed is not shown again."
        )),
        "{html}"
    );
    assert!(
        html.contains("<label class=\"field-label\" for=\"field-group-answer\">Group 7</label>"),
        "{html}"
    );
    assert!(
        html.contains(
            "<input id=\"field-group-answer\" class=\"field-input secret\" type=\"password\" name=\"group-answer\" placeholder=\"4 or 5 characters\" required=true minlength=\"4\" pattern=\"[0-9A-Za-z]{4,5}\""
        ),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<p class=\"field-help\" id=\"help-group-answer\">{}</p>",
            "Type the 4 letters or digits of the group. You can add its check letter or leave it out. Capital letters are fine."
        )),
        "{html}"
    );
    assert!(html.contains("aria-label=\"Show group\""), "{html}");
    assert_notice(&html, strings::check::ONE_TRY);
    assert!(
        html.contains(&action(
            "ghost",
            Control::CheckStartAgain,
            "Start again with a new seed"
        )),
        "{html}"
    );
    assert!(html.contains(&main_button("Check")), "{html}");
    assert_eq!(
        forms(&html),
        forms_of(&[
            Control::CheckSubmit,
            Control::CheckStartAgain,
            Control::CheckCancel
        ])
    );
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("seed-grid"), "{html}");
    assert!(!html.contains("class=\"field error\""), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
}

#[test]
fn check_marks_an_answer_of_the_wrong_shape_and_shows_the_field_on_request() {
    let html = draw(
        Stage::CheckNotes(CheckNotes {
            group: group(16),
            malformed: true,
            reveal: true,
            asked: false,
        }),
        with_node(),
    );
    assert!(html.contains("Type group 16 of the seed"), "{html}");
    assert!(html.contains(">Group 16</label>"), "{html}");
    assert!(
        html.contains("class=\"stack gated\"><div class=\"field error\">"),
        "{html}"
    );
    assert!(
        html.contains("class=\"field-input secret\" type=\"text\" name=\"group-answer\""),
        "{html}"
    );
    assert!(html.contains(">Hide</summary>"), "{html}");
    assert!(
        html.contains(
            "<p class=\"field-help\" id=\"help-group-answer\">That was not a whole group, so nothing was checked. Type its 4 letters or digits, with or without its check letter.</p>"
        ),
        "{html}"
    );
    assert!(!html.contains("Capital letters are fine."), "{html}");
    // The wrong answer is not brought back.
    assert!(!html.contains(" value=\""), "{html}");
}

#[test]
fn mismatch_says_the_seed_is_discarded_and_not_which_characters_were_right() {
    let html = draw(Stage::Mismatch(MismatchStep::Shown), with_node());
    assert!(html.contains(&step_line("Step 4 of 5")), "{html}");
    assert!(html.contains(&title("That group did not match")), "{html}");
    assert_notice(&html, strings::check::MISMATCH);
    assert!(
        html.contains(&action("ghost", Control::MismatchCancel, "Cancel setup")),
        "{html}"
    );
    assert!(
        html.contains(&action(
            "primary",
            Control::MismatchNewSeed,
            "Show a new seed"
        )),
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[Control::MismatchCancel, Control::MismatchNewSeed])
    );
    assert!(!html.contains("<input"), "{html}");
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("role=\"dialog\""), "{html}");
}

#[test]
fn mismatch_asks_before_it_stops_the_setup() {
    let html = draw(Stage::Mismatch(MismatchStep::CancelAsked), with_node());
    assert_stop_question(&html, Control::MismatchKeepGoing, Control::MismatchStop);
}

// ---- finishing -------------------------------------------------------------------

#[test]
fn finishing_says_what_the_backend_does_and_has_no_control() {
    for (state, sentence) in [
        (Finishing::Creating, "Protecting your data on this device."),
        (Finishing::Publishing, "Sending your account to the node."),
        (Finishing::Opening, "Opening your account."),
    ] {
        let html = draw(Stage::Finishing(state), with_node());
        assert!(html.contains(&step_line("Step 4 of 5")), "{html}");
        assert!(html.contains(&title("Creating your account")), "{html}");
        assert!(html.contains(&body(sentence)), "{html}");
        assert!(!html.contains("<button"), "{html}");
        assert!(!html.contains("<form"), "{html}");
        assert!(!html.contains("<input"), "{html}");
    }
}

#[test]
fn a_failed_creation_says_why_and_offers_only_what_can_help() {
    for fault in CREATE_FAULTS {
        let html = draw(create_failed(fault, false), with_node());
        assert_notice(&html, strings::finishing::create_fault(fault));
        // The seed of the attempt is used up, whatever the cause.
        assert!(
            html.contains(&say(strings::finishing::SEED_USED_UP.text)),
            "{fault:?}: {html}"
        );
        let new_seed = action("primary", Control::FinishingNewSeed, "Show a new seed");
        assert_eq!(
            html.contains(&new_seed),
            can_start_again(fault),
            "{fault:?}: {html}"
        );
        let lower = action(
            "ghost",
            Control::FinishingLowerAsk,
            "Use password only instead",
        );
        assert_eq!(
            html.contains(&lower),
            offers_lower_tier(fault),
            "{fault:?}: {html}"
        );
        // A fault no new seed gets past ends the setup: the one way on is
        // back to the start.
        let back = action(
            "neutral",
            Control::FinishingBackToStart,
            "Back to the start",
        );
        assert_eq!(
            html.contains(&back),
            !can_start_again(fault),
            "{fault:?}: {html}"
        );
        let mut expected = BTreeSet::new();
        expected.insert(if can_start_again(fault) {
            Control::FinishingNewSeed.form()
        } else {
            Control::FinishingBackToStart.form()
        });
        if offers_lower_tier(fault) {
            expected.insert(Control::FinishingLowerAsk.form());
        }
        assert_eq!(forms(&html), expected, "{fault:?}");
        // A creation with too little memory is told on the password step, so
        // no fault here leaves a part to be built.
        assert_eq!(marked_parts(&html), BTreeSet::new(), "{fault:?}");
        // No second try with the same seed, and no step back to the check.
        assert!(!html.contains(">Try again<"), "{fault:?}: {html}");
        assert!(!html.contains(">Back<"), "{fault:?}: {html}");
        assert!(!html.contains("role=\"dialog\""), "{fault:?}: {html}");
    }
    for language in [Language::ENGLISH, Language::SPANISH] {
        let html = draw_in(
            language,
            create_failed(CreateFault::Unclassified, false),
            with_node(),
        );
        assert!(!html.contains("todo-"), "{html}");
    }
}

#[test]
fn a_failed_creation_asks_before_it_lowers_the_protection() {
    let html = draw(
        create_failed(CreateFault::KeyStoreTemporary, true),
        with_node(),
    );
    assert!(
        html.contains("<div class=\"dialog-layer\" tabindex=\"-1\">"),
        "{html}"
    );
    assert!(html.contains("Use password only?"), "{html}");
    assert!(html.contains(&say(keys::protect::LOWER_BODY)), "{html}");
    assert!(
        html.contains(
            "<button type=\"submit\" class=\"button neutral\" form=\"finishing-lower-cancel\" autofocus=true>Cancel</button>"
        ),
        "{html}"
    );
    assert!(
        html.contains(&action(
            "primary",
            Control::FinishingLowerConfirm,
            "Use password only"
        )),
        "{html}"
    );
    assert_eq!(
        html.matches("form=\"finishing-lower-cancel\"").count(),
        3,
        "{html}"
    );
}

#[test]
fn a_failed_publication_before_signing_asks_for_the_node_again_with_no_way_back() {
    for fault in PUBLISH_FAULTS {
        let html = draw(node_fault(fault, NODE, None), created(Tier::SystemLogin));
        assert!(html.contains(&title("Choose a node")), "{html}");
        assert!(
            html.contains(&body(
                "A node keeps your encrypted messages for you. Your account does not belong to it."
            )),
            "{html}"
        );
        assert_notice(&html, strings::finishing::publish_fault(fault));
        // No node has the account: it ends with the app.
        assert_notice(&html, strings::finishing::KEEP_OPEN);
        // A node that takes no new accounts is not a mistake in the address:
        // the field is not drawn as refused, and the button asks for another
        // node.
        let closed = fault == PublishFault::RegistrationClosed;
        let field = if closed { "field" } else { "field error" };
        assert!(
            html.contains(&format!(
                "<form id=\"finishing-node-connect\" class=\"stack\"><div class=\"{field}\">"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!("initial_value=\"{NODE}\"")),
            "{html}"
        );
        assert!(
            html.contains("The owner of the node can give you the name and port."),
            "{html}"
        );
        let button = if closed {
            "Choose another node"
        } else {
            "Connect"
        };
        assert!(html.contains(&main_button(button)), "{html}");
        assert_eq!(forms(&html), forms_of(&[Control::FinishingNodeConnect]));
        assert!(!html.contains("step-line"), "{fault:?}: {html}");
        assert!(!html.contains(">Back<"), "{fault:?}: {html}");
        assert_eq!(marked_parts(&html), BTreeSet::new());
    }
    let html = draw(
        node_fault(
            PublishFault::Unreachable,
            "typed again",
            Some(NodeRefusal::Malformed),
        ),
        created(Tier::SystemLogin),
    );
    assert!(html.contains("initial_value=\"typed again\""), "{html}");
    let strings::node::Feedback::Help(help) = strings::node::feedback(&NodeRefusal::Malformed)
    else {
        panic!("a help under the field")
    };
    assert!(html.contains(&say(help)), "{html}");
    assert!(
        !html.contains("The owner of the node can give you the name and port."),
        "{html}"
    );
}

#[test]
fn a_failed_publication_shows_the_node_that_answered_and_lets_it_be_used() {
    let html = draw(
        Stage::Finishing(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: node_form(NODE, NodePhase::Reached(reached_node(NODE))),
        }),
        created(Tier::SystemLogin),
    );
    assert!(html.contains("Reached"), "{html}");
    assert!(
        html.contains(&action(
            "primary",
            Control::FinishingNodeUse,
            "Use this node"
        )),
        "{html}"
    );
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("step-line"), "{html}");
    assert_eq!(
        forms(&html),
        forms_of(&[Control::NodeIdCopy, Control::FinishingNodeUse])
    );
}

/// The pieces a person could use to send an account to a node.
const PUBLISH_ACTIONS: [&str; 7] = [
    "finishing-node-connect",
    "finishing-send-again",
    "finishing-other-address",
    "finishing-retry",
    "finishing-back-to-start",
    ">Connect<",
    ">Try again<",
];

/// The close button of an account that is not finished, in the look `kind`.
fn close_button(kind: &str) -> String {
    format!(
        "<button type=\"submit\" class=\"button {kind}\" form=\"finishing-close\">Close Pigeon Swarm</button>"
    )
}

#[test]
fn an_account_the_node_did_not_confirm_names_the_node_and_offers_two_ways_to_send_it() {
    for fault in std::iter::once(None).chain(PUBLISH_FAULTS.map(Some)) {
        let html = draw(not_confirmed(fault), created(Tier::SystemLogin));
        assert!(
            html.contains(&title("The node did not confirm your account")),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains(&say(crate::text::first_run::not_publishable::BODY)),
            "{fault:?}: {html}"
        );
        assert!(html.contains(NODE), "{fault:?}: {html}");
        match fault {
            Some(fault) => {
                assert_notice(&html, strings::finishing::not_confirmed_fault(fault));
            }
            // Found by an unlock: nothing failed just now.
            None => assert!(!html.contains("What happened"), "{html}"),
        }
        assert_notice(&html, strings::finishing::KEEP_THE_SEED);
        assert!(
            html.contains(&body("You can close Pigeon Swarm and try again later.")),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains(&action(
                "primary",
                Control::FinishingSendAgain,
                "Try this node again"
            )),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains(&action(
                "neutral",
                Control::FinishingOtherAddress,
                "This node has another address"
            )),
            "{fault:?}: {html}"
        );
        assert!(html.contains(&close_button("ghost")), "{fault:?}: {html}");
        assert_eq!(
            forms(&html),
            forms_of(&[
                Control::FinishingClose,
                Control::FinishingOtherAddress,
                Control::FinishingSendAgain,
            ])
        );
        assert!(!html.contains("<input"), "{fault:?}: {html}");
        assert_eq!(marked_parts(&html), BTreeSet::new(), "{fault:?}");
    }
}

#[test]
fn a_node_with_no_room_is_named_in_english_and_in_spanish_and_can_be_tried_again() {
    for (language, shown, absent) in [
        (
            Language::ENGLISH,
            [
                "This node has no room for new accounts",
                "This node takes no more accounts now. Your account was set up for this node, so ask its owner to make room for one more, then try this node again.",
                "nothing was deleted",
                "Try this node again",
            ],
            ["does not know why", "What happened", "turned off"],
        ),
        (
            Language::SPANISH,
            [
                "Este nodo no tiene sitio para cuentas nuevas",
                "Este nodo no admite más cuentas ahora. Tu cuenta se preparó para este nodo, así que pide a su propietario que haga sitio para una más y prueba otra vez con este nodo.",
                "no se ha borrado nada",
                "Probar otra vez con este nodo",
            ],
            ["no sabe por qué", "Qué ha pasado", "ha desactivado"],
        ),
    ] {
        let html = draw_in(
            language,
            not_confirmed(Some(PublishFault::NodeFull)),
            created(Tier::SystemLogin),
        );
        for text in shown {
            assert!(html.contains(&escaped(text)), "{text}: {html}");
        }
        for text in absent {
            assert!(!html.contains(&escaped(text)), "{text}: {html}");
        }
        assert!(html.contains(NODE), "{html}");
        // It is no fault of an address: none is asked for, and no field is
        // drawn as refused.
        assert!(!html.contains("<input"), "{html}");
        assert!(!html.contains("field error"), "{html}");
    }
}

#[test]
fn the_form_for_another_address_is_about_the_one_node() {
    let html = draw(
        other_address(node_form(NODE, NodePhase::Typing { problem: None })),
        created(Tier::SystemLogin),
    );
    assert!(
        html.contains(&title("This node has another address")),
        "{html}"
    );
    assert!(
        html.contains(&body(
            "Type the address this node has now. Your account can only go to this node."
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!("initial_value=\"{NODE}\"")),
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[Control::FinishingNodeConnect, Control::FinishingAddressBack])
    );
    let refused = draw(
        other_address(node_form(
            NODE,
            NodePhase::Typing {
                problem: Some(NodeRefusal::IdChanged),
            },
        )),
        created(Tier::SystemLogin),
    );
    assert!(
        refused.contains("This is not the node of your account"),
        "{refused}"
    );
    // The node that answered is the known one: its id is not compared again.
    let reached = draw(
        other_address(node_form(NODE, NodePhase::Reached(reached_node(NODE)))),
        created(Tier::SystemLogin),
    );
    assert!(
        reached.contains(&body(
            "The node answered, and it is the one your account was set up for."
        )),
        "{reached}"
    );
    assert!(
        !reached.contains(&say(crate::text::first_run::node::FIRST_TIME)),
        "{reached}"
    );
    assert_eq!(marked_parts(&reached), BTreeSet::new());
}

#[test]
fn a_send_under_way_says_what_it_does_and_offers_nothing() {
    for (stage, sentence) in [
        (
            Finishing::SendingAgain {
                node: node_address(NODE),
            },
            crate::text::first_run::finishing::PUBLISHING,
        ),
        (
            Finishing::OpeningSent,
            crate::text::first_run::finishing::OPENING,
        ),
    ] {
        let html = draw(Stage::Finishing(stage), created(Tier::SystemLogin));
        assert!(html.contains(&title("Finishing your account")), "{html}");
        assert!(html.contains(&body(&say(sentence))), "{html}");
        assert_eq!(forms(&html), forms_of(&[]));
    }
}

#[test]
fn an_account_that_cannot_be_sent_again_offers_no_send_and_says_why() {
    let warning = say(crate::text::notices::seed::LINE);
    for why in UNSENDABLE {
        let html = draw(unsendable(why), created(Tier::SystemLogin));
        assert!(html.contains(NODE), "{why:?}: {html}");
        let notice = strings::finishing::unsendable(why);
        assert!(html.contains(&say(notice.title)), "{why:?}: {html}");
        assert!(html.contains(&say(notice.text)), "{why:?}: {html}");
        // Only a removed device says what a removal by someone else means.
        assert_eq!(
            html.contains(&warning),
            why == Unsendable::DeviceRemoved,
            "{why:?}: {html}"
        );
        // Its link opens the guide, which the window holds.
        let link = html.contains("form=\"notices-guide\"")
            && html.contains(&say(crate::text::notices::seed::HELP_LINK));
        assert_eq!(link, why == Unsendable::DeviceRemoved, "{why:?}: {html}");
        assert_notice(&html, strings::finishing::KEEP_THE_SEED);
        assert!(
            !html.contains(&say(crate::text::first_run::not_publishable::LATER_TEXT)),
            "{why:?}: {html}"
        );
        assert_only_the_close(&html);
    }
}

#[test]
fn an_account_that_was_never_signed_says_so_and_offers_a_new_account_in_its_place() {
    let html = draw(
        Stage::Finishing(Finishing::NeverSigned),
        created(Tier::SystemLogin),
    );
    assert!(
        html.contains(&title("This account was not finished")),
        "{html}"
    );
    for text in [
        keys::not_finished::TEXT,
        keys::not_finished::SEED_TEXT,
        keys::not_finished::BACKUP_TEXT,
    ] {
        assert!(html.contains(&body(&say(text))), "{html}");
    }
    assert_offers_no_way_to_send(&html);
    assert!(html.contains(&close_button("ghost")), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
    assert!(
        html.contains(&action(
            "primary",
            Control::FinishingNewAccount,
            "Make a new account"
        )),
        "{html}"
    );
    assert_eq!(
        forms(&html),
        forms_of(&[Control::FinishingClose, Control::FinishingNewAccount])
    );
    assert!(!html.contains("role=\"dialog\""), "{html}");
    // The way on stands before the control that ends the app.
    let place = |control: Control| html.find(&format!("form=\"{}\"", control.form()));
    let new_account = place(Control::FinishingNewAccount);
    assert!(new_account.is_some(), "{html}");
    assert!(new_account < place(Control::FinishingClose), "{html}");
}

#[test]
fn the_screen_of_a_never_signed_account_sends_nobody_to_another_folder() {
    for state in [
        Finishing::NeverSigned,
        Finishing::AskingToRemove { waiting: false },
    ] {
        for (language, said) in [
            (Language::ENGLISH, "another profile folder"),
            (Language::SPANISH, "otra carpeta"),
        ] {
            let html = draw_in(
                language,
                Stage::Finishing(state.clone()),
                created(Tier::SystemLogin),
            );
            assert!(!html.contains(said), "{state:?}: {html}");
        }
    }
}

#[test]
fn the_removal_asks_first_with_the_answer_that_keeps_in_focus() {
    // The wait of the answer that removes is over at once here.
    let html = draw(
        Stage::Finishing(Finishing::AskingToRemove { waiting: false }),
        created(Tier::SystemLogin),
    );
    for text in [
        "Remove this unfinished account from this computer?",
        "Pigeon Swarm removes what this folder holds of it. Then you can make a new account here. You cannot undo this.",
        "Keep its recovery seed. If this folder was put back from a backup, the account may already exist, and its seed is what you need to get it back.",
    ] {
        assert!(html.contains(text), "{text}: {html}");
    }
    let keep = "<button type=\"submit\" class=\"button neutral\" form=\"finishing-keep\" autofocus=true>Keep it</button>";
    let remove = action(
        "danger",
        Control::FinishingRemove,
        "Remove it and make a new account",
    );
    let (Some(first), Some(second)) = (html.find(keep), html.find(&remove)) else {
        panic!("an answer is missing: {html}")
    };
    assert!(first < second, "the answer that keeps comes first: {html}");
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    // The close button and the backdrop keep too, and one control removes.
    assert_eq!(html.matches("form=\"finishing-keep\"").count(), 3, "{html}");
    assert_eq!(
        html.matches("form=\"finishing-remove\"").count(),
        1,
        "{html}"
    );
}

#[test]
fn a_removal_that_left_something_says_what_and_offers_what_can_follow() {
    for left in LEFTOVERS {
        let html = draw(not_all_removed(left), created(Tier::SystemLogin));
        assert_notice(&html, strings::finishing::leftover(left));
        for text in [
            keys::not_finished::SEED_TEXT,
            keys::not_finished::BACKUP_TEXT,
        ] {
            assert!(html.contains(&body(&say(text))), "{left:?}: {html}");
        }
        assert_offers_no_way_to_send(&html);
        if way_on(left) == WayOn::Nowhere {
            assert_only_the_close(&html);
        } else {
            assert_eq!(
                forms(&html),
                forms_of(&[Control::FinishingContinue]),
                "{left:?}"
            );
            assert!(
                html.contains(&action("primary", Control::FinishingContinue, "Continue")),
                "{left:?}: {html}"
            );
        }
    }
}

#[test]
fn the_screen_of_a_running_removal_has_no_control() {
    let html = draw(
        Stage::Finishing(Finishing::Removing),
        created(Tier::SystemLogin),
    );
    assert!(
        html.contains(
            "<h1 class=\"gate-title\" tabindex=\"-1\" autofocus=true>Removing the unfinished account</h1>"
        ),
        "{html}"
    );
    assert_eq!(forms(&html), BTreeSet::new());
}

/// Checks that the page offers no way to send the account.
#[track_caller]
fn assert_offers_no_way_to_send(html: &str) {
    for way in PUBLISH_ACTIONS {
        assert!(!html.contains(way), "{way}: {html}");
    }
    assert!(!html.contains("<input"), "{html}");
}

/// Checks that the page offers no way to send the account, and one control:
/// the close, with no marker.
#[track_caller]
fn assert_only_the_close(html: &str) {
    assert_offers_no_way_to_send(html);
    assert!(html.contains(&close_button("neutral")), "{html}");
    assert_eq!(forms(html), forms_of(&[Control::FinishingClose]));
    assert_eq!(marked_parts(html), BTreeSet::new());
}

/// What no screen of an account its node did not confirm may say: nobody knows
/// what the node holds, and the account can go to that node only.
const NOT_CONFIRMED_NEVER_SAYS: [(Language, &[&str]); 2] = [
    (
        Language::ENGLISH,
        &[
            " lost",
            "is safe",
            "exists",
            "does not exist",
            "nobody wrote",
            "nobody has",
            "nobody can",
            "new account now",
            "make a new account",
            "another node",
            "a different node",
            "other node",
        ],
    ),
    (
        Language::SPANISH,
        &[
            "perdid",
            "está a salvo",
            "existe",
            "nadie te",
            "crea una cuenta nueva",
            "crear una cuenta nueva",
            "otro nodo",
        ],
    ),
];

/// What no screen of an account that was never signed may say: an older copy
/// of the folder of a real account looks the same.
const NEVER_SIGNED_NEVER_SAYS: [(Language, &[&str]); 2] = [
    (
        Language::ENGLISH,
        &[
            "worth nothing",
            "worthless",
            "throw",
            "nobody",
            "deleted",
            "destroy",
        ],
    ),
    (
        Language::SPANISH,
        &[
            "no vale", "tira ", "tirar", "nadie", "borr", "elimin", "destru",
        ],
    ),
];

#[test]
fn no_text_of_these_states_makes_a_forbidden_claim() {
    let mut read = 0;
    for (name, stage, session) in unfinished_states() {
        let never = match &stage {
            Stage::Finishing(
                Finishing::NeverSigned
                | Finishing::AskingToRemove { .. }
                | Finishing::Removing
                | Finishing::NotAllRemoved(_),
            ) => NEVER_SIGNED_NEVER_SAYS,
            Stage::Finishing(_) => NOT_CONFIRMED_NEVER_SAYS,
            other => panic!("not a state of an unfinished account: {other:?}"),
        };
        for (language, claims) in never {
            let html = draw_in(language, stage.clone(), session.clone()).to_lowercase();
            // The claim that is true of the never-signed state only as a
            // possibility is the one its own text makes with "may".
            for claim in claims {
                assert!(!html.contains(claim), "{name}, {claim:?}: {html}");
            }
            read += 1;
        }
    }
    assert!(read > 30, "{read}");
}

#[test]
fn a_failed_open_offers_another_try() {
    for fault in SESSION_FAULTS {
        let html = draw(
            Stage::Finishing(Finishing::OpenFailed(fault)),
            created(Tier::SystemLogin),
        );
        assert!(html.contains(&step_line("Step 4 of 5")), "{html}");
        assert!(html.contains(&title("Creating your account")), "{html}");
        assert_notice(&html, strings::finishing::session_fault(fault));
        assert!(
            html.contains(&action("primary", Control::FinishingRetry, "Try again")),
            "{html}"
        );
        assert_eq!(forms(&html), forms_of(&[Control::FinishingRetry]));
        assert!(!html.contains(">Back<"), "{html}");
        // The seed was not used up by an open: nothing says so.
        assert!(
            !html.contains(&say(strings::finishing::SEED_USED_UP.title)),
            "{html}"
        );
    }
}

// ---- how people see you ----------------------------------------------------------

#[test]
fn names_asks_how_people_see_the_person() {
    let html = draw(names(None, None), opened(Tier::SystemLogin));
    assert!(html.contains(&step_line("Step 5 of 5")), "{html}");
    assert!(
        html.contains(&format!(
            "<div class=\"head\">{}{}</div>",
            title("How people see you"),
            body("You can change both names later in the settings, in My account.")
        )),
        "{html}"
    );
    assert!(
        html.contains("<form id=\"names-done\" class=\"stack\">"),
        "{html}"
    );
    for (name, label, help) in [
        (
            "display-name",
            "Display name",
            "Anything you like. It does not have to be unique.",
        ),
        (
            "username",
            "Username",
            "Lowercase letters, numbers, dot and underscore.",
        ),
    ] {
        assert!(
            html.contains(&format!(
                "<label class=\"field-label\" for=\"field-{name}\">{label}</label>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<input id=\"field-{name}\" class=\"field-input\" type=\"text\" name=\"{name}\" required=true aria-describedby=\"help-{name}\"/>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<p class=\"field-help\" id=\"help-{name}\">{help}</p>"
            )),
            "{html}"
        );
    }
    assert!(
        html.contains(&format!(
            "<p class=\"find-title\">{}</p><p class=\"find-text\">{}</p>",
            "Who can find you in the Public network",
            "You choose this for each network. A network you join later starts as not published."
        )),
        "{html}"
    );
    for (value, findable, chosen) in [
        ("not-published", Findable::NotPublished, true),
        ("full-username", Findable::FullUsernameOnly, false),
        ("by-name", Findable::ByName, false),
    ] {
        assert!(
            html.contains(&format!(
                "<input class=\"radio-input\" type=\"radio\" name=\"findable\" value=\"{value}\" initial_checked={chosen}/>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<span class=\"radio-title\">{}</span><span class=\"radio-text\">{}</span>",
                say(username_words::find_title(findable)),
                username_words::find_text(findable)
                    .map(say)
                    .unwrap_or_default()
            )),
            "{html}"
        );
    }
    assert!(html.contains(&main_button("Done")), "{html}");
    assert_eq!(forms(&html), forms_of(&[Control::NamesDone]));
    assert!(!html.contains(">Back<"), "{html}");
    assert!(!html.contains("class=\"note "), "{html}");
    assert_eq!(marked_parts(&html), BTreeSet::new());
}

#[test]
fn a_full_name_is_told_as_the_name_that_the_node_refused() {
    let page = |name: Option<&str>| {
        let fault = NameRefused {
            fault: NamesFault::Username(UsernameFault::Node(NodeFault::KeyFull)),
            name: name.map(|name| TypedName::new(name.to_owned())),
        };
        let stage = Stage::Names(Names {
            phase: NamesPhase::Editing {
                fault: Some(fault),
                last: Some(entry("Ada", "ada", Findable::ByName)),
            },
            published_name: None,
        });
        draw(stage, opened(Tier::Unrecognised))
    };
    // A name typed before was kept and went first; the field keeps the last one.
    let html = page(Some("bea"));
    assert!(html.contains("bea</bdi>"), "{html}");
    assert!(!html.contains("ada</bdi>"), "{html}");
    assert!(html.contains("value=\"ada\""), "{html}");
    assert!(page(None).contains("ada</bdi>"));
}

#[test]
fn names_places_each_fault_where_it_belongs() {
    use strings::names::Placed;
    for fault in NAMES_FAULTS {
        let last = entry("Ada", "ada", Findable::FullUsernameOnly);
        let html = draw(names(Some(fault), Some(last)), opened(Tier::Unrecognised));
        match strings::names::fault(fault) {
            Placed::Note(note) => {
                assert_notice(&html, note);
                assert!(!html.contains("class=\"field error\""), "{fault:?}: {html}");
            }
            Placed::DisplayNameHelp(help) => {
                assert!(
                    html.contains(&format!(
                        "<p class=\"field-help\" id=\"help-display-name\">{}</p>",
                        say(help)
                    )),
                    "{fault:?}: {html}"
                );
                assert!(
                    html.contains("class=\"stack\"><div class=\"field error\">"),
                    "{fault:?}: {html}"
                );
                assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
            }
            Placed::UsernameHelp(help) => {
                assert!(
                    html.contains(&format!(
                        "<p class=\"field-help\" id=\"help-username\">{}</p>",
                        say(help)
                    )),
                    "{fault:?}: {html}"
                );
                assert_eq!(html.matches("class=\"field error\"").count(), 1, "{html}");
                assert!(
                    html.contains("class=\"stack\"><div class=\"field\">"),
                    "{fault:?}: {html}"
                );
            }
            Placed::TooSoon(hours) => {
                assert_eq!(hours.count, 7);
                assert!(
                    html.contains("You can change it in about 7 hours. This change was not made."),
                    "{html}"
                );
                assert!(!html.contains("class=\"field error\""), "{html}");
            }
            // The library named no other one: the name in it is the one typed.
            Placed::Named(notice) => {
                let Line::Plain(title) = notice.title else {
                    panic!("no title of a refusal has a name: {fault:?}");
                };
                let at = html.find(&say(title)).expect("the title of the notice");
                assert_eq!(
                    html[at..].contains("ada</bdi>"),
                    matches!(notice.text, Line::Named(_)),
                    "{fault:?}: {html}"
                );
                assert!(!html.contains("class=\"field error\""), "{fault:?}: {html}");
            }
        }
        assert_eq!(marked_parts(&html), BTreeSet::new(), "{fault:?}: {html}");
        assert!(html.contains(&main_button("Done")), "{fault:?}: {html}");
    }
}

#[test]
fn names_starts_again_from_what_was_typed_and_chosen() {
    let last = entry("Ada Lovelace", "ada.l", Findable::ByName);
    let html = draw(
        names(Some(NamesFault::Unreachable), Some(last)),
        opened(Tier::Unrecognised),
    );
    assert!(
        html.contains("name=\"display-name\" initial_value=\"Ada Lovelace\" required=true"),
        "{html}"
    );
    assert!(
        html.contains("name=\"username\" initial_value=\"ada.l\" required=true"),
        "{html}"
    );
    assert!(
        html.contains("value=\"not-published\" initial_checked=false/>"),
        "{html}"
    );
    assert!(
        html.contains("value=\"full-username\" initial_checked=false/>"),
        "{html}"
    );
    assert!(
        html.contains("value=\"by-name\" initial_checked=true/>"),
        "{html}"
    );
}

#[test]
fn names_is_off_while_the_backend_publishes() {
    for progress in [NamesProgress::DisplayName, NamesProgress::Username] {
        let html = draw(
            Stage::Names(Names {
                phase: NamesPhase::Publishing {
                    progress,
                    entry: entry("Ada", "ada", Findable::ByName),
                },
                published_name: None,
            }),
            opened(Tier::SystemLogin),
        );
        assert_eq!(
            html.matches("class=\"field disabled\"").count(),
            2,
            "{html}"
        );
        assert!(
            html.contains(
                "<button type=\"submit\" class=\"button primary\" disabled=true>Done</button>"
            ),
            "{html}"
        );
        assert!(html.contains("initial_value=\"Ada\""), "{html}");
        assert!(
            html.contains("value=\"by-name\" initial_checked=true/>"),
            "{html}"
        );
        assert!(!html.contains("class=\"note "), "{html}");
    }
}

#[test]
fn the_names_say_once_that_they_are_being_saved_and_the_region_is_there_before() {
    let typed = || entry("Ada", "ada", Findable::ByName);
    for language in [Language::ENGLISH, Language::SPANISH] {
        let saving = Texts::new(crate::test_probes::catalogue().0, language)
            .plain(keys::names::SAVING)
            .to_string();
        let page = |phase| {
            let stage = Stage::Names(Names {
                phase,
                published_name: None,
            });
            draw_in(language, stage, opened(Tier::SystemLogin))
        };
        let region = |html: &str| match regions_of(html).others[..] {
            [(Region::Doing, region)] => region.to_owned(),
            ref others => panic!("{others:?} in {html}"),
        };
        let editing = |fault: Option<NamesFault>| NamesPhase::Editing {
            fault: fault.map(Into::into),
            last: Some(typed()),
        };
        assert_eq!(region(&page(editing(None))), "");
        // Both calls of the one press have the same words, so they are read once.
        for progress in [NamesProgress::DisplayName, NamesProgress::Username] {
            let entry = typed();
            let html = page(NamesPhase::Publishing { progress, entry });
            assert_eq!(region(&html), format!("<p>{saving}</p>"));
            assert_eq!(html.matches(&saving).count(), 1, "{html}");
        }
        for fault in NAMES_FAULTS {
            let html = page(editing(Some(fault)));
            assert_eq!(region(&html), "", "{fault:?}");
            assert!(!html.contains(&saving), "{fault:?}: {html}");
        }
    }
}

// ---- account ready ---------------------------------------------------------------

#[test]
fn ready_shows_the_node_the_protection_and_the_account_number() {
    for tier in TIERS {
        let html = draw(ready(tier), opened(tier));
        assert!(
            html.contains("<div class=\"done-mark\"><svg class=\"icon icon-28\""),
            "{html}"
        );
        // Left aligned, as every screen after the welcome is.
        assert!(html.contains(&title("Your account is ready")), "{html}");
        assert!(html.contains(&body("Keep your recovery seed somewhere safe and offline. It is the only way back if you lose all your devices.")), "{html}");
        assert!(!html.contains("centered"), "{html}");
        assert!(
            html.contains(&format!(
                "<dl class=\"facts\"><div class=\"fact under\"><dt class=\"fact-key\">Node</dt><dd class=\"fact-value\"><bdi>{NODE}</bdi></dd></div><div class=\"fact\"><dt class=\"fact-key\">This device is protected by</dt><dd class=\"fact-value\"><bdi>{}</bdi></dd></div></dl>",
                say(strings::ready::tier(tier))
            )),
            "{html}"
        );
        // The number is the text the backend gave, and is spelled for a screen reader.
        assert!(
            html.contains(&format!(
                "<span class=\"code-label\">Your account number</span><div class=\"code-value\" tabindex=\"0\" lang=\"en\" aria-label=\"three, M, Y, six; zero, A, H, one; K, two, P, nine; Z, Z, seven, Q\"><span aria-hidden=\"true\">{NUMBER}</span></div><p class=\"code-help\">{}</p>",
                "Write this number on the same paper as your seed. When you restore, it shows that you typed the right seed."
            )),
            "{html}"
        );
        // The button opens the app: no marker is left on it.
        assert!(
            html.contains(
                "<button type=\"submit\" class=\"button primary\" form=\"ready-open\">Open Pigeon Swarm</button>"
            ),
            "{html}"
        );
        assert_eq!(marked_parts(&html), BTreeSet::new());
        assert_eq!(forms(&html), forms_of(&[Control::ReadyOpen]));
        assert!(!html.contains("step-line"), "{html}");
        assert!(!html.contains(">Back<"), "{html}");
        assert!(!html.contains("<input"), "{html}");
    }
}

#[test]
fn ready_shows_the_full_username_as_the_profile_page_does() {
    let shown = |stage| draw(stage, opened(Tier::PasswordOnly));
    for findable in [Findable::ByName, Findable::FullUsernameOnly] {
        let held = own_name("ada", findable);
        let (label, chip) = (say(FULL_LABEL), say(held_chip(Some(&held)).words));
        let html = shown(ready_named(held));
        for part in [
            format!("<span class=\"code-label\">{label}</span>"),
            "<bdi>ada#7K2M-91QF-H3TD-X8RB</bdi>".to_owned(),
            chip,
        ] {
            assert!(html.contains(&part), "{part}: {html}");
        }
    }
    // Without the full one the name is alone, under its label.
    let html = shown(ready_named(own_name("ada", Findable::NotPublished)));
    assert!(html.contains("<bdi>ada</bdi>"), "{html}");
    assert!(html.contains(&say(HANDLE_LABEL)), "{html}");
    assert!(!html.contains("ada#"), "{html}");
    // What was not read is not drawn, and nothing is made up for it.
    let html = shown(ready(Tier::PasswordOnly));
    assert!(!html.contains("account-handle"), "{html}");
}

#[test]
fn ready_is_busy_while_the_account_goes_over_to_the_app() {
    let html = draw(
        ready_at(Tier::PasswordOnly, ReadyPhase::Opening),
        opened(Tier::PasswordOnly),
    );
    assert!(
        html.contains(
            "<button type=\"submit\" class=\"button primary\" form=\"ready-open\" disabled=true>Open Pigeon Swarm</button>"
        ),
        "{html}"
    );
    assert!(
        !html.contains(&say(
            strings::ready::open_fault(OpenAppFault::Unclassified).title
        )),
        "{html}"
    );
}

#[test]
fn a_hand_over_that_failed_says_why_and_the_button_can_be_pressed_again() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let html = draw(
            ready_at(Tier::PasswordOnly, ReadyPhase::Failed(fault)),
            opened(Tier::PasswordOnly),
        );
        assert_notice(&html, strings::ready::open_fault(fault));
        assert!(
            html.contains(
                "<button type=\"submit\" class=\"button primary\" form=\"ready-open\">Open Pigeon Swarm</button>"
            ),
            "{html}"
        );
    }
}

// ---- what every state has --------------------------------------------------------

/// The design tells the level of protection on the last screen, beside the
/// row "This device is protected by"; the names step of the design has no
/// notice, and at 1440 by 900 its "Done" must stay in view.
#[test]
fn the_notice_of_the_system_login_is_on_the_ready_screen_at_that_level_only() {
    let notice = strings::SYSTEM_LOGIN_NOTICE;
    for (name, stage, session) in every_state() {
        let html = draw(stage.clone(), session.clone());
        let expected = match &stage {
            // The screen of a restored account shows no level.
            Stage::Ready(ready) => {
                ready.account == ReadyFor::NewAccount && session.tier() == Some(Tier::SystemLogin)
            }
            // The gate names the level its key file names, under its title.
            Stage::Unlock(unlock) => unlock.tier == Some(Tier::SystemLogin),
            Stage::Welcome(_)
            | Stage::ExistingAccount(_)
            | Stage::Node(_)
            | Stage::Protect(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Restore(_)
            | Stage::Names(_) => false,
        };
        assert_eq!(
            html.contains(&say(notice.title)),
            expected,
            "{name}: {html}"
        );
        if expected {
            assert_notice(&html, notice);
        }
    }
}

#[test]
fn the_banner_of_the_protection_is_on_every_screen_once_there_is_a_profile() {
    let mut with_banner = 0;
    for (name, stage, session) in every_state() {
        // On the unlock gate a level that nobody named is one that is not
        // known. So it is on the node step of the account it opened, and on
        // the way to a new folder from the gate. Elsewhere there is no profile
        // yet while no level is named.
        let (tier, has_a_profile) = match &stage {
            Stage::Unlock(unlock)
            | Stage::Restore(Restore::NewFolder {
                from: CameFrom::Unlock(unlock),
            }) => (unlock.tier, true),
            Stage::Node(NodeStep {
                purpose: NodeFor::OpenedAccount { .. },
                ..
            }) => (session.tier(), true),
            Stage::Welcome(_)
            | Stage::ExistingAccount(_)
            | Stage::Node(_)
            | Stage::Protect(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Names(_)
            | Stage::Restore(_)
            | Stage::Ready(_) => (session.tier(), session.tier().is_some()),
        };
        let banner = match tier {
            Some(Tier::Hardware | Tier::SystemLogin) => None,
            Some(Tier::PasswordOnly) => Some(strings::PASSWORD_ONLY_BANNER),
            Some(Tier::Unrecognised) | None => Some(strings::UNKNOWN_PROTECTION_BANNER),
        }
        .filter(|_| has_a_profile);
        let html = draw(stage, session.clone());
        assert_eq!(
            html.contains("class=\"tier-banner\""),
            banner.is_some(),
            "{name}: {html}"
        );
        if let Some(banner) = banner {
            with_banner += 1;
            assert!(
                html.starts_with(&format!(
                    "{TOP}<div class=\"tier-banner\"><div class=\"note warn\" role=\"note\">"
                )),
                "{name}: {html}"
            );
            // The banner is in the top row, above the room of the screen, so
            // it takes its own height and lies over nothing. The development
            // notice follows it in the same row.
            let row = top_row(&html).unwrap_or_default();
            assert!(row.contains(&words(banner)), "{name}: {html}");
            assert!(
                row.contains("</div></div><p class=\"dev-notice\""),
                "{name}: {html}"
            );
            // It has no close control: nothing in it is a button.
            let end = html.find("<main").unwrap_or_default();
            assert!(!html[..end].contains("<button"), "{name}: {html}");
        } else {
            assert!(
                html.starts_with(&format!("{TOP}<p class=\"dev-notice\"")),
                "{name}: {html}"
            );
        }
    }
    assert!(with_banner > 5, "{with_banner}");
}

#[test]
fn no_step_before_the_creation_has_the_banner_when_the_person_chose_the_password_alone() {
    // The key store can still answer at the creation, so no level is known yet.
    let chosen = with_node()
        .lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
        .offered_tier_set(Tier::PasswordOnly);
    for stage in [
        protect_without_key_store(false),
        protect_without_key_store(true),
        gate(),
        check(),
    ] {
        let html = draw(stage, chosen.clone());
        assert!(!html.contains("tier-banner"), "{html}");
    }
}

#[test]
fn the_development_notice_is_on_every_screen() {
    for (name, stage, session) in every_state() {
        let html = draw(stage, session);
        assert!(
            html.contains("<p class=\"dev-notice\" role=\"note\">"),
            "{name}: {html}"
        );
        assert!(
            html.contains("<span>Development build, test accounts only</span></p>"),
            "{name}: {html}"
        );
        // It ends the top row, above the stage, so it never lies over a screen.
        let row = top_row(&html).unwrap_or_default();
        assert!(row.contains("<p class=\"dev-notice\""), "{name}: {html}");
        assert!(
            screen(&html).is_some_and(|screen| !screen.contains("dev-notice")),
            "{name}: {html}"
        );
        assert!(html.ends_with(FRAME_END), "{name}: {html}");
        assert_eq!(html.matches("class=\"dev-notice\"").count(), 1, "{name}");
    }
}

// ---- layout: what lies where, and what scrolls ---------------------------------

/// The declarations of the rule of the sheet whose selector list is `selector`.
fn rule(sheet: &str, selector: &str) -> Vec<String> {
    let body = rule_body(sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
    declarations(&body)
}

/// Checks that `rule` holds each declaration of `wanted`.
fn assert_declares(rule: &[String], wanted: &[&str], selector: &str) {
    for declaration in wanted {
        assert!(
            rule.iter().any(|held| held == declaration),
            "{selector} lacks {declaration:?}: {rule:?}"
        );
    }
}

/// Checks that `rule` sets none of the properties of `properties`.
fn assert_sets_none(rule: &[String], properties: &[&str], selector: &str) {
    for property in properties {
        let prefix = format!("{property}:");
        assert!(
            !rule.iter().any(|held| held.starts_with(&prefix)),
            "{selector} sets {property}: {rule:?}"
        );
    }
}

#[test]
fn the_dialog_of_every_state_with_a_question_is_inside_the_stage() {
    let mut pages: Vec<(String, String)> = every_state()
        .into_iter()
        .map(|(name, stage, session)| (name, draw(stage, session)))
        .collect();
    let mut seed = Run::with_seed_shown(with_node());
    assert!(seed.press(Control::SeedShownCancel));
    pages.push(("seed question".to_owned(), seed.html()));
    let mut with_dialog = 0;
    for (name, html) in pages {
        // The top row never holds a dialog, so a dialog never covers it.
        let row = top_row(&html).unwrap_or_else(|| panic!("{name}: no top row in {html}"));
        assert!(!row.contains("dialog"), "{name}: {html}");
        if html.contains("class=\"dialog-layer") {
            with_dialog += 1;
            // The layer is drawn in the window of the stage, before the frame ends.
            let screen = screen(&html).unwrap_or_default();
            assert!(screen.contains("class=\"dialog-layer"), "{name}: {html}");
            assert!(html.ends_with(FRAME_END), "{name}: {html}");
        }
    }
    assert!(with_dialog > 1, "{with_dialog}");
}

#[test]
fn only_the_window_scrolls_and_nothing_is_fixed_to_the_window() {
    let sheet = sheet();
    assert!(
        !sheet.contains("position: fixed"),
        "a fixed box lies over the screen"
    );
    assert!(
        !sheet.contains("position: sticky"),
        "a sticky box lies over the screen"
    );
    assert_declares(
        &rule(&sheet, ".flow"),
        &["height: 100vh", "flex-direction: column"],
        ".flow",
    );
    assert_declares(
        &rule(&sheet, ".stage"),
        &["position: relative", "flex: 1", "min-height: 0"],
        ".stage",
    );
    assert_declares(
        &rule(&sheet, ".window"),
        &["flex: 1", "min-height: 0", "overflow-y: auto"],
        ".window",
    );
    // The window has no position, so a dialog layer inside it is placed in the
    // stage: it neither scrolls with the screen nor is cut by it.
    assert_sets_none(&rule(&sheet, ".window"), &["position"], ".window");
}

/// The webview scrolls a control that takes the focus only when none of it
/// shows. With room at both ends of the scroll box, a field the top row half
/// hides at 200 percent text is scrolled in whole when Tab reaches it
/// (measured in a web view of the system at 960 by 640 and 1440 by 900).
#[test]
fn a_control_that_takes_the_focus_is_scrolled_in_whole() {
    let sheet = sheet();
    assert_declares(
        &rule(&sheet, ".window"),
        &["padding: 24px", "scroll-padding-block: 24px"],
        ".window",
    );
}

#[test]
fn the_top_row_lies_over_nothing() {
    let sheet = sheet();
    let row = rule(&sheet, ".top-row");
    assert_declares(&row, &["flex: none", "flex-wrap: wrap"], ".top-row");
    assert_sets_none(&row, &["position", "z-index"], ".top-row");
    for selector in [".tier-banner", ".dev-notice"] {
        assert_sets_none(&rule(&sheet, selector), &["position", "z-index"], selector);
    }
    // The development notice takes no click.
    assert_declares(
        &rule(&sheet, ".dev-notice"),
        &["pointer-events: none"],
        ".dev-notice",
    );
    // The old bottom row is gone with its rule.
    assert!(rule_body(&sheet, ".dev-strip").is_none(), "{sheet}");
}

#[test]
fn a_dialog_scrolls_inside_the_stage_and_is_centred_safely() {
    let sheet = sheet();
    let layer = rule(&sheet, ".dialog-layer");
    assert_declares(
        &layer,
        &["position: absolute", "inset: 0", "overflow-y: auto"],
        ".dialog-layer",
    );
    // Centring by alignment cuts the top of a dialog taller than the stage.
    for unsafe_centring in ["align-items: center", "justify-content: center"] {
        assert!(
            !layer.iter().any(|held| held == unsafe_centring),
            "{layer:?}"
        );
    }
    // The layer, not the backdrop, carries the scrim: it stays dim at any
    // scroll position.
    assert_declares(&layer, &["background: var(--bg-scrim)"], ".dialog-layer");
    assert_declares(&rule(&sheet, ".dialog"), &["margin: auto"], ".dialog");
    assert_declares(
        &rule(&sheet, ".dialog-layer.opaque"),
        &["background: var(--bg-rail)"],
        ".dialog-layer.opaque",
    );
}

#[test]
fn a_choice_control_covers_its_card() {
    // Focus brings the native control into view: covering the card, it brings
    // the whole card.
    let selector = ".radio-input, .checkbox-input";
    assert_declares(
        &rule(&sheet(), selector),
        &[
            "position: absolute",
            "inset: 0",
            "width: 100%",
            "height: 100%",
            "opacity: 0",
            "pointer-events: none",
        ],
        selector,
    );
}

/// "Done" ends the step "How people see you". Its card is the design's: 18
/// pixels between its parts, 8 between the three choices, 36 above and
/// below. With those values "Done" ends within
/// a window of 1440 by 856 (measured in a replica page of the style sheet: its
/// bottom edge is at 800 with the system login and at 840 under the banner of a
/// password-only device), and a fault note only makes the window scroll to it.
/// A style edit that grows a part moves "Done" out of view.
#[test]
fn the_last_step_keeps_the_design_spacing_and_ends_with_done() {
    let sheet = sheet();
    assert_declares(
        &rule(&sheet, ".gate"),
        &["gap: 18px", "padding: 36px 40px"],
        ".gate",
    );
    assert_declares(&rule(&sheet, ".stack"), &["gap: 18px"], ".stack");
    assert_declares(&rule(&sheet, ".find"), &["gap: 8px"], ".find");
    assert_declares(
        &rule(&sheet, ".radio-card"),
        &["gap: 12px", "padding: 12px 14px"],
        ".radio-card",
    );
    let html = draw(names(None, None), opened(Tier::PasswordOnly));
    let at = |needle: &str| {
        html.find(needle)
            .unwrap_or_else(|| panic!("no {needle} in {html}"))
    };
    let parts = [
        at("id=\"field-display-name\""),
        at("id=\"field-username\""),
        at("class=\"find\""),
        at("value=\"by-name\""),
        at(&main_button("Done")),
    ];
    assert!(parts.is_sorted(), "{parts:?} in {html}");
    // Nothing follows the button but the closing of its footer, form, card,
    // window, stage and frame.
    let after_done = &html[at(&main_button("Done"))..];
    assert!(!after_done.contains("class=\"note"), "{html}");
    assert!(!after_done.contains("<p"), "{html}");
}

#[test]
fn the_cards_centre_safely_in_the_window() {
    // Auto margins centre while there is room, and start a taller card at the
    // top, reachable by scrolling. Centring by alignment would cut its top.
    let sheet = sheet();
    let selector = ".window > .gate, .window > .seed-stage";
    assert_declares(&rule(&sheet, selector), &["margin: auto"], selector);
    assert_sets_none(
        &rule(&sheet, ".window"),
        &["align-items", "justify-content"],
        ".window",
    );
}

#[test]
fn every_state_takes_nothing_from_outside_and_carries_no_style_attribute() {
    for (name, stage, session) in every_state() {
        let html = draw(stage, session);
        assert_takes_nothing_from_outside(&html);
        assert!(!html.contains("style="), "{name}: {html}");
        assert!(!html.contains("<script"), "{name}: {html}");
        assert!(!html.contains("href="), "{name}: {html}");
        // The one picture is the logo of the welcome screen.
        let pictures = html.matches("src=").count();
        assert!(pictures <= 1, "{name}: {html}");
        if pictures == 1 {
            assert!(html.contains("src=\"/logo.png\""), "{name}: {html}");
        }
    }
}

#[test]
fn every_class_a_screen_draws_has_a_rule_in_the_style_sheet() {
    let sheet = sheet();
    let mut classes = BTreeSet::new();
    for (_, stage, session) in every_state() {
        classes.extend(classes_of(&draw(stage, session)));
    }
    let mut seed = Run::with_seed_shown(with_node());
    classes.extend(classes_of(&seed.html()));
    assert!(seed.press(Control::SeedShownCancel));
    classes.extend(classes_of(&seed.html()));
    assert!(classes.len() > 60, "{classes:?}");
    for class in classes {
        assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
    }
}

#[test]
fn every_marker_of_a_state_names_its_part() {
    for (name, stage, session) in every_state() {
        let html = draw(stage.clone(), session);
        let expected: BTreeSet<String> = match &stage {
            Stage::Unlock(unlock) => super::unlock::parts_of(unlock.state),
            Stage::ExistingAccount(_) => parts_of(&[strings::LINK_DEVICE]),
            // The node that answered is shown, not asked for: no part of the
            // search for nodes is on that screen.
            Stage::Node(step)
                if matches!(
                    step.form.phase,
                    NodePhase::Reached(_)
                        | NodePhase::Asking(_)
                        | NodePhase::Deciding(..)
                        | NodePhase::Saving(_)
                ) =>
            {
                BTreeSet::new()
            }
            Stage::Node(_) => parts_of(&[strings::NODE_DISCOVERY]),
            // The node that answered is shown whole.
            Stage::Finishing(Finishing::NodeFault { form, .. })
                if matches!(form.phase, NodePhase::Reached(_) | NodePhase::Saving(_)) =>
            {
                BTreeSet::new()
            }
            Stage::Welcome(_)
            | Stage::Names(_)
            | Stage::Protect(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Restore(_)
            | Stage::Ready(_) => BTreeSet::new(),
        };
        assert_eq!(marked_parts(&html), expected, "{name}");
    }
}

#[test]
fn the_step_line_counts_the_five_steps_and_no_other_screen_has_one() {
    for (name, stage, session) in every_state() {
        let html = draw(stage.clone(), session.clone());
        let expected = match stage {
            Stage::Node(NodeStep {
                purpose: NodeFor::NewAccount,
                ..
            }) => Some("Step 1 of 5"),
            // The steps are those of a new account; a restore has none.
            Stage::Protect(_) if session.setup() == Setup::Restore => None,
            Stage::Protect(_) => Some("Step 2 of 5"),
            Stage::SeedGate(_) | Stage::SeedShown(_) => Some("Step 3 of 5"),
            // A failed publication shows the node step again, outside the
            // count; after an unlock the node step is no step of the setup.
            // An account that is not finished is outside the count too.
            Stage::Finishing(
                Finishing::NodeFault { .. }
                | Finishing::NotConfirmed { .. }
                | Finishing::SendingAgain { .. }
                | Finishing::OpeningSent
                | Finishing::Unsendable { .. }
                | Finishing::NeverSigned
                | Finishing::AskingToRemove { .. }
                | Finishing::Removing
                | Finishing::NotAllRemoved(_),
            )
            | Stage::Node(_)
            | Stage::Welcome(_)
            | Stage::ExistingAccount(_)
            | Stage::Ready(_)
            | Stage::Restore(_)
            | Stage::Unlock(_) => None,
            Stage::CheckNotes(_) | Stage::Mismatch(_) | Stage::Finishing(_) => Some("Step 4 of 5"),
            Stage::Names(_) => Some("Step 5 of 5"),
        };
        match expected {
            Some(text) => assert!(html.contains(&step_line(text)), "{name}: {html}"),
            None => assert!(!html.contains("step-line"), "{name}: {html}"),
        }
    }
}

#[test]
fn no_screen_of_a_new_account_from_the_seed_on_has_a_way_back() {
    for (name, stage, session) in every_state() {
        let html = draw(stage.clone(), session);
        let back = html.contains(">Back</button>");
        let expected = match stage {
            Stage::Protect(Protect::Editing(form)) => !form.offers_lower_tier(),
            // The form for another address leads back to the account.
            Stage::ExistingAccount(_)
            | Stage::Node(_)
            | Stage::Finishing(Finishing::NotConfirmed { form: Some(_), .. })
            | Stage::Protect(Protect::Reading | Protect::Checking)
            | Stage::Restore(
                Restore::Form(_)
                | Restore::Reading
                | Restore::NodeProblem { .. }
                | Restore::NewFolder { .. },
            ) => true,
            // With something kept the one way on is to finish it.
            Stage::Restore(Restore::Failed { fault, left }) => {
                left == RestoreLeft::Nothing && fault != RestoreFault::ProfileExists
            }
            Stage::Welcome(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Names(_)
            | Stage::Restore(
                Restore::Looking { .. }
                | Restore::Found { .. }
                | Restore::NoAccount { .. }
                | Restore::Stopped { .. }
                | Restore::Restoring
                | Restore::OpeningSession
                | Restore::GiveUp(_)
                | Restore::SessionFailed(_),
            )
            | Stage::Ready(_) => false,
            // The form after "Try anyway" is the one unlock screen with a way back.
            Stage::Unlock(unlock) => unlock.try_anyway_sizes().is_some(),
        };
        assert_eq!(back, expected, "{name}: {html}");
    }
}

#[test]
fn every_control_is_drawn_by_some_state_with_a_form_of_its_own() {
    let mut drawn = BTreeSet::new();
    for (name, stage, session) in every_state() {
        let html = draw(stage, session);
        let ids = forms(&html);
        // No two forms of a screen share an id.
        assert_eq!(
            ids.len(),
            html.matches("<form id=\"").count(),
            "{name}: {html}"
        );
        // Every button names a form of the screen, or sits inside one. The
        // form of the guide is in the window around the flow.
        for form in html
            .split(" form=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
        {
            let around = form == crate::screens::notices::NoticeControl::Guide.form();
            assert!(
                around || ids.contains(form),
                "{name}: no form {form} in {html}"
            );
        }
        drawn.extend(ids.into_iter().map(str::to_owned));
    }
    let expected: BTreeSet<String> = Control::ALL
        .iter()
        .map(|control| control.form().to_owned())
        .collect();
    assert_eq!(drawn, expected);
    assert_eq!(
        expected.len(),
        Control::ALL.len(),
        "two controls share a form id"
    );
}
