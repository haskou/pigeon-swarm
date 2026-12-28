// SPDX-License-Identifier: AGPL-3.0-only
//! Takes a page apart into its status regions, so a test can say what a screen
//! reader reads aloud by itself (point 11 of section 3 of the security rules of
//! the desktop client).

/// What marks a part of a page that a screen reader reads aloud by itself and
/// that is no status region: the client has none.
pub(crate) const OTHER_LIVE_PARTS: [&str; 6] = [
    "aria-live",
    "role=\"log\"",
    "role=\"alert\"",
    "role=\"timer\"",
    "role=\"marquee\"",
    "<output",
];

/// The mark of a status region.
const STATUS: &str = "role=\"status\"";

/// The kinds of a status region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Region {
    /// The one of the window, before every page.
    Window,
    /// The answer line under the box of a whole node ID.
    CopyLine,
    /// The one of a dialog, of a notice or of a page with no chat.
    Doing,
    /// The one of a conversation.
    Conversation,
    /// The one of the unlock screen.
    Unlock,
}

/// Every form of a region: its whole opening tag.
const FORMS: [(Region, &str); 7] = [
    (
        Region::Window,
        "<div class=\"window-news for-assistive\" role=\"status\">",
    ),
    (Region::CopyLine, "<p class=\"code-help\" role=\"status\">"),
    (Region::Doing, "<div class=\"doing\" role=\"status\">"),
    (Region::Doing, "<div class=\"doing apart\" role=\"status\">"),
    (
        Region::Conversation,
        "<div class=\"for-assistive\" role=\"status\">",
    ),
    (
        Region::Unlock,
        "<div id=\"unlock-status\" class=\"unlock-status\" role=\"status\" tabindex=\"-1\">",
    ),
    (
        Region::Unlock,
        "<div id=\"unlock-status\" class=\"unlock-status\" role=\"status\" tabindex=\"-1\" autofocus=true>",
    ),
];

/// The status regions of a page, each with its whole content.
#[derive(Debug)]
pub(crate) struct Regions<'a> {
    /// Those of the window: one, or none in a page drawn without its window.
    pub(crate) window: Vec<&'a str>,
    /// Those under the boxes of a whole node ID.
    pub(crate) copy_lines: Vec<&'a str>,
    /// Every other one.
    pub(crate) others: Vec<(Region, &'a str)>,
}

/// Takes `html` apart. It fails on a region whose tag is none of [`FORMS`], and
/// on every other part that is read aloud by itself.
#[track_caller]
pub(crate) fn regions_of(html: &str) -> Regions<'_> {
    for live in OTHER_LIVE_PARTS {
        assert!(!html.contains(live), "{live} in {html}");
    }
    let mut found: Vec<(usize, Region, &str)> = FORMS
        .iter()
        .flat_map(|(kind, tag)| {
            html.match_indices(tag)
                .map(|(at, _)| (at, *kind, content(&html[at + tag.len()..], tag)))
        })
        .collect();
    assert_eq!(
        html.matches(STATUS).count(),
        found.len(),
        "a status region of another form: {html}"
    );
    found.sort_by_key(|(at, _, _)| *at);
    let mut regions = Regions {
        window: Vec::new(),
        copy_lines: Vec::new(),
        others: Vec::new(),
    };
    for (_, kind, content) in found {
        match kind {
            Region::Window => regions.window.push(content),
            Region::CopyLine => regions.copy_lines.push(content),
            Region::Doing | Region::Conversation | Region::Unlock => {
                regions.others.push((kind, content));
            }
        }
    }
    regions
}

/// What stands in the element that `tag` opened, up to its own end; `rest` is
/// the page after that tag.
#[track_caller]
fn content<'a>(rest: &'a str, tag: &str) -> &'a str {
    let name = if tag.starts_with("<p ") { "p" } else { "div" };
    let (begin, end) = (format!("<{name}"), format!("</{name}>"));
    let mut from = 0;
    loop {
        let at = from + rest[from..].find(&end).expect("the region ends");
        // An end belongs to the region when each element of its name that began
        // before it has ended.
        if rest[..at].matches(&begin).count() == rest[..at].matches(&end).count() {
            return &rest[..at];
        }
        from = at + end.len();
    }
}

/// The texts between the tags of `region`.
pub(crate) fn texts_in(region: &str) -> Vec<String> {
    region
        .split('<')
        .filter_map(|part| part.split_once('>'))
        .map(|(_, text)| text.to_owned())
        .filter(|text| !text.is_empty())
        .collect()
}

/// Checks that `region` holds text and nothing that names a person, takes the
/// focus or a press, or gives a name of its own to a screen reader.
#[track_caller]
pub(crate) fn assert_only_texts(region: &str) {
    for refused in [
        "<bdi",
        "<button",
        "<input",
        "<a ",
        "<form",
        "tabindex",
        " id=",
        "aria-label",
        "aria-description",
        " title=",
    ] {
        assert!(!region.contains(refused), "{refused} in {region}");
    }
}

#[test]
fn a_page_is_taken_apart_into_its_regions() {
    let regions = regions_of(
        "<div class=\"window-news for-assistive\" role=\"status\"><p>one</p></div>\
         <p class=\"code-help\" role=\"status\">two</p><p>x</p>\
         <div class=\"doing\" role=\"status\"><div><div>three</div></div></div><div>y</div>",
    );
    assert_eq!(regions.window, ["<p>one</p>"]);
    assert_eq!(regions.copy_lines, ["two"]);
    assert_eq!(
        regions.others,
        [(Region::Doing, "<div><div>three</div></div>")]
    );
}

#[test]
#[should_panic(expected = "a status region of another form")]
fn a_region_of_an_unknown_form_fails() {
    let _ = regions_of("<div class=\"notice-bars\" role=\"status\"></div>");
}

#[test]
#[should_panic(expected = "aria-live in")]
fn a_live_part_that_is_no_region_fails() {
    let _ = regions_of("<p aria-live=\"polite\">x</p>");
}

#[test]
#[should_panic(expected = "<button in")]
fn a_control_in_a_region_fails() {
    assert_only_texts("<p>x</p><button>y</button>");
}
