// SPDX-License-Identifier: AGPL-3.0-only
//! A person's colour: the values of `design/client/_nest/usercolor.py`, the
//! shape of what reaches a style property, and the contrast of all 1080
//! colours against what is drawn on them and what they are drawn on.

use crate::components::user_colour::{HUES, TONES, UserColour};

/// An account identifier that starts with `start` and is 0 after it.
fn account(start: [u8; 3]) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..3].copy_from_slice(&start);
    bytes
}

/// Every colour: each hue of each tone.
fn every_colour() -> impl Iterator<Item = UserColour> {
    (0..TONES.len()).flat_map(|tone| (0..HUES).map(move |hue| UserColour::at(hue, tone)))
}

#[test]
fn a_colour_is_the_one_usercolor_py_gives_for_the_same_account() {
    // From `from_account` of usercolor.py, run on these first three bytes.
    for (start, fill, name) in [
        // hue 0 in each tone.
        ([0x00, 0x00, 0x00], "#9c3e60", "#f89fbb"),
        ([0x00, 0x00, 0x01], "#7d3850", "#febccf"),
        ([0x00, 0x00, 0x02], "#99576c", "#f48cae"),
        // 0xffff = 65535 wraps to hue 15; 255 to tone 0.
        ([0xff, 0xff, 0xff], "#9f3e4b", "#fca0a7"),
        // hue 359, byte 4 to tone 1.
        ([0x01, 0x67, 0x04], "#7d3851", "#febcd0"),
        ([0x00, 0x96, 0x05], "#457d52", "#6fc884"),
        ([0xab, 0xcd, 0xef], "#946234", "#ec9c54"),
        // The fill of hue 52 is lowered once until it fits on a screen; that
        // of hue 206 twelve times, the most of any colour.
        ([0x00, 0x34, 0x00], "#994a06", "#f6a97a"),
        ([0x00, 0xce, 0x00], "#0f707a", "#57d2e0"),
    ] {
        let colour = UserColour::of(&account(start));
        assert_eq!(colour.fill().css(), fill, "{start:02x?}");
        assert_eq!(colour.name().css(), name, "{start:02x?}");
    }
}

#[test]
fn only_the_first_three_bytes_of_the_account_count() {
    let mut other = account([0x12, 0x34, 0x56]);
    other[3..].fill(0xff);
    assert_eq!(
        UserColour::of(&other),
        UserColour::of(&account([0x12, 0x34, 0x56]))
    );
    // The same identifiers as the test doubles of the chat port.
    assert_eq!(UserColour::of(&[1; 32]).fill().css(), "#2c5389");
    assert_eq!(UserColour::of(&[2; 32]).name().css(), "#67c98b");
}

#[test]
fn every_colour_reaches_the_page_as_a_hash_and_six_lower_case_hex_digits() {
    let mut count = 0;
    for colour in every_colour() {
        for shade in [colour.fill(), colour.name()] {
            let css = shade.css();
            assert_eq!(css.len(), 7, "{css}");
            assert!(css.starts_with('#'), "{css}");
            assert!(
                css[1..]
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{css}"
            );
        }
        count += 1;
    }
    assert_eq!(count, 1080);
}

#[test]
fn the_debug_of_a_colour_prints_no_shade() {
    let colour = UserColour::of(&account([0, 0, 0]));
    let shown = format!("{colour:?} {:?}", colour.fill());
    assert!(!shown.contains("9c"), "{shown}");
    assert!(!shown.contains("156"), "{shown}");
}

/// The value of the token `name` in `assets/tokens.css`, as bytes.
fn token(name: &str) -> [u8; 3] {
    let tokens = include_str!("../../../assets/tokens.css");
    let line = tokens
        .lines()
        .find(|line| line.trim_start().starts_with(&format!("{name}:")))
        .unwrap_or_else(|| panic!("no token {name}"));
    let value = line.split(':').nth(1).unwrap().trim().trim_end_matches(';');
    let hex = value.strip_prefix('#').unwrap();
    assert_eq!(hex.len(), 6, "{name}: {value}");
    let channel = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    [channel(0), channel(2), channel(4)]
}

/// The relative luminance of a colour, from its bytes, as `usercolor.py`
/// computes it.
fn luminance(colour: [u8; 3]) -> f64 {
    let channel = |byte: u8| {
        let value = f64::from(byte) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let [red, green, blue] = colour;
    0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)
}

/// The contrast ratio of two colours.
fn contrast(one: [u8; 3], two: [u8; 3]) -> f64 {
    let (one, two) = (luminance(one), luminance(two));
    (one.max(two) + 0.05) / (one.min(two) + 0.05)
}

#[test]
fn every_colour_keeps_a_contrast_of_at_least_4_5() {
    // The initial is drawn in `--text-on-brand` (`.avatar` in app.css); the
    // name on the conversation, the panels and the raised boxes.
    let initial = token("--text-on-brand");
    let backgrounds = [
        ("--bg-chat", token("--bg-chat")),
        ("--bg-panel", token("--bg-panel")),
        ("--bg-raised", token("--bg-raised")),
    ];
    let mut worst_fill = f64::MAX;
    let mut worst_name = [f64::MAX; 3];
    for colour in every_colour() {
        worst_fill = worst_fill.min(contrast(initial, colour.fill().bytes()));
        for (worst, (_, background)) in worst_name.iter_mut().zip(backgrounds) {
            *worst = worst.min(contrast(colour.name().bytes(), background));
        }
    }
    assert!(worst_fill >= 4.5, "initial on fill: {worst_fill}");
    for (worst, (token, _)) in worst_name.iter().zip(backgrounds) {
        assert!(*worst >= 4.5, "name on {token}: {worst}");
    }
    // The worst cases `check()` of usercolor.py prints, to two places.
    let shown = |value: f64| format!("{value:.2}");
    assert_eq!(shown(worst_fill), "4.80");
    assert_eq!(worst_name.map(shown), ["7.07", "7.59", "5.87"]);
}
