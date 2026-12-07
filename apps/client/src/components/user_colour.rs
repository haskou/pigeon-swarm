// SPDX-License-Identifier: AGPL-3.0-only
//! A person's colour, worked out from the bytes of their account alone
//! (PS-1810), by the rule of `design/client/_nest/usercolor.py`.
//!
//! - Bytes 0 and 1, big-endian, modulo 360 give the hue; byte 2 modulo 3 the
//!   tone. 1080 colours.
//! - Lightness and colour strength are fixed per tone in OKLCH, so no hue
//!   looks brighter than another on the dark theme. The colour strength is
//!   lowered in steps of 0.004 until the colour exists on a screen (sRGB).
//! - The darker shade fills an avatar without a picture, under a white
//!   initial; the lighter shade writes the person's name in a conversation.
//! - Every device computes the same colour for the same account, the own one
//!   included. Nothing is stored and nothing is sent.
//!
//! It is decoration, never proof of who someone is: two accounts can share a
//! colour, and anyone can make accounts until one has the colour they want.
//! The username, the account id and the safety number stay the only cues of
//! identity.
//!
//! What reaches the page is a value of [`Rgb::css`]: `#` and six lower-case
//! hex digits, made from three bytes. No text of the network ever reaches a
//! style property through here.

use std::fmt;

/// The number of hues.
pub const HUES: u16 = 360;

/// `(lightness, colour strength)` in OKLCH of the avatar fill and of the
/// name, per tone: the `TONES` of `usercolor.py`.
pub const TONES: [((f64, f64), (f64, f64)); 3] = [
    ((0.50, 0.13), (0.80, 0.11)),
    ((0.44, 0.10), (0.86, 0.08)),
    ((0.54, 0.09), (0.76, 0.13)),
];

/// The step by which the colour strength is lowered until the colour fits.
const CHROMA_STEP: f64 = 0.004;

/// The range a linear channel may be in and still count as on the screen:
/// 0..1 with the slack of `usercolor.py`, written as its literals.
const GAMUT: std::ops::RangeInclusive<f64> = -0.0005..=1.0005;

/// A colour of the screen: red, green and blue, one byte each.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rgb([u8; 3]);

impl Rgb {
    /// The three bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 3] {
        self.0
    }

    /// The colour as the style sheet writes it: `#rrggbb`, lower case.
    #[must_use]
    pub fn css(self) -> String {
        let [red, green, blue] = self.0;
        format!("#{red:02x}{green:02x}{blue:02x}")
    }
}

impl fmt::Debug for Rgb {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Rgb(..)")
    }
}

/// The two shades of one person's colour. `Debug` prints neither: a colour
/// tells a little about the account it comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserColour {
    /// The darker shade: the fill of an avatar without a picture.
    fill: Rgb,
    /// The lighter shade: the person's name in a conversation.
    name: Rgb,
}

impl UserColour {
    /// The colour of the account whose identifier is `account`: bytes 0 and
    /// 1 give the hue, byte 2 the tone.
    #[must_use]
    pub fn of(account: &[u8; 32]) -> Self {
        let [first, second, third, ..] = *account;
        let hue = u16::from_be_bytes([first, second]) % HUES;
        let tone = usize::from(third) % TONES.len();
        Self::at(hue, tone)
    }

    /// The colour of `hue` (below [`HUES`]) and `tone` (below the number of
    /// [`TONES`]); a tone past the last is taken modulo their number.
    #[must_use]
    pub fn at(hue: u16, tone: usize) -> Self {
        let (fill, name) = TONES[tone % TONES.len()];
        let hue = f64::from(hue % HUES);
        Self {
            fill: oklch(fill.0, fill.1, hue),
            name: oklch(name.0, name.1, hue),
        }
    }

    /// The fill of an avatar without a picture.
    #[must_use]
    pub const fn fill(self) -> Rgb {
        self.fill
    }

    /// The colour of the person's name.
    #[must_use]
    pub const fn name(self) -> Rgb {
        self.name
    }
}

impl fmt::Debug for UserColour {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UserColour(..)")
    }
}

/// OKLCH to linear sRGB, in the order of operations of `usercolor.py`.
fn linear(lightness: f64, chroma: f64, hue: f64) -> [f64; 3] {
    let radians = hue.to_radians();
    let green_red = chroma * radians.cos();
    let blue_yellow = chroma * radians.sin();
    let cone = |x: f64, y: f64| (lightness + x * green_red + y * blue_yellow).powf(3.0);
    let long = cone(0.396_337_777_4, 0.215_803_757_3);
    let medium = cone(-0.105_561_345_8, -0.063_854_172_8);
    let short = cone(-0.089_484_177_5, -1.291_485_548_0);
    [
        4.076_741_662_1 * long - 3.307_711_591_3 * medium + 0.230_969_929_2 * short,
        -1.268_438_004_6 * long + 2.609_757_401_1 * medium - 0.341_319_396_5 * short,
        -0.004_196_086_3 * long - 0.703_418_614_7 * medium + 1.707_614_701_0 * short,
    ]
}

/// The OKLCH colour as a colour of the screen; its colour strength is
/// lowered until the colour exists on a screen.
fn oklch(lightness: f64, mut chroma: f64, hue: f64) -> Rgb {
    let mut rgb = linear(lightness, chroma, hue);
    while !rgb.iter().all(|value| GAMUT.contains(value)) && chroma > 0.0 {
        chroma -= CHROMA_STEP;
        rgb = linear(lightness, chroma, hue);
    }
    Rgb(rgb.map(|value| byte(encoded(value.clamp(0.0, 1.0)))))
}

/// The sRGB transfer function of a linear channel in 0..1.
fn encoded(value: f64) -> f64 {
    if value <= 0.003_130_8 {
        12.92 * value
    } else {
        1.055 * value.powf(1.0 / 2.4) - 0.055
    }
}

/// A channel in 0..1 as a byte, rounded half to even as Python's `round`.
fn byte(value: f64) -> u8 {
    let scaled = (255.0 * value).round_ties_even();
    (0..=u8::MAX)
        .rev()
        .find(|candidate| f64::from(*candidate) <= scaled)
        .unwrap_or(0)
}
