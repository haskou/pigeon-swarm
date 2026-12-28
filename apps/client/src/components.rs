// SPDX-License-Identifier: AGPL-3.0-only
//! The components of the client, drawn from the Nest design.
//!
//! Rules every component here meets:
//!
//! - It only draws. Text and state arrive as props; a component names no model,
//!   port or backend type. A text arrives as a `Message` of the translation
//!   layer or as the `UserText` of a person, never as a `String` or a `&str`,
//!   so a literal does not compile as a text. The few words a component owns (the name of a close
//!   button, "Show" and "Hide", the marker) come from the catalogue
//!   ([`texts`]).
//! - Text is a text node, which the renderer escapes. No component sets markup
//!   from a prop.
//! - Its look is a class of `assets/app.css`. No component writes a text style
//!   attribute: the content security policy of the page refuses one. The one
//!   exception to the classes is a person's colour ([`user_colour`]), set as a
//!   named style property, which the page script sets through the style
//!   object and the policy allows.
//! - The page listens for six kinds of event only: `submit`, `toggle`, `copy`,
//!   `cut`, `visible`, which only [`end_mark`] sets, and `keydown`, which only
//!   [`dialog`] sets: on a dialog, and on the scope of the screens whose cancel
//!   control opens one (the page script of the copy sends no key but Escape, so
//!   the listeners hear nothing typed).
//!   The page script sends the values of a form with every `click`, `input`,
//!   `change` and key event once any element listens for that kind, so an
//!   action is a form with a submit button ([`action`]), and a control with
//!   two states is a `details` element ([`secret_field`]).

pub mod action;
pub mod avatar;
pub mod banner;
pub mod bullets;
pub mod button;
pub mod chat_row;
pub mod checkbox;
pub mod chip;
pub mod code_box;
pub mod cut_note;
pub mod dialog;
pub mod doing;
pub mod end_mark;
pub mod facts;
pub mod field;
pub mod gate;
pub mod hold;
pub mod icon;
pub mod logo;
pub mod marker;
pub mod node_id;
pub mod note;
pub mod offer;
pub mod qr;
pub mod radio;
pub mod rail;
pub mod secret_field;
pub mod seed_line;
pub mod spoken;
pub mod texts;
pub mod untrusted;
pub mod user_bar;
pub mod user_colour;

#[cfg(test)]
mod tests;
