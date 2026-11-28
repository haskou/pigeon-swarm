// SPDX-License-Identifier: AGPL-3.0-only
//! The two linking commands of flow F06 (spec section 3.2, "Linking a
//! device"): `link-device` on the new device ([`new_device`]) and
//! `approve-link` on the existing one ([`existing`], [`listing`]).
//!
//! Both only call the SDK's linking engines: the CLI parses no code, computes
//! no check code, account number or fingerprint, and signs, seals or derives
//! nothing. What it adds is the front end: the screens and their order
//! ([`screens`]), the answers it reads from standard input and the waits it runs
//! beside them ([`wait`]), and the line each end prints ([`refusal`]).
//!
//! Neither command takes a password, the code, the check code or an answer on
//! the command line or from the environment. `--password-file` is the opening
//! password (`approve-link`) or the new profile's password (`link-device`),
//! never the password that confirms the send.

mod accepted;
mod existing;
mod listing;
mod new_device;
mod refusal;
mod screens;
mod wait;

pub use existing::approve_link;
pub use new_device::link_device;
pub use refusal::LinkingFailure;
#[cfg(test)]
pub(in crate::commands) use {
    accepted::{AcceptedLinking, confirm_account_number},
    existing::{check_code_confirmed, gate, gate_refused, offer, send_and_list},
    listing::{OwnPending, PendingSide, ReplyRead, confirm_listing_number, reply_read},
    new_device::{LiveLinking, inviting_phase, show_code, wait_for_an_account},
    refusal::{
        SendStage, after_send, cancelled_while_inviting, refusal_told, send_refused, send_stage,
        step_four_failure, wiped, with_the_withdrawal,
    },
    screens::{
        GATE_PROMPT, PASTE_WARNING, SEED_WARNING, SENT_NOTE, code_screen, existing_account_number,
        grants_pending_line, linked_line, listed_lines, new_device_account_number, send_question,
        sent_lines,
    },
    wait::{Interrupt, Lines},
};
