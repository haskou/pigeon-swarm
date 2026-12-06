// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::accept_contact_answers` takes the answers of a fetch; it is private (E0624).
use pigeon_sdk::Profile;

fn probe() {
    let _ = Profile::accept_contact_answers;
}

fn main() {}
