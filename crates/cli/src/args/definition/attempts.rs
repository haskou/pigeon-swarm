// SPDX-License-Identifier: AGPL-3.0-only
//! The definition of `forget-key-store-attempts` (spec section 3.15.7, "Remove
//! anyway"): one flag, `--profile`, and no flag, argument or variable that
//! could give the confirmation, a password or a node.

use clap::Command;

use super::{id, path_arg};

pub(super) fn forget_key_store_attempts() -> Command {
    Command::new("forget-key-store-attempts")
        .about(
            "Forget the key store set-up attempts of a profile path that its key store can no \
             longer answer for, after a typed yes; a key store that answers clears their items \
             first, and items in a key store this device cannot reach stay there",
        )
        .long_about(
            "Forget the key store set-up attempts of a profile path that its key store can no \
             longer answer for, after a typed yes; a key store that answers clears their items \
             first, and items in a key store this device cannot reach stay there.\n\n\
             Takes its yes only from a person at a terminal: a standard input that is a pipe \
             or a file is refused before anything is read. Reads no password and opens no \
             profile, so it works for a path whose profile is gone. Prints counts only, never \
             a name, and says how to delete a leftover item by hand.",
        )
        .arg(
            path_arg(id::PROFILE, "profile", "PROFILE")
                .help(
                    "The profile database path whose key store set-up attempts are forgotten; \
                     the path may hold no database any more",
                )
                .required(true),
        )
}
