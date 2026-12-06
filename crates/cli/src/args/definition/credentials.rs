// SPDX-License-Identifier: AGPL-3.0-only
//! The definitions of the commands that work on the credentials of a profile
//! and contact no node: `unlock` (flow F04), `change-password` (flow F05) and
//! `forget-key-store-attempts` (spec section 3.15.7, "Remove anyway"), which has
//! one flag, `--profile`, and no flag, argument or variable that could give the
//! confirmation, a password or a node.

use clap::Command;

use super::{id, path_arg, with_profile};

pub(super) fn unlock() -> Command {
    with_profile(Command::new("unlock"))
        .about(
            "Unlock the profile with the local password (and the system key store factor, when \
             the profile uses it) and say how its key is protected",
        )
        .long_about(
            "Unlock the profile with the local password, and with the factor of the system key \
             store when the profile is protected by it, and say how its key is protected.\n\n\
             Contacts no node and creates no profile. As at every open, it may raise the stored \
             password-hash cost (the key file is rewritten under the same password) and, on a \
             profile with a key store factor, remove leftover key store entries of earlier \
             failed set-ups; a failed unlock changes nothing. The password is the first line \
             of standard input, or the first line of `--password-file`. A wrong password and a wrong factor \
             give one refusal; a key store that cannot answer now says to unlock it and try \
             again, and one that lost the key says to restore from the seed.",
        )
}

pub(super) fn change_password() -> Command {
    with_profile(Command::new("change-password"))
        .about("Change the local password of the profile")
        .long_about(
            "Change the local password of the profile.\n\n\
             Standard input is the current password line, then the new password line (unless \
             `--password-file` and `--new-password-file` supply them); on a terminal both are \
             asked without echo and the new one twice. The profile, its key and the key store \
             item stay as they are; after the change the old password no longer opens the key \
             file on disk, but a copy of the key file made earlier still opens with it (the root \
             key and the database key do not change). Contacts no node.",
        )
        .arg(
            path_arg(
                id::NEW_PASSWORD_FILE,
                "new-password-file",
                "NEW_PASSWORD_FILE",
            )
            .help(
                "Read the new local password from the first line of this file instead of from \
                 standard input. The file must be readable by its owner only (mode 600); one \
                 that the group or others can read is refused",
            ),
        )
}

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
