// SPDX-License-Identifier: AGPL-3.0-only
//! Every text of the first-run screens.
//!
//! A text comes from one of two places. Most are the words of the approved
//! design, copied as written. The rest are marked `Not in the design`: the
//! design draws no frame for their state, so they were written for this
//! client and wait for a copy review.
//!
//! Rules of this module:
//!
//! - A text is picked by the variant of a typed outcome, with a match that
//!   lists every variant. No text is built from the message of an error.
//! - A text names a class of cause and an action. It holds no path, no code
//!   and no lower error text.
//! - Exactly three texts take a value. Two take the number of the seed group
//!   to type back ([`check::body`], [`check::label`]): the number says where
//!   to look and is not secret. The third takes two amounts of memory the
//!   account library counted ([`unlock::memory_text`]). Every other text is
//!   constant.
//! - "Nothing was changed" is written only where that is true.

use crate::card::CardRef;
use crate::port::first_run::{
    CreateFault, Findability, NamesFault, NodeRefusal, OpenAppFault, ProtectRefusal, PublishFault,
    SeedFault, SessionFault, Tier,
};
use crate::todo_card;

use super::{ProtectNotice, SeedHistory, StartRefusal};

/// How loud a notice is: the colour and the icon of its box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Something to know.
    Info,
    /// Something to act on, or a risk.
    Warn,
    /// Something failed or is lost.
    Danger,
}

/// The words of a notice box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: &'static str,
    /// Its sentence.
    pub text: &'static str,
}

impl Notice {
    const fn info(title: &'static str, text: &'static str) -> Self {
        Self {
            tone: Tone::Info,
            title,
            text,
        }
    }

    const fn warn(title: &'static str, text: &'static str) -> Self {
        Self {
            tone: Tone::Warn,
            title,
            text,
        }
    }

    const fn danger(title: &'static str, text: &'static str) -> Self {
        Self {
            tone: Tone::Danger,
            title,
            text,
        }
    }
}

/// A part of a screen that is not built yet: the card that builds it and what
/// it is. The screen shows the marker with the card id; the part does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotBuilt {
    /// The card that builds the part.
    pub card: CardRef,
    /// What the part is, for the name of the marker.
    pub what: &'static str,
}

/// "Link with another device".
pub const LINK_DEVICE: NotBuilt = NotBuilt {
    card: todo_card!("PS-053"),
    what: "Linking with another device",
};

/// "Restore with your recovery seed".
pub const RESTORE_FROM_SEED: NotBuilt = NotBuilt {
    card: todo_card!("PS-1819"),
    what: "Restoring with your recovery seed",
};

/// The check that a node answers and takes new accounts, before the account
/// is made.
pub const NODE_REACH_CHECK: NotBuilt = NotBuilt {
    card: todo_card!("PS-1821"),
    what: "Checking that the node can be reached before your account is made",
};

/// The check that a node answers, before the account the unlock opened goes
/// to the app with it.
pub const NODE_REACH_CHECK_OPENED: NotBuilt = NotBuilt {
    card: todo_card!("PS-1821"),
    what: "Checking that the node can be reached before your chats open",
};

/// Saving the node address.
pub const NODE_SAVED: NotBuilt = NotBuilt {
    card: todo_card!("PS-1813"),
    what: "Saving the node address. It is kept until you quit",
};

/// Saving the node address, for the account the unlock opened. Back drops the
/// node it was given, so this says nothing about keeping it until the quit.
pub const NODE_SAVED_OPENED: NotBuilt = NotBuilt {
    card: todo_card!("PS-1813"),
    what: "Saving the node address",
};

/// The part "Found on your network" of the design: a node found on the local
/// network, offered under the address field. No card builds it yet; it is
/// listed on the gate card of the milestone until one is made.
pub const NODE_DISCOVERY: NotBuilt = NotBuilt {
    card: todo_card!("PS-1837"),
    what: "Finding a node on your local network",
};

/// The protection level before the account exists, and the choice of no
/// password.
pub const PROTECTION_LEVEL: NotBuilt = NotBuilt {
    card: todo_card!("PS-294"),
    what: "Showing the protection level before your account exists, and the choice of no password",
};

/// The password strength check and the position of a refused character.
pub const PASSWORD_STRENGTH: NotBuilt = NotBuilt {
    card: todo_card!("PS-1820"),
    what: "Checking the strength of the password, and naming the character that cannot be used",
};

/// The message for not enough memory, with its second try.
pub const MEMORY_MESSAGE: NotBuilt = NotBuilt {
    card: todo_card!("PS-1820"),
    what: "Saying when there is not enough memory, and trying anyway",
};

/// The line that shows the full username.
pub const FULL_USERNAME: NotBuilt = NotBuilt {
    card: todo_card!("PS-1822"),
    what: "Showing your full username",
};

/// One text for each reason a username is not published.
pub const USERNAME_REFUSALS: NotBuilt = NotBuilt {
    card: todo_card!("PS-1822"),
    what: "Saying why the username was not published",
};

/// "Back".
pub const BACK: &str = "Back";
/// "Continue".
pub const CONTINUE: &str = "Continue";
/// "Cancel setup".
pub const CANCEL_SETUP: &str = "Cancel setup";
/// "Try again".
pub const TRY_AGAIN: &str = "Try again";
/// "Show", on a masked field.
pub const SHOW: &str = "Show";
/// "Hide", on a field that shows its text.
pub const HIDE: &str = "Hide";
/// The name of the close button of a dialog.
pub const CLOSE: &str = "Close";

/// A step of the setup that has a step line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupStep {
    /// Choose a node.
    Node,
    /// Protect this device.
    Protect,
    /// The recovery seed.
    Seed,
    /// Check your notes, and the creation that follows it.
    Check,
    /// How people see you.
    Names,
}

/// The step line of `step`.
#[must_use]
pub const fn step_line(step: SetupStep) -> &'static str {
    match step {
        SetupStep::Node => "Step 1 of 5",
        SetupStep::Protect => "Step 2 of 5",
        SetupStep::Seed => "Step 3 of 5",
        SetupStep::Check => "Step 4 of 5",
        SetupStep::Names => "Step 5 of 5",
    }
}

/// The banner of a device that is protected by its password alone. It stays
/// at the top of the window and cannot be closed.
pub const PASSWORD_ONLY_BANNER: Notice = Notice::warn(
    "No hardware or system key store",
    "Your data depends on your password alone. Use a long password.",
);

/// The notice of a device whose key is protected by the system login.
pub const SYSTEM_LOGIN_NOTICE: Notice = Notice::info(
    "This device has no hardware key store",
    "Your key is protected by your system login only. A password is required.",
);

/// The notice or the banner the protection `tier` asks for, once the profile
/// exists. A level this build has no name for has no text of its own.
#[must_use]
pub const fn tier_notice(tier: Tier) -> Option<Notice> {
    match tier {
        Tier::SystemLogin => Some(SYSTEM_LOGIN_NOTICE),
        Tier::PasswordOnly => Some(PASSWORD_ONLY_BANNER),
        Tier::Unrecognised => None,
    }
}

/// The notice for a key store that cannot answer now.
const NO_KEY_STORE_NOW: Notice = Notice::warn(
    "No key store is available right now",
    "Neither the hardware key store nor the system login store answers. Try again, or use a password alone, with its warning.",
);

/// Not in the design. The notice for a key store that lost what it held.
const KEY_STORE_LOST: Notice = Notice::danger(
    "The key store cannot be used",
    "Setup cannot continue on this device right now.",
);

/// Not in the design. The notice for a build that makes no account on this
/// operating system.
const TARGET_REFUSED: Notice = Notice::danger(
    "This computer cannot hold an account yet",
    "This build does not create accounts on this operating system. Nothing was changed.",
);

/// Not in the design. The notice for a profile that another process has open.
const OPEN_ELSEWHERE: Notice = Notice::warn(
    "This account is open in another window",
    "Close the other Pigeon Swarm, then try again.",
);

/// Not in the design. The notice for a folder that holds an account, found
/// when a new one was about to be made.
const FOLDER_TAKEN: Notice = Notice::warn(
    "This folder already has an account",
    "Choose another profile folder to make a new account. Nothing was changed.",
);

/// The notice for a node that does not answer.
const NODE_UNREACHABLE: Notice = Notice::danger(
    "Cannot reach this node",
    "Check the address and your internet connection, then try again.",
);

/// Not in the design. The notice for a seed step that cannot go on with the
/// seed it has.
const SEED_STEP_STARTS_AGAIN: Notice = Notice::warn(
    "Setup has to start again",
    "That seed is discarded. You get a new seed to write down.",
);

/// The welcome screen.
pub mod welcome {
    use super::{Notice, StartRefusal, TARGET_REFUSED};

    /// The title.
    pub const TITLE: &str = "Welcome to Pigeon Swarm";
    /// The sentence under the title.
    pub const BODY: &str = "Private messages and communities, run by the people who use them.";
    /// The first fact chip.
    pub const FACT_ENCRYPTED: &str = "End-to-end encrypted";
    /// The second fact chip.
    pub const FACT_NO_PHONE: &str = "No phone number, no email";
    /// The primary button.
    pub const CREATE: &str = "Create a new account";
    /// The second button.
    pub const EXISTING: &str = "I already have an account";

    /// Not in the design. Above the two buttons after an unlock found the
    /// leftover of an account setup that did not finish.
    pub const INTERRUPTED: Notice =
        Notice::info("The last account setup did not finish", "Start again.");

    /// Not in the design. Why the profile folder cannot take a new account.
    #[must_use]
    pub const fn refusal(refusal: StartRefusal) -> Notice {
        match refusal {
            StartRefusal::TargetRefused => TARGET_REFUSED,
            StartRefusal::FolderMissing => Notice::warn(
                "The profile folder does not exist",
                "Create the folder, then start Pigeon Swarm again.",
            ),
            StartRefusal::Unclassified => Notice::warn(
                "The profile folder cannot be used",
                "Check that you can read and write the folder, then try again.",
            ),
        }
    }
}

/// The unlock of the account that is already in the profile folder.
pub mod unlock {
    use super::{NotBuilt, Notice, OPEN_ELSEWHERE};
    use crate::port::first_run::MemorySize;
    use crate::todo_card;

    /// The title of the gate.
    pub const TITLE: &str = "Unlock Pigeon Swarm";
    /// The sentence under the title.
    pub const LEAD: &str = "Type your password to open your account on this device.";
    /// The label of the password field.
    pub const PASSWORD_LABEL: &str = "Password";
    /// The main button.
    pub const UNLOCK: &str = "Unlock";
    /// The line over "Restore from seed".
    pub const FORGOT: &str =
        "Forgot your password? Your recovery seed can restore your account on this device.";
    /// The button that restores the account from its seed.
    pub const RESTORE: &str = "Restore from seed";
    /// The heading while the backend unlocks.
    pub const UNLOCKING: &str = "Unlocking";
    /// The sentence while the backend unlocks.
    pub const UNLOCKING_BODY: &str =
        "This takes a moment on purpose: it makes your password hard to guess.";
    /// The help under the field after a refused password.
    pub const WRONG_PASSWORD: &str = "Could not unlock. Check your password and try again.";
    /// "Retry".
    pub const RETRY: &str = "Retry";
    /// "Try anyway".
    pub const TRY_ANYWAY_LABEL: &str = "Try anyway";
    /// The title of the notice of a short memory.
    pub const MEMORY_TITLE: &str = "Not enough free memory to unlock";
    /// The line about "Retry" on the memory screens.
    pub const RETRY_LINE: &str =
        "Retry asks for your password again. It is cleared as soon as you send it.";
    /// The line about "Try anyway".
    pub const TRY_ANYWAY_LINE: &str = "Trying anyway may slow your computer down or close other apps. Nothing is changed if it fails.";
    /// The notice of a failed allocation.
    pub const ALLOC_FAILED: Notice = Notice::danger(
        "Your computer could not give Pigeon Swarm enough memory",
        "Close some apps and try again. Nothing was changed.",
    );
    /// The notice of a key store that cannot answer now.
    pub const TEMPORARY: Notice = Notice::warn(
        "The key store is not available right now",
        "Unlock it, then try again. Nothing was changed on this computer.",
    );
    /// The line under "Try again" of a key store that cannot answer now.
    pub const TEMPORARY_SUPPORT: &str =
        "If it never comes back, you can restore your account from your recovery seed.";
    /// The title of the screen of a lost device key.
    pub const LOST_TITLE: &str = "The device key is unavailable";
    /// The notice of a lost device key. The design draws it with no title.
    pub const LOST: Notice = Notice::danger(
        "",
        "This computer no longer has the key that protects your data. This can happen if the security chip was reset or your data was moved here from another computer.",
    );
    /// The first sentence of the body of a lost device key. The two that
    /// follow it in the design speak of the restore, which is not built.
    pub const LOST_BODY: &str = "Nothing was deleted.";
    /// "Link with another device".
    pub const LINK: &str = "Link with another device";
    /// The notice of an unexpected answer of the key store.
    pub const ADAPTER_FAULT: Notice = Notice::danger(
        "The key store returned an unexpected result",
        "Pigeon Swarm stopped before changing anything. Close the app and open it again.",
    );
    /// The line under the notice of an unexpected answer of the key store.
    pub const ADAPTER_SUPPORT: &str =
        "If it keeps happening, you can restore your account from your recovery seed.";
    /// "Close Pigeon Swarm".
    pub const CLOSE_APP_LABEL: &str = "Close Pigeon Swarm";
    /// Not in the design. The notice of a profile another process has open.
    pub const OPEN_ELSEWHERE_NOTICE: Notice = OPEN_ELSEWHERE;

    /// "Try anyway": one attempt with less free memory than it asks for.
    pub const TRY_ANYWAY: NotBuilt = NotBuilt {
        card: todo_card!("PS-1837"),
        what: "Trying anyway with less free memory",
    };
    /// "Close Pigeon Swarm" from the screen of an unexpected answer.
    pub const CLOSE_APP: NotBuilt = NotBuilt {
        card: todo_card!("PS-1837"),
        what: "Closing Pigeon Swarm from this screen",
    };
    /// Why an account did not open, told apart.
    pub const WHY_NOT_OPENED: NotBuilt = NotBuilt {
        card: todo_card!("PS-1837"),
        what: "Saying why your account did not open",
    };
    /// Why the open account did not reach the app, told apart.
    pub const WHY_NOT_HANDED: NotBuilt = NotBuilt {
        card: todo_card!("PS-1837"),
        what: "Saying why your open account did not reach the app",
    };
    /// Opening an account on this operating system.
    pub const OPEN_ON_THIS_SYSTEM: NotBuilt = NotBuilt {
        card: todo_card!("PS-1475"),
        what: "Opening an account on this operating system",
    };

    /// An amount of memory as the person reads it: whole megabytes below a
    /// gigabyte, gigabytes with one decimal from there on. The word "about"
    /// is in the sentence.
    #[must_use]
    pub fn memory_size(size: MemorySize) -> String {
        const MEGABYTE: u64 = 1_000_000;
        const GIGABYTE: u64 = 1_000_000_000;
        let bytes = size.in_bytes();
        if bytes < GIGABYTE {
            format!("{} MB", bytes.saturating_add(MEGABYTE / 2) / MEGABYTE)
        } else {
            let tenths = bytes.saturating_add(GIGABYTE / 20) / (GIGABYTE / 10);
            format!("{}.{} GB", tenths / 10, tenths % 10)
        }
    }

    /// The sentence of the notice of a short memory.
    #[must_use]
    pub fn memory_text(needed: MemorySize, available: MemorySize) -> String {
        format!(
            "Unlocking needs about {} of free memory and about {} is free now. Close some apps and retry.",
            memory_size(needed),
            memory_size(available)
        )
    }
}

/// "I already have an account".
pub mod existing {
    /// The title.
    pub const TITLE: &str = "Add your account to this device";
    /// The sentence under the title.
    pub const BODY: &str = "Choose how to bring your account here.";
    /// The title of the first way.
    pub const LINK_TITLE: &str = "Link with another device";
    /// The sentence of the first way.
    pub const LINK_TEXT: &str =
        "Scan a code with a device where you are already signed in. Nothing to type.";
    /// The title of the second way.
    pub const RESTORE_TITLE: &str = "Restore with your recovery seed";
    /// The sentence of the second way.
    pub const RESTORE_TEXT: &str = "Use the 64 characters you wrote down when you made your account. Choose this if you no longer have another device.";
}

/// Choose a node.
pub mod node {
    use super::NodeRefusal;

    /// The title.
    pub const TITLE: &str = "Choose a node";
    /// The sentence under the title.
    pub const BODY: &str = "A node stores your encrypted messages. Your account does not belong to it, and you can use other nodes later.";
    /// The label of the address field.
    pub const ADDRESS_LABEL: &str = "Node address";
    /// What the empty address field says.
    pub const ADDRESS_PLACEHOLDER: &str = "Paste the address you were given";
    /// The help under the address field. Not in the design, which adds "or
    /// a QR code": scanning one is not built (PS-1839).
    pub const ADDRESS_HELP: &str = "The owner of the node can give you the address.";
    /// The primary button.
    pub const CONNECT: &str = "Connect";
    /// Not in the design. The sentence under the title after an unlock: the
    /// account is open and its node is not saved (PS-1813).
    pub const OPENED_BODY: &str = "Your account is open. Choose the node to connect it to.";

    /// Not in the design. The help of the address field after a text that is
    /// not a node address.
    #[must_use]
    pub const fn refusal(refusal: NodeRefusal) -> &'static str {
        match refusal {
            NodeRefusal::Malformed => {
                "This is not a node address. It ends in /p2p/ and the id of the node."
            }
        }
    }
}

/// Protect this device.
pub mod protect {
    use super::{
        FOLDER_TAKEN, KEY_STORE_LOST, NO_KEY_STORE_NOW, Notice, OPEN_ELSEWHERE, ProtectNotice,
        ProtectRefusal, TARGET_REFUSED,
    };

    /// The title.
    pub const TITLE: &str = "Protect this device";
    /// The label of the password field.
    pub const PASSWORD_LABEL: &str = "Password";
    /// The help under the password field.
    pub const PASSWORD_HELP: &str = "Use a long password. A few random words work well. Spaces are kept exactly as you type them.";
    /// The label of the repeat field.
    pub const REPEAT_LABEL: &str = "Repeat password";
    /// What the empty repeat field says.
    pub const REPEAT_PLACEHOLDER: &str = "Type it again";
    /// The second button while the key store cannot answer.
    pub const USE_PASSWORD_ONLY_INSTEAD: &str = "Use password only instead";
    /// The title of the question about the lower level.
    pub const LOWER_TITLE: &str = "Use password only?";
    /// The sentence of the question about the lower level.
    pub const LOWER_BODY: &str = "No hardware or system key store. Your data depends on your password alone. Use a long password.";
    /// The safe answer of the question.
    pub const LOWER_CANCEL: &str = "Cancel";
    /// The answer that takes the lower level.
    pub const LOWER_CONFIRM: &str = "Use password only";

    /// Where the protect screen says what a submit gave.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Placed {
        /// A notice box above the fields.
        Note(Notice),
        /// The help of the password field, in its error state.
        PasswordHelp(&'static str),
        /// The help of the repeat field, in its error state.
        RepeatHelp(&'static str),
    }

    /// What the protect screen says for `notice`, and where.
    #[must_use]
    pub const fn notice(notice: ProtectNotice) -> Placed {
        match notice {
            ProtectNotice::Mismatch => {
                Placed::RepeatHelp("The two passwords are different. Type them again.")
            }
            ProtectNotice::EdgeSpace => Placed::Note(Notice::warn(
                "Your password starts or ends with a space",
                "Spaces are kept exactly as you type them, so you will need to type the same space every time.",
            )),
            ProtectNotice::Refused(refusal) => refused(refusal),
        }
    }

    /// What the protect screen says after the backend refused. Not in the
    /// design, but for the key store that cannot answer now.
    const fn refused(refusal: ProtectRefusal) -> Placed {
        match refusal {
            ProtectRefusal::ProfileExists => Placed::Note(FOLDER_TAKEN),
            ProtectRefusal::ProfileOpenElsewhere => Placed::Note(OPEN_ELSEWHERE),
            ProtectRefusal::TargetRefused => Placed::Note(TARGET_REFUSED),
            ProtectRefusal::KeyStoreTemporary => Placed::Note(NO_KEY_STORE_NOW),
            ProtectRefusal::KeyStoreLost => Placed::Note(KEY_STORE_LOST),
            ProtectRefusal::PasswordRefused => {
                Placed::PasswordHelp("This password cannot be used. Choose a different one.")
            }
            ProtectRefusal::Unclassified => Placed::Note(Notice::warn(
                "The password could not be checked",
                "Try again. Nothing was changed.",
            )),
        }
    }
}

/// The recovery seed: the gate, the shown seed, and the question that stops
/// the setup.
pub mod seed {
    use super::{Notice, SEED_STEP_STARTS_AGAIN, SeedFault, SeedHistory};

    /// The title of the gate and of the shown seed.
    pub const TITLE: &str = "Your recovery seed";
    /// The sentence of the gate.
    pub const GATE_BODY: &str = "This is the only way to get your account back if you lose all your devices. We cannot recover it for you, and nobody else can.";
    /// The three points of the gate.
    pub const GATE_POINTS: [&str; 3] = [
        "Find a private place. Anyone who sees the seed can take over your account.",
        "Have a pen and paper ready. You will write down 16 groups of 4 characters.",
        "You will see the seed once. It cannot be shown again.",
    ];
    /// The primary button of the gate.
    pub const SHOW_MY_SEED: &str = "Show my seed";
    /// What the gate tells a person who uses a screen reader.
    pub const SCREEN_READER: Notice = Notice::warn(
        "A screen reader will read the seed aloud",
        "Each group is spoken one character at a time, saying zero and letter o, one and letter l. Check that nobody can hear it and that nothing is recording.",
    );

    /// What the gate says about an earlier seed of this flow.
    #[must_use]
    pub const fn history(history: SeedHistory) -> Option<Notice> {
        match history {
            SeedHistory::First => None,
            SeedHistory::Discarded => Some(Notice::warn(
                "This will be a new seed",
                "The last seed was discarded. Throw away the notes you made for it, because they will not work.",
            )),
            SeedHistory::Interrupted => Some(Notice::warn(
                "Setup was interrupted",
                "The last seed was discarded, so this is a new seed. Throw away any notes you made for the last one.",
            )),
        }
    }

    /// Not in the design. What the gate says when no seed could be shown or
    /// checked.
    #[must_use]
    pub const fn fault(fault: SeedFault) -> Notice {
        match fault {
            SeedFault::CouldNotMake => Notice::danger("A seed could not be made", "Try again."),
            SeedFault::AlreadyShown | SeedFault::NotShown | SeedFault::NoSeed => {
                SEED_STEP_STARTS_AGAIN
            }
        }
    }

    /// The sentence over the shown seed.
    pub const SHOWN_BODY: &str =
        "Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase.";
    /// The line under the shown seed.
    pub const LOOK_ALIKES: &str =
        "0 is the number zero and o is a letter. 1 is the number one and l is a letter.";
    /// The warning beside a first seed.
    pub const KEEP_OFFLINE: Notice = Notice::warn(
        "Keep it offline",
        "Do not take a photo or screenshot, and do not save it in a file, an email or a cloud note. Anyone who has these characters has your account.",
    );
    /// The warning beside a seed that follows an earlier one.
    pub const NEW_SEED: Notice = Notice::warn(
        "This is a new seed",
        "The last seed was discarded. The notes you made for it do not work. Throw them away and write this one down.",
    );
    /// The tick the person sets before Continue.
    pub const WRITTEN_DOWN: &str =
        "I have written down all 16 groups in order. I know this screen cannot be shown again.";

    /// The title of the question that stops the setup.
    pub const STOP_TITLE: &str = "Stop setting up your account?";
    /// The sentence of the question.
    pub const STOP_BODY: &str = "The seed on this screen will be discarded and cannot be shown again. If you start again, you get a new seed.";
    /// The answer that stops the setup.
    pub const STOP_SETUP: &str = "Stop setup";
    /// The safe answer.
    pub const KEEP_GOING: &str = "Keep going";
}

/// Check your notes, and the group that did not match.
pub mod check {
    use super::Notice;
    use crate::port::first_run::GroupAsked;

    /// The title.
    pub const TITLE: &str = "Check your notes";
    /// The help under the answer field. It is also the help of the error
    /// state, after an answer that is not four letters or digits.
    pub const ANSWER_HELP: &str = "4 letters or digits. Capital letters are fine.";
    /// What the empty answer field says.
    pub const ANSWER_PLACEHOLDER: &str = "4 characters";
    /// The warning that is on screen before the answer is sent.
    pub const ONE_TRY: Notice = Notice::warn(
        "If it does not match, you start again",
        "That seed is discarded and you get a new one to write down. Nothing is saved from it.",
    );
    /// The second button.
    pub const START_AGAIN: &str = "Start again with a new seed";
    /// The primary button.
    pub const CHECK: &str = "Check";

    /// The sentence that names the group to type. `group` is the place the
    /// backend drew; it says where to look, not what is there.
    #[must_use]
    pub fn body(group: GroupAsked) -> String {
        format!(
            "Type group {} of the seed you wrote down. The seed is not shown again.",
            group.number()
        )
    }

    /// The label of the answer field.
    #[must_use]
    pub fn label(group: GroupAsked) -> String {
        format!("Group {}", group.number())
    }

    /// The title after a group that did not match.
    pub const MISMATCH_TITLE: &str = "That group did not match";
    /// What the screen says after a group that did not match.
    pub const MISMATCH: Notice = Notice::danger(
        "That seed is discarded",
        "It cannot be used. Throw away the notes you made for it, because they will not work. We will show you a new seed.",
    );
    /// The primary button after a group that did not match, and after a
    /// creation that failed.
    pub const SHOW_A_NEW_SEED: &str = "Show a new seed";
}

/// Finishing: the creation, the publication and the open of the account. The
/// design draws no frame for this stage: but for the notices it shares with
/// other screens, its texts are not in the design.
pub mod finishing {
    use super::{
        CreateFault, FOLDER_TAKEN, KEY_STORE_LOST, NO_KEY_STORE_NOW, NODE_UNREACHABLE, Notice,
        OPEN_ELSEWHERE, PublishFault, SEED_STEP_STARTS_AGAIN, SessionFault, TARGET_REFUSED,
    };

    /// The title while the backend works.
    pub const TITLE: &str = "Creating your account";
    /// The sentence while the profile is made.
    pub const CREATING: &str = "Protecting your data on this device.";
    /// The sentence while the account is published.
    pub const PUBLISHING: &str = "Sending your account to the node.";
    /// The sentence while the account is opened.
    pub const OPENING: &str = "Opening your account.";

    /// What every failed creation says beside its cause: the confirmed seed
    /// was used up by the attempt, so the notes of it are worthless.
    pub const SEED_USED_UP: Notice = Notice::warn(
        "That seed is discarded",
        "It cannot be used. Throw away the notes you made for it, because they will not work.",
    );

    /// Why the profile was not made.
    #[must_use]
    pub const fn create_fault(fault: CreateFault) -> Notice {
        match fault {
            CreateFault::NotConfirmed => SEED_STEP_STARTS_AGAIN,
            CreateFault::ProfileExists => FOLDER_TAKEN,
            CreateFault::ProfileOpenElsewhere => OPEN_ELSEWHERE,
            CreateFault::TargetRefused => TARGET_REFUSED,
            CreateFault::IncompleteCreation => Notice::danger(
                "An earlier setup in this folder did not finish",
                "Choose another profile folder to make a new account.",
            ),
            CreateFault::KeyStoreTemporary => NO_KEY_STORE_NOW,
            CreateFault::KeyStoreLost => KEY_STORE_LOST,
            CreateFault::Unclassified => Notice::danger(
                "Your account could not be created",
                "Start again with a new seed.",
            ),
        }
    }

    /// The way on after a creation that no new seed can follow.
    pub const BACK_TO_START: &str = "Back to the start";

    /// Why the account was not published. Each state says only what is known:
    /// a node that refused is named as such, an address the transport did not
    /// take is about the address, and the state with no known cause says what
    /// happened and names no cause.
    #[must_use]
    pub const fn publish_fault(fault: PublishFault) -> Notice {
        match fault {
            PublishFault::Unreachable => NODE_UNREACHABLE,
            PublishFault::Refused => Notice::danger(
                "The node did not take your account",
                "Your account exists on this device. Check the address with the owner of the node, or enter another node.",
            ),
            PublishFault::AddressRefused => Notice::danger(
                "This node address cannot be used",
                "Your account exists on this device. Check the address, or enter another node.",
            ),
            PublishFault::Unclassified => Notice::danger(
                "Your account was not published",
                "Your account exists on this device. Try again, or enter another node.",
            ),
        }
    }

    /// Why the account was not opened.
    #[must_use]
    pub const fn session_fault(fault: SessionFault) -> Notice {
        match fault {
            SessionFault::KeyStoreTemporary => Notice::warn(
                "The key store is not available right now",
                "Unlock it and try again.",
            ),
            SessionFault::Unclassified => {
                Notice::danger("Your account could not be opened", "Try again.")
            }
        }
    }
}

/// How people see you.
pub mod names {
    use super::{Findability, NODE_UNREACHABLE, NamesFault, Notice};

    /// The title.
    pub const TITLE: &str = "How people see you";
    /// The sentence under the title. Not in the design, which says "You can
    /// change all of this later in My account.": the settings are not built
    /// (PS-1827), so the design sentence comes back with them.
    pub const BODY: &str = "Changing these after setup is not built yet.";
    /// The label of the display name field.
    pub const DISPLAY_NAME_LABEL: &str = "Display name";
    /// The help under the display name field.
    pub const DISPLAY_NAME_HELP: &str = "Anything you like. It does not have to be unique.";
    /// The label of the username field.
    pub const USERNAME_LABEL: &str = "Username";
    /// The help under the username field. It is also the help of the error
    /// state, after a username that breaks a rule of its form.
    pub const USERNAME_HELP: &str = "Lowercase letters, numbers, dot and underscore.";
    /// The title of the choice.
    pub const FIND_TITLE: &str = "Who can find you in the Public network";
    /// The sentence of the choice.
    pub const FIND_TEXT: &str =
        "You choose this for each network. A network you join later starts as not published.";
    /// The primary button.
    pub const DONE: &str = "Done";

    /// The title of the radio of `findable`.
    #[must_use]
    pub const fn find_title(findable: Findability) -> &'static str {
        match findable {
            Findability::NotPublished => "Do not publish a username here",
            // Not in the design, which adds ", link or QR code": neither is
            // built (PS-1823).
            Findability::FullUsernameOnly => "Only with my full username",
            Findability::ByName => "People can find me by name",
        }
    }

    /// The sentence of the radio of `findable`. The design gives the third
    /// radio a sentence that repeats the typed username; this client hears
    /// no typing, so that radio has none.
    #[must_use]
    pub const fn find_text(findable: Findability) -> Option<&'static str> {
        match findable {
            // Not in the design, which says "with a link or QR code": the
            // contact card is the way that is built.
            Findability::NotPublished => Some("People can still add you with your contact card."),
            Findability::FullUsernameOnly => Some("You decide who gets it."),
            Findability::ByName => None,
        }
    }

    /// Where the names screen says why a submit did not finish.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Placed {
        /// A notice box above the fields.
        Note(Notice),
        /// The help of the display name field, in its error state.
        DisplayNameHelp(&'static str),
        /// The help of the username field, in its error state.
        UsernameHelp(&'static str),
    }

    /// What the names screen says for `fault`, and where. Not in the design,
    /// but for the node that does not answer and the username help.
    #[must_use]
    pub const fn fault(fault: NamesFault) -> Placed {
        match fault {
            NamesFault::DisplayNameRefused => {
                Placed::DisplayNameHelp("This name cannot be used. Choose a different one.")
            }
            NamesFault::UsernameFormat => Placed::UsernameHelp(USERNAME_HELP),
            NamesFault::UsernameNotPublished => Placed::Note(Notice::warn(
                "The username was not published",
                "Try again, or choose another username.",
            )),
            NamesFault::Unreachable => Placed::Note(NODE_UNREACHABLE),
            NamesFault::Refused | NamesFault::Unclassified => Placed::Note(Notice::danger(
                "Your name was not saved on the node",
                "Try again.",
            )),
        }
    }
}

/// The account is ready.
pub mod ready {
    use super::{Notice, OpenAppFault, Tier};

    /// The title.
    pub const TITLE: &str = "Your account is ready";
    /// The sentence under the title.
    pub const BODY: &str = "Keep your recovery seed somewhere safe and offline. It is the only way back if you lose all your devices.";
    /// The name of the first fact.
    pub const NODE: &str = "Node";
    /// The name of the second fact.
    pub const PROTECTED_BY: &str = "This device is protected by";
    /// The label of the account number.
    pub const NUMBER_LABEL: &str = "Your account number";
    /// The help under the account number.
    pub const NUMBER_HELP: &str = "Write this number on the same paper as your seed. When you restore, it shows that you typed the right seed.";
    /// The primary button.
    pub const OPEN: &str = "Open Pigeon Swarm";

    /// The value of the fact "This device is protected by". The last value
    /// is not in the design.
    #[must_use]
    pub const fn tier(tier: Tier) -> &'static str {
        match tier {
            Tier::SystemLogin => "System login",
            Tier::PasswordOnly => "Password only",
            Tier::Unrecognised => "Not known",
        }
    }

    /// Why the account did not go over to the app. Not in the design (copy
    /// review): neither fault is mended by a new press, so both name the
    /// way out.
    #[must_use]
    pub const fn open_fault(fault: OpenAppFault) -> Notice {
        match fault {
            OpenAppFault::NotOpen | OpenAppFault::Unclassified => Notice::danger(
                "Pigeon Swarm could not open your account",
                "Close Pigeon Swarm and start it again with a new profile folder.",
            ),
        }
    }
}
