// SPDX-License-Identifier: AGPL-3.0-only
//! Which words each state of the first-run screens shows, as keys.
//!
//! The words are the messages of `messages/en/first-run.ftl`; a key names one
//! ([`crate::text::first_run`]). Most are the words of the design, copied as
//! written. The rest are marked `Not in the design`: the design draws no frame
//! for their state, so they were written for this client.
//!
//! Rules of this module:
//!
//! - A text is picked by the variant of a typed outcome, with a match that
//!   lists every variant. No text is built from the message of an error.
//! - A text names a class of cause and an action. It holds no path, no code
//!   and no lower error text.
//! - Exactly ten texts take a value. One takes the place of the step, two take
//!   the number of the seed group to type back ([`check::numbered`]): the
//!   number says where to look and is not secret. One takes the place of the
//!   character of a new password that cannot be used ([`protect::character`]):
//!   it says where to look, and the character is never named. Two do the same
//!   for a typed recovery seed: the place of the character that cannot be in a
//!   seed, and how many groups have a check letter that does not fit
//!   ([`restore::problem`]). Two are about a restore that began with another
//!   node: one takes the address of that node, as a text of its own
//!   ([`crate::text::UserText`]), and one the hours until any other node can
//!   finish it ([`restore::Cause::OtherNode`]). The last two take two amounts
//!   of memory the account library counted ([`unlock::memory`], for the unlock
//!   and for the creation). Every other text is constant.
//! - "Nothing was changed" is written only where that is true.

use crate::port::deletion::LeftBehind;
use crate::port::first_run::{
    CharacterPlace, CreateFault, FindFault, GroupAsked, IdOrigin, Leftover, NamesFault,
    NodeAddress, NodeRefusal, OpenAppFault, ProtectRefusal, PublishFault, RemovedBecause,
    RestoreFault, SeedFault, SeedProblem, SessionFault, Tier, Unsendable,
};
use crate::port::pasted_seed::PastedCopy;
use crate::secret::PasswordRefusal;
use crate::text::arguments::{Amount, Counted, Figured, Memory, Numbered, Position};
use crate::text::first_run as keys;
use crate::text::look::ChipTone;
use crate::text::{Key, NoArgs};

pub use crate::text::look::{NotBuilt, Notice, Tone};

use super::{ProtectNotice, SeedHistory};

/// "Link with another device".
pub const LINK_DEVICE: NotBuilt = NotBuilt {
    what: keys::not_built::LINK_DEVICE,
};

/// The part "Found on your network" of the design: a node found on the local
/// network, offered under the address field. Nothing builds it yet.
pub const NODE_DISCOVERY: NotBuilt = NotBuilt {
    what: keys::not_built::NODE_DISCOVERY,
};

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

/// How many steps the setup has: the second value of every step line.
const SETUP_STEPS: u64 = 5;

/// The values of the step line of `step`, for [`keys::steps::STEP`].
#[must_use]
pub const fn step_line(step: SetupStep) -> Position {
    let step = match step {
        SetupStep::Node => 1,
        SetupStep::Protect => 2,
        SetupStep::Seed => 3,
        SetupStep::Check => 4,
        SetupStep::Names => 5,
    };
    Position {
        step,
        total: SETUP_STEPS,
    }
}

/// The banner of a device that is protected by its password alone. It stays
/// at the top of the window and cannot be closed.
pub const PASSWORD_ONLY_BANNER: Notice = Notice::warn(
    keys::notice::PASSWORD_ONLY_BANNER_TITLE,
    keys::notice::PASSWORD_ONLY_BANNER_TEXT,
);

/// The notice of a device whose key is protected by the system login.
pub const SYSTEM_LOGIN_NOTICE: Notice = Notice::info(
    keys::notice::SYSTEM_LOGIN_TITLE,
    keys::notice::SYSTEM_LOGIN_TEXT,
);

/// The banner of a device whose protection is not known. It says so, and never
/// says that the password alone protects the account.
pub const UNKNOWN_PROTECTION_BANNER: Notice = Notice::warn(
    keys::notice::UNKNOWN_PROTECTION_BANNER_TITLE,
    keys::notice::UNKNOWN_PROTECTION_BANNER_TEXT,
);

/// The banner that the protection `tier` of a profile asks for, on every screen
/// of the app. `None` is a level that nobody named. A screen of a first run with
/// no profile yet does not ask.
#[must_use]
pub const fn protection_banner(tier: Option<Tier>) -> Option<Notice> {
    match tier {
        Some(Tier::Hardware | Tier::SystemLogin) => None,
        Some(Tier::PasswordOnly) => Some(PASSWORD_ONLY_BANNER),
        Some(Tier::Unrecognised) | None => Some(UNKNOWN_PROTECTION_BANNER),
    }
}

/// The tone of the chip that names the level `tier`, on every screen that has
/// one: a level that asks for the password alone, one that this version cannot
/// name and one that is not known are to look at, never quiet.
#[must_use]
pub const fn level_tone(tier: Option<Tier>) -> ChipTone {
    match tier {
        Some(Tier::Hardware) => ChipTone::Good,
        Some(Tier::SystemLogin) => ChipTone::Quiet,
        Some(Tier::PasswordOnly | Tier::Unrecognised) | None => ChipTone::Warn,
    }
}

/// The notice for a key store that cannot answer now.
const NO_KEY_STORE_NOW: Notice = Notice::warn(
    keys::notice::NO_KEY_STORE_NOW_TITLE,
    keys::notice::NO_KEY_STORE_NOW_TEXT,
);

/// Not in the design. The notice for a key store that lost what it held.
const KEY_STORE_LOST: Notice = Notice::danger(
    keys::notice::KEY_STORE_LOST_TITLE,
    keys::notice::KEY_STORE_LOST_TEXT,
);

/// Not in the design. The notice for a build that makes no account on this
/// operating system.
const TARGET_REFUSED: Notice = Notice::danger(
    keys::notice::TARGET_REFUSED_TITLE,
    keys::notice::TARGET_REFUSED_TEXT,
);

/// Not in the design. The notice for a profile that another process has open.
const OPEN_ELSEWHERE: Notice = Notice::warn(
    keys::notice::OPEN_ELSEWHERE_TITLE,
    keys::notice::OPEN_ELSEWHERE_TEXT,
);

/// Not in the design. The notice for a folder that holds an account, found
/// when a new one was about to be made.
const FOLDER_TAKEN: Notice = Notice::warn(
    keys::notice::FOLDER_TAKEN_TITLE,
    keys::notice::FOLDER_TAKEN_TEXT,
);

/// The notice for a node that does not answer.
const NODE_UNREACHABLE: Notice = Notice::danger(
    keys::notice::NODE_UNREACHABLE_TITLE,
    keys::notice::NODE_UNREACHABLE_TEXT,
);

/// Not in the design. The notice for a seed step that cannot go on with the
/// seed it has.
const SEED_STEP_STARTS_AGAIN: Notice = Notice::warn(
    keys::notice::SEED_STEP_STARTS_AGAIN_TITLE,
    keys::notice::SEED_STEP_STARTS_AGAIN_TEXT,
);

/// The welcome screen.
pub mod welcome {
    use super::{Notice, TARGET_REFUSED, keys};

    /// Not in the design. Above the two buttons after an unlock or a restore found
    /// the leftover of an account setup that did not finish.
    pub const INTERRUPTED: Notice = Notice::info(
        keys::welcome::INTERRUPTED_TITLE,
        keys::welcome::INTERRUPTED_TEXT,
    );

    /// Not in the design. This build makes no account on this system.
    pub const TARGET_REFUSED_NOTICE: Notice = TARGET_REFUSED;
}

/// The unlock of the account that is already in the profile folder.
pub mod unlock {
    use super::{Amount, Memory, NotBuilt, Notice, OPEN_ELSEWHERE, OpenAppFault, keys};
    use crate::model::first_run::unlock::Why;
    use crate::port::first_run::{MemorySize, OpenStop};

    /// The notice of a failed allocation.
    pub const ALLOC_FAILED: Notice = Notice::danger(
        keys::unlock::ALLOC_FAILED_TITLE,
        keys::unlock::ALLOC_FAILED_TEXT,
    );
    /// The notice of a key store that cannot answer now.
    pub const TEMPORARY: Notice =
        Notice::warn(keys::unlock::TEMPORARY_TITLE, keys::unlock::TEMPORARY_TEXT);
    /// The notice of a key store that is not the one of the set-up.
    pub const ANOTHER_STORE: Notice = Notice::warn(
        keys::unlock::ANOTHER_STORE_TITLE,
        keys::unlock::ANOTHER_STORE_TEXT,
    );
    /// The notice of a lost device key. The design draws it with no title.
    pub const LOST: Notice = Notice::danger(
        keys::unlock::LOST_NOTICE_TITLE,
        keys::unlock::LOST_NOTICE_TEXT,
    );
    /// The notice of an unexpected answer of the key store.
    pub const ADAPTER_FAULT: Notice = Notice::danger(
        keys::unlock::ADAPTER_FAULT_TITLE,
        keys::unlock::ADAPTER_FAULT_TEXT,
    );
    /// Not in the design. The notice over the password form after the node
    /// confirmed the account and the account did not start.
    pub const CONFIRMED: Notice =
        Notice::info(keys::unlock::CONFIRMED_TITLE, keys::unlock::CONFIRMED_TEXT);
    /// Not in the design. The notice of a stored record that cannot be read.
    /// It says nothing about whether the account was finished.
    pub const DAMAGED: Notice =
        Notice::danger(keys::unlock::DAMAGED_TITLE, keys::unlock::DAMAGED_TEXT);
    /// Not in the design. The notice of a key that another build stored.
    pub const ANOTHER_BUILD: Notice = Notice::danger(
        keys::unlock::ANOTHER_BUILD_TITLE,
        keys::unlock::ANOTHER_BUILD_TEXT,
    );
    /// Not in the design. The notice of a profile another process has open.
    pub const OPEN_ELSEWHERE_NOTICE: Notice = OPEN_ELSEWHERE;

    /// Not in the design. Why the account did not open, over the password form.
    /// No text says anything about the password that was typed.
    #[must_use]
    pub const fn not_opened(why: Why) -> Notice {
        let title = keys::unlock::NOT_OPENED_TITLE;
        match why {
            Why::Stopped(OpenStop::Files) => Notice::danger(title, keys::unlock::NOT_OPENED_FILES),
            Why::Stopped(OpenStop::RecordMissing) => {
                Notice::danger(title, keys::unlock::NOT_OPENED_MISSING)
            }
            Why::Stopped(OpenStop::SelfTest) => {
                Notice::danger(title, keys::unlock::NOT_OPENED_SELF_TEST)
            }
            Why::Stopped(OpenStop::NodeAddress) => {
                Notice::danger(title, keys::unlock::NOT_OPENED_NODE)
            }
            Why::Stopped(OpenStop::Session) => {
                Notice::warn(title, keys::unlock::NOT_OPENED_SESSION)
            }
            Why::Busy => Notice::warn(title, keys::unlock::NOT_OPENED_BUSY),
            Why::NotKnown => Notice::warn(title, keys::unlock::NOT_OPENED_UNKNOWN),
        }
    }

    /// Not in the design. Why the account that the unlock opened did not reach
    /// the app: no press mends either cause, so both name the way out.
    #[must_use]
    pub const fn not_handed(fault: OpenAppFault) -> Notice {
        let title = keys::unlock::NOT_HANDED_TITLE;
        match fault {
            OpenAppFault::NotOpen => Notice::danger(title, keys::unlock::NOT_HANDED_NOT_OPEN),
            OpenAppFault::Unclassified => Notice::danger(title, keys::unlock::NOT_HANDED_NOT_TAKEN),
        }
    }

    /// Opening an account on this operating system.
    pub const OPEN_ON_THIS_SYSTEM: NotBuilt = NotBuilt {
        what: keys::not_built::UNLOCK_OPEN_ON_THIS_SYSTEM,
    };

    /// The two amounts of the sentence of a short memory, for
    /// [`keys::unlock::MEMORY_SHORT`]: the one the unlock needs and the one
    /// that is free. The word "about" is in the sentence.
    #[must_use]
    pub const fn memory(needed: MemorySize, available: MemorySize) -> Memory {
        Memory {
            needed: Amount::of_bytes(needed.in_bytes()),
            available: Amount::of_bytes(available.in_bytes()),
        }
    }
}

/// Choose a node.
pub mod node {
    use super::{IdOrigin, Key, NoArgs, NodeRefusal, Notice, keys};
    use crate::model::account_at;
    use crate::text::shell::nodes::FULL_LOCKED;

    /// What the screen says after a refusal of the typed node.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Feedback {
        /// The help under the field turns into the reason.
        Help(Key<NoArgs>),
        /// A box above the field says why.
        Notice(Notice),
        /// A box above the field says why in one sentence, with no title.
        Sentence(Key<NoArgs>),
    }

    /// The words for `refusal` of a typed node.
    #[must_use]
    pub const fn feedback(refusal: &NodeRefusal) -> Feedback {
        match refusal {
            NodeRefusal::Malformed => Feedback::Help(keys::node::MALFORMED_HELP),
            NodeRefusal::NoPeerId => Feedback::Help(keys::node::NO_PEER_ID_HELP),
            NodeRefusal::Name => Feedback::Notice(Notice::danger(
                keys::node::ERROR_NAME_TITLE,
                keys::node::ERROR_NAME_TEXT,
            )),
            NodeRefusal::Port => Feedback::Notice(Notice::danger(
                keys::node::ERROR_PORT_TITLE,
                keys::node::ERROR_PORT_TEXT,
            )),
            // A name that was not found and an address the transport refused
            // say the same to the person: the name does not lead to a node.
            NodeRefusal::NoAddress | NodeRefusal::LookupFailed => Feedback::Notice(Notice::danger(
                keys::node::ERROR_NO_ADDRESS_TITLE,
                keys::node::ERROR_NO_ADDRESS_TEXT,
            )),
            NodeRefusal::DestinationRefused => Feedback::Notice(Notice::danger(
                keys::node::ERROR_DESTINATION_TITLE,
                keys::node::ERROR_DESTINATION_TEXT,
            )),
            NodeRefusal::ConnectionRefused => Feedback::Notice(Notice::danger(
                keys::node::ERROR_CONNECTION_TITLE,
                keys::node::ERROR_CONNECTION_TEXT,
            )),
            NodeRefusal::Refused => Feedback::Notice(Notice::danger(
                keys::node::ERROR_REFUSED_TITLE,
                keys::node::ERROR_REFUSED_TEXT,
            )),
            NodeRefusal::Unreachable => Feedback::Notice(Notice::danger(
                keys::node::ERROR_UNREACHABLE_TITLE,
                keys::node::ERROR_UNREACHABLE_TEXT,
            )),
            NodeRefusal::DifferentNode(_) | NodeRefusal::IdChanged => {
                Feedback::Notice(Notice::danger(
                    keys::node::ERROR_OTHER_ID_TITLE,
                    keys::node::ERROR_OTHER_ID_TEXT,
                ))
            }
            NodeRefusal::ListFull => Feedback::Sentence(FULL_LOCKED),
            NodeRefusal::NotSaved => Feedback::Notice(Notice::danger(
                keys::node::ERROR_NOT_SAVED_TITLE,
                keys::node::ERROR_NOT_SAVED_TEXT,
            )),
            NodeRefusal::AccountElsewhere => Feedback::Notice(account_at::REFUSED),
            NodeRefusal::AccountNotChecked => Feedback::Notice(account_at::UNCHECKED),
        }
    }

    /// The sentence under the node a handshake proved, for the way its id was
    /// named: the person is asked to compare an id nothing named before, and is
    /// told that an id someone named matches.
    #[must_use]
    pub const fn reached_text(origin: IdOrigin) -> Key<NoArgs> {
        match origin {
            IdOrigin::Learned => keys::node::REACHED_TEXT,
            IdOrigin::Typed => keys::node::REACHED_BY_ID_TEXT,
            IdOrigin::Saved => keys::node::REACHED_SAVED_TEXT,
        }
    }
}

/// Protect this device.
pub mod protect {
    use super::{
        CharacterPlace, FOLDER_TAKEN, Figured, KEY_STORE_LOST, Key, Memory, NO_KEY_STORE_NOW,
        NoArgs, Notice, OPEN_ELSEWHERE, PasswordRefusal, ProtectNotice, ProtectRefusal,
        TARGET_REFUSED, keys,
    };

    /// Where the protect screen says what a submit gave.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Placed {
        /// A notice box above the fields.
        Note(Notice),
        /// The help of the password field, in its error state.
        PasswordHelp(Key<NoArgs>),
        /// The help of the repeat field, in its error state.
        RepeatHelp(Key<NoArgs>),
        /// The help of the password field, in its error state, that names the
        /// place of the character a new password cannot hold.
        CharacterHelp(CharacterPlace),
        /// A notice box above the fields: not enough free memory, with what
        /// the key derivation needs and what is free.
        MemoryShort(Memory),
    }

    /// What the protect screen says for `notice`, and where.
    #[must_use]
    pub const fn notice(notice: ProtectNotice) -> Placed {
        match notice {
            ProtectNotice::NotSent(PasswordRefusal::Mismatch) => {
                Placed::RepeatHelp(keys::protect::MISMATCH_HELP)
            }
            ProtectNotice::NotSent(PasswordRefusal::EdgeSpace) => Placed::Note(Notice::warn(
                keys::protect::EDGE_SPACE_TITLE,
                keys::protect::EDGE_SPACE_TEXT,
            )),
            ProtectNotice::NotSent(PasswordRefusal::Breaks(rule)) => refused(rule.refusal()),
            ProtectNotice::Refused(refusal) => refused(refusal),
        }
    }

    /// The place of a character of a new password, for
    /// [`keys::protect::CHARACTER_HELP`].
    #[must_use]
    pub fn character(place: CharacterPlace) -> Figured {
        Figured {
            count: u64::try_from(place.get()).unwrap_or(u64::MAX),
        }
    }

    /// What the protect screen says after a refusal of the backend, or of the
    /// check before it. Not in the design, but for the key store that cannot
    /// answer now.
    const fn refused(refusal: ProtectRefusal) -> Placed {
        match refusal {
            ProtectRefusal::ProfileExists => Placed::Note(FOLDER_TAKEN),
            ProtectRefusal::ProfileOpenElsewhere => Placed::Note(OPEN_ELSEWHERE),
            ProtectRefusal::TargetRefused => Placed::Note(TARGET_REFUSED),
            ProtectRefusal::KeyStoreTemporary => Placed::Note(NO_KEY_STORE_NOW),
            ProtectRefusal::KeyStoreLost => Placed::Note(KEY_STORE_LOST),
            ProtectRefusal::MemoryShort { needed, available } => {
                Placed::MemoryShort(super::unlock::memory(needed, available))
            }
            ProtectRefusal::AllocFailed => Placed::Note(super::unlock::ALLOC_FAILED),
            ProtectRefusal::PasswordTooShort => {
                Placed::PasswordHelp(keys::protect::PASSWORD_SHORT_HELP)
            }
            ProtectRefusal::PasswordCharacter(position) => Placed::CharacterHelp(position),
            ProtectRefusal::PasswordRefused => {
                Placed::PasswordHelp(keys::protect::PASSWORD_REFUSED_HELP)
            }
            ProtectRefusal::Unclassified => Placed::Note(Notice::warn(
                keys::protect::UNCLASSIFIED_TITLE,
                keys::protect::UNCLASSIFIED_TEXT,
            )),
        }
    }
}

/// The recovery seed: the gate, the shown seed, and the question that stops
/// the setup.
pub mod seed {
    use super::{Key, NoArgs, Notice, SEED_STEP_STARTS_AGAIN, SeedFault, SeedHistory, keys};

    /// The three points of the gate.
    pub const GATE_POINTS: [Key<NoArgs>; 3] = [
        keys::seed::GATE_POINT_PRIVATE,
        keys::seed::GATE_POINT_PAPER,
        keys::seed::GATE_POINT_ONCE,
    ];
    /// What the gate tells a person who uses a screen reader.
    pub const SCREEN_READER: Notice = Notice::warn(
        keys::seed::SCREEN_READER_TITLE,
        keys::seed::SCREEN_READER_TEXT,
    );

    /// What the gate says about an earlier seed of this flow.
    #[must_use]
    pub const fn history(history: SeedHistory) -> Option<Notice> {
        match history {
            SeedHistory::First => None,
            SeedHistory::Discarded => Some(Notice::warn(
                keys::seed::DISCARDED_TITLE,
                keys::seed::DISCARDED_TEXT,
            )),
            SeedHistory::Interrupted => Some(Notice::warn(
                keys::seed::INTERRUPTED_TITLE,
                keys::seed::INTERRUPTED_TEXT,
            )),
            SeedHistory::LeftAtUnlock => Some(Notice::warn(
                keys::seed::INTERRUPTED_TITLE,
                keys::seed::LEFT_AT_UNLOCK_TEXT,
            )),
        }
    }

    /// Not in the design. What the gate says when no seed could be shown or
    /// checked.
    #[must_use]
    pub const fn fault(fault: SeedFault) -> Notice {
        match fault {
            SeedFault::CouldNotMake => Notice::danger(
                keys::seed::COULD_NOT_MAKE_TITLE,
                keys::seed::COULD_NOT_MAKE_TEXT,
            ),
            SeedFault::AlreadyShown | SeedFault::NotShown | SeedFault::NoSeed => {
                SEED_STEP_STARTS_AGAIN
            }
        }
    }

    /// The warning beside a first seed.
    pub const KEEP_OFFLINE: Notice = Notice::warn(
        keys::seed::KEEP_OFFLINE_TITLE,
        keys::seed::KEEP_OFFLINE_TEXT,
    );
    /// The warning beside a seed that follows an earlier one.
    pub const NEW_SEED: Notice =
        Notice::warn(keys::seed::NEW_SEED_TITLE, keys::seed::NEW_SEED_TEXT);
}

/// Check your notes, and the group that did not match.
pub mod check {
    use super::{GroupAsked, Notice, Numbered, keys};

    /// The warning that is on screen before the answer is sent.
    pub const ONE_TRY: Notice = Notice::warn(keys::check::ONE_TRY_TITLE, keys::check::ONE_TRY_TEXT);

    /// The number of the group to type, for [`keys::check::BODY`] and
    /// [`keys::check::LABEL`]. `group` is the place the backend drew; it says
    /// where to look, not what is there.
    #[must_use]
    pub fn numbered(group: GroupAsked) -> Numbered {
        Numbered {
            number: u64::from(group.number()),
        }
    }

    /// What the screen says after a group that did not match.
    pub const MISMATCH: Notice = Notice::danger(
        keys::check::MISMATCH_NOTICE_TITLE,
        keys::check::MISMATCH_NOTICE_TEXT,
    );
}

/// Finishing: the creation, the publication and the open of the account. The
/// design draws the screens of a publication that failed; but for the notices
/// it shares with other screens, the other texts of this stage are not in it.
pub mod finishing {
    use super::{
        CreateFault, FOLDER_TAKEN, KEY_STORE_LOST, LeftBehind, Leftover, NO_KEY_STORE_NOW,
        NodeRefusal, Notice, OPEN_ELSEWHERE, PublishFault, SEED_STEP_STARTS_AGAIN, SessionFault,
        TARGET_REFUSED, Unsendable, keys, node,
    };

    /// What every failed creation says beside its cause: the confirmed seed
    /// was used up by the attempt, so the notes of it are worthless.
    pub const SEED_USED_UP: Notice = Notice::warn(
        keys::finishing::SEED_USED_UP_TITLE,
        keys::finishing::SEED_USED_UP_TEXT,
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
                keys::finishing::INCOMPLETE_TITLE,
                keys::finishing::INCOMPLETE_TEXT,
            ),
            CreateFault::KeyStoreTemporary => NO_KEY_STORE_NOW,
            CreateFault::KeyStoreLost => KEY_STORE_LOST,
            // The memory faults go back to the protect step, whose notices
            // tell them; this screen never holds them.
            CreateFault::MemoryShort { .. }
            | CreateFault::AllocFailed
            | CreateFault::Unclassified => Notice::danger(
                keys::finishing::CREATE_UNCLASSIFIED_TITLE,
                keys::finishing::CREATE_UNCLASSIFIED_TEXT,
            ),
        }
    }

    /// Beside the address form of an account that no node has: the account
    /// cannot be finished once the app is closed.
    pub const KEEP_OPEN: Notice = Notice::info(
        keys::finishing::KEEP_OPEN_TITLE,
        keys::finishing::KEEP_OPEN_TEXT,
    );

    /// Why the account was not published, while nothing is signed and the
    /// address field is offered again. Each state says only what is known: a
    /// node that did not answer says that nothing was sent, an address the
    /// transport did not take is about the address, and any other state names
    /// no cause. A refusal, a full node or a missing read-back cannot come
    /// before the first records are signed; they say what an unknown cause says.
    #[must_use]
    pub const fn publish_fault(fault: PublishFault) -> Notice {
        match fault {
            PublishFault::Unreachable => Notice::danger(
                keys::finishing::UNREACHABLE_TITLE,
                keys::finishing::UNREACHABLE_TEXT,
            ),
            PublishFault::AddressRefused => Notice::danger(
                keys::finishing::ADDRESS_REFUSED_TITLE,
                keys::finishing::ADDRESS_REFUSED_TEXT,
            ),
            PublishFault::RegistrationClosed => {
                Notice::warn(keys::finishing::CLOSED_TITLE, keys::finishing::CLOSED_TEXT)
            }
            PublishFault::Refused
            | PublishFault::NodeFull
            | PublishFault::NotServedBack
            | PublishFault::Unclassified => Notice::danger(
                keys::finishing::PUBLISH_UNCLASSIFIED_TITLE,
                keys::finishing::PUBLISH_UNCLASSIFIED_TEXT,
            ),
        }
    }

    /// What happened, on the screen of an account that is signed and was not
    /// confirmed, and that can be sent to its node again. No text says what
    /// the node holds. A refusal is named only when the node gave one; a lost
    /// connection is not called a refusal, and a cause the client cannot tell
    /// is not named.
    #[must_use]
    pub const fn not_confirmed_fault(fault: PublishFault) -> Notice {
        let line = match fault {
            PublishFault::RegistrationClosed => {
                return Notice::warn(
                    keys::finishing::CLOSED_TITLE,
                    keys::not_publishable::CLOSED_TEXT,
                );
            }
            PublishFault::NodeFull => {
                return Notice::warn(
                    keys::not_publishable::FULL_TITLE,
                    keys::not_publishable::FULL_TEXT,
                );
            }
            PublishFault::Refused => keys::not_publishable::FAULT_REFUSED,
            PublishFault::Unreachable => keys::not_publishable::FAULT_CONNECTION_LOST,
            PublishFault::NotServedBack => keys::not_publishable::FAULT_NOT_SERVED_BACK,
            PublishFault::AddressRefused => keys::not_publishable::FAULT_ADDRESS,
            PublishFault::Unclassified => keys::not_publishable::FAULT_UNKNOWN,
        };
        Notice::danger(keys::not_publishable::FAULT_TITLE, line)
    }

    /// Why the kept records can never be sent from this device again. "Damaged"
    /// is said only of a record that cannot be read.
    #[must_use]
    pub const fn unsendable(why: Unsendable) -> Notice {
        match why {
            Unsendable::RecordsDoNotMatch => Notice::danger(
                keys::not_publishable::UNSENDABLE_TITLE,
                keys::not_publishable::UNSENDABLE_TEXT,
            ),
            Unsendable::DeviceRemoved => Notice::danger(
                keys::not_publishable::REMOVED_TITLE,
                keys::not_publishable::REMOVED_TEXT,
            ),
            Unsendable::Damaged => super::unlock::DAMAGED,
        }
    }

    /// The words for `refusal` of another address of the node of the account.
    /// The account can go to that node only, so no text names another node.
    #[must_use]
    pub const fn other_address_feedback(refusal: &NodeRefusal) -> node::Feedback {
        match refusal {
            NodeRefusal::DifferentNode(_) | NodeRefusal::IdChanged => {
                node::Feedback::Notice(Notice::danger(
                    keys::not_publishable::ADDRESS_WRONG_TITLE,
                    keys::not_publishable::ADDRESS_WRONG_TEXT,
                ))
            }
            NodeRefusal::Refused => node::Feedback::Notice(Notice::danger(
                keys::node::ERROR_REFUSED_TITLE,
                keys::not_publishable::ADDRESS_REFUSED_TEXT,
            )),
            NodeRefusal::Malformed
            | NodeRefusal::NoPeerId
            | NodeRefusal::Name
            | NodeRefusal::Port
            | NodeRefusal::NoAddress
            | NodeRefusal::LookupFailed
            | NodeRefusal::DestinationRefused
            | NodeRefusal::ConnectionRefused
            | NodeRefusal::Unreachable
            | NodeRefusal::ListFull
            | NodeRefusal::NotSaved
            | NodeRefusal::AccountElsewhere
            | NodeRefusal::AccountNotChecked => node::feedback(refusal),
        }
    }

    /// What every account that its node did not confirm tells to do: keep the
    /// recovery seed.
    pub const KEEP_THE_SEED: Notice = Notice::info(
        keys::not_publishable::SEED_TITLE,
        keys::not_publishable::SEED_TEXT,
    );

    /// What the folder still holds after an account that was never signed was
    /// asked to be removed.
    #[must_use]
    pub const fn leftover(left: Leftover) -> Notice {
        match left {
            Leftover::Account => Notice::warn(
                keys::not_finished::KEPT_TITLE,
                keys::not_finished::KEPT_TEXT,
            ),
            Leftover::KeyFile => Notice::danger(
                keys::not_finished::PARTLY_TITLE,
                keys::not_finished::PARTLY_TEXT,
            ),
            Leftover::KeyStore(LeftBehind::KeyStoreEntry) => Notice::info(
                keys::not_finished::LEFT_TITLE,
                keys::not_finished::LEFT_ENTRY,
            ),
            Leftover::KeyStore(LeftBehind::KeyStoreNote) => Notice::info(
                keys::not_finished::LEFT_TITLE,
                keys::not_finished::LEFT_FILE,
            ),
            Leftover::KeyStore(LeftBehind::DamagedNote) => Notice::warn(
                keys::not_finished::LEFT_TITLE,
                keys::not_finished::LEFT_DAMAGED,
            ),
            Leftover::NotRead => Notice::danger(
                keys::not_finished::UNREAD_TITLE,
                keys::not_finished::UNREAD_TEXT,
            ),
        }
    }

    /// Why the account was not opened.
    #[must_use]
    pub const fn session_fault(fault: SessionFault) -> Notice {
        match fault {
            SessionFault::KeyStoreTemporary => Notice::warn(
                keys::finishing::SESSION_TEMPORARY_TITLE,
                keys::finishing::SESSION_TEMPORARY_TEXT,
            ),
            // Without a password the gate asks for it, and no screen shows this.
            SessionFault::PasswordGone | SessionFault::Unclassified => Notice::danger(
                keys::finishing::SESSION_UNCLASSIFIED_TITLE,
                keys::finishing::SESSION_UNCLASSIFIED_TEXT,
            ),
        }
    }
}

/// How people see you.
pub mod names {
    use super::{Counted, Key, NODE_UNREACHABLE, NamesFault, NoArgs, Notice, keys};
    use crate::model::username_words::{self as username, node_fault};
    use crate::port::username::UsernameFault;
    use crate::text::look::PersonNotice;
    use crate::text::username::faults;

    /// Where the names screen says why a submit did not finish.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Placed {
        /// A notice box above the fields.
        Note(Notice),
        /// The help of the display name field, in its error state.
        DisplayNameHelp(Key<NoArgs>),
        /// The help of the username field, in its error state.
        UsernameHelp(Key<NoArgs>),
        /// A notice box above the fields: the change comes too soon, with the
        /// hours to wait.
        TooSoon(Counted),
        /// A notice box above the fields, with the place of the username that
        /// was refused.
        Named(PersonNotice),
    }

    /// Why the username was not published: the words of the page of the own
    /// username. Two of its sentences ask the person to open that page again,
    /// which the first run cannot do, so they say to try again here.
    ///
    /// The refusal of a node comes with the name it is about, which can be one
    /// that was typed before. The first run takes no name away on purpose, so a
    /// rename that stopped is told as the refusal of the new name, the one that was
    /// typed.
    const fn username_fault(fault: UsernameFault) -> Placed {
        match fault {
            UsernameFault::Store => Placed::Note(Notice::danger(
                faults::STORE_TITLE,
                keys::names::NOT_SAVED_TEXT,
            )),
            UsernameFault::Unclassified => Placed::Note(Notice::warn(
                faults::UNCLASSIFIED_TITLE,
                keys::names::NOT_SAVED_TEXT,
            )),
            UsernameFault::RenameStopped(refused) => Placed::Named(node_fault(refused)),
            UsernameFault::TooShort
            | UsernameFault::TooLong
            | UsernameFault::Email
            | UsernameFault::Character
            | UsernameFault::FirstLetter
            | UsernameFault::EndsWithSeparator
            | UsernameFault::TwoSeparators
            | UsernameFault::Phone
            | UsernameFault::Reserved
            | UsernameFault::TooSoon { .. }
            | UsernameFault::Node(_)
            | UsernameFault::Unreachable
            | UsernameFault::NoUsername
            | UsernameFault::DeviceRemoved
            | UsernameFault::Busy
            | UsernameFault::Closed => match username::fault(fault) {
                username::Placed::Help(help) => Placed::UsernameHelp(help),
                username::Placed::Note(notice) => Placed::Note(notice),
                username::Placed::TooSoon(hours) => Placed::TooSoon(hours),
                username::Placed::Dialog(notice) => Placed::Named(notice),
            },
        }
    }

    /// What the names screen says for `fault`, and where. Not in the design,
    /// but for the node that does not answer and the username help.
    #[must_use]
    pub const fn fault(fault: NamesFault) -> Placed {
        match fault {
            NamesFault::DisplayNameRefused => {
                Placed::DisplayNameHelp(keys::names::DISPLAY_NAME_REFUSED_HELP)
            }
            NamesFault::Username(why) => username_fault(why),
            NamesFault::Unreachable => Placed::Note(NODE_UNREACHABLE),
            NamesFault::Refused | NamesFault::Unclassified => Placed::Note(Notice::danger(
                keys::names::NOT_SAVED_TITLE,
                keys::names::NOT_SAVED_TEXT,
            )),
        }
    }
}

/// The account is ready.
pub mod ready {
    use super::{Key, NoArgs, Notice, OpenAppFault, Tier, keys};

    /// The value of the fact "This device is protected by". The last value
    /// is not in the design.
    #[must_use]
    pub const fn tier(tier: Tier) -> Key<NoArgs> {
        match tier {
            Tier::Hardware => keys::ready::TIER_HARDWARE,
            Tier::SystemLogin => keys::ready::TIER_SYSTEM_LOGIN,
            Tier::PasswordOnly => keys::ready::TIER_PASSWORD_ONLY,
            Tier::Unrecognised => keys::ready::TIER_UNRECOGNISED,
        }
    }

    /// Why the account did not go over to the app. Not in the design (copy
    /// review): neither fault is mended by a new press, so both name the way
    /// out. The account is on this device, made or restored, so that is the same
    /// profile folder: a new one would leave the account behind.
    #[must_use]
    pub const fn open_fault(fault: OpenAppFault) -> Notice {
        match fault {
            OpenAppFault::NotOpen | OpenAppFault::Unclassified => {
                Notice::danger(keys::ready::OPEN_FAULT_TITLE, keys::ready::OPEN_FAULT_TEXT)
            }
        }
    }
}

/// Restore from your recovery seed. The design draws the seed that is too short
/// and the one with a character that cannot be there; the other texts of this
/// part are not in it.
pub mod restore {
    use super::{
        Counted, Figured, FindFault, Key, NoArgs, NodeAddress, Notice, PastedCopy, RemovedBecause,
        RestoreFault, SeedProblem, SessionFault, finishing, keys, protect,
    };

    /// The sentence under the field for a seed that was not taken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Problem {
        /// A constant sentence.
        Plain(Key<NoArgs>),
        /// The sentence that names a place,
        /// [`keys::restore::CHARACTER_HELP`].
        Character(Figured),
        /// The sentence over the list of groups,
        /// [`keys::restore::GROUPS_HELP`].
        Groups(Counted),
    }

    /// What the form says for `problem`.
    #[must_use]
    pub fn problem(problem: &SeedProblem) -> Problem {
        match problem {
            SeedProblem::TooShort => Problem::Plain(keys::restore::TOO_SHORT_HELP),
            SeedProblem::Character(place) => Problem::Character(protect::character(*place)),
            SeedProblem::TooLong => Problem::Plain(keys::restore::TOO_LONG_HELP),
            SeedProblem::BetweenForms => Problem::Plain(keys::restore::BETWEEN_HELP),
            SeedProblem::Groups(groups) => Problem::Groups(Counted {
                count: number(groups.numbers().len()),
            }),
            SeedProblem::Unclassified => Problem::Plain(keys::restore::UNCLASSIFIED_HELP),
        }
    }

    /// A count or the number of a group, as a message takes it.
    #[must_use]
    pub fn number(value: usize) -> u64 {
        u64::try_from(value).unwrap_or(u64::MAX)
    }

    /// The line about a pasted seed: the app tries to clear the copy, or does
    /// not.
    #[must_use]
    pub const fn clipboard(copy: PastedCopy) -> Key<NoArgs> {
        match copy {
            PastedCopy::Tried => keys::restore::CLIPBOARD_HELP,
            PastedCopy::Left => keys::restore::CLIPBOARD_HELP_MANUAL,
        }
    }

    /// Why the node gave no answer about the account.
    #[must_use]
    pub const fn fault(fault: FindFault) -> Notice {
        match fault {
            FindFault::Unreachable => Notice::danger(
                keys::node::ERROR_UNREACHABLE_TITLE,
                keys::node::ERROR_UNREACHABLE_TEXT,
            ),
            FindFault::AddressRefused => Notice::danger(
                keys::node::ERROR_NO_ADDRESS_TITLE,
                keys::node::ERROR_NO_ADDRESS_TEXT,
            ),
            FindFault::Refused => Notice::danger(
                keys::restore::NODE_REFUSED_TITLE,
                keys::restore::NODE_REFUSED_TEXT,
            ),
            FindFault::DeviceListMissing => Notice::warn(
                keys::restore::LIST_MISSING_TITLE,
                keys::restore::LIST_MISSING_TEXT,
            ),
            FindFault::RecordsRefused => {
                Notice::danger(keys::restore::RECORDS_TITLE, keys::restore::RECORDS_TEXT)
            }
            FindFault::Unclassified => Notice::warn(
                keys::restore::UNCLASSIFIED_TITLE,
                keys::restore::UNCLASSIFIED_TEXT,
            ),
        }
    }

    /// `true` where another node is the way on: the same node would give the
    /// same answer, or gave records that do not verify.
    #[must_use]
    pub const fn another_node_first(fault: FindFault) -> bool {
        match fault {
            FindFault::AddressRefused
            | FindFault::DeviceListMissing
            | FindFault::RecordsRefused => true,
            FindFault::Unreachable | FindFault::Refused | FindFault::Unclassified => false,
        }
    }

    /// Above the seed field after a restore that had stopped was removed.
    #[must_use]
    pub const fn removed(because: RemovedBecause) -> Notice {
        match because {
            RemovedBecause::NothingWasSent => {
                Notice::info(keys::restore::REMOVED_TITLE, keys::restore::REMOVED_TEXT)
            }
            RemovedBecause::KeyRevoked => {
                Notice::warn(keys::restore::REVOKED_TITLE, keys::restore::REVOKED_TEXT)
            }
            RemovedBecause::Deleted => {
                Notice::info(keys::restore::DELETED_TITLE, keys::restore::DELETED_TEXT)
            }
            // The library does not say whether the entry of the key store is gone.
            RemovedBecause::GivenUp => {
                Notice::info(keys::restore::REMOVED_TITLE, keys::restore::GIVEN_UP_TEXT)
            }
        }
    }

    /// Why the restored account was not opened. The password can be dropped by
    /// then, so without a known cause only a new start opens the account.
    #[must_use]
    pub const fn session_fault(fault: SessionFault) -> Notice {
        match fault {
            SessionFault::KeyStoreTemporary => finishing::session_fault(fault),
            SessionFault::PasswordGone | SessionFault::Unclassified => Notice::danger(
                keys::finishing::SESSION_UNCLASSIFIED_TITLE,
                keys::ready::OPEN_FAULT_TEXT,
            ),
        }
    }

    /// What the screen says of the cause of a restore that did not end.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Cause {
        /// A notice of constant words.
        Notice(Notice),
        /// The restore began with another node.
        OtherNode {
            /// The address of that node, as text only.
            node: NodeAddress,
            /// The hours until another node can finish it.
            hours: Counted,
        },
    }

    /// Why the restore did not end. No text says what is left on this computer:
    /// the line after it does.
    #[must_use]
    pub fn cause(cause: &RestoreFault) -> Cause {
        Cause::Notice(match cause {
            RestoreFault::OtherNode { node, hours } => {
                return Cause::OtherNode {
                    node: node.clone(),
                    hours: Counted { count: *hours },
                };
            }
            RestoreFault::DevicesChanged => Notice::warn(
                keys::restore::DEVICES_CHANGED_TITLE,
                keys::restore::DEVICES_CHANGED_TEXT,
            ),
            RestoreFault::ListNotTaken => Notice::warn(
                keys::restore::LIST_NOT_TAKEN_TITLE,
                keys::restore::LIST_NOT_TAKEN_TEXT,
            ),
            RestoreFault::DeviceNotListed => Notice::warn(
                keys::restore::NOT_LISTED_TITLE,
                keys::restore::NOT_LISTED_TEXT,
            ),
            RestoreFault::DeviceRemoved => Notice::warn(
                keys::restore::REVOKED_TITLE,
                keys::restore::DEVICE_REMOVED_TEXT,
            ),
            RestoreFault::RemovalNotShown => Notice::warn(
                keys::restore::REMOVAL_HIDDEN_TITLE,
                keys::restore::REMOVAL_HIDDEN_TEXT,
            ),
            RestoreFault::ProfileExists => Notice::warn(
                keys::notice::FOLDER_TAKEN_TITLE,
                keys::restore::FOLDER_TAKEN_TEXT,
            ),
            RestoreFault::OpenElsewhere => super::OPEN_ELSEWHERE,
            RestoreFault::OtherAccount => Notice::warn(
                keys::restore::OTHER_ACCOUNT_TITLE,
                keys::restore::OTHER_ACCOUNT_TEXT,
            ),
            RestoreFault::Stuck | RestoreFault::LastStepRefused => {
                Notice::danger(keys::restore::STUCK_TITLE, keys::restore::STUCK_TEXT)
            }
            RestoreFault::Memory => {
                Notice::warn(keys::unlock::ALLOC_FAILED_TITLE, keys::restore::MEMORY_TEXT)
            }
            RestoreFault::KeyStoreTemporary => {
                finishing::session_fault(SessionFault::KeyStoreTemporary)
            }
            RestoreFault::KeyStoreUnusable => Notice::danger(
                keys::notice::KEY_STORE_LOST_TITLE,
                keys::restore::KEY_STORE_TEXT,
            ),
            RestoreFault::Node(node) => fault(*node),
            RestoreFault::NoProfile | RestoreFault::Unclassified => Notice::warn(
                keys::restore::UNCLASSIFIED_TITLE,
                keys::restore::FAILED_TEXT,
            ),
        })
    }
}
