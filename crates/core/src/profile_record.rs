// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the own `Profile` and of a contact's (ADR 0011 section 2.6.4, ADR 0017 section
//! 2.4), with no network, disk or clock: bytes and keys in, verdicts out.
//!
//! The writer ([`sign_own_profile`]) checks every thumbnail with the received-picture check
//! before it signs, so no camera metadata is ever signed (ADR 0017 IC9), numbers the version one
//! above the held one and carries unknown extras forward. The reader ([`read_contact_profile`])
//! is the one path that turns bytes of a contact into a profile: the bytes identical to the held
//! ones cost no signature, everything else goes through `VerifiedProfile::verify` with the keys
//! the caller pins and the held version as the floor, so the account, the version, the pin and
//! both signatures are checked in that order ([`pigeon_crypto::identity_records`]). The pictures
//! come after the signatures ([`check_received_pictures`]): a picture that fails is dropped and
//! the record is kept. Storage and transport are the callers'.

mod contact;
mod error;
mod own;
mod pictures;
#[cfg(test)]
mod tests;

pub use contact::{
    ContactProfileVerdict, HeldProfileBytes, read_contact_profile, verify_held_profile,
};
pub use error::ProfileRecordError;
pub use own::{SignedProfile, sign_own_profile};
pub use pictures::{
    CheckedPicture, PictureSlot, ProfilePictures, ReceivedPicture, check_received_pictures,
};
