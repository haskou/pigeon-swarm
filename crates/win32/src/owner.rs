// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only access on Windows: what counts as owner-only, and the functions that create,
//! restrict and read it (ADR 0008 section 2.10).
//!
//! # What owner-only means
//!
//! On Unix the mode bits `0o077` clear say that nobody but the owner has access. The
//! Windows counterpart is the discretionary access-control list (DACL) of the object. A
//! file or directory is **owner-only** when all of this holds, and a missing piece is a
//! [`Refusal`], never a pass:
//!
//! 1. its owner is the user of the current process token;
//! 2. it has a DACL (a missing DACL, the "null DACL", grants everyone full access);
//! 3. the DACL is *protected*: inheritance from the parent folder is blocked, so a later
//!    change of the folder cannot widen the file;
//! 4. the DACL holds only entries the judgement knows: an entry that is neither an
//!    "access allowed" nor an "access denied" entry (an object, callback or compound entry)
//!    is refused, because its effect is not read here;
//! 5. every "access allowed" entry names the owner, and at least one does. A denying
//!    entry never widens access and is not judged.
//!
//! The judgement itself ([`judge`]) works on typed values and is portable, so its table of
//! planted widenings (an `Everyone` entry, a second user, an unprotected DACL, a null
//! DACL, a foreign owner) runs on every target in CI. The Windows half only reads those
//! values out of a security descriptor and writes the owner-only list back.
//!
//! # Creating and restricting
//!
//! `create_owner_only_file` and `create_owner_only_directory` hand the owner-only
//! descriptor to the system at creation (`SECURITY_ATTRIBUTES`), so there is no moment at
//! which the new object carries the folder's inherited, wider list. `restrict_to_owner`
//! rewrites the list of an object that already exists.
//!
//! A directory's list is inheritable ([`ObjectKind::Directory`]): the access check follows
//! the traverse right, so the list of a directory alone does not protect a file inside it,
//! and a file made there by the standard library or SQLite must start with the owner-only
//! list too. [`judge`] reads the owner, the protection and the trustees of one object; it does
//! not read inheritance flags, so the children of a directory are not judged by it.

use std::fmt;

/// The longest SID the system produces: revision, count and authority, plus 15
/// sub-authorities of 4 bytes (`SECURITY_MAX_SID_SIZE` of `winnt.h`, 68 bytes).
const MAXIMUM_SID_LENGTH: usize = 8 + 4 * 15;

/// A security identifier in its binary form, checked for its layout.
///
/// Not a secret: it names a user or a group of the machine. Two values are equal when
/// their bytes are, which is the comparison the system's `EqualSid` makes.
#[derive(Clone, PartialEq, Eq)]
pub struct Sid(Vec<u8>);

/// A byte string that is not a SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedSid;

impl fmt::Display for MalformedSid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bytes that are not a security identifier")
    }
}

impl std::error::Error for MalformedSid {}

impl fmt::Display for Sid {
    /// The usual text form, `S-1-5-21-...`: revision, 48-bit identifier authority and
    /// the sub-authorities, written without the system.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = &self.0;
        let authority = bytes[2..8]
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        write!(formatter, "S-{}-{authority}", bytes[0])?;
        for part in bytes[8..].as_chunks::<4>().0 {
            write!(formatter, "-{}", u32::from_le_bytes(*part))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Sid({self})")
    }
}

impl Sid {
    /// Takes the binary SID in `bytes`: revision 1, a sub-authority count of at most 15
    /// and exactly `8 + 4 * count` bytes. Anything else is refused, so one identity has
    /// one byte string and a truncated or padded value never compares equal to a real one.
    ///
    /// # Errors
    /// [`MalformedSid`] when the layout does not hold.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MalformedSid> {
        let [revision, count, ..] = *bytes else {
            return Err(MalformedSid);
        };
        let well_formed = revision == 1
            && usize::from(count) <= 15
            && bytes.len() == 8 + 4 * usize::from(count)
            && bytes.len() <= MAXIMUM_SID_LENGTH;
        if well_formed {
            Ok(Self(bytes.to_vec()))
        } else {
            Err(MalformedSid)
        }
    }

    /// The binary form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// One entry of a DACL, as the judgement needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessEntry {
    /// `ACCESS_ALLOWED_ACE_TYPE`: grants `trustee` access.
    Allow {
        /// Who is granted access.
        trustee: Sid,
    },
    /// `ACCESS_DENIED_ACE_TYPE`: withholds access from `trustee`.
    Deny {
        /// Who is refused access.
        trustee: Sid,
    },
    /// Any other type (object, callback, compound, mandatory label ...): its effect is not
    /// read here, so it is refused.
    Unsupported,
}

/// A DACL, as the judgement needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dacl {
    /// `SE_DACL_PROTECTED`: inheritance from the parent is blocked.
    pub protected: bool,
    /// The entries, in order.
    pub entries: Vec<AccessEntry>,
}

/// The security of one file or directory, as the judgement needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSecurity {
    /// The owner of the object.
    pub owner: Sid,
    /// The DACL, or `None` for a null DACL (everyone has access).
    pub dacl: Option<Dacl>,
}

/// Why an object is not owner-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Another account owns the object and can rewrite its list.
    NotOwnedByCurrentUser,
    /// The object has no DACL, which grants everyone full access.
    NullDacl,
    /// The DACL is not protected: a change of the parent folder reaches the object.
    InheritanceNotBlocked,
    /// An entry of a type the judgement does not read.
    UnsupportedEntry,
    /// An "access allowed" entry names someone other than the owner.
    GrantsAnotherTrustee,
    /// No "access allowed" entry names the owner: nobody could open the object.
    OwnerNotGranted,
}

/// The result of [`judge`]. It must be used: dropping a `Refused` would let an unsafe
/// file pass unnoticed.
#[must_use = "a refused verdict that is dropped lets an object that is not owner-only pass"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Only the owner has access.
    OwnerOnly,
    /// Somebody else has, or could get, access, or the list cannot be read.
    Refused(Refusal),
}

impl Verdict {
    /// Whether the object is owner-only.
    #[must_use]
    pub fn is_owner_only(self) -> bool {
        self == Verdict::OwnerOnly
    }
}

/// Judges `security` against the user of the current process, `current_user`, by the five
/// conditions in the module documentation. The checks run in the order of the
/// [`Refusal`] variants, so the first broken condition is the one reported.
pub fn judge(security: &ObjectSecurity, current_user: &Sid) -> Verdict {
    if security.owner != *current_user {
        return Verdict::Refused(Refusal::NotOwnedByCurrentUser);
    }
    let Some(dacl) = &security.dacl else {
        return Verdict::Refused(Refusal::NullDacl);
    };
    if !dacl.protected {
        return Verdict::Refused(Refusal::InheritanceNotBlocked);
    }
    if dacl.entries.contains(&AccessEntry::Unsupported) {
        return Verdict::Refused(Refusal::UnsupportedEntry);
    }
    let mut owner_is_granted = false;
    for entry in &dacl.entries {
        if let AccessEntry::Allow { trustee } = entry {
            if trustee != current_user {
                return Verdict::Refused(Refusal::GrantsAnotherTrustee);
            }
            owner_is_granted = true;
        }
    }
    if owner_is_granted {
        Verdict::OwnerOnly
    } else {
        Verdict::Refused(Refusal::OwnerNotGranted)
    }
}

/// What an owner-only object is: a file, or a directory whose children are protected too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A file: its list grants the owner access and is not inherited by anything.
    File,
    /// A directory: its list also passes to the files and folders created inside it
    /// (object and container inheritance), so a file made by the standard library or by
    /// SQLite in an owner-only directory starts with the owner-only list and not with the
    /// default list of the user's token (which names `SYSTEM`, and `Administrators` when the
    /// process is elevated).
    Directory,
}

/// The security descriptor of an owner-only object in SDDL: the owner is `user`, the DACL is
/// protected (`P`) and holds one entry that grants `user` every access (`FA`). For a
/// [`ObjectKind::Directory`] the entry carries `OICI` (object and container inherit), so what
/// is created inside inherits it.
///
/// The Windows half converts this string into a descriptor. Building it here keeps the
/// text, the one input of that conversion, in portable code with a unit test.
#[must_use]
pub fn owner_only_sddl(user: &Sid, kind: ObjectKind) -> String {
    let inheritance = match kind {
        ObjectKind::File => "",
        ObjectKind::Directory => "OICI",
    };
    format!("O:{user}D:P(A;{inheritance};FA;;;{user})")
}

#[cfg(windows)]
pub use crate::sys::owner::{
    CreateMode, create_owner_only_directory, create_owner_only_file, restrict_to_owner,
    verdict_of_file, verdict_of_path,
};

#[cfg(test)]
mod tests;
