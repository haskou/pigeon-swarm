// SPDX-License-Identifier: AGPL-3.0-only
//! The contact list through the owned handle: the contacts the user accepted, each with the name
//! to show, its trust state and its account, sorted by name and read page by page (ADR 0028
//! section 2.9). The row of one contact is read by its account too, with no page of the list.
//!
//! Besides the names, a row carries the username the contact was added by, when it was added by
//! one ([`ContactRow::username`]), how the contact was added ([`ContactRow::added_by`]) and whether
//! a text of it was stored on this device ([`ContactRow::has_written`]).
//!
//! The types here are the sdk's own. A page holds the contact graph of the user and the names the
//! contacts chose, so it is classed secret: no `Debug`, `Display`, `Clone` or `Serialize`, and no
//! log line prints it. A name is untrusted text: the signature of its profile says that the
//! account chose it, not that it is true. The list is read from the profile file alone and asks no
//! node.
//!
//! Five rules live here and nowhere else: which characters draw nothing ([`draws_nothing`]), which
//! name a row shows ([`ContactRow::name`], and apart from it the name the user gave the contact,
//! [`ContactRow::local_name`]), the one trust state a row shows ([`ContactTrustState::of`]), what
//! a row says of a contact that no text of is stored ([`ContactHasWritten::of`]) and the order of
//! the rows ([`Handle::contact_list`]). Which cursors still hold is the rule of the `revision`
//! module.

mod revision;

use std::{cmp::Ordering, future::Future, ops::Range};

use pigeon_core::contacts::trust::TrustRead;
use pigeon_store::correspondents::AcceptedBy;

pub(super) use self::revision::{Revision, Revisions};
use super::{ContactListPageSize, Handle, HandleError, local_read::LocalRead, wire::Slot};
use crate::{
    ContactTrust,
    identifiers::AccountId,
    linking_code::CheckCode,
    messenger::{ContactListing, ListedContact},
    text_display::lowercase_hex,
};

/// The part of a list that one page holds: its positions, and where the next page starts, `None`
/// when this one reaches the end of the list.
pub(super) struct PageCut {
    /// The positions of the page in the order of the list.
    pub(super) positions: Range<usize>,
    /// The revision and the position of the next page.
    pub(super) next: Option<(Revision, usize)>,
}

/// The page of at most `rows` positions that starts at `cursor` (a revision and a position in it;
/// `None`: the start) in the list whose order is `order`, or `None` when the cursor was made at
/// another order of the list, or by another owner thread. `revisions` is what the owner thread
/// remembers of the order; this read becomes its last. Every paged list of accounts is cut here.
pub(super) fn cut_page<A: PartialEq>(
    revisions: &mut Revisions<A>,
    order: Vec<A>,
    cursor: Option<(Revision, usize)>,
    rows: usize,
) -> Option<PageCut> {
    let total = order.len();
    let revision = revisions.of(order);
    let start = match cursor {
        None => 0,
        // A page gives a cursor only before the end of its order, so a position of this revision
        // is inside the list. The cut to the end keeps the arithmetic below safe without trusting
        // that.
        Some((made_at, position)) if made_at == revision => position.min(total),
        Some(_) => return None,
    };
    let end = start.saturating_add(rows).min(total);
    Some(PageCut {
        positions: start..end,
        next: (end < total).then_some((revision, end)),
    })
}

/// Where a page of the contact list starts: the number of rows before it, in the order of the
/// list the page before it was cut from. The owner thread alone makes it, and it has no
/// constructor from numbers (as a `ReceiverId` has none), so a caller can only hand back a cursor
/// that a page gave it. It names no contact. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactListCursor {
    /// The order of the list the position counts in.
    revision: Revision,
    /// The number of rows before the page.
    position: usize,
}

/// The one trust state a front end shows for a contact (ADR 0025 section 10, "Verification").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three states of a contact, which a front end must each show: a fourth state must break its build, never fall into a default arm"
)]
pub enum ContactTrustState {
    /// The user compared the safety number of the contact, and its identity has not changed
    /// since.
    Verified,
    /// The user has not compared the safety number of the contact.
    NotVerified,
    /// The identity keys of the contact changed and the user has not reconfirmed it. It wins over
    /// [`ContactTrustState::Verified`]: a verified contact whose keys changed is shown as
    /// changed, never as verified.
    KeysChanged,
}

impl ContactTrustState {
    /// The state `trust` is shown as: [`ContactTrust::changed`] first, then
    /// [`ContactTrust::verified`]. A screen of one contact and the list use this one rule.
    #[must_use]
    pub const fn of(trust: ContactTrust) -> Self {
        Self::of_marks(trust.changed(), trust.verified())
    }

    /// The state of the trust record `read`, by the rule of [`ContactTrustState::of`].
    pub(super) fn of_read(read: &TrustRead) -> Self {
        Self::of_marks(read.changed(), read.verified())
    }

    /// The one rule of the state: a changed identity wins over a verified one.
    const fn of_marks(changed: bool, verified: bool) -> Self {
        if changed {
            Self::KeysChanged
        } else if verified {
            Self::Verified
        } else {
            Self::NotVerified
        }
    }
}

/// What the user did when a contact was first accepted on this device. It is a label: it does not
/// say that the account belongs to the person the user means, also for [`ContactAddedBy::Card`] (a
/// card can be exchanged on its way), and it never changes the trust state of the contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the four ways of a contact, which a front end must each show: a fifth way must break its build, never fall into a default arm"
)]
pub enum ContactAddedBy {
    /// The user added its contact card.
    Card,
    /// The user added it from a username lookup.
    Username,
    /// The user accepted its message request, or answered it.
    Request,
    /// This device does not know: the user wrote to the account first, or the contact came from
    /// another device of the user with the linking.
    NotKnown,
}

impl ContactAddedBy {
    /// The way `by` is shown as.
    const fn of(by: AcceptedBy) -> Self {
        match by {
            AcceptedBy::Card => Self::Card,
            AcceptedBy::Username => Self::Username,
            AcceptedBy::Request => Self::Request,
            AcceptedBy::NotKnown => Self::NotKnown,
        }
    }
}

/// Whether a text of a contact was stored in the chat on this device since the contact was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three answers a front end must each show: a fourth one must break its build, never fall into a default arm"
)]
pub enum ContactHasWritten {
    /// At least one was, also when the chat history was deleted since.
    Yes,
    /// None was, on this device. It does not say that the contact never wrote: another device of
    /// the user may have the text, the node may hold it back, and a text that arrived while the
    /// history was full or could not be written, or before its sender was confirmed, is shown and
    /// not stored. An account that asked first and was then added by its card or from a lookup is
    /// here too when no text of its request was kept or moved into the chat.
    NoneStored,
    /// None was, and this device cannot say that the contact did not write: it asked first, and a
    /// request can keep no text, or the way it was added is not known.
    NotKnown,
}

impl ContactHasWritten {
    /// The answer for a contact accepted `by`, given whether a text of it was stored here.
    const fn of(heard_from: bool, by: AcceptedBy) -> Self {
        match by {
            _ if heard_from => Self::Yes,
            AcceptedBy::Card | AcceptedBy::Username => Self::NoneStored,
            AcceptedBy::Request | AcceptedBy::NotKnown => Self::NotKnown,
        }
    }
}

/// The name a row shows, and where it comes from.
enum ShownName {
    /// The display name of the verified profile held for the contact: text the contact chose.
    Chosen(String),
    /// The account id of the contact in lower-case hexadecimal: no usable name is held.
    AccountId(String),
}

/// Whether `character` draws nothing, by a fixed set: the white space of Unicode
/// ([`char::is_whitespace`]), its control characters ([`char::is_control`]), its 4174 default
/// ignorable code points (the property `Default_Ignorable_Code_Point` of
/// `DerivedCoreProperties.txt`, Unicode 18.0: the zero width and format characters, the marks of
/// direction, the variation selectors, the Hangul fillers, the tags) and U+2800, the blank pattern
/// of Braille, which fonts draw as an empty cell.
///
/// A display name whose every character draws nothing is no name: the contact list and the message
/// requests give none for it. A local name is given as it is stored ([`ContactRow::local_name`]),
/// so a front end judges it, and any other name it shows, with this function. A font may still
/// draw another character as nothing.
#[must_use]
pub fn draws_nothing(character: char) -> bool {
    // `std` has no table of the property, and the crate takes no dependency for it.
    character.is_whitespace()
        || character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// The name `display_name` gives a row: that name, unless it is absent or none of its characters
/// draws anything ([`draws_nothing`]; an empty name is such a name). A list would show it as an
/// empty row, which a user cannot tell from another empty row. The one rule of which name is
/// chosen text, for the contact list and the list of message requests.
pub(super) fn chosen_name(display_name: Option<String>) -> Option<String> {
    display_name.filter(|name| !name.chars().all(draws_nothing))
}

impl ShownName {
    /// The name of a contact whose verified display name is `display_name`: the chosen name
    /// ([`chosen_name`]), else the account id.
    fn of(display_name: Option<String>, account_id: &AccountId) -> Self {
        match chosen_name(display_name) {
            Some(name) => Self::Chosen(name),
            None => Self::AccountId(lowercase_hex(account_id.as_bytes())),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Chosen(name) | Self::AccountId(name) => name,
        }
    }
}

/// One contact of the list. No `Debug`, `Display`, `Clone` or `Serialize`: it names a contact of
/// the user.
pub struct ContactRow {
    account_id: AccountId,
    name: ShownName,
    local_name: Option<String>,
    username: Option<String>,
    trust: ContactTrustState,
    added_by: ContactAddedBy,
    has_written: ContactHasWritten,
}

impl ContactRow {
    /// The account of the contact: the id every command on one contact takes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The account number of the contact, made from its whole account id by the one function that
    /// makes the own number ([`CheckCode::of`]): what a front end shows beside the name wherever
    /// the user decides about the contact. It is no proof of who the person is.
    #[must_use]
    pub fn account_number(&self) -> CheckCode {
        CheckCode::of(&self.account_id)
    }

    /// The name to show. It is the display name of the profile held for the contact, when the
    /// signatures of that profile hold for the keys the contact is pinned to and one character of
    /// the name at least draws something. Otherwise it is the fallback: the account id as 64
    /// lower-case hexadecimal digits. [`ContactRow::has_display_name`] tells the two apart.
    ///
    /// A name draws nothing when each of its characters does ([`draws_nothing`]). The set is fixed
    /// and promises nothing about a font, so a front end must not rely on a chosen name being
    /// visible.
    ///
    /// A display name is untrusted text of at most 128 bytes with no control character; it may
    /// hold any other character, marks of direction included.
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// Whether [`ContactRow::name`] is text the contact chose, and not the fallback. A contact
    /// can choose a name that reads like an account id, so a front end shows the two differently.
    #[must_use]
    pub const fn has_display_name(&self) -> bool {
        matches!(self.name, ShownName::Chosen(_))
    }

    /// The name the user gave the contact, which only this profile keeps, or `None` when the user
    /// gave none ([`Handle::set_contact_local_name`]). It is not [`ContactRow::name`]: that is
    /// what the contact chose or the fallback, and it stays whatever the user calls the contact.
    /// A front end shows this name first and may show the other beside it. A local name that no
    /// longer reads back from the profile file gives `None` here and does not hide the row.
    #[must_use]
    pub fn local_name(&self) -> Option<&str> {
        self.local_name.as_deref()
    }

    /// The username the contact was added by, as a canonical name (3 to 24 characters of `a-z`,
    /// `0-9`, `_` and `.`), or `None` for a contact added any other way. It is the name the
    /// account showed in the lookup that added it: it is never looked up again, so it can be out
    /// of date (the account may have renamed or withdrawn it since), and it is a label and never
    /// an identity: the contact is its account ([`ContactRow::account_id`]), and the name
    /// does not say that the account is the person it names. The bare name is not unique: several
    /// contacts can carry the same username, and a front end tells them apart by the suffix of
    /// their account id.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// The trust state of the contact, read when the page was made: what the trust record of
    /// its account stores. It does not say that this call checked the stored keys of the contact.
    /// The list checks them only on the way to a name, so a contact with no held profile gets no
    /// signature check, and a contact whose stored record no longer verifies keeps its row and
    /// its stored trust state and shows the fallback name.
    #[must_use]
    pub const fn trust(&self) -> ContactTrustState {
        self.trust
    }

    /// How the contact was added on this device. The first way stays: a contact that wrote first
    /// and was accepted, and whose card the user added later, stays [`ContactAddedBy::Request`].
    /// A contact that was deleted and added again has the way of the last add. A contact can have
    /// a [`ContactRow::username`] and another way: the user added it from a lookup later.
    #[must_use]
    pub const fn added_by(&self) -> ContactAddedBy {
        self.added_by
    }

    /// Whether a text of the contact was stored in the chat on this device since it was added.
    /// A text of a message request counts once the user accepted the request, and a text that was
    /// refused never counts. A front end words [`ContactHasWritten::NoneStored`] as "no message
    /// from this contact on this device yet", never as "this contact has not written".
    #[must_use]
    pub const fn has_written(&self) -> ContactHasWritten {
        self.has_written
    }

    /// The row of a listed contact.
    pub(super) fn of(listed: ListedContact) -> Self {
        let account_id = AccountId::from_crypto(listed.account_id);
        Self {
            name: ShownName::of(listed.display_name, &account_id),
            local_name: listed.local_name,
            username: listed.username,
            account_id,
            trust: ContactTrustState::of(listed.trust),
            added_by: ContactAddedBy::of(listed.accepted.by),
            has_written: ContactHasWritten::of(listed.accepted.heard_from, listed.accepted.by),
        }
    }

    /// The name the order of the list goes by: the name the user gave the contact, else
    /// [`ContactRow::name`].
    fn sort_name(&self) -> &str {
        self.local_name().unwrap_or_else(|| self.name())
    }

    /// The order of the list: see [`Handle::contact_list`]. Total, because no two rows hold the
    /// same account.
    fn order(&self, lower_case: &str, other: &Self, other_lower_case: &str) -> Ordering {
        lower_case
            .cmp(other_lower_case)
            .then_with(|| self.sort_name().cmp(other.sort_name()))
            .then_with(|| self.account_id.as_bytes().cmp(other.account_id.as_bytes()))
    }
}

/// One page of the contact list. No `Debug`, `Display`, `Clone` or `Serialize`: it holds contacts
/// of the user.
pub struct ContactListPage {
    rows: Vec<ContactRow>,
    next: Option<ContactListCursor>,
    unreadable: usize,
}

impl ContactListPage {
    /// The rows of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[ContactRow] {
        &self.rows
    }

    /// The rows of the page, moved out.
    #[must_use]
    pub fn into_rows(self) -> Vec<ContactRow> {
        self.rows
    }

    /// Where the next page starts; `None` when this page reaches the end of the list.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<ContactListCursor> {
        self.next
    }

    /// How many stored records the list could not read, each of a contact that has no row: the
    /// count of the whole list when this page was made, not of this page. It counts a contact
    /// record of an accepted correspondent (the contact of a stranger is never read) that does not
    /// name its account or does not read back, such as one whose stored username is not canonical
    /// or one held beside the tombstone of its contact, and an acceptance record, a trust record or
    /// the mark that a contact wrote that is not in the form the store writes. A malformed trust
    /// state is never shown as not verified, so such a contact has no row.
    ///
    /// A record that can be read and no longer verifies is not counted: see
    /// [`ContactRow::trust`].
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The page of `listing` that starts at `cursor` and holds at most `size` rows. `revisions`
    /// is what the owner thread remembers of the order of the list; this read becomes its last.
    ///
    /// # Errors
    /// [`HandleError::ContactListChanged`] for a cursor that was made at another order of the
    /// list, or by another owner thread.
    pub(super) fn of(
        listing: ContactListing,
        cursor: Option<ContactListCursor>,
        size: ContactListPageSize,
        revisions: &mut Revisions,
    ) -> Result<Self, HandleError> {
        let mut sorted: Vec<(String, ContactRow)> = listing
            .contacts
            .into_iter()
            .map(ContactRow::of)
            .map(|row| (row.sort_name().to_lowercase(), row))
            .collect();
        sorted.sort_unstable_by(|(lower_case, row), (other_lower_case, other)| {
            row.order(lower_case, other, other_lower_case)
        });
        let cut = cut_page(
            revisions,
            sorted.iter().map(|(_, row)| row.account_id).collect(),
            cursor.map(|cursor| (cursor.revision, cursor.position)),
            size.rows(),
        )
        .ok_or(HandleError::ContactListChanged)?;
        let rows = sorted.drain(cut.positions).map(|(_, row)| row).collect();
        Ok(Self {
            rows,
            next: cut
                .next
                .map(|(revision, position)| ContactListCursor { revision, position }),
            unreadable: listing.unreadable,
        })
    }
}

impl Handle {
    /// One page of the contact list: at most `size` rows from `cursor` on, or from the first row
    /// when there is none. A list with no contact is an empty page with no cursor.
    ///
    /// **Who is listed.** The accounts the user accepted and this profile holds a contact of: a
    /// contact that was added, written to first or replied to. A stranger whose first message was
    /// never answered is not listed, and neither is the own account.
    ///
    /// **Order.** By the name the user gave the contact ([`ContactRow::local_name`]) when it has
    /// one, else by the shown name ([`ContactRow::name`]), in lower case, as
    /// [`str::to_lowercase`] gives it: the lower-case mapping of Unicode, the same for every
    /// locale, with no normalization and no collation table, so the lower-cased names compare by
    /// code point. Names that are equal that way compare as they are written, by code point, and
    /// rows of one name by the bytes of the account id. The order is total and the same on every
    /// call. It is not the order of a language: a name that starts with a letter outside ASCII
    /// (U+00C1, a capital A with an acute accent, for one) comes after every name that starts
    /// with `a` to `z`. A front end that shows the order of the user's language reads every page
    /// and sorts the rows itself; sorting inside one page is not enough, because the pages are
    /// cut in this order.
    ///
    /// **Pages.** Every call reads the list anew, so every page shows the names and the trust
    /// states of the moment. A cursor is a position in the order of the list and holds as long as
    /// that order does: a trust state that changes, and a name that changes and moves no row,
    /// keep it. When the order changed since the page that gave the cursor (a contact was added,
    /// a fetched name or a name of the user moved a row), the position would skip a contact or
    /// give one twice, so the call is refused with [`HandleError::ContactListChanged`] and gives
    /// no row: read from the first page again. A cursor of another handle is refused the same
    /// way. The pages of one walk that no call refused hold every contact once.
    ///
    /// **Cost.** It asks no node. Each call checks the signatures of the stored records and of
    /// the held profile of every contact that has a profile, of the whole list and not only of
    /// the page, on the owner thread; a contact with no held profile costs none. The name the
    /// user gave a contact is one more row read for each contact, and so is the contact record
    /// that holds its username (one read and decode of the record, with a held profile or not). How
    /// a contact was added and whether a text of it was stored are two more reads of a small row.
    /// None of them has a signature check. The cost of a call does not depend on the page size,
    /// so a walk of the whole list pays it once a page: a larger page is fewer reads (ADR 0028
    /// section 2.9, "Values", has the cost: measured before the read of the username, which adds
    /// at most 0.3 ms a contact, computed; the two small rows were measured apart).
    ///
    /// # Errors
    /// The future gives [`HandleError::ContactListChanged`] for a cursor that was made at another
    /// order of the list, and [`HandleError::Sdk`] when the database fails. Damage to the stored
    /// records of one contact is not an error. A contact record (also one whose stored username
    /// is not canonical), an acceptance record, a trust record or a mark that the contact wrote
    /// that is not in the form the store writes leaves the contact out, and the page counts it
    /// ([`ContactListPage::unreadable`]). A held profile that is malformed or does not
    /// verify, and a contact record that no longer verifies, keep the row and take its name: it
    /// shows the fallback ([`ContactRow::trust`] says what its trust state then means).
    pub fn contact_list(
        &self,
        cursor: Option<ContactListCursor>,
        size: ContactListPageSize,
    ) -> impl Future<Output = Result<ContactListPage, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactList {
            cursor: Slot::new(cursor),
            size: Slot::new(size),
            reply,
        })
    }

    /// The row of the contact `account`: the one [`Handle::contact_list`] gives for it at this
    /// moment, field by field, or `None` for an account that the list does not hold and does not
    /// count. That is an account the user did not accept (one with only an open message request,
    /// a stranger, an account this profile knows nothing of), an accepted account this profile
    /// holds no contact record of, a deleted contact and the own account.
    ///
    /// **Cost.** It asks no node and reads the records of `account` alone, with the signature
    /// checks that the row of this contact costs in the list: those of its stored records and of
    /// its held profile, and none for a contact with no held profile. The cost does not grow with
    /// the number of contacts.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with the store error for a contact that the list
    /// leaves out and counts ([`ContactListPage::unreadable`]): a contact record, an acceptance
    /// record, a trust record or a mark that the contact wrote that does not read back. It is
    /// never `None`, so "no contact" and "cannot be read" stay apart. It gives the same error for
    /// a failure of the database. Damage that keeps the row in the list keeps it here.
    pub fn contact_row(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<Option<ContactRow>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactRow {
            account: Slot::new(*account),
            reply,
        })
    }
}

#[cfg(test)]
mod tests;
