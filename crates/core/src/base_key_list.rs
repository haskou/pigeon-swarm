// SPDX-License-Identifier: AGPL-3.0-only
//! The room rule of the per-account list of seen base keys (ADR 0014 section 2.6.2), as pure
//! values. Every seen-base-key row a first-message commit stores is listed under its sender
//! account; a fresh state of an account whose live list is at its cap is refused for good and
//! nothing is evicted, so a kept row stays a refused replay until the wipe of its prekey pair.
//!
//! The cap is [`REQUEST_BASE_KEY_CAP`] for a message request and [`ACCOUNT_BASE_KEY_CAP`] for an
//! accepted correspondent and for the own account. The store reads the list and the owner state
//! in the transaction of the commit ([`BaseKeyListRead`]), [`base_key_room`] decides, and the
//! store applies the [`BaseKeyRoom`] it returns as a compare-and-swap on the list bytes and the
//! owner state (ADR 0028 section 2.6), so no caller of the store lists a key without a decision.

use crate::message_requests::AccountBytes;

/// The most live base keys a message request lists.
pub const REQUEST_BASE_KEY_CAP: usize = 64;

/// The most live base keys an accepted correspondent or the own account lists: two fresh states
/// for each of the 127 device ids of an account in one prekey pair window.
pub const ACCOUNT_BASE_KEY_CAP: usize = 254;

/// The ids of one prekey pair: the signed prekey id, then the Kyber prekey id.
pub type PrekeyPairIds = (u32, u32);

/// The cap of a profile: [`ACCOUNT_BASE_KEY_CAP`], or a lower value that a test sets. A value
/// above it does not exist, so no caller can raise a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountBaseKeyCap(usize);

impl AccountBaseKeyCap {
    /// The cap of a profile: [`ACCOUNT_BASE_KEY_CAP`].
    pub const FULL: Self = Self(ACCOUNT_BASE_KEY_CAP);

    /// A cap of `keys`, `None` unless it lies in `1..=`[`ACCOUNT_BASE_KEY_CAP`].
    #[must_use]
    pub const fn lowered(keys: usize) -> Option<Self> {
        if matches!(keys, 1..=ACCOUNT_BASE_KEY_CAP) {
            Some(Self(keys))
        } else {
            None
        }
    }

    /// The number of live base keys the cap allows an accepted or own account.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }

    /// The live base keys `owner` may list at most under this cap: a request lists at most
    /// [`REQUEST_BASE_KEY_CAP`], and fewer when this cap is lower; an accepted or own account
    /// lists as many as the cap. A list with that many live entries is full.
    #[must_use]
    pub const fn limit(self, owner: &BaseKeyOwner) -> usize {
        match owner {
            BaseKeyOwner::Request(_) => match self.0 {
                lower @ ..REQUEST_BASE_KEY_CAP => lower,
                _ => REQUEST_BASE_KEY_CAP,
            },
            BaseKeyOwner::Accepted(_) | BaseKeyOwner::Own(_) => self.0,
        }
    }
}

/// The owner state of a list as the store read it in the transaction of the commit, with the
/// account it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three owner states of ADR 0014 section 2.6.2; a caller decides what each means"
)]
pub enum BaseKeyOwner {
    /// An account with no correspondent record: a message request.
    Request(AccountBytes),
    /// An account with a correspondent record.
    Accepted(AccountBytes),
    /// The own account, bound to the profile.
    Own(AccountBytes),
}

impl BaseKeyOwner {
    /// The account the list belongs to.
    #[must_use]
    pub const fn account(&self) -> &AccountBytes {
        match self {
            Self::Request(account) | Self::Accepted(account) | Self::Own(account) => account,
        }
    }
}

/// What the store read of the list of one account in the transaction of the commit: the owner
/// state, the exact stored bytes of the list (`None` when it has none), how many of its entries
/// are live and the prekey pairs the probe at the cap found with no row left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseKeyListRead {
    owner: BaseKeyOwner,
    stored: Option<Vec<u8>>,
    live: usize,
    dead_pairs: Vec<PrekeyPairIds>,
}

impl BaseKeyListRead {
    /// The read of the list of `owner`: stored as `stored`, `live` live entries, `dead_pairs`
    /// found wiped by the probe at the cap (empty below it).
    #[must_use]
    pub const fn new(
        owner: BaseKeyOwner,
        stored: Option<Vec<u8>>,
        live: usize,
        dead_pairs: Vec<PrekeyPairIds>,
    ) -> Self {
        Self {
            owner,
            stored,
            live,
            dead_pairs,
        }
    }

    /// The owner state the list was read under.
    #[must_use]
    pub const fn owner(&self) -> &BaseKeyOwner {
        &self.owner
    }

    /// The exact stored bytes of the list, `None` when the account has none.
    #[must_use]
    pub fn stored(&self) -> Option<&[u8]> {
        self.stored.as_deref()
    }

    /// How many entries of the list are live.
    #[must_use]
    pub const fn live(&self) -> usize {
        self.live
    }

    /// The prekey pairs whose entries the write drops: no seen-base-key row of them is left.
    #[must_use]
    pub fn dead_pairs(&self) -> &[PrekeyPairIds] {
        &self.dead_pairs
    }
}

/// The account's list holds as many live base keys as its cap: no new state opens until
/// entries free at the wipe of their prekey pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the account lists as many live base keys as its cap")]
pub struct BaseKeysFull;

/// The decision that the list of one account has room for one more base key, applied by the
/// store as a compare-and-swap on the facts it was decided from (ADR 0028 section 2.6): the
/// owner state and the exact list bytes, with the dead pairs whose entries the write drops.
///
/// Private fields, no public constructor, no `Default`, `Clone` or `Deserialize`, consumed by
/// the store: only [`base_key_room`] makes one, and one decision lists one key once.
#[must_use = "a room is applied by the store or dropped; it lists nothing by itself"]
pub struct BaseKeyRoom {
    read: BaseKeyListRead,
}

impl BaseKeyRoom {
    /// The owner state the room was decided under.
    #[must_use]
    pub const fn owner(&self) -> &BaseKeyOwner {
        self.read.owner()
    }

    /// Consumes the room into the read it was decided from, for the store that applies it.
    #[must_use]
    pub fn into_read(self) -> BaseKeyListRead {
        self.read
    }
}

/// The length of the list bytes and the counts, never the account or the bytes.
impl std::fmt::Debug for BaseKeyRoom {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BaseKeyRoom")
            .field("stored_len", &self.read.stored().map(<[u8]>::len))
            .field("live", &self.read.live())
            .finish_non_exhaustive()
    }
}

/// The room for one more base key in the list `read` describes, under `cap`: a request is
/// bounded by [`REQUEST_BASE_KEY_CAP`] (and by `cap` when a test lowered it below), an
/// accepted or own account by `cap`.
///
/// # Errors
///
/// [`BaseKeysFull`] when the live entries are at the cap or above it: the fresh state is refused
/// for good, and nothing is evicted.
pub fn base_key_room(
    cap: AccountBaseKeyCap,
    read: BaseKeyListRead,
) -> Result<BaseKeyRoom, BaseKeysFull> {
    if read.live() >= cap.limit(read.owner()) {
        return Err(BaseKeysFull);
    }
    Ok(BaseKeyRoom { read })
}

#[cfg(test)]
mod tests;
