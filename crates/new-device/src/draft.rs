// SPDX-License-Identifier: AGPL-3.0-only
//! What the new device makes before it is activated, as this crate sees it
//! (ADR 0025 section 2.8.5, "Wipe"): a draft it can ask for the device key and
//! order erased, and a seed holder it can ask for that draft without ever
//! naming the seed.
//!
//! The seed stays in `pigeon-sdk`. The crate holds it only as the value of a
//! [`SeedDraft`] whose type it does not know, and the SDK implements that port
//! over its own seed handle; no item of this crate takes, returns or names a
//! seed, so a front end that reaches this crate gains no path to one.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use tokio::runtime::{Handle, RuntimeFlavor};

/// Why a draft could not be made. It names no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the keys of the new device could not be prepared")]
pub struct DraftError;

/// The nodes the new device talks to after the provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddresses {
    /// The node that registers the new device's own mailboxes (class U).
    pub own_node: String,
    /// The node that holds the mailbox of the existing device the reply is
    /// written to.
    pub reply_node: String,
    /// The nodes that serve the account's `DeviceList`; each fetch uses a
    /// different one than the fetch before when there are several.
    pub directory_nodes: Vec<String>,
}

/// The part of a new device's draft that the linking uses: the keys and the
/// profile it holds in memory until activation. A secret holder: no `Debug`,
/// `Clone`, `Display` or `Serialize`.
///
/// It is `Sync` as well as `Send`: the steps of a reply borrow it across
/// awaits, and a future that holds a shared borrow is `Send` only when the
/// borrowed type is `Sync`.
pub trait NewDeviceDraft: Send + Sync {
    /// The permanent device authentication key the reply offers (never the
    /// temporary one).
    fn device_key(&self) -> &DeviceAuthPublicKey;

    /// Erases the profile, the root key, the device key and the mailbox keys
    /// now. After this call the draft holds nothing of the account. A draft
    /// that is dropped erases itself too: the order is the explicit statement
    /// of the rule, the drop is the safety net.
    ///
    /// **Blocking.** An implementation may remove files (the leftover of an
    /// earlier activation) and call a key store, so a caller on an async
    /// runtime runs it off the runtime worker, as the wipe of the linking does.
    fn erase(&mut self);
}

/// A holder of the seed of the account a new device is linked to, asked for
/// the draft of that account. `D` is the drafter the caller supplies; the crate
/// never looks inside it.
///
/// The crate calls [`SeedDraft::draft`] and nothing else of the holder, so it
/// cannot read the seed.
pub trait SeedDraft<D: ?Sized>: Send + Sync {
    /// The draft this holder makes.
    type Draft: NewDeviceDraft;

    /// Derives and holds, in memory, the profile, the root key and the device
    /// key of the account of the seed this holder keeps, through `drafter`.
    ///
    /// **Blocking.** An implementation may run a password hash for about a
    /// second, so it is a plain function and does not ask the caller for an
    /// async runtime. The linking calls it through [`draft_off_the_worker`]; any
    /// other caller on an async runtime does the same or calls it from a
    /// blocking task.
    ///
    /// # Errors
    ///
    /// [`DraftError`] when any of the keys cannot be made.
    fn draft(&self, drafter: &D) -> Result<Self::Draft, DraftError>;
}

/// Runs `seed.draft(drafter)` without stalling the other tasks of the runtime
/// worker that polls the caller.
///
/// On a multi-thread runtime the call goes through
/// [`tokio::task::block_in_place`]: the worker hands its queued tasks to
/// another worker before it blocks, so a second task keeps running during the
/// derivation. `spawn_blocking` would need `'static` inputs, and the seed lives
/// borrowed inside the provisioning and has no `Clone` (a copy of it would
/// be a second place that holds the account's secret), so the borrowed call is
/// the one that keeps the seed where it is.
///
/// **Two limits.** On a current-thread runtime there is no other worker to
/// hand tasks to, so the call runs inline and the runtime does nothing else
/// for the second the derivation takes; a caller that needs more runs the
/// linking on a multi-thread runtime. And the other branches of a `join!` or
/// `select!` that polls the same future share its task and wait with it, so the
/// reply is better spawned as a task of its own.
///
/// # Errors
///
/// The [`DraftError`] of [`SeedDraft::draft`].
pub fn draft_off_the_worker<D, S>(seed: &S, drafter: &D) -> Result<S::Draft, DraftError>
where
    D: ?Sized,
    S: SeedDraft<D> + ?Sized,
{
    off_the_worker(|| seed.draft(drafter))
}

/// The erase of the linking's wipe: `draft`, if one was made, is erased off the runtime worker
/// (the hand-over and its limits are those of [`draft_off_the_worker`]), and only then
/// `end_session` ends the provisioning session, so the session outlives the erase (ADR 0025
/// R19). Every wipe of the machine goes through it.
pub(crate) fn erase_then_end_session<D: NewDeviceDraft + ?Sized>(
    draft: Option<&mut D>,
    end_session: impl FnOnce(),
) {
    if let Some(draft) = draft {
        erase_off_the_worker(draft);
    }
    end_session();
}

/// Runs `draft.erase()` off the runtime worker, as [`erase_then_end_session`] does.
fn erase_off_the_worker<D: NewDeviceDraft + ?Sized>(draft: &mut D) {
    off_the_worker(|| draft.erase());
}

/// `call`, handed over by [`tokio::task::block_in_place`] on a multi-thread
/// runtime and run in place anywhere else.
fn off_the_worker<T>(call: impl FnOnce() -> T) -> T {
    let multi_thread = Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread);
    if multi_thread {
        tokio::task::block_in_place(call)
    } else {
        call()
    }
}

#[cfg(test)]
mod tests;
