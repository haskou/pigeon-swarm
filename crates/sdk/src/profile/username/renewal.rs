// SPDX-License-Identifier: AGPL-3.0-only
//! The renewal of a published username before its 90-day expiry (spec 3.6.5, "Expiry"): the
//! verdict is `pigeon_core::handle_publication::plan_renewal`; this module reads the clock and
//! the own record, and runs the step through the one path every step takes: signed as the next
//! version, **kept before anything is sent**, then sent: one signed record for each key it renews.

use pigeon_core::account::Account;
use pigeon_core::handle_publication::{HandleStep, next_renewal, plan_renewal};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_handles::{self, OwnHandle};

use super::steps::UsableTimes;
use super::{Resumed, UsernameConfig, UsernameError, UsernameNode, UsernameOutcome, ensure_held};
use crate::profile::{Profile, wall_clock::unix_seconds};

impl Profile {
    /// Renews the username this device last published in `network` when the oldest entry a node
    /// holds for it is at least `config.renew_after_days()` old by its signed `published_at`: an
    /// entry for the same name, as the next version, one signed record for each key that the person
    /// wants and a node may hold, never one the person withdrew. The step an earlier call left kept
    /// is sent first. Nothing is signed when no renewal is due ([`UsernameOutcome::Unchanged`]). A
    /// device renews the name its own record holds; one that never published the name gets
    /// `Unchanged`.
    ///
    /// # Errors
    /// [`UsernameError`]. A key the node refused at a check, or answered `Stale` over an entry of a
    /// lower version, leaves the older entry held and the next call renews again. A key answered
    /// `Stale` otherwise, full or over a limit is not renewed by a later call, so a record of the
    /// account that another device signed is never signed over; after `Stale` over an entry of
    /// another device it stays among the keys a node may hold, and the call ends there. A request
    /// that failed leaves the step kept as signed, and the next call sends the same bytes.
    pub async fn renew_username_if_due<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        config: &UsernameConfig,
        node: &mut N,
    ) -> Result<UsernameOutcome, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let rules = config.rules();
        let Resumed { own, results } = self
            .resume_interrupted(account, network, now, &rules, node)
            .await?;
        let Some(step) = due_step(own.as_ref(), now, config) else {
            return Ok(UsernameOutcome::of_resumed(results));
        };
        let mut results = results.unwrap_or_default();
        let kept = self.keep_step(account, network, own.as_ref(), &step, now, &rules)?;
        let sent = self.send_pending(account, network, kept, node).await?;
        ensure_held(&sent, false)?;
        results.extend(sent.results);
        Ok(UsernameOutcome::Published { results })
    }

    /// The time, in Unix seconds, from which the entries of `own` are to be renewed: the oldest
    /// entry plus `renew_after_days`, read the way [`Profile::renew_username_if_due`] reads it
    /// (a stored time later than the clock plus the skew counts as 0, so the renewal is due at
    /// once). `None` when no renewal takes the name.
    ///
    /// # Errors
    /// [`UsernameError::Clock`] when the clock is before 1970.
    pub(crate) fn renewal_due_at(
        &self,
        own: &OwnHandle,
        config: &UsernameConfig,
    ) -> Result<Option<u64>, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let usable = UsableTimes::of(Some(own), now, &config.rules());
        Ok(next_renewal(
            own.current(),
            usable.entries_from,
            config.renew_after_days(),
        ))
    }

    /// Whether [`Profile::renew_username_if_due`] has anything to do in `network`: a step is
    /// kept that a node did not take under every key, or a renewal is due. Reads the store
    /// only, so a caller can skip the dial of a node.
    ///
    /// # Errors
    /// [`UsernameError::Clock`] when the clock is before 1970; the store error.
    pub(crate) fn username_renewal_waits(
        &self,
        network: &NetworkId,
        config: &UsernameConfig,
    ) -> Result<bool, UsernameError> {
        let Some(own) = own_handles::load(&self.database, network)? else {
            return Ok(false);
        };
        if own.pending().is_some() {
            return Ok(true);
        }
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        Ok(due_step(Some(&own), now, config).is_some())
    }
}

/// The renewal step that is due `now` for `own`, by the one verdict of core: what both the call
/// and the check that skips the dial of a node read.
fn due_step(own: Option<&OwnHandle>, now: u64, config: &UsernameConfig) -> Option<HandleStep> {
    let usable = UsableTimes::of(own, now, &config.rules());
    plan_renewal(
        own.and_then(OwnHandle::current),
        usable.entries_from,
        now,
        config.renew_after_days(),
    )
}
