// SPDX-License-Identifier: AGPL-3.0-only
//! The rounds of the publication of the own `DeviceList` (see the module
//! documentation of [`super`] for the order they keep).

use std::time::Duration;

use pigeon_core::own_list::{OwnListChange, SignedOwnList, VerifiedOwnList, sign_own_list};
use pigeon_crypto::{device::DeviceId, device_auth::DeviceAuthPublicKey, error::RecordError};
use pigeon_proto::directory::RecordKind;

use super::{
    OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject,
    endings::{learn_kept_result, learn_result, read_back},
    error::PublishFailure,
    fetch::fetch_served,
    operation::Work,
    plan::{KeepKind, Plan, plan},
    proof,
    sent::{Sent, answered_within},
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    port::DirectoryNode,
    profile::{
        Profile,
        own_records::{ListBase, MAX_LISTING_ATTEMPTS},
    },
};

/// Publishes the own `DeviceList` for `operation`, as the module
/// documentation orders, and returns how it ended.
///
/// # Errors
/// [`OwnListError`]: a refusal that no verified list explains, the bound of
/// lists, the deadline of a linking, a removed device, and every failure of
/// the signer, the profile and the transport.
pub(crate) async fn publish_own_device_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    operation: OwnListOperation<'_>,
) -> Result<OwnListOutcome, OwnListError> {
    publish_noting_the_keep(directory, profile, subject, operation)
        .await
        .map_err(|failure| failure.error)
}

/// [`publish_own_device_list`] for the flows that tell the user whether the
/// signed list is kept: the one body of the rounds, and in the error the fact
/// that a keep of this publication returned `Ok` (spec section 3.2, "A
/// revocation that no node confirmed").
///
/// # Errors
/// [`PublishFailure`]: the error of [`publish_own_device_list`] and the kept
/// fact.
pub(crate) async fn publish_noting_the_keep<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    operation: OwnListOperation<'_>,
) -> Result<OwnListOutcome, PublishFailure> {
    let mut run = Run::start(directory, profile, subject, operation)
        .await
        .map_err(|error| PublishFailure { error, kept: false })?;
    // A round that goes on has signed a list, and `spend_budget` refuses the
    // signing after `MAX_LISTING_ATTEMPTS` lists: the round after the last
    // allowed one ends the publication. The loop holds the same bound itself,
    // so the publication ends even if a round goes on without spending it.
    for _ in 0..=MAX_LISTING_ATTEMPTS {
        match run.round(directory).await {
            Ok(Some(outcome)) => return Ok(outcome),
            Ok(None) => {}
            Err(error) => return Err(run.failure(error)),
        }
    }
    Err(run.failure(OwnListError::VersionFloorNotReached))
}

/// One publication in progress.
struct Run<'a> {
    profile: &'a Profile,
    subject: &'a OwnListSubject<'a>,
    work: Work<'a>,
    /// Every verified list seen so far, joined into each base.
    seen: Vec<VerifiedOwnList>,
    /// The latest list a node served: the list the next round is built from.
    served: VerifiedOwnList,
    /// How many lists this publication signed (LV15). Never reset, whatever
    /// the operation becomes on the way.
    signed: usize,
    /// The key and the id of the list this run signed and kept for a linking
    /// or a recovery's listing: set only after the keep returned `Ok`, so a
    /// later round lists that key again as it is and no key a list merely
    /// holds (ADR 0025 2.8.4, A9 points 1 and 2).
    listed: Option<(DeviceAuthPublicKey, DeviceId)>,
    /// Whether a keep of this run returned `Ok`: set right after it, so every
    /// error after the first keep says the list is kept (spec section 3.2).
    kept: bool,
}

impl<'a> Run<'a> {
    async fn start<N: DirectoryNode>(
        directory: &mut DirectoryClient<N>,
        profile: &'a Profile,
        subject: &'a OwnListSubject<'a>,
        operation: OwnListOperation<'a>,
    ) -> Result<Self, OwnListError> {
        let (work, mut seen) = operation.spend(subject)?;
        // A removed device publishes nothing (ADR 0027 section 2.4). Reconcile
        // settles on what the node serves, so it is refused only when it would
        // sign.
        if !matches!(work, Work::Reconcile) {
            let _ = profile.refuse_sending_when_removed()?;
        }
        let served = match seen.first() {
            Some(first) if !matches!(work, Work::Reconcile) => first.clone(),
            _ => {
                let fetched = fetch_served(directory, profile, subject).await?;
                seen.push(fetched.clone());
                fetched
            }
        };
        Ok(Self {
            profile,
            subject,
            work,
            seen,
            served,
            signed: 0,
            listed: None,
            kept: false,
        })
    }

    /// `error` with the kept fact of this run.
    const fn failure(&self, error: OwnListError) -> PublishFailure {
        PublishFailure {
            error,
            kept: self.kept,
        }
    }

    /// One round; `Some` when the publication is over.
    async fn round<N: DirectoryNode>(
        &mut self,
        directory: &mut DirectoryClient<N>,
    ) -> Result<Option<OwnListOutcome>, OwnListError> {
        self.refuse_taken_id()?;
        let lists: Vec<&VerifiedOwnList> = self.seen.iter().collect();
        // The failure rule exempts only a key this run kept: round one is strict.
        let listed_key = self.listed.as_ref().map(|(key, _)| key);
        let base = self
            .profile
            .next_list_base(self.subject.account_id, &lists, listed_key)?;
        let planned = plan(
            &self.work,
            base.devices(),
            &self.served,
            self.profile,
            self.listed,
        )?;
        let (change, keep) = match planned {
            Plan::Settled { version } => return Ok(Some(OwnListOutcome::Settled { version })),
            Plan::KeyRevoked => return Ok(Some(OwnListOutcome::KeyRevoked)),
            Plan::Confirm => {
                self.profile.confirm_listing(
                    self.subject.account_id,
                    self.subject.keys,
                    &self.served,
                )?;
                return Ok(Some(OwnListOutcome::Confirmed {
                    list_version: self.served.version(),
                }));
            }
            Plan::Sign(change, keep) => (change, keep),
        };
        // The permit of the one request of this round. Taken before the
        // signing, with no await until that request: see the comment there.
        let permit = self.profile.refuse_sending_when_removed()?;
        self.check_window()?;
        self.spend_budget()?;
        let signed = self.sign(&base, change)?;
        self.keep(&signed, keep)?;
        self.kept = true;
        self.remember_listing(change, &signed);
        // Read after the keep, so time spent signing and keeping counts
        // (LV10): no request starts at or after the deadline.
        let remaining = self.check_window()?;
        let version = signed.version();
        let device_id = signed.device_id();
        let published = signed.into_intended().into_bytes();
        // The one request of the round. A removed device was refused above,
        // before the signing: a refusal between the keep and the request would
        // stop the list that removes this device, because its keep makes the
        // profile removed (ADR 0027 section 2.4).
        let request = directory.publish_record(RecordKind::DeviceList, published.clone(), permit);
        let sent = answered_within(self.profile.timer(), remaining, request).await;
        self.answer(
            directory,
            &base,
            sent,
            &published,
            OwnListOutcome::Published { version, device_id },
        )
        .await
    }

    /// A recovery's listing never lists its key beside another key that holds
    /// its id and is not revoked (ADR 0025 2.8.4): the served list shows it.
    fn refuse_taken_id(&self) -> Result<(), OwnListError> {
        let Work::Listing { device_key } = &self.work else {
            return Ok(());
        };
        let own = device_key.public_key().map_err(SdkError::from)?;
        match self
            .served
            .devices()
            .active_key(self.profile.crypto_device_id())
        {
            Some(holder) if holder != own => Err(OwnListError::DeviceIdTaken),
            _ => Ok(()),
        }
    }

    /// The deadline of a linking, if this is one: the time left, or an error
    /// when none is.
    fn check_window(&self) -> Result<Option<Duration>, OwnListError> {
        let Work::Linking { window, .. } = &self.work else {
            return Ok(None);
        };
        window
            .deadline
            .remaining_at(window.clock.now())
            .map(Some)
            .ok_or(OwnListError::DeadlineOver)
    }

    /// The bound of lists signed in one publication (ADR 0025 LV15).
    fn spend_budget(&mut self) -> Result<(), OwnListError> {
        if self.signed >= MAX_LISTING_ATTEMPTS {
            return Err(OwnListError::VersionFloorNotReached);
        }
        self.signed += 1;
        Ok(())
    }

    /// The one call of the one signer.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`CoreError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
    )]
    fn sign(&self, base: &ListBase, change: OwnListChange) -> Result<SignedOwnList, OwnListError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: the one call of the one signer of an own DeviceList; the join is built by next_list_base from verified lists and the change by the closed operation set that carries the witness of its gate"
        )]
        let signed = sign_own_list(
            self.subject.account,
            base.join(),
            base.offered_revoked(),
            change,
        );
        signed.map_err(|error| match error {
            pigeon_core::error::CoreError::Record(RecordError::DeviceIdTaken(_))
                if matches!(self.work, Work::Listing { .. }) =>
            {
                OwnListError::DeviceIdTaken
            }
            other => OwnListError::Signing(other),
        })
    }

    /// Records the key a kept list of this run listed, for the rounds after it.
    fn remember_listing(&mut self, change: OwnListChange, signed: &SignedOwnList) {
        let listed = match change {
            OwnListChange::ListLinked(key) | OwnListChange::ListRecovering(key) => {
                signed.device_id().map(|device_id| (key, device_id))
            }
            OwnListChange::ListedAgain { key, device_id } => Some((key, device_id)),
            OwnListChange::Rejoin
            | OwnListChange::RevokeChosen(_)
            | OwnListChange::RemoveThisDevice(_)
            | OwnListChange::RevokeOwn(_) => None,
        };
        if listed.is_some() {
            self.listed = listed;
        }
    }

    /// Keeps the exact bytes in the profile before they leave.
    fn keep(&self, signed: &SignedOwnList, kind: KeepKind) -> Result<(), OwnListError> {
        let profile = self.profile;
        let (account_id, doc) = (self.subject.account_id, self.subject.identity_doc_bytes);
        let intended = signed.intended();
        match (kind, &self.work) {
            (KeepKind::Offering, Work::Linking { offered, .. }) => {
                profile.keep_offered_records(account_id, doc, intended, offered)?;
            }
            (KeepKind::Listing, _) if !profile.has_kept_records()? => {
                profile.keep_first_unconfirmed_records(account_id, doc, intended.bytes())?;
            }
            (KeepKind::Revocation, Work::Revoke(witness)) => {
                profile.keep_revoking_records(account_id, doc, intended, witness)?;
            }
            (KeepKind::Listing, _) => {
                profile.keep_published_records(account_id, doc, intended.bytes())?;
            }
            // A revocation without its witness cannot be planned; if it were,
            // the join keep refuses the revocation it records.
            (KeepKind::Joined | KeepKind::Offering | KeepKind::Revocation, _) => {
                profile.keep_joined_records(account_id, doc, intended)?;
            }
        }
        Ok(())
    }

    async fn answer<N: DirectoryNode>(
        &mut self,
        directory: &mut DirectoryClient<N>,
        base: &ListBase,
        sent: Sent,
        published: &[u8],
        taken: OwnListOutcome,
    ) -> Result<Option<OwnListOutcome>, OwnListError> {
        match sent {
            Sent::Accepted => self.after_accepted(directory, published, taken).await,
            Sent::Stale { reported } => {
                let fresh = self.fetch_after_refusal(directory).await?;
                proof::stale(&fresh, base.version_floor(), reported)?;
                self.learn(fresh);
                Ok(None)
            }
            Sent::Conflict => {
                let fresh = self.fetch_after_refusal(directory).await?;
                proof::conflict(&fresh, &self.served, base.devices())?;
                self.learn(fresh);
                // A recovery's listing that meets `CONFLICT` goes on as the
                // rounds of the finishing, with the lists it signed counted.
                if matches!(self.work, Work::Listing { .. }) {
                    self.work = Work::Finish;
                }
                Ok(None)
            }
            Sent::Refused(error) => match &self.work {
                Work::Linking { .. } => Err(OwnListError::Refused(error)),
                Work::Revoke(_)
                | Work::Listing { .. }
                | Work::Finish
                | Work::GiveUp
                | Work::Reconcile => Err(error.into()),
            },
            Sent::Unanswered(error) => {
                if let Work::Linking { offered, .. } = &self.work {
                    return learn_result(
                        directory,
                        self.profile,
                        self.subject,
                        offered.key().as_crypto(),
                    )
                    .await
                    .map(Some);
                }
                // A revocation or a reconcile whose answer was lost may have
                // been taken: one fetch decides, and signs nothing (spec
                // section 3.2, "A revocation that no node confirmed").
                let (profile, subject) = (self.profile, self.subject);
                let result =
                    learn_kept_result(directory, profile, subject, &self.work, base, published);
                match result.await {
                    Some(outcome) => Ok(Some(outcome)),
                    None => Err(error.map_or(OwnListError::DeadlineOver, OwnListError::from)),
                }
            }
        }
    }

    async fn after_accepted<N: DirectoryNode>(
        &mut self,
        directory: &mut DirectoryClient<N>,
        published: &[u8],
        taken: OwnListOutcome,
    ) -> Result<Option<OwnListOutcome>, OwnListError> {
        match self.work {
            Work::Listing { .. } => {
                read_back(directory, self.profile, self.subject, published).await?;
                Ok(Some(taken))
            }
            Work::Finish | Work::GiveUp => {
                let fresh = fetch_served(directory, self.profile, self.subject).await?;
                self.learn(fresh);
                Ok(None)
            }
            Work::Linking { .. } | Work::Revoke(_) | Work::Reconcile => Ok(Some(taken)),
        }
    }

    /// The list a node serves after it refused: a recovery treats a missing
    /// list as an unexplained refusal.
    async fn fetch_after_refusal<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
    ) -> Result<VerifiedOwnList, OwnListError> {
        match fetch_served(directory, self.profile, self.subject).await {
            Err(OwnListError::DeviceListMissing(_))
                if matches!(self.work, Work::Listing { .. }) =>
            {
                Err(OwnListError::StaleNotConfirmed)
            }
            other => other,
        }
    }

    fn learn(&mut self, fresh: VerifiedOwnList) {
        self.seen.push(fresh.clone());
        self.served = fresh;
    }
}
