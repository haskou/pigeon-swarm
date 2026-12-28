// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice in the CLI (ADR 0027 sections 2.4 and 2.5): what the user reads when the
//! account's `DeviceList` changed and this device did not make the change. The `sdk` raises and
//! stores the notices; this module only shows them, on standard error (standard output carries data
//! a script reads, such as the `account-id` lines and the payload `receive` decrypts).
//!
//! [`NoticeReporter`] prints the pending notices right after the profile opens, before any network
//! request, prints what is queued before the command writes to standard output and once more when
//! it ends, so a notice never stays unseen in a run that fails. Every command that opens the
//! profile prints every pending notice again; only `answer-change` ends one (ADR 0027 section 2.4:
//! no dismiss, no dismiss all). A keyed notice names its key by the device id and the whole short
//! fingerprint (`DeviceFingerprint`, ADR 0001 section 2.10), by which the user finds the device on
//! its Devices row; no other form of the key is printed, and a notice holds public data only. The
//! aggregate `DeviceAddedAndRemoved` notice (ADR 0027 section 2.10) names no key: it shows how many
//! devices were added and removed unseen.

use std::io::{self, Write};

use pigeon_sdk::{
    ChangeId, DeviceFingerprint, OwnDeviceEvent, OwnDeviceEvents, OwnDeviceNoticeKind, StoredNotice,
};

/// One notice as the user reads it: what happened and, for a keyed notice, the
/// device id and the fingerprint text of the key, or, for the aggregate one,
/// how many devices it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeLine {
    /// What happened.
    pub kind: OwnDeviceNoticeKind,
    /// The device id and the fingerprint text of the key the notice names;
    /// `None` for [`OwnDeviceNoticeKind::ObservationFull`] and for the
    /// aggregate [`OwnDeviceNoticeKind::DeviceAddedAndRemoved`].
    pub device: Option<(u8, String)>,
    /// How many devices the aggregate `DeviceAddedAndRemoved` notice counts
    /// (1 or more); `None` for every other notice.
    pub removed_count: Option<u32>,
    /// The version of the list that carried it.
    pub list_version: u64,
}

impl NoticeLine {
    /// The line of a stored notice. The fingerprint is computed from the
    /// validated key the store decoded, nowhere else.
    fn of(stored: &StoredNotice) -> Self {
        let notice = stored.notice();
        Self {
            kind: notice.kind(),
            device: notice
                .key()
                .map(|(id, key)| (id.get(), DeviceFingerprint::of(&key).to_string())),
            removed_count: stored.removed_count(),
            list_version: stored.list_version(),
        }
    }
}

/// The meaning of a kind, in words (ADR 0027 section 2.4, table "Kind"; the
/// final wording belongs to the UX card).
const fn meaning(kind: OwnDeviceNoticeKind) -> &'static str {
    match kind {
        OwnDeviceNoticeKind::DeviceAdded => "a device was added to the account",
        OwnDeviceNoticeKind::DeviceAddedAndRemoved => {
            "a device was added and removed while this device did not see it"
        }
        OwnDeviceNoticeKind::SiblingRemoved => "another device of the account was removed",
        OwnDeviceNoticeKind::ThisDeviceRemoved => "this device was removed from the account",
        OwnDeviceNoticeKind::ThisDeviceDisplaced => "another device took this device's place",
        OwnDeviceNoticeKind::ObservationFull => "more changes than can be listed",
    }
}

/// The sentence every notice carries (ADR 0027 section 2.4, as the seal notice
/// of ADR 0022 section 2.6 does), with the pointer to the guidance SE-01 (new
/// account, spec section 3.5). It is the same whatever the answer.
pub const SEED_SENTENCE: &str = "If you did not make this change, someone else holds the \
     recovery seed: follow SE-01 (seed exposure: make a new account).";

/// What a removed device can do: it signs and sends nothing for the account
/// and does not wipe itself (ADR 0027 section 2.4, "The removed device").
pub(crate) const REMOVED_NOTE: &str = "This device sends nothing for the account and keeps its data. \
     You can delete this profile and link again from a remaining device.";

/// The sentence the question of `revoke-device` and the notice of a removed
/// device share about what a revocation cannot promise (ADR 0021 section
/// 2.6, residuals 2 and 3): what a contact still accepts, and what the revoked
/// device keeps in a network until a node of it takes the new list.
pub(crate) const REVOKE_LATENCY_NOTE: &str = "Revoking does not stop that device at once: a contact \
     that has not seen the new device list yet still accepts its messages, and messages \
     accepted before stay. The new device list goes to the node of this command in each \
     network of the account that this device knows, and the command names each network that \
     did not take it: until a node there does, that device can still read there who is in the \
     network, and contacts there can still send it messages. Another node that served this \
     account before can still show the device until nodes copy lists between each other. To \
     update a node now, run pigeon-cli publish-device-list --profile \
     <PROFILE> --node <NODE> --network <NETWORK>, once for each node and network.";

/// What `answer-change --answer not-mine` adds for a notice that names a key no
/// row of the device list holds, and for a notice that names no key
/// (`ObservationFull` and the aggregate `DeviceAddedAndRemoved`): the way to
/// see what can be revoked.
pub(crate) const HAND_OFF_LIST_DEVICES: &str = "pigeon-cli devices lists every device of the \
     account; revoke-device revokes the one you do not know.";

/// What it adds when this device cannot revoke another one now (standby or
/// removed).
pub(crate) const HAND_OFF_CANNOT_REVOKE: &str = "This device cannot revoke another device now: \
     revoke it from an active device of the account.";

/// The command that revokes the active device `id`, with the fingerprint to
/// check on its question. The answer never revokes by itself.
pub(crate) fn hand_off_revoke(id: u8, fingerprint: &str) -> String {
    format!(
        "To revoke device {id} (fingerprint {fingerprint}): pigeon-cli revoke-device --profile \
         <PROFILE> --node <NODE> --device {id}; check that fingerprint on its question."
    )
}

/// The line for a key that is on standby: no id names it.
pub(crate) fn hand_off_standby(id: u8, fingerprint: &str) -> String {
    format!(
        "Device {id} (fingerprint {fingerprint}) is on standby: no command revokes it by id \
         now; if the device that holds id {id} is revoked, it takes the id."
    )
}

/// The line for a key that is revoked already.
pub(crate) fn hand_off_revoked(id: u8, fingerprint: &str) -> String {
    format!("Device {id} (fingerprint {fingerprint}) is revoked already.")
}

/// Writes the notices of one change: one header, one block per notice, the
/// sentence of [`SEED_SENTENCE`] and the command that answers the change.
///
/// # Errors
/// The error of `out`.
pub fn write_change(out: &mut impl Write, change: u64, lines: &[NoticeLine]) -> io::Result<()> {
    writeln!(out, "pigeon-cli: own-device notice (change {change})")?;
    for line in lines {
        writeln!(out, "  {}", meaning(line.kind))?;
        match (&line.device, line.removed_count) {
            (Some((device_id, fingerprint)), _) => writeln!(
                out,
                "    device {device_id}, fingerprint {fingerprint}, list version {}",
                line.list_version
            )?,
            (None, Some(count)) => writeln!(
                out,
                "    {count} devices, list version {}",
                line.list_version
            )?,
            (None, None) => writeln!(out, "    list version {}", line.list_version)?,
        }
        if line.kind == OwnDeviceNoticeKind::ThisDeviceRemoved {
            writeln!(out, "  {REMOVED_NOTE}")?;
        }
    }
    writeln!(out, "  {SEED_SENTENCE}")?;
    writeln!(
        out,
        "  Answer it with: pigeon-cli answer-change --profile <PROFILE> --change {change} \
         --answer <mine|not-mine>"
    )
}

/// Writes `notices` grouped by change, in the order their changes first appear
/// (the stream sends them in ascending notice id order).
///
/// # Errors
/// The error of `out`.
pub fn write_notices(out: &mut impl Write, notices: &[StoredNotice]) -> io::Result<()> {
    let mut changes: Vec<(ChangeId, Vec<NoticeLine>)> = Vec::new();
    for stored in notices {
        let line = NoticeLine::of(stored);
        match changes
            .iter_mut()
            .find(|(change, _)| *change == stored.change_id())
        {
            Some((_, lines)) => lines.push(line),
            None => changes.push((stored.change_id(), vec![line])),
        }
    }
    for (change, lines) in &changes {
        write_change(out, change.get(), lines)?;
    }
    Ok(())
}

/// Prints the events of the notice stream of one open profile. The stream is
/// taken before the profile moves into the messenger's vault, so the profile
/// keeps raising events while a command runs.
pub struct NoticeReporter {
    events: OwnDeviceEvents,
}

impl NoticeReporter {
    /// A reporter over the stream of a profile that was just opened.
    #[must_use]
    pub const fn new(events: OwnDeviceEvents) -> Self {
        Self { events }
    }

    /// Prints every event queued now to `out`: the pending notices of the
    /// unlock, and the notices a commit raised since.
    ///
    /// # Errors
    /// The error of `out`.
    pub fn report_to(&mut self, out: &mut impl Write) -> io::Result<()> {
        while let Some(event) = self.events.try_next() {
            match event {
                OwnDeviceEvent::OwnDeviceListNotice { notices, .. }
                | OwnDeviceEvent::PendingOwnDeviceListNotices { notices } => {
                    write_notices(out, &notices)?;
                }
                // The enum can grow; an event this build cannot show must not
                // pass unseen.
                _ => tracing::warn!(
                    "the profile reported an own-device event this build cannot show"
                ),
            }
        }
        Ok(())
    }

    /// As [`NoticeReporter::report_to`], for a place where a write that fails
    /// has nothing better to do than go on: the notices stay pending in the
    /// profile, and the next command prints them again.
    pub fn report_best_effort(&mut self, out: &mut impl Write) {
        let _ = self.report_to(out);
    }

    /// Prints what is queued to standard error (see
    /// [`NoticeReporter::report_best_effort`]).
    pub fn report(&mut self) {
        self.report_best_effort(&mut io::stderr().lock());
    }

    /// Runs `command`, then prints to `out` what the profile raised while it
    /// ran, whether the command succeeded or failed: a notice must not stay
    /// unseen in a run that ends in an error.
    pub fn around_to<T>(
        &mut self,
        out: &mut impl Write,
        command: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let outcome = command(self);
        self.report_best_effort(out);
        outcome
    }

    /// As [`NoticeReporter::around_to`], to standard error.
    ///
    /// Standard error is not locked while `command` runs: the log writes to it
    /// from the tasks of the transport too, and a lock held by this thread
    /// would stop each of them at its first event while this thread waits for
    /// them (a hang at `RUST_LOG=debug`). The unlocked handle locks per write.
    pub fn around<T>(&mut self, command: impl FnOnce(&mut Self) -> T) -> T {
        self.around_to(&mut io::stderr(), command)
    }
}

#[cfg(test)]
mod tests;
