// SPDX-License-Identifier: AGPL-3.0-only
//! The scene of flow F07 (e2e/flows.yaml; spec section 7.3; state table rows of
//! spec section 3.2.1): the steps the test drives and the facts it reads.
//!
//! **The signatures and the data types of this file are the ones that the tests
//! in `f07_revoke_device.rs` agree on; the bodies are the flow.** The scene
//! never edits that file.
//!
//! What the bodies run (real seeds, records, signatures, `SQLCipher` profiles,
//! libsignal sessions; no fake crypto):
//!
//! - three real `pigeon-node` binaries over TCP on the loopback address, serving
//!   the network `public` (the flow F06 layout, `f06_link_device.rs`), each behind
//!   a relay that captures the traffic;
//! - the account A with its devices linked by the F06 path (`Devices::Two`:
//!   `Device::First` and `Device::Second`; `Devices::Three` adds `Device::Third`),
//!   one accepted contact B, one message in the mailbox and one blob in the intro
//!   queue of the second device, all sent through `Messenger`;
//! - the revocation by `Device::First` behind the password gate
//!   (`Profile::publish_device_revocation`), and the due rotation of the remaining
//!   devices, run when the clock of the profile environment passes the deadline
//!   the product drew (no shortened deadline in product code).
//!
//! The test-only shortcuts that the flow may use are the ones the head of
//! `f07_revoke_device.rs` lists, and no other: the records of the account are
//! copied from one node to the others (`world::replicate_records`), the clock of
//! the profile environment is a manual clock, the KDF cost of the test profiles
//! is the test cost. Two things are observation and not shortcuts: the private
//! bytes of the keys that the canary scan searches for are read with
//! `pigeon_crypto::canary_bytes` (test-support only; `facts.rs` binds each to the
//! public half a node serves), and the registration version, the public write key
//! and the intro queue of a node are read from its `SQLite` files (`node_store.rs`).
//!
//! **Source rule.** Each method's doc names where its value comes from (a wire
//! answer, a node store read, a profile store read). A constant, or a scene-side
//! recomputation of an answer the product gives, is a defect.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![expect(
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    reason = "the signatures are fixed by the tests of `f07_revoke_device.rs`; a read of a profile store or of a node file is synchronous, the rest of the scene awaits"
)]
#[path = "attacks.rs"]
mod attacks;
#[path = "canary.rs"]
mod canary;
#[path = "contact.rs"]
mod contact;
#[path = "conversation.rs"]
mod conversation;
#[path = "facts.rs"]
mod facts;
#[path = "linking.rs"]
mod linking;
#[path = "logs.rs"]
mod logs;
#[path = "node_store.rs"]
mod node_store;
#[path = "oracle.rs"]
mod oracle;
#[path = "relay.rs"]
mod relay;
#[path = "rotation.rs"]
mod rotation;
use super::support;
#[path = "tap.rs"]
mod tap;
#[path = "world.rs"]
mod world;

use std::time::Duration;

use pigeon_crypto::identity_records::AccountKeys;

/// How many devices the account has when the scene starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Devices {
    /// The existing device and the one it revokes.
    Two,
    /// The sibling case: a third device stays and rotates too.
    Three,
}

/// A device of the account A, by its place in the story.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// The existing device: it revokes the second device and rotates.
    First,
    /// The device that gets revoked.
    Second,
    /// The remaining sibling of the `Devices::Three` case; it rotates too.
    Third,
}

/// One of the two accounts of the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Party {
    /// The account that revokes one of its devices.
    A,
    /// The accepted contact.
    B,
}

/// What a node answered to a write: a `Put`, or the publication of a batch.
/// The answer is the wire status as the node sent it; the scene never maps one
/// status to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The node stored it.
    Accepted,
    /// Exactly the wire status `DENIED` (spec section 4.5.6).
    Denied,
    /// Exactly the wire status `DEVICE_NOT_ACTIVE` (spec section 4.9.4): the
    /// writer's key is not the active key of its device id.
    DeviceNotActive,
    /// Any other wire status or failure, by name (`STALE`, `QUOTA_EXCEEDED`,
    /// a dropped connection, a timestamp outside the window, and so on).
    Other(String),
}

/// What a node answered to a read of a mailbox or of an intro queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// The node served the read and held this many blobs.
    Served {
        /// Blobs in the answer.
        blobs: usize,
    },
    /// Exactly the wire status `DENIED`.
    Denied,
    /// The device signed nothing: it knows it is removed (ADR 0027 section 2.4),
    /// so no request reached the node.
    Withheld,
    /// Any other wire status or failure, by name.
    Other(String),
}

/// What a device did with a message it received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The message was opened and kept.
    Accepted,
    /// The message was refused because its sender key is revoked.
    Refused,
    /// Any other outcome, by the name of the product's error.
    Other(String),
}

/// The notice of spec section 3.10.8 and ADR 0027 a device raises about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnDeviceNotice {
    /// The device raised nothing.
    None,
    /// `ThisDeviceRemoved`: another device revoked this one (ADR 0027 section 2.4).
    ThisDeviceRemoved,
    /// Any other notice, by name (for example `ThisDeviceDisplaced`).
    Other(String),
}

/// A write grant a device holds: what the grant names, read from the grant
/// store, not from the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantView {
    /// The registration version of the mailbox the grant belongs to.
    pub registration_version: u64,
    /// The 32 bytes of the public write key the grant carries.
    pub write_public_key: Vec<u8>,
}

/// The facts about one identity of the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityFacts {
    /// Which account.
    pub party: Party,
    /// The account's identity keys and `AccountId`, as read from its profile.
    pub keys: AccountKeys,
    /// Every envelope version that account's messages carried on the wire in
    /// the flow, without repeats.
    pub envelope_versions_seen: Vec<u8>,
}

/// A secret whose bytes must be found nowhere outside the device that owns it.
/// The write keys are the 32-byte PRIVATE keys: the public write key is on node
/// disks by design (spec section 4.5.5). The write keys and the mailbox keys are
/// read from the profile stores; `MailboxKey` is every mailbox key of every
/// device of the flow. `Seed`, `MlDsa87Seed`, `IdentityKeyOkm`,
/// `IdentityKeyClamped` and `HistoryKey` are computed by
/// `e2e/harness/derive_oracle.py` over the test seed, never read from a product
/// accessor: a wrong product derivation must not be both planted and searched
/// while the real bytes leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Secret {
    /// The private write key before the rotation, held by the revoked device.
    OldWriteKey,
    /// The private write key the rotation made.
    NewWriteKey,
    /// A mailbox key.
    MailboxKey,
    /// The seed of the account.
    Seed,
    /// The ML-DSA-87 private key of a v2 identity as the profile keeps it: the
    /// 32-byte seed xi (HKDF label `pigeon.identity-pq.v2`), not the 4 896-byte
    /// expanded key, which is never stored.
    MlDsa87Seed,
    /// The identity private key as derived, before clamping.
    IdentityKeyOkm,
    /// The identity private key clamped.
    IdentityKeyClamped,
    /// The history key.
    HistoryKey,
}

impl Secret {
    /// Every secret the scan must search for.
    pub const ALL: [Self; 8] = [
        Self::OldWriteKey,
        Self::NewWriteKey,
        Self::MailboxKey,
        Self::Seed,
        Self::MlDsa87Seed,
        Self::IdentityKeyOkm,
        Self::IdentityKeyClamped,
        Self::HistoryKey,
    ];
}

/// A place the canary scan looks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// The profile directories of every device and of the contact.
    ProfileDirectories,
    /// The disks of the nodes.
    NodeDisks,
    /// The logs of the nodes and of the devices.
    Logs,
    /// The traffic captured between the processes.
    Traffic,
}

impl Place {
    /// Every place the scan must search.
    pub const ALL: [Self; 4] = [
        Self::ProfileDirectories,
        Self::NodeDisks,
        Self::Logs,
        Self::Traffic,
    ];
}

/// A spelling of a secret a leak can take: the forms of `e2e/harness/canary.sh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Form {
    /// The raw bytes.
    Raw,
    /// Lower-case hexadecimal.
    LowerHex,
    /// Upper-case hexadecimal.
    UpperHex,
    /// The Rust `Debug` decimal list (`{:?}`).
    DebugDecimalList,
    /// The Rust `Debug` hexadecimal list (`{:x?}`).
    DebugHexList,
    /// Base64 at one of the three alignments an encoder can put the secret at
    /// inside a longer text (0, 1 or 2 filler bytes in front).
    Base64 {
        /// The number of filler bytes in front of the secret, 0 to 2.
        alignment: u8,
    },
}

impl Form {
    /// Every form the scan must recognise.
    pub const ALL: [Self; 8] = [
        Self::Raw,
        Self::LowerHex,
        Self::UpperHex,
        Self::DebugDecimalList,
        Self::DebugHexList,
        Self::Base64 { alignment: 0 },
        Self::Base64 { alignment: 1 },
        Self::Base64 { alignment: 2 },
    ];
}

/// One copy of a secret the test plants where the scan looks, to prove the scan
/// can find it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Plant {
    /// Which secret is planted.
    pub secret: Secret,
    /// Where.
    pub place: Place,
    /// In which spelling.
    pub form: Form,
}

/// The result of the canary scan of spec section 7.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryScan {
    /// The secrets whose bytes the scan searched for.
    pub secrets_searched: Vec<Secret>,
    /// The spellings the scan searched for.
    pub forms_searched: Vec<Form>,
    /// How many bytes the scan read in each place.
    pub bytes_scanned: Vec<(Place, usize)>,
    /// Every copy found; empty when nothing leaked.
    pub hits: Vec<Plant>,
}

/// How many messages the second device sealed before its revocation and the
/// contact receives late, after it.
pub const LATE_MESSAGES: usize = 3;

/// The running flow: nodes, devices, the contact and the clock.
pub struct Scene {
    world: world::World,
}

impl std::fmt::Debug for Scene {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Scene")
            .field("devices", &self.world.devices)
            .finish_non_exhaustive()
    }
}

impl Scene {
    /// Starts the nodes and the accounts: the account A with its devices, one
    /// accepted contact B, the grants of the account in every device (the F06
    /// carrier), `LATE_MESSAGES` messages sealed by the second device and not
    /// yet delivered, one message in the mailbox and one blob in the intro
    /// queue of the second device. Nothing is revoked yet.
    pub async fn start(devices: Devices) -> Self {
        Self {
            world: Box::pin(world::World::start(devices)).await,
        }
    }

    /// The existing device revokes the second device behind the
    /// password-or-presence gate; the `DeviceList` v+1 reaches every node.
    ///
    /// Source: the product call `Profile::publish_device_revocation` and the
    /// answer of the node to its publication.
    pub async fn revoke_the_second_device(&mut self) {
        Box::pin(self.world.revoke_second()).await;
    }

    /// Moves the manual clock of the profile environment to this long after the
    /// revocation and lets every device of the scene, the removed one included,
    /// run the work that is due at that time: a removed device that drew a mark
    /// would rotate here (W11), so a scene that follows this doc exercises W11.
    /// The test picks the offset; the scene never decides it.
    ///
    /// Source: the product calls of each device (`check_own_device_list`,
    /// `run_due_rotations`) and the answers of the nodes to them.
    pub async fn advance_the_clock_to(&mut self, since_revocation: Duration) {
        Box::pin(self.world.advance_to(since_revocation)).await;
    }

    /// Moves the clock one second past the deadline of every remaining device and
    /// lets each run its due rotation to the end (registration version + 1
    /// accepted, grant-only messages and sibling batches sent), then lets the
    /// contact and every remaining device read what the rotation sent.
    ///
    /// Source: as `advance_the_clock_to`, and the reads of the inboxes.
    pub async fn pass_the_rotation_deadline(&mut self) {
        Box::pin(self.world.pass_deadline()).await;
    }

    /// The deadline, counted from the revocation, that the product drew for the
    /// rotation of `of`, read from its rotation mark (spec section 4.5.7, Q12).
    ///
    /// Source: the profile store, through the product's `due_rotation_rounds`
    /// (the mark has no accessor of its deadline): the smallest time at which a
    /// copy of the profile opened on a clock at that time holds a due round.
    pub async fn rotation_deadline(&self, of: Device) -> Duration {
        self.world.deadline_of(of)
    }

    /// The registration version of the mailbox of `of` that a node holds, read
    /// from the node store.
    pub async fn node_registration_version(&self, of: Device) -> u64 {
        let mailbox = world::World::mailbox_of(self.world.member(of));
        self.world
            .registration_of(&mailbox.mailbox_id())
            .expect("a node holds the mailbox")
            .version
    }

    /// The public write key of the registration a node holds for the mailbox of
    /// `of`, read from the node store.
    pub async fn registered_write_public_key(&self, of: Device) -> Vec<u8> {
        let mailbox = world::World::mailbox_of(self.world.member(of));
        self.world
            .registration_of(&mailbox.mailbox_id())
            .expect("a node holds the mailbox")
            .write_public_key
    }

    /// The test signs a `Put` into the mailbox of the first device with the
    /// private write key it read out of the profile of the second device (a
    /// removed device signs nothing, so the attacker is the test), a fresh blob
    /// and timestamp each time, one code path before and after the rotation;
    /// the answer is the wire status.
    ///
    /// Source: the answer of the node to the `Put`.
    pub async fn put_with_the_write_key_the_revoked_device_holds(&self) -> Answer {
        Box::pin(self.world.put_with_held_key()).await
    }

    /// The write grant for the mailbox of the first device that the contact
    /// holds, read from the contact's grant store.
    pub async fn grant_the_contact_holds(&self) -> Option<GrantView> {
        let mailbox = world::World::mailbox_of(&self.world.first).mailbox_id();
        contact::grant_view(&self.world.contact, &mailbox)
    }

    /// The contact writes its next message to the first device through the
    /// product's `Messenger`; the answer is the node's status to its `Put`.
    ///
    /// Source: the answer of the node as the connector of the contact recorded it.
    pub async fn contact_puts_to_the_first_device(&mut self) -> Answer {
        Box::pin(self.world.contact_puts()).await
    }

    /// The contact fetches the `DeviceList` of the account A from a node, as the
    /// product does on its next send or receive, and stores it.
    pub async fn contact_fetches_the_device_list(&mut self) {
        Box::pin(self.world.contact_fetches_the_list()).await;
    }

    /// The contact opens late message `index` (below `LATE_MESSAGES`), sealed by
    /// the second device before its revocation, through the product's receive
    /// path.
    ///
    /// Source: the outcome of the product's inbox for the blob a node served.
    pub async fn contact_opens_a_late_message_of_the_second_device(
        &mut self,
        index: usize,
    ) -> Opened {
        Box::pin(self.world.contact_opens_late(index)).await
    }

    /// How many contact-device notices the contact holds pending for the second
    /// device (spec section 3.10.4 point 6), read from the contact's store.
    pub async fn contact_device_notices(&self) -> usize {
        self.world.contact_device_notices()
    }

    /// The notice the second device raised about itself, read from its profile.
    pub async fn notice_the_revoked_device_raised(&self) -> OwnDeviceNotice {
        self.world.second_notice()
    }

    /// The second device tries to send a message to the contact; returns how
    /// many requests it put on the wire for it, counted at its connector.
    pub async fn requests_the_second_device_sends(&mut self) -> usize {
        Box::pin(self.world.requests_of_a_send()).await
    }

    /// How many intro blobs the nodes hold for the second device, read from the
    /// node store.
    pub async fn intro_blobs_held_for_the_second_device(&self) -> usize {
        self.world.intro_blobs_of_second()
    }

    /// The second device reads its intro queue at a node; the answer is the
    /// wire status.
    pub async fn second_device_reads_its_intro_queue(&self) -> Read {
        Box::pin(self.world.second_reads_intro()).await
    }

    /// The second device reads its own mailbox at a node; the answer is the
    /// wire status.
    pub async fn second_device_reads_its_own_mailbox(&self) -> Read {
        Box::pin(self.world.second_reads_mailbox()).await
    }

    /// The second device publishes a one-time prekey batch at a node, signed by
    /// its own key (spec section 4.9.4); the answer is the wire status. Every call
    /// builds a fresh batch (the next sequence number, fresh keys) on one code
    /// path, before and after the revocation, so a refusal is the node's and
    /// not the sequence floor's or a pool cap's.
    pub async fn second_device_publishes_a_prekey_batch(&mut self) -> Answer {
        Box::pin(self.world.second_publishes_prekeys()).await
    }

    /// The write grant for the mailbox of `of` that the device `holder` holds, if
    /// any, read from the holder's grant store.
    pub async fn grant_held_by(&self, holder: Device, of: Device) -> Option<GrantView> {
        self.world.grant_held_by(self.world.member(holder), of)
    }

    /// The facts of every identity of the flow, read from the profiles and the
    /// envelope versions the devices sent.
    pub async fn identities(&self) -> Vec<IdentityFacts> {
        self.world.identities()
    }

    /// Searches the profile directories, the node disks, the logs and the
    /// captured traffic for every secret in every form.
    pub async fn canary_scan(&self) -> CanaryScan {
        self.canary_scan_with_planted(&[]).await
    }

    /// The same scan as `canary_scan`, over the same places, after the scene
    /// planted each copy of `plants` in its place and form. It reports every
    /// copy it finds, planted or not.
    pub async fn canary_scan_with_planted(&self, plants: &[Plant]) -> CanaryScan {
        self.world.scan(plants)
    }
}
