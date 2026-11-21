// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's linking on the real wire (PS-696, ADR 0025 sections 2.8.3
//! to 2.8.5, ADR 0021 section 2.7): the `sdk` against real `pigeon-node`
//! binaries over TCP on the loopback address. The seed, the records, the
//! temporary identity, the libsignal sessions, the mailbox registrations, the
//! `DeviceList` and the node's checks are the real ones. The existing device
//! is the real `ExistingDevice`, including step 4 of its side (A9,
//! `ExistingDevice::apply_reply`: the new `DeviceList` and the grants); the
//! tests that need a list the existing device did not sign sign and publish it
//! with the account's keys, which any device that holds the seed can do.
//!
//! The monotonic clock of the new device is moved by hand, so the 12 minutes
//! of the wait and the 10 minutes of the reply do not run in real time. The
//! tests that need no real node are in `scripted`: they run on a scripted node,
//! with the devices of the library's unit tests. Every profile and drafter
//! derives at the test cost of ADR 0002 section 2.3 (holder SL-HOLD-DOUBLES), so
//! the module runs outside the `argon2-heavy` group; the one test whose race
//! window is the Argon2id run (`memory_draft::race`) keeps the product cost and
//! the group.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; each test awaits them once, on the test's own stack"
)]

mod activation_tail;
mod memory_draft;
mod observer;
mod open_files;
mod refused;
mod restored_beyond_window;
mod scripted;

mod cancel;
mod harness;
mod listing_fetch;
mod poll;
mod reply_and_wait;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
    local_protection::MonotonicClock,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
    seed::Seed,
    write_grant::WriteGrant,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;
use pigeon_proto::mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes};
use pigeon_sdk::{
    Libp2pConnector, LinkingError, MailboxVault, Profile, SharedVault,
    directory::DirectoryClient,
    error::TransportError,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CancelHandle, CarriedGrant, CodeOrigin, DeviceDraft, DeviceDrafter, DraftError,
        GrantSender, LinkingState, NEW_DEVICE_WAIT, NewDeviceLinking, NodeAddresses,
        ProvisionedSeed, REPLY_DEADLINE, ReplyEvent, ReplyOutcome, StepFour, WaitEnd, Watch,
        WipeReason,
    },
    port::{DirectoryConnector, LinkingConnector, LinkingNode, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;
use support::{LinkingHolder, TestProfile};

use crate::support;

use harness::*;
