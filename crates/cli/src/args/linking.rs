// SPDX-License-Identifier: AGPL-3.0-only
//! The arguments of the two linking commands (flow F06, spec section 3.2,
//! "Linking a device"): `link-device` on the new device and `approve-link` on
//! the existing one. Neither takes a password, the code, the check code or an
//! answer: those come from standard input only.

use pigeon_sdk::profile::FirstRunChoice;

use super::{NetworkIdBytes, ProfileArgs};

/// Arguments of `link-device`, run on the new device.
#[derive(Debug)]
pub struct LinkDeviceArgs {
    /// The profile this device makes once it is listed: it must not exist yet.
    /// Its password is the new profile's password, read before anything is
    /// published.
    pub profile: ProfileArgs,
    /// The node that keeps the invitation, the new device's mailbox and the
    /// reply to the existing device: a multiaddr ending in `/p2p/<peer-id>`.
    pub node: String,
    /// The first-run choice of the new profile, as for `create-identity`:
    /// `--password-only` gives [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`],
    /// its absence [`FirstRunChoice::FollowSelection`].
    pub first_run: FirstRunChoice,
}

/// Arguments of `approve-link`, run on the existing device.
#[derive(Debug)]
pub struct ApproveLinkArgs {
    /// The profile of this device; `--password-file` only opens it and never
    /// confirms the send.
    pub profile: ProfileArgs,
    /// The node that keeps this device's own mailbox, where the new device's
    /// reply arrives, and takes the new device list: a multiaddr ending in
    /// `/p2p/<peer-id>`.
    pub node: String,
    /// The network of this device's own mailbox, as the hexadecimal of its id
    /// (1 to 255 bytes): its write grant goes to the new device, which replies
    /// into it.
    pub network: NetworkIdBytes,
}
