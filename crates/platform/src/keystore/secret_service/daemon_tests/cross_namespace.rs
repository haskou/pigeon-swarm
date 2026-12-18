// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter against a bus in another pid namespace (ADR 0008 section 2.7): `dbus-daemon` and
//! `gnome-keyring-daemon` run in one container,
//! this test in a second container of the same uid that shares no pid namespace with
//! it, as a client under Flatpak, bubblewrap or in a container does. The kernel then
//! reports pid 0 for the peer of the bus socket, and the peer check must decide on
//! the uid alone (ADR 0008 section 2.7).
//!
//! Started only by `tools/dev/secret-service/cross-ns.sh`, which runs no session of
//! `session.sh`: this test starts and stops no daemon. The stage of
//! `just secret-service` leaves this module out by name, and the test panics
//! anywhere but in that script: it never skips.

use std::os::unix::net::UnixStream;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::process::geteuid;

use super::{MARKER_VALUE, read_back, stored};
use crate::keystore::{Availability, FactorSource as _, Removal, os_keychain_source_ungated};

/// Set by `cross-ns.sh` in the container of the test.
const CROSS_NAMESPACE_MARKER: &str = "PIGEON_SECRET_SERVICE_CROSS_NS";
/// The bus address `cross-ns.sh` sets: the socket file on the shared volume.
const BUS_ADDRESS_PREFIX: &str = "unix:path=";

/// The socket file of the bus in the other container; panics outside `cross-ns.sh`.
fn the_bus_socket_of_the_other_container() -> String {
    assert!(
        std::env::var_os(CROSS_NAMESPACE_MARKER).is_some(),
        "no bus in another pid namespace: run `bash tools/dev/secret-service/cross-ns.sh --prefix \
         pigeon-<card>` on the host; this test never skips"
    );
    let address =
        std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("cross-ns.sh sets the bus address");
    address
        .strip_prefix(BUS_ADDRESS_PREFIX)
        .expect("cross-ns.sh sets a socket file")
        .to_owned()
}

#[test]
#[ignore = "needs a bus in another pid namespace: tools/dev/secret-service/cross-ns.sh"]
fn a_store_in_another_pid_namespace_is_present_and_round_trips_a_value() {
    let socket = the_bus_socket_of_the_other_container();
    // The shape under test, read with nix as the adapter does: the bus runs in a pid
    // namespace this process cannot see, under this uid.
    let peer = getsockopt(
        &UnixStream::connect(&socket).expect("the bus of the other container accepts"),
        PeerCredentials,
    )
    .expect("the kernel records the peer");
    assert_eq!(peer.pid(), 0, "the bus must run in another pid namespace");
    assert_eq!(
        peer.uid(),
        geteuid().as_raw(),
        "the bus must run under this uid"
    );

    assert_eq!(
        os_keychain_source_ungated().available(),
        Availability::Present
    );
    let locator = stored(MARKER_VALUE);
    assert_eq!(read_back(&locator), MARKER_VALUE);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Ok(Removal::Deleted)
    );
}
