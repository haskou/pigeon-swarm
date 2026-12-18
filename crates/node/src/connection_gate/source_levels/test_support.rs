// SPDX-License-Identifier: AGPL-3.0-only
//! Source keys of native IPv6 sources for the tests of the limiters that count by source
//! prefix, cut the way the node cuts them at its default prefix lengths.

use std::net::{IpAddr, Ipv6Addr};

use crate::connection_gate::source_prefix::{PrefixLengths, SourceKeys};

/// The keys of the native source `first:second:site:<subnet>00::1`, cut at the defaults of
/// the node (`/56` base, `/48` site, `/32` allocation): `subnet` picks the `/56` inside its
/// `/48` `site`, and `first:second` is the `/32`. Neither `first` nor `second` may make an
/// address that folds to IPv4 (`2002::`, `2001:0::`, `64:ff9b::`, `::ffff:`).
pub(crate) fn native_source(first: u16, second: u16, site: u16, subnet: u16) -> SourceKeys {
    let address = Ipv6Addr::new(first, second, site, subnet << 8, 0, 0, 0, 1);
    PrefixLengths::new(32, 56)
        .map(|lengths| lengths.keys_of_ip(IpAddr::V6(address)))
        .unwrap()
}
