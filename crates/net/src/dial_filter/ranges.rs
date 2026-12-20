// SPDX-License-Identifier: AGPL-3.0-only
//! The ranges the public dial filter refuses beyond the address class of
//! `pigeon_proto::address_class`: the IANA IPv4 and IPv6 special-purpose
//! registries minus what they mark globally reachable, plus the private
//! ranges (RFC 1918, ULA and CGNAT).
//!
//! The registries are read as of 2026-12-19. Where a registry row lies inside a
//! wider refused range it is named in the comment of that range, not listed
//! again. A few narrow rows inside `192.0.0.0/24` and `2001::/23` are marked
//! globally reachable (for example `192.0.0.9/32` and `2001:3::/32`); they are
//! refused with their parent range, since no node address lies there.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Whether the opt-in setting admits a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A private range of a network of the operator: admitted by the setting
    /// that allows internal ranges, refused otherwise.
    Internal,
    /// Never a node address on a network another machine can join.
    Special,
}

/// One refused range of an address family.
pub(super) struct Range {
    /// The first address of the range as a number.
    base: u128,
    /// The bits of the prefix.
    bits: u8,
    /// The width of the address family, 32 or 128.
    width: u8,
    pub(super) name: &'static str,
    pub(super) kind: Kind,
}

impl Range {
    const fn v4(address: Ipv4Addr, bits: u8, name: &'static str, kind: Kind) -> Self {
        Self {
            base: address.to_bits() as u128,
            bits,
            width: 32,
            name,
            kind,
        }
    }

    const fn v6(address: Ipv6Addr, bits: u8, name: &'static str, kind: Kind) -> Self {
        Self {
            base: address.to_bits(),
            bits,
            width: 128,
            name,
            kind,
        }
    }

    /// Whether `address`, as a number of this range's family, lies inside.
    pub(super) const fn contains(&self, address: u128) -> bool {
        let shift = self.width - self.bits;
        address >> shift == self.base >> shift
    }
}

/// The IPv4 ranges. `127.0.0.0/8`, `169.254.0.0/16` and `224.0.0.0/4` are the
/// address class, and `255.255.255.255` lies in `240.0.0.0/4`.
pub(super) const IPV4: [Range; 12] = [
    Range::v4(
        Ipv4Addr::new(10, 0, 0, 0),
        8,
        "RFC 1918 10.0.0.0/8",
        Kind::Internal,
    ),
    Range::v4(
        Ipv4Addr::new(172, 16, 0, 0),
        12,
        "RFC 1918 172.16.0.0/12",
        Kind::Internal,
    ),
    Range::v4(
        Ipv4Addr::new(192, 168, 0, 0),
        16,
        "RFC 1918 192.168.0.0/16",
        Kind::Internal,
    ),
    Range::v4(
        Ipv4Addr::new(100, 64, 0, 0),
        10,
        "CGNAT 100.64.0.0/10",
        Kind::Internal,
    ),
    Range::v4(
        Ipv4Addr::UNSPECIFIED,
        8,
        "this network 0.0.0.0/8",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(192, 0, 0, 0),
        24,
        "IETF protocol assignments 192.0.0.0/24",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(192, 0, 2, 0),
        24,
        "documentation 192.0.2.0/24",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(192, 88, 99, 0),
        24,
        "6to4 relay anycast 192.88.99.0/24",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(198, 18, 0, 0),
        15,
        "benchmarking 198.18.0.0/15",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
        "documentation 198.51.100.0/24",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(203, 0, 113, 0),
        24,
        "documentation 203.0.113.0/24",
        Kind::Special,
    ),
    Range::v4(
        Ipv4Addr::new(240, 0, 0, 0),
        4,
        "reserved 240.0.0.0/4",
        Kind::Special,
    ),
];

/// The IPv6 ranges. `::/128`, `::1/128`, `fe80::/10`, `ff00::/8` and
/// `::ffff:0:0/96` are the address class; `64:ff9b::/96` is judged by the IPv4
/// address it carries, in `check_dial`.
pub(super) const IPV6: [Range; 10] = [
    Range::v6(
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        "unique local fc00::/7",
        Kind::Internal,
    ),
    // IPv4-compatible, deprecated: the IPv4 form is the one to write.
    Range::v6(
        Ipv6Addr::UNSPECIFIED,
        96,
        "IPv4-compatible ::/96",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),
        48,
        "local-use translation 64:ff9b:1::/48",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),
        64,
        "discard-only 100::/64",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0),
        64,
        "dummy prefix 100:0:0:1::/64",
        Kind::Special,
    ),
    // Holds Teredo 2001::/32, benchmarking 2001:2::/48 and ORCHID 2001:10::/28.
    Range::v6(
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        23,
        "IETF protocol assignments 2001::/23",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        "documentation 2001:db8::/32",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
        16,
        "6to4 2002::/16",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        "documentation 3fff::/20",
        Kind::Special,
    ),
    Range::v6(
        Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0),
        16,
        "SRv6 segment identifiers 5f00::/16",
        Kind::Special,
    ),
];
