// SPDX-License-Identifier: AGPL-3.0-only
//! Which "source" an incoming connection counts against: the network prefix of
//! its remote IP address.
//!
//! One person at home may hold several connections, so a limit per exact
//! address would hurt members behind one NAT, while an attacker with a whole
//! prefix (an IPv6 customer gets at least a /64) rotates addresses inside it.
//! The limit therefore counts per *prefix*, whose lengths are configuration.
//! A prefix is only as good as the remote address: it is the address the
//! transport saw, which a spoofing attacker controls on UDP before any
//! handshake completes (ADR 0003 §3, ADR 0009 §2.5 f). This limit is for real
//! sources; the QUIC Initial flood belongs to PS-182 and PS-190.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libp2p::{Multiaddr, multiaddr::Protocol};

/// The prefix lengths in bits, validated: 1 to 32 for IPv4 and 1 to 128 for
/// IPv6. Zero would put every source in one group, which is a total limit
/// under another name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixLengths {
    ipv4_bits: u8,
    ipv6_bits: u8,
}

/// A prefix length is outside the range of its address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrefixLengthError {
    /// The IPv4 length is not in 1 to 32.
    #[error("the IPv4 prefix length must be between 1 and 32 bits")]
    Ipv4OutOfRange,
    /// The IPv6 length is not in 1 to 128.
    #[error("the IPv6 prefix length must be between 1 and 128 bits")]
    Ipv6OutOfRange,
}

impl PrefixLengths {
    /// Validates the two lengths.
    ///
    /// # Errors
    /// [`PrefixLengthError`] naming the family whose length is out of range.
    pub const fn new(ipv4_bits: u8, ipv6_bits: u8) -> Result<Self, PrefixLengthError> {
        if ipv4_bits == 0 || ipv4_bits > 32 {
            return Err(PrefixLengthError::Ipv4OutOfRange);
        }
        if ipv6_bits == 0 || ipv6_bits > 128 {
            return Err(PrefixLengthError::Ipv6OutOfRange);
        }
        Ok(Self {
            ipv4_bits,
            ipv6_bits,
        })
    }

    /// The prefix `address` falls in. An IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) is the same host as `a.b.c.d` and is counted as
    /// IPv4, so the mapped form cannot be used to dodge the IPv4 limit.
    #[must_use]
    pub fn of_ip(self, address: IpAddr) -> SourcePrefix {
        match address {
            IpAddr::V4(v4) => self.of_ipv4(v4),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or_else(|| self.of_ipv6(v6), |v4| self.of_ipv4(v4)),
        }
    }

    fn of_ipv4(self, address: Ipv4Addr) -> SourcePrefix {
        let mask = u32::MAX << (32 - u32::from(self.ipv4_bits));
        SourcePrefix::V4(u32::from(address) & mask)
    }

    fn of_ipv6(self, address: Ipv6Addr) -> SourcePrefix {
        let mask = u128::MAX << (128 - u32::from(self.ipv6_bits));
        SourcePrefix::V6(u128::from(address) & mask)
    }

    /// The prefix of the first IP component of `remote`, or `None` when the
    /// address has none (a DNS name or an in-memory address is not a source
    /// we can group, and the caller refuses it).
    #[must_use]
    pub fn of_multiaddr(self, remote: &Multiaddr) -> Option<SourcePrefix> {
        remote.iter().find_map(|part| match part {
            Protocol::Ip4(v4) => Some(self.of_ip(IpAddr::V4(v4))),
            Protocol::Ip6(v6) => Some(self.of_ip(IpAddr::V6(v6))),
            _ => None,
        })
    }
}

/// The masked network part of an address: what connections are grouped by.
///
/// **`Debug` is redacted.** A prefix names the network a requester came from,
/// and logs reach disk: ADR 0014 section 2.7 keeps the link from a prefix to
/// what it wrote out of every persistent place, and a derived `Debug` printed
/// by a `{:?}` on a struct that holds a prefix (a requester, a ledger entry,
/// an `assert_eq!` failure shipped to a CI log) would write it there. It prints
/// the family and no address bits. Same leak class as `intro::Requester`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourcePrefix {
    /// An IPv4 prefix, host bits cleared.
    V4(u32),
    /// An IPv6 prefix, host bits cleared.
    V6(u128),
}

impl std::fmt::Debug for SourcePrefix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::V4(_) => "SourcePrefix::V4(<redacted>)",
            Self::V6(_) => "SourcePrefix::V6(<redacted>)",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lengths() -> PrefixLengths {
        PrefixLengths::new(24, 56).unwrap()
    }

    fn prefix_of(text: &str) -> Option<SourcePrefix> {
        lengths().of_multiaddr(&text.parse().unwrap())
    }

    #[test]
    fn two_addresses_in_one_ipv4_prefix_share_it() {
        assert_eq!(
            prefix_of("/ip4/203.0.113.7/tcp/1"),
            prefix_of("/ip4/203.0.113.250/udp/9/quic-v1")
        );
        assert_ne!(
            prefix_of("/ip4/203.0.113.7/tcp/1"),
            prefix_of("/ip4/203.0.114.7/tcp/1")
        );
    }

    #[test]
    fn two_addresses_in_one_ipv6_prefix_share_it() {
        assert_eq!(
            prefix_of("/ip6/2001:db8:0:ab00::1/tcp/1"),
            prefix_of("/ip6/2001:db8:0:abff:ffff::2/tcp/1")
        );
        assert_ne!(
            prefix_of("/ip6/2001:db8:0:ab00::1/tcp/1"),
            prefix_of("/ip6/2001:db8:0:ac00::1/tcp/1")
        );
    }

    #[test]
    fn an_ipv4_mapped_ipv6_address_counts_as_its_ipv4_address() {
        assert_eq!(
            prefix_of("/ip6/::ffff:203.0.113.9/tcp/1"),
            prefix_of("/ip4/203.0.113.9/tcp/1")
        );
    }

    #[test]
    fn a_full_length_prefix_is_the_exact_address() {
        let exact = PrefixLengths::new(32, 128).unwrap();
        let one: Multiaddr = "/ip4/203.0.113.7/tcp/1".parse().unwrap();
        let other: Multiaddr = "/ip4/203.0.113.8/tcp/1".parse().unwrap();
        assert_ne!(exact.of_multiaddr(&one), exact.of_multiaddr(&other));
    }

    #[test]
    fn an_address_without_an_ip_has_no_prefix() {
        assert_eq!(prefix_of("/dns4/example.invalid/tcp/1"), None);
        assert_eq!(prefix_of("/memory/5"), None);
    }

    /// Every way a derived `Debug` could print the address bits of `prefix`:
    /// decimal and hexadecimal of the number, and the dotted or grouped form.
    fn printed_forms(prefix: SourcePrefix) -> Vec<String> {
        match prefix {
            SourcePrefix::V4(bits) => vec![
                bits.to_string(),
                format!("{bits:x}"),
                format!("{bits:X}"),
                std::net::Ipv4Addr::from(bits).to_string(),
                "203.0.113".to_owned(),
            ],
            SourcePrefix::V6(bits) => vec![
                bits.to_string(),
                format!("{bits:x}"),
                format!("{bits:X}"),
                std::net::Ipv6Addr::from(bits).to_string(),
                "2001:db8".to_owned(),
            ],
        }
    }

    #[test]
    fn the_debug_form_of_a_prefix_never_shows_address_bits() {
        for text in ["/ip4/203.0.113.7/tcp/1", "/ip6/2001:db8:0:ab00::1/tcp/1"] {
            let prefix = prefix_of(text).unwrap();
            let shown = format!("{prefix:?}");
            for form in printed_forms(prefix) {
                assert!(!shown.contains(&form), "{shown} shows {form}");
            }
            // Through an `Option` and a derived `Debug` of a struct too.
            let wrapped = format!("{:?}", (Some(prefix), [prefix]));
            for form in printed_forms(prefix) {
                assert!(!wrapped.contains(&form), "{wrapped} shows {form}");
            }
            assert!(shown.contains("redacted"), "{shown}");
        }
    }

    #[test]
    fn lengths_outside_their_range_are_refused() {
        assert_eq!(
            PrefixLengths::new(0, 56),
            Err(PrefixLengthError::Ipv4OutOfRange)
        );
        assert_eq!(
            PrefixLengths::new(33, 56),
            Err(PrefixLengthError::Ipv4OutOfRange)
        );
        assert_eq!(
            PrefixLengths::new(24, 0),
            Err(PrefixLengthError::Ipv6OutOfRange)
        );
        assert_eq!(
            PrefixLengths::new(24, 129),
            Err(PrefixLengthError::Ipv6OutOfRange)
        );
        assert!(PrefixLengths::new(1, 1).is_ok());
        assert!(PrefixLengths::new(32, 128).is_ok());
    }
}
