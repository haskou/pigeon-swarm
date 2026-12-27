// SPDX-License-Identifier: AGPL-3.0-only
//! Which "source" an incoming connection counts against: the network prefix of
//! its remote IP address.
//!
//! One person at home may hold several connections, so a limit per exact
//! address would hurt members behind one NAT, while an attacker with a whole
//! prefix (an IPv6 customer gets at least a /64) rotates addresses inside it.
//! The limit therefore counts per *prefix*, whose lengths are configuration.
//! A prefix is only as good as the remote address: it is the address the
//! transport saw, which a spoofing attacker controls on UDP before any handshake
//! completes (ADR 0003 §3, ADR 0009 §2.5 f); the QUIC Initial flood is a separate limit.
//!
//! An IPv6 source that embeds an IPv4 address is counted as that address; any other is
//! also counted per `/48` and per `/32` (ADR 0021 section 2.0, "Source prefix grouping").

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libp2p::{Multiaddr, multiaddr::Protocol};

/// Bits of the IPv6 prefix of one end site, the unit counted by the second IPv6 level
/// (RFC 6177, RIPE-690 section 4.2).
pub const IPV6_SITE_PREFIX_BITS: u8 = 48;

/// Bits of the smallest IPv6 allocation to a provider, the unit counted by the third
/// IPv6 level (RIPE-738 section 5.1.2, ARIN NRPM 6.5.2).
pub const IPV6_ALLOCATION_PREFIX_BITS: u8 = 32;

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

    /// The IPv6 length in bits, 1 to 128: where [`PrefixLengths::of_ip`] cuts a native IPv6 address.
    #[must_use]
    pub const fn ipv6_bits(self) -> u8 {
        self.ipv6_bits
    }

    /// The prefix `address` falls in: the base key of [`PrefixLengths::keys_of_ip`].
    #[must_use]
    pub fn of_ip(self, address: IpAddr) -> SourcePrefix {
        self.keys_of_ip(address).base
    }

    /// The keys every limit counts `address` under. An IPv6 address that embeds an
    /// IPv4 address is the same host as that IPv4 address and is counted as IPv4, so
    /// no translation form can be used to dodge the IPv4 limit; only a native IPv6
    /// address gets the `/48` and `/32` keys. The match is on the bit layout alone.
    #[must_use]
    pub fn keys_of_ip(self, address: IpAddr) -> SourceKeys {
        match address {
            IpAddr::V4(v4) => SourceKeys::single_level(self.of_ipv4(v4)),
            IpAddr::V6(v6) => embedded_ipv4(v6).map_or_else(
                || SourceKeys {
                    base: self.of_ipv6(v6),
                    site: Some(cut_ipv6(v6, IPV6_SITE_PREFIX_BITS)),
                    allocation: Some(cut_ipv6(v6, IPV6_ALLOCATION_PREFIX_BITS)),
                },
                |v4| SourceKeys::single_level(self.of_ipv4(v4)),
            ),
        }
    }

    fn of_ipv4(self, address: Ipv4Addr) -> SourcePrefix {
        let mask = u32::MAX << (32 - u32::from(self.ipv4_bits));
        SourcePrefix::V4(u32::from(address) & mask)
    }

    fn of_ipv6(self, address: Ipv6Addr) -> SourcePrefix {
        cut_ipv6(address, self.ipv6_bits)
    }

    /// The keys of the first IP component of `remote`, or `None` when the
    /// address has none (a DNS name or an in-memory address is not a source
    /// we can group, and the caller refuses it).
    #[must_use]
    pub fn keys_of_multiaddr(self, remote: &Multiaddr) -> Option<SourceKeys> {
        source_ip(remote).map(|address| self.keys_of_ip(address))
    }

    /// The base prefix of the first IP component of `remote`, or `None` when the
    /// address has none (see [`PrefixLengths::keys_of_multiaddr`]).
    #[must_use]
    pub fn of_multiaddr(self, remote: &Multiaddr) -> Option<SourcePrefix> {
        self.keys_of_multiaddr(remote).map(|keys| keys.base)
    }
}

/// The IP address that `remote` comes from: its first IP component, or `None` when it has
/// none. The one place that reads it, for the prefixes and for the listed addresses.
pub(super) fn source_ip(remote: &Multiaddr) -> Option<IpAddr> {
    remote.iter().find_map(|part| match part {
        Protocol::Ip4(v4) => Some(IpAddr::V4(v4)),
        Protocol::Ip6(v6) => Some(IpAddr::V6(v6)),
        _ => None,
    })
}

/// `address` with all bits after the first `bits` cleared.
fn cut_ipv6(address: Ipv6Addr, bits: u8) -> SourcePrefix {
    let mask = u128::MAX << (128 - u32::from(bits));
    SourcePrefix::V6(u128::from(address) & mask)
}

/// The IPv4 address that an IPv6 address stands for, by its bit layout alone: no IPv4
/// class test and no table. The forms are the IPv4-mapped `::ffff:0:0/96` (low 32
/// bits), 6to4 `2002::/16` (RFC 3056, bits 16 to 47), Teredo `2001:0::/32` (RFC 4380,
/// the client address, which is the low 32 bits inverted) and the well-known NAT64
/// prefix `64:ff9b::/96` (RFC 6052, low 32 bits). The Teredo server, flags and port and
/// the 6to4 bits after the IPv4 address are ignored. The local-use NAT64 prefix
/// `64:ff9b:1::/48` (RFC 8215) is not folded.
fn embedded_ipv4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    match address.octets() {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
        | [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => {
            Some(Ipv4Addr::new(a, b, c, d))
        }
        [0x20, 0x02, a, b, c, d, ..] => Some(Ipv4Addr::new(a, b, c, d)),
        [0x20, 0x01, 0, 0, _, _, _, _, _, _, _, _, a, b, c, d] => {
            Some(Ipv4Addr::new(!a, !b, !c, !d))
        }
        _ => None,
    }
}

/// Everything a limit counts one source under: the base prefix (cut at the configured
/// length, the key of every limit that has one level) and, for a native IPv6 source
/// only, its `/48` and `/32`. A source that is IPv4, or folded to IPv4, has no site and
/// no allocation: it is charged its IPv4 share alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceKeys {
    /// The base prefix, at the configured length.
    pub base: SourcePrefix,
    /// The `/48` of a native IPv6 source.
    pub site: Option<SourcePrefix>,
    /// The `/32` of a native IPv6 source.
    pub allocation: Option<SourcePrefix>,
}

impl SourceKeys {
    /// A source that counts at one level only: its `base` prefix, with no `/48` and no
    /// `/32`. An IPv4 source and an IPv6 source that embeds an IPv4 address are this.
    #[must_use]
    pub const fn single_level(base: SourcePrefix) -> Self {
        Self {
            base,
            site: None,
            allocation: None,
        }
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

    /// The cuts that tell hosts apart: the whole IPv4 address, a `/56`.
    fn exact() -> PrefixLengths {
        PrefixLengths::new(32, 56).unwrap()
    }

    fn key_of(text: &str) -> SourcePrefix {
        exact()
            .of_multiaddr(&format!("/ip6/{text}/tcp/1").parse().unwrap())
            .unwrap()
    }

    fn keys_of(text: &str) -> SourceKeys {
        exact()
            .keys_of_multiaddr(&format!("/ip6/{text}/tcp/1").parse().unwrap())
            .unwrap()
    }

    /// The key of the IPv4 address 192.0.2.45.
    fn key_of_192_0_2_45() -> SourcePrefix {
        exact()
            .of_multiaddr(&"/ip4/192.0.2.45/tcp/1".parse().unwrap())
            .unwrap()
    }

    #[test]
    fn the_four_embedding_forms_of_192_0_2_45_give_the_key_of_that_ipv4_address() {
        for form in [
            "2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
            "2002:c000:22d::1",                     // 6to4
            "64:ff9b::c000:22d",                    // NAT64, well-known prefix
            "::ffff:192.0.2.45",                    // IPv4-mapped
        ] {
            assert_eq!(key_of(form), key_of_192_0_2_45(), "{form}");
        }
    }

    #[test]
    fn a_folded_source_has_no_48_and_no_32_key() {
        for form in [
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2002:c000:22d::1",
            "64:ff9b::c000:22d",
            "::ffff:192.0.2.45",
        ] {
            let keys = keys_of(form);
            assert_eq!((keys.site, keys.allocation), (None, None), "{form}");
            assert_eq!(keys.base, key_of_192_0_2_45(), "{form}");
        }
        let v4 = exact()
            .keys_of_multiaddr(&"/ip4/192.0.2.45/tcp/1".parse().unwrap())
            .unwrap();
        assert_eq!((v4.site, v4.allocation), (None, None));
    }

    #[test]
    fn a_native_ipv6_source_has_a_48_and_a_32_key_cut_at_their_own_bits() {
        let keys = keys_of("2001:db8:1:ab00::7");
        assert_eq!(keys.base, key_of("2001:db8:1:ab00::"));
        assert_eq!(
            keys.site,
            Some(SourcePrefix::V6(0x2001_0db8_0001_u128 << 80))
        );
        assert_eq!(
            keys.allocation,
            Some(SourcePrefix::V6(0x2001_0db8_u128 << 96))
        );
        // Hosts of other /56s of the /48 share the /48 and the /32 but not the base.
        let other = keys_of("2001:db8:1:ac00::7");
        assert_ne!(other.base, keys.base);
        assert_eq!((other.site, other.allocation), (keys.site, keys.allocation));
        // A /48 of the same /32 shares only the /32.
        let sibling = keys_of("2001:db8:2:ab00::7");
        assert_ne!(sibling.site, keys.site);
        assert_eq!(sibling.allocation, keys.allocation);
    }

    #[test]
    fn teredo_addresses_of_one_client_share_a_key_whatever_server_flags_or_port() {
        // Server 65.54.227.120 (4136:e378), flags 8000, obfuscated port 63bf.
        let one = key_of("2001:0:4136:e378:8000:63bf:3fff:fdd2");
        assert_eq!(one, key_of("2001:0:0102:0304:0000:0000:3fff:fdd2"));
        assert_eq!(one, key_of("2001:0:ffff:ffff:ffff:ffff:3fff:fdd2"));
        // Another client address is another key.
        assert_ne!(one, key_of("2001:0:4136:e378:8000:63bf:3fff:fdd3"));
    }

    #[test]
    fn a_6to4_address_ignores_the_bits_after_its_ipv4_address() {
        let one = key_of("2002:c000:22d::1");
        assert_eq!(one, key_of("2002:c000:22d:ffff:ffff:ffff:ffff:ffff"));
        assert_ne!(one, key_of("2002:c000:22e::1"));
    }

    #[test]
    fn two_translated_hosts_of_different_ipv4_addresses_do_not_share_a_key() {
        let hosts = [
            key_of("64:ff9b::c000:22d"),
            key_of("64:ff9b::c000:22e"),
            key_of("2002:c000:22e::1"),
        ];
        assert_eq!(hosts[1], hosts[2]);
        assert_ne!(hosts[0], hosts[1]);
    }

    #[test]
    fn the_local_use_and_network_specific_nat64_prefixes_are_grouped_as_native_ipv6() {
        // RFC 8215 local-use prefix and the RFC 6052 example prefix 2001:db8:122:344::/96.
        for form in ["64:ff9b:1::c000:22d", "2001:db8:122:344::c000:221"] {
            let keys = keys_of(form);
            assert!(keys.site.is_some() && keys.allocation.is_some(), "{form}");
            assert_ne!(keys.base, key_of_192_0_2_45(), "{form}");
        }
    }

    #[test]
    fn an_address_next_to_an_embedding_prefix_is_not_folded() {
        for form in [
            "64:ff9b::1:c000:22d", // bits 80 to 95 of the NAT64 prefix are set
            "64:ff9a::c000:22d",   // one bit off the NAT64 prefix
            "2003:c000:22d::1",    // 2003::/16 is not 6to4
            "2001:1:4136:e378:8000:63bf:3fff:fdd2", // 2001:1::/32 is not Teredo
            "::fffe:192.0.2.45",   // not IPv4-mapped
            "::1:ffff:c000:22d",   // not IPv4-mapped
        ] {
            let keys = keys_of(form);
            assert!(keys.site.is_some(), "{form}");
            assert_ne!(keys.base, key_of_192_0_2_45(), "{form}");
        }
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
    fn the_debug_form_of_the_keys_never_shows_address_bits_at_any_level() {
        let cases = [
            ("/ip6/2001:db8:0:ab00::1/tcp/1", 3),
            ("/ip6/::ffff:203.0.113.7/tcp/1", 1),
            ("/ip4/203.0.113.7/tcp/1", 1),
        ];
        for (text, levels) in cases {
            let keys = exact().keys_of_multiaddr(&text.parse().unwrap()).unwrap();
            let shown = format!("{keys:?}");
            let wrapped = format!("{:?}", (Some(keys), [keys]));
            for level in [Some(keys.base), keys.site, keys.allocation]
                .into_iter()
                .flatten()
            {
                for form in printed_forms(level) {
                    assert!(!shown.contains(&form), "{shown} shows {form}");
                    assert!(!wrapped.contains(&form), "{wrapped} shows {form}");
                }
            }
            for form in ["ab00", "AB00", "2001", "db8", "203.0.113.7", "cb007107"] {
                assert!(!shown.contains(form), "{shown} shows {form}");
            }
            assert_eq!(shown.matches("redacted").count(), levels, "{shown}");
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

    #[test]
    fn the_ipv6_length_is_the_one_the_prefix_was_made_with() {
        for bits in 1..=128 {
            assert_eq!(PrefixLengths::new(24, bits).unwrap().ipv6_bits(), bits);
        }
    }
}
