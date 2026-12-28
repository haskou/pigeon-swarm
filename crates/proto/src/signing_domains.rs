// SPDX-License-Identifier: AGPL-3.0-only
//! The registry of domain-separation prefixes signed with every signing key (ADR
//! 0001 section 2.3.1, tags A4 and A5), and the tests that keep it complete.
//! Compiled for tests only: the domains themselves are the
//! [`SigningDomain`](crate::signing_domain::SigningDomain) constants next to the
//! message builders.
//!
//! The type holds which key signs under which domain. The rest is held here:
//! `registry` has the lists and their rules, `scan` finds every `pigeon.`
//! literal (HKDF infos, hash prefixes, DSTs, hardware inputs, AEAD prefixes and
//! designed strings have no type), `adr_table` compares with the ADR, and
//! `cross_protocol` and `spec_identity_domains` hold ADR 0011 section 2.2.
//! Notes: ADR 0011 section 2.6.8, `signing_domains.rs`.

mod adr_table;
mod cross_protocol;
mod registry;
mod scan;
mod spec_identity_domains;

/// The file that holds the registry table (ADR 0001 §2.3.1), relative to the workspace root.
const REGISTRY_PATH: &str = "docs/adr/0001-seed-and-identity-derivation.md";
