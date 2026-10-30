// SPDX-License-Identifier: AGPL-3.0-only
//! How many macro expansions the compiler recorded for the unit being analysed, read from the one
//! enumeration it exposes (`rustc_span::hygiene::debug_hygiene_data`): the expansion table is private to
//! `rustc_span`, but its debug listing names every local expansion by index, and `LocalExpnId::from_u32`
//! turns an index back into the data (kind, call site, defining macro). The expansion data of a macro that
//! passes its tokens through unchanged leaves no mark on any span, so this table is the only place such an
//! invocation can be found (PS-796 criterion 11, first step).
//!
//! The listing is parsed strictly: a header that is missing, an index that skips or repeats, or a table
//! without the root expansion is an error, because a silently short table would hide expansions.

/// The listing's header line.
const HEADER: &str = "Expansions:";

/// The prefix of a local expansion's line.
const LOCAL_PREFIX: &str = "crate0::{{expn";

/// The number of local expansions (indexes `0..count`) in the listing.
///
/// # Errors
/// The listing has no `Expansions:` section, no local expansion, or local indexes that are not
/// `0, 1, 2, ...` in order.
pub fn local_expansion_count(listing: &str) -> Result<u32, String> {
    let mut lines = listing.lines();
    if !lines.any(|line| line == HEADER) {
        return Err(format!("the hygiene listing has no `{HEADER}` header"));
    }
    let mut count = 0_u32;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some(rest) = line.strip_prefix(LOCAL_PREFIX) else {
            continue;
        };
        let index: u32 = rest
            .split("}}")
            .next()
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(|| format!("cannot read the expansion index of `{line}`"))?;
        if index != count {
            return Err(format!(
                "local expansion indexes are not consecutive: expected {count}, found {index}"
            ));
        }
        count += 1;
    }
    if count == 0 {
        return Err("the hygiene listing holds no local expansion (not even the root)".to_owned());
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Expansions:\n\
        crate0::{{expn0}}: parent: crate0::{{expn0}}, call_site_ctxt: #0, def_site_ctxt: #0, kind: Root\n\
        crate0::{{expn1}}: parent: crate0::{{expn0}}, call_site_ctxt: #0, def_site_ctxt: #0, kind: Macro(Bang, \"vec\")\n\
        crate1::{{expn4}}: parent: crate1::{{expn0}}, call_site_ctxt: #0, def_site_ctxt: #0, kind: Root\n\
        \n\
        SyntaxContexts:\n\
        #0: parent: #0, outer_mark: (crate0::{{expn0}}, Opaque)\n";

    #[test]
    fn local_lines_are_counted_and_foreign_ones_left_out() {
        assert_eq!(local_expansion_count(SAMPLE), Ok(2));
    }

    #[test]
    fn a_listing_without_the_header_or_the_root_is_refused() {
        assert!(local_expansion_count("").is_err());
        assert!(local_expansion_count("Expansions:\n\nSyntaxContexts:\n").is_err());
        assert!(local_expansion_count("SyntaxContexts:\ncrate0::{{expn0}}: x\n").is_err());
    }

    #[test]
    fn a_skipped_or_repeated_index_is_refused() {
        let skipped = "Expansions:\ncrate0::{{expn0}}: a\ncrate0::{{expn2}}: b\n";
        assert!(local_expansion_count(skipped).is_err());
        let repeated = "Expansions:\ncrate0::{{expn0}}: a\ncrate0::{{expn0}}: b\n";
        assert!(local_expansion_count(repeated).is_err());
        let garbled = "Expansions:\ncrate0::{{expnx}}: a\n";
        assert!(local_expansion_count(garbled).is_err());
    }

    #[test]
    fn a_section_after_the_blank_line_is_not_read() {
        let late = "Expansions:\ncrate0::{{expn0}}: a\n\nMore:\ncrate0::{{expn7}}: b\n";
        assert_eq!(local_expansion_count(late), Ok(1));
    }
}
