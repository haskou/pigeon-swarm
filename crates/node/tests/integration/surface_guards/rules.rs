// SPDX-License-Identifier: AGPL-3.0-only
//! The surface rules of the linking gate (ADR 0025 §2.6.2), each a **closed allowlist** over
//! the units of `crates/node/src`: an item that touches the guarded surface and is not on the
//! reviewed list fails, whatever shape the touch has; a list entry that no longer matches
//! anything fails too (a stale list forbids nothing).
//!
//! **Changing a reviewed list below is a security change and needs a security review.** Adding
//! a line is how a new way to open a temporary queue, to close one, to sign, or to redeem a
//! close nonce enters the node.
//!
//! Every rule reads tokens (see `scanner.rs`), so a full or relative path, a `use` rename or
//! glob, a type alias, `Self`, `<T>::` and `<T as Trait>::` paths, a function passed as a value
//! and a struct literal are all the same identifier or the same `::verify` path, and a name
//! inside a macro body counts. The planted fixture of each shape is in `fixtures.rs`.

use syn::{ExprMatch, Pat, visit::Visit};

use super::scanner::{Kind, Scan, Unit};

/// The raw-id close of a temporary queue.
pub const CLOSE: &str = "close_linking_queue";
/// The wrapper the linking module closes through; visible to the module only.
pub const DELETE: &str = "delete_queue";
/// The registration of a hook in the periodic sweep of the intro queues.
pub const REGISTER: &str = "register_periodic_expiry";

/// One reviewed unit: the file, the name of the unit and the exact tokens
/// allowed right before and after the guarded identifier (empty: anything).
pub struct Reviewed {
    pub file: &'static str,
    pub unit: &'static str,
    pub before: &'static [&'static str],
    pub after: &'static [&'static str],
}

/// The files whose code exists only under `#[cfg(test)]`. They may build a
/// witness and sign as a temporary identity (unit tests of the registry), and
/// are checked to be declared `#[cfg(test)] mod name;` and nothing wider.
pub const TEST_ONLY_FILES: [&str; 1] = ["src/linking/tests.rs"];

// ---------------------------------------------------------------- helpers --

fn has(tokens: &[String], name: &str) -> bool {
    tokens.iter().any(|token| token == name)
}

fn positions<'a>(tokens: &'a [String], name: &'a str) -> impl Iterator<Item = usize> + 'a {
    tokens
        .iter()
        .enumerate()
        .filter(move |(_, token)| *token == name)
        .map(|(index, _)| index)
}

fn path_separator_before(tokens: &[String], index: usize) -> bool {
    index >= 2 && tokens[index - 1] == ":" && tokens[index - 2] == ":"
}

fn dot_before(tokens: &[String], index: usize) -> bool {
    index >= 1 && tokens[index - 1] == "."
}

fn empty_call_after(tokens: &[String], index: usize) -> bool {
    tokens.get(index + 1).is_some_and(|token| token == "(")
        && tokens.get(index + 2).is_some_and(|token| token == ")")
}

/// A `use` with a glob whose path names one of `hints`: it brings guarded
/// names into scope without writing any of them.
fn glob_over(unit: &Unit, hints: &[&str]) -> bool {
    unit.kind == Kind::Use
        && has(&unit.tokens, "*")
        && hints.iter().any(|hint| has(&unit.tokens, hint))
}

fn names_any(unit: &Unit, names: &[&str]) -> bool {
    names.iter().any(|name| has(&unit.tokens, name))
}

/// Rule runner: every unit in scope for which `matches` holds must be one of
/// `allowed` (file, unit name); every entry of `allowed` must still be there.
fn closed_allowlist(
    rule: &str,
    scan: &Scan,
    in_scope: &dyn Fn(&Unit) -> bool,
    matches: &dyn Fn(&Unit) -> bool,
    allowed: &[(&str, &str)],
) -> Vec<String> {
    let mut findings = Vec::new();
    for unit in scan.units.iter().filter(|u| in_scope(u) && matches(u)) {
        if !allowed
            .iter()
            .any(|(file, name)| *file == unit.file && *name == unit.name)
        {
            findings.push(format!(
                "{rule}: {} `{}` touches the guarded surface and is not on the reviewed list",
                unit.file, unit.name
            ));
        }
    }
    for (file, name) in allowed {
        let present = scan
            .units
            .iter()
            .any(|u| u.file == *file && u.name == *name && in_scope(u) && matches(u));
        if !present {
            findings.push(format!(
                "{rule}: stale reviewed entry {file} `{name}` (no such unit, or it no longer \
                 touches the surface)"
            ));
        }
    }
    findings
}

/// Rule runner over one identifier: every unit in scope that holds `ident`
/// must be reviewed, and each occurrence must have the reviewed neighbours.
fn occurrences(
    rule: &str,
    scan: &Scan,
    in_scope: &dyn Fn(&Unit) -> bool,
    ident: &str,
    reviewed: &[Reviewed],
) -> Vec<String> {
    let mut findings = Vec::new();
    for unit in scan
        .units
        .iter()
        .filter(|u| in_scope(u) && has(&u.tokens, ident))
    {
        let Some(entry) = reviewed
            .iter()
            .find(|r| r.file == unit.file && r.unit == unit.name)
        else {
            findings.push(format!(
                "{rule}: {} `{}` names `{ident}` and is not on the reviewed list",
                unit.file, unit.name
            ));
            continue;
        };
        for index in positions(&unit.tokens, ident) {
            let before_ok = unit.tokens[..index].ends_with(&strings(entry.before));
            let after_ok = unit.tokens[index + 1..].starts_with(&strings(entry.after));
            if !(before_ok && after_ok) {
                findings.push(format!(
                    "{rule}: {} `{}` uses `{ident}` in a shape that was not reviewed",
                    unit.file, unit.name
                ));
            }
        }
    }
    for entry in reviewed {
        let present = scan.units.iter().any(|u| {
            u.file == entry.file && u.name == entry.unit && in_scope(u) && has(&u.tokens, ident)
        });
        if !present {
            findings.push(format!(
                "{rule}: stale reviewed entry {} `{}` for `{ident}`",
                entry.file, entry.unit
            ));
        }
    }
    findings
}

fn strings(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|token| (*token).to_owned()).collect()
}

fn find<'a>(scan: &'a Scan, file: &str, name: &str) -> Option<&'a Unit> {
    scan.units
        .iter()
        .find(|unit| unit.file == file && unit.name == name)
}

/// The test-only files that are really declared `#[cfg(test)] mod`, and the
/// findings for the ones that are not.
fn test_only_files(rule: &str, scan: &Scan) -> (Vec<String>, Vec<String>) {
    let mut gated = Vec::new();
    let mut findings = Vec::new();
    for file in TEST_ONLY_FILES {
        let declared = scan
            .declared_modules
            .iter()
            .any(|module| module.cfg_test_only && module.candidates.iter().any(|c| c == file));
        let exists = scan.units.iter().any(|unit| unit.file == file);
        if declared && exists {
            gated.push(file.to_owned());
        } else {
            findings.push(format!(
                "{rule}: {file} is on the test-only list but is not a file declared exactly \
                 `#[cfg(test)] mod`: it counts as product code"
            ));
        }
    }
    (gated, findings)
}

// --------------------------------------------------------------------- E1 --

/// The two witness types: only the publish path may name them.
const WITNESS_TYPES: [&str; 2] = ["VerifiedLinkingBundle", "CanonicalLinkingBundle"];

/// Whether `unit` names a witness type or calls a linking verify, in any shape.
fn touches_witness(unit: &Unit) -> bool {
    let tokens = &unit.tokens;
    names_any(unit, &WITNESS_TYPES)
        || has(tokens, "verify_for_code")
        || glob_over(
            unit,
            &[
                "pigeon_crypto",
                "linking_bundle",
                "identity_records",
                "verified",
            ],
        )
        || positions(tokens, "check_keys")
            .any(|i| dot_before(tokens, i) || path_separator_before(tokens, i))
        || (names_any(unit, &LINKING_BUNDLE_HINTS)
            && positions(tokens, "verify").any(|i| {
                (dot_before(tokens, i) && empty_call_after(tokens, i))
                    || path_separator_before(tokens, i)
            }))
}

/// Names that put a unit in the linking-bundle world: a `verify` method or path
/// elsewhere (the identity, profile and bundle stores each have their own) is
/// not a linking verify. A linking verify needs the bundle type to exist, and
/// the type names are caught above in every shape.
const LINKING_BUNDLE_HINTS: [&str; 3] = ["LinkingBundle", "linking_bundle", "check_keys"];

/// The reviewed items:
/// - `open_linking_queue` and `earmark_linking_queue`: take the witness (and its
///   import); the second holds 256 KiB of the reserve for the invitation and
///   binds nothing (ADR 0025 R8);
/// - `LinkingService::publish`: the one caller of the checks;
/// - the registry: it **stores** the witness (a live invitation is the verified
///   bundle, ADR 0025 §2.6.3), so its type, its constructor-free commit and its
///   accessor name the type. Listed, not waved through: a new item there fails.
pub const WITNESS_ALLOWED: [(&str, &str); 8] = [
    (
        "src/intro/service/housekeeping.rs",
        "use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle",
    ),
    (
        "src/intro/service/housekeeping.rs",
        "IntroService::open_linking_queue",
    ),
    (
        "src/intro/service/housekeeping.rs",
        "IntroService::earmark_linking_queue",
    ),
    ("src/linking/publish.rs", "LinkingService::publish"),
    (
        "src/linking/registry.rs",
        "use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle",
    ),
    ("src/linking/registry.rs", "struct LiveBundle"),
    ("src/linking/registry.rs", "LiveBundle::bundle"),
    ("src/linking/registry.rs", "Registry::commit"),
];

/// E1 over the whole source.
pub fn witness_surface(scan: &Scan) -> Vec<String> {
    let (gated, mut findings) = test_only_files("E1", scan);
    let in_scope = |unit: &Unit| !gated.contains(&unit.file);
    findings.extend(closed_allowlist(
        "E1",
        scan,
        &in_scope,
        &touches_witness,
        &WITNESS_ALLOWED,
    ));
    findings
}

// --------------------------------------------------------------------- E3 --

/// The intro state's `linking` map, as the identifier `linking`
/// with the exact next tokens each reviewed unit may use. Only the files of
/// `src/intro/service` can reach the private `State`.
pub const LINKING_FIELD: [Reviewed; 7] = [
    Reviewed {
        file: "src/intro/service.rs",
        unit: "struct State",
        before: &["]"],
        after: &[":", "HashMap", "<"],
    },
    Reviewed {
        file: "src/intro/service.rs",
        unit: "IntroService::new",
        before: &[],
        after: &[":", "HashMap", ":", ":", "new", "(", ")"],
    },
    Reviewed {
        file: "src/intro/service.rs",
        unit: "IntroService::queue_owner",
        before: &["state", "."],
        after: &[".", "get", "("],
    },
    // Read only: the confirm of a temporary queue takes its bound device key
    // and nothing else (ADR 0025 section 2.8.3).
    Reviewed {
        file: "src/intro/service/linking_confirm.rs",
        unit: "IntroService::linking_owner",
        before: &["state", "."],
        after: &[".", "get", "("],
    },
    // Read only: `put` asks which slice of the budget a queue draws on.
    Reviewed {
        file: "src/intro/service/data_path.rs",
        unit: "IntroService::put",
        before: &["state", "."],
        after: &[".", "contains_key", "("],
    },
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::open_linking_queue",
        before: &[".", "state", ")", "."],
        after: &[".", "insert", "("],
    },
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::close_linking_queue",
        before: &["state", "."],
        after: &[".", "remove", "("],
    },
];

/// E3 over the intro service, plus: `State` is not visible outside it.
pub fn state_linking_field(scan: &Scan) -> Vec<String> {
    let in_scope = |unit: &Unit| unit.file.starts_with("src/intro/service");
    let mut findings = occurrences("E3", scan, &in_scope, "linking", &LINKING_FIELD);
    match find(scan, "src/intro/service.rs", "struct State") {
        None => findings.push("E3: `struct State` is not in src/intro/service.rs".to_owned()),
        Some(state) => {
            let keyword = state.tokens.iter().position(|t| t == "struct");
            let visible = keyword
                .and_then(|i| i.checked_sub(1).map(|j| state.tokens[j].as_str()))
                .is_some_and(|before| before == "pub" || before == ")");
            if visible {
                findings.push("E3: `State` of the intro service is not private".to_owned());
            }
        }
    }
    findings
}

// --------------------------------------------------------------------- E4 --

/// The raw-id close and its one wrapper.
pub const CLOSE_REVIEWED: [Reviewed; 2] = [
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::close_linking_queue",
        before: &["fn"],
        after: &["("],
    },
    Reviewed {
        file: "src/linking/lifetimes.rs",
        unit: "Lifetimes::delete_queue",
        before: &["intro", "."],
        after: &["("],
    },
];

/// The callers of the wrapper: its definition, the end of a grace (the lazy
/// expiry of every linking request and the periodic sweep both run
/// `Lifetimes::expire`) and the `CloseLinking` handler.
pub const DELETE_REVIEWED: [Reviewed; 3] = [
    Reviewed {
        file: "src/linking/lifetimes.rs",
        unit: "Lifetimes::delete_queue",
        before: &["fn"],
        after: &["("],
    },
    Reviewed {
        file: "src/linking/lifetimes.rs",
        unit: "Lifetimes::expire",
        before: &["self", "."],
        after: &["("],
    },
    Reviewed {
        file: "src/linking/close.rs",
        unit: "LinkingService::close",
        before: &["lifetimes", "."],
        after: &["("],
    },
];

/// Who may hook code into the periodic sweep of the intro queues, which runs on
/// the node's timer with no request: the definition, and `LinkingService::new`
/// registering its lifetimes.
pub const REGISTER_REVIEWED: [Reviewed; 2] = [
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::register_periodic_expiry",
        before: &["fn"],
        after: &["("],
    },
    Reviewed {
        file: "src/linking.rs",
        unit: "LinkingService::new",
        before: &["intro", "."],
        after: &["("],
    },
];

fn defined_with(unit: &Unit, visibility: &[&str], name: &str) -> bool {
    let mut wanted = strings(visibility);
    wanted.extend(["fn".to_owned(), name.to_owned()]);
    unit.tokens
        .windows(wanted.len())
        .any(|window| window == wanted)
}

/// E4 over the whole source.
pub fn close_gate(scan: &Scan) -> Vec<String> {
    let everywhere = |_: &Unit| true;
    let mut findings = occurrences("E4", scan, &everywhere, CLOSE, &CLOSE_REVIEWED);
    // `delete_queue` is also a method of the intro store; the wrapper is private
    // to the linking module, so only its files can name it.
    let linking_files = |unit: &Unit| unit.file.starts_with("src/linking");
    findings.extend(occurrences(
        "E4",
        scan,
        &linking_files,
        DELETE,
        &DELETE_REVIEWED,
    ));
    let close = find(
        scan,
        "src/intro/service/housekeeping.rs",
        "IntroService::close_linking_queue",
    );
    if close.is_some_and(|unit| !defined_with(unit, &["pub", "(", "crate", ")"], CLOSE)) {
        findings.push("E4: close_linking_queue is not exactly `pub(crate)`".to_owned());
    }
    let register = find(
        scan,
        "src/intro/service/housekeeping.rs",
        "IntroService::register_periodic_expiry",
    );
    if register.is_some_and(|unit| !defined_with(unit, &["pub", "(", "crate", ")"], REGISTER)) {
        findings.push("E4: register_periodic_expiry is not exactly `pub(crate)`".to_owned());
    }
    // Visible to the linking module and nowhere else: `pub(super)` from the
    // `lifetimes` submodule, which the close handler and the expiry share.
    let delete = find(scan, "src/linking/lifetimes.rs", "Lifetimes::delete_queue");
    if delete.is_some_and(|unit| !defined_with(unit, &["pub", "(", "super", ")"], DELETE)) {
        findings.push("E4: delete_queue is not exactly `pub(super)`".to_owned());
    }
    findings.extend(occurrences(
        "E4",
        scan,
        &everywhere,
        REGISTER,
        &REGISTER_REVIEWED,
    ));
    findings.extend(close_handler_order(scan));
    findings
}

/// In the `CloseLinking` handler the nonce is redeemed, then the proof is
/// verified, and only then is the queue deleted.
fn close_handler_order(scan: &Scan) -> Vec<String> {
    let Some(handler) = find(scan, "src/linking/close.rs", "LinkingService::close") else {
        return vec!["E4: the CloseLinking handler is not in src/linking/close.rs".to_owned()];
    };
    let tokens = &handler.tokens;
    let first = |name: &str, method: bool| {
        positions(tokens, name).find(|&i| !method || dot_before(tokens, i))
    };
    let (redeem, verify, delete) = (
        first("redeem", true),
        first("verify", true),
        first(DELETE, true),
    );
    match (redeem, verify, delete) {
        (Some(redeem), Some(verify), Some(delete)) if redeem < verify && verify < delete => {
            Vec::new()
        }
        _ => vec![
            "E4: the CloseLinking handler must redeem the nonce, then verify the proof, then \
             delete the queue"
                .to_owned(),
        ],
    }
}

// --------------------------------------------------------------------- E5 --

/// The signing surface of the temporary identity: the node never signs.
const SIGNING_NAMES: [&str; 4] = [
    "TemporaryIdentity",
    "sign_linking_bundle",
    "sign_linking_close",
    "sign_intro_read",
];

fn names_signing(unit: &Unit) -> bool {
    let tokens = &unit.tokens;
    names_any(unit, &SIGNING_NAMES)
        || glob_over(unit, &["temporary"])
        || ["IntroReadProof", "LinkingCloseProof"].iter().any(|proof| {
            positions(tokens, "sign")
                .any(|i| path_separator_before(tokens, i) && i >= 3 && tokens[i - 3] == *proof)
        })
}

/// No unit of `crates/node/src` names a signing name; the test-only files of
/// [`TEST_ONLY_FILES`] are the one reviewed exception.
pub fn node_never_signs(scan: &Scan) -> Vec<String> {
    let (gated, mut findings) = test_only_files("E5", scan);
    let in_scope = |unit: &Unit| !gated.contains(&unit.file);
    findings.extend(closed_allowlist("E5", scan, &in_scope, &names_signing, &[]));
    findings
}

// --------------------------------------------------------------------- E7 --

/// The handler of every request.
const HANDLER: (&str, &str) = ("src/mailbox_v1.rs", "MailboxV1Service::handle");

struct Matches<'ast>(Vec<&'ast ExprMatch>);

impl<'ast> Visit<'ast> for Matches<'ast> {
    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        self.0.push(node);
        syn::visit::visit_expr_match(self, node);
    }
}

/// Whether `pat` is `Request::...` (or alternatives that all are).
fn names_a_request_variant(pat: &Pat) -> bool {
    let first_is_request = |path: &syn::Path| {
        path.segments
            .first()
            .is_some_and(|segment| segment.ident == "Request")
    };
    match pat {
        Pat::TupleStruct(p) => first_is_request(&p.path),
        Pat::Struct(p) => first_is_request(&p.path),
        Pat::Path(p) => first_is_request(&p.path),
        Pat::Or(p) => p.cases.iter().all(names_a_request_variant),
        Pat::Paren(p) => names_a_request_variant(&p.pat),
        _ => false,
    }
}

/// Every arm of the request match names a `Request` variant, with no guard:
/// no wildcard, no binding, no `|` with either, so a new variant is a
/// compile error and not a silent default.
pub fn handler_is_exhaustive(scan: &Scan) -> Vec<String> {
    let Some(handler) = find(scan, HANDLER.0, HANDLER.1) else {
        return vec![format!("E7: {} `{}` not found", HANDLER.0, HANDLER.1)];
    };
    let Some(body) = &handler.body else {
        return vec!["E7: the handler has no body".to_owned()];
    };
    let mut matches = Matches(Vec::new());
    matches.visit_block(body);
    if matches.0.is_empty() {
        return vec!["E7: the handler holds no match on the request".to_owned()];
    }
    let mut findings = Vec::new();
    for arms in matches.0.iter().map(|m| &m.arms) {
        for arm in arms {
            if arm.guard.is_some() || !names_a_request_variant(&arm.pat) {
                findings.push(
                    "E7: an arm of MailboxV1Service::handle is a wildcard, a binding, a guarded \
                     arm or does not name a `Request` variant"
                        .to_owned(),
                );
            }
        }
    }
    findings
}

/// Where the `LINKING_CLOSE` purpose may be written: the redeem of the close
/// handler, the issue of its challenge and the wire request that asks for it.
/// Three more only name the request kind and never redeem or issue: the class that
/// the notify layer gives that request, the test that pins the class, and the match
/// that sends the request of a connection in a private network to the empty set.
pub const LINKING_CLOSE_REVIEWED: [Reviewed; 6] = [
    Reviewed {
        file: "src/linking/close.rs",
        unit: "LinkingService::close",
        before: &["ChallengePurpose", ":", ":"],
        after: &[],
    },
    Reviewed {
        file: "src/linking/close.rs",
        unit: "LinkingService::issue_close_challenge",
        before: &["ChallengePurpose", ":", ":"],
        after: &[],
    },
    Reviewed {
        file: "src/mailbox_v1.rs",
        unit: "MailboxV1Service::handle",
        before: &["ChallengeRequest", ":", ":"],
        after: &["("],
    },
    Reviewed {
        file: "src/networks/need.rs",
        unit: "Need::of_mailbox",
        before: &["ChallengeRequest", ":", ":"],
        after: &["("],
    },
    Reviewed {
        file: "src/notify/classes.rs",
        unit: "RequestClass::of",
        before: &["ChallengeRequest", ":", ":"],
        after: &["("],
    },
    Reviewed {
        file: "src/notify/tests/classes.rs",
        unit: "the_challenges_are_classed_by_their_purpose",
        before: &["ChallengeRequest", ":", ":"],
        after: &["("],
    },
];

/// The close handler redeems with the purpose written out, not through a name.
fn close_redeems_linking_close(scan: &Scan) -> Vec<String> {
    let Some(handler) = find(scan, "src/linking/close.rs", "LinkingService::close") else {
        return vec!["E7: the CloseLinking handler is not in src/linking/close.rs".to_owned()];
    };
    let tokens = &handler.tokens;
    let wanted = strings(&["ChallengePurpose", ":", ":", "LinkingClose"]);
    let redeems = positions(tokens, "redeem").any(|index| {
        let window = &tokens[index..tokens.len().min(index + 16)];
        window.windows(wanted.len()).any(|w| w == wanted)
    });
    if redeems {
        Vec::new()
    } else {
        vec![
            "E7: the CloseLinking handler does not redeem ChallengePurpose::LinkingClose"
                .to_owned(),
        ]
    }
}

/// E7 over the whole source.
pub fn handler_and_close_purpose(scan: &Scan) -> Vec<String> {
    let everywhere = |_: &Unit| true;
    let mut findings = handler_is_exhaustive(scan);
    findings.extend(occurrences(
        "E7",
        scan,
        &everywhere,
        "LinkingClose",
        &LINKING_CLOSE_REVIEWED,
    ));
    // A glob over the purpose enum brings `LinkingClose` in without writing it.
    findings.extend(closed_allowlist(
        "E7",
        scan,
        &everywhere,
        &|unit| glob_over(unit, &["ChallengePurpose"]),
        &[],
    ));
    findings.extend(close_redeems_linking_close(scan));
    findings
}

// --------------------------------------------------------------------- E8 --

/// The call that binds a temporary queue to the witness's device key.
pub const OPEN: &str = "open_linking_queue";

/// The definition, and the one call, in the publish handler. The binding must
/// end with the registry entry (close, expiry), so no other path may bind a
/// queue again, least of all from the live bundle the registry holds (ADR 0025
/// section 2.6.3).
pub const OPEN_REVIEWED: [Reviewed; 2] = [
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::open_linking_queue",
        before: &["fn"],
        after: &["("],
    },
    Reviewed {
        file: "src/linking/publish.rs",
        unit: "LinkingService::publish",
        before: &["intro", "."],
        after: &["("],
    },
];

/// The call that holds 256 KiB of the linking reserve for a queue (ADR 0025
/// R8).
pub const EARMARK: &str = "earmark_linking_queue";

/// The definition, and the one call, in the publish handler. An earmark is
/// given back only when the queue closes, so a second caller (a rebind
/// from the live bundle in the close, fetch or expiry path) could earmark
/// a closed queue again and hold 256 KiB of the reserve until the restart.
pub const EARMARK_REVIEWED: [Reviewed; 2] = [
    Reviewed {
        file: "src/intro/service/housekeeping.rs",
        unit: "IntroService::earmark_linking_queue",
        before: &["fn"],
        after: &["("],
    },
    Reviewed {
        file: "src/linking/publish.rs",
        unit: "LinkingService::publish",
        before: &["intro", "."],
        after: &["("],
    },
];

/// E8 over the whole source: every unit that names `open_linking_queue` or
/// `earmark_linking_queue` is on its list in the reviewed shape, and the
/// publish handler names each once.
pub fn open_gate(scan: &Scan) -> Vec<String> {
    let everywhere = |_: &Unit| true;
    let mut findings = Vec::new();
    for (ident, reviewed) in [(OPEN, &OPEN_REVIEWED), (EARMARK, &EARMARK_REVIEWED)] {
        findings.extend(occurrences("E8", scan, &everywhere, ident, reviewed));
        if let Some(publish) = find(scan, "src/linking/publish.rs", "LinkingService::publish") {
            let calls = positions(&publish.tokens, ident).count();
            if calls > 1 {
                findings.push(format!(
                    "E8: src/linking/publish.rs `LinkingService::publish` calls `{ident}` {calls} times"
                ));
            }
        }
    }
    findings
}
