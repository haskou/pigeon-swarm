// SPDX-License-Identifier: AGPL-3.0-only
//! The planted fixtures of the surface rules (handbook: guards and source
//! rules). One entry per way to name the guarded thing: full and relative
//! path, `use` rename and glob, type alias, `Self`, `<T>::` and
//! `<T as Trait>::`, the function passed as a value, the struct literal, and
//! the places a name can hide (a macro body, a nested module, a raw
//! identifier, an associated item, a trait signature, a field, a closure).
//!
//! Each fixture is a tiny source tree: `(path, text)` files. A rule must
//! produce a finding that contains the `expect` text of the fixture (by
//! default the planted file's path), so the stale-entry findings that every
//! partial tree causes can never make a fixture pass vacuously. Every escape a
//! review finds becomes a new entry here.

/// A planted tree and the text a finding about it must contain.
pub struct Fixture {
    pub shape: &'static str,
    pub files: &'static [(&'static str, &'static str)],
    pub expect: &'static str,
}

const PLANTED: &str = "src/planted.rs";
/// The file of the lifetimes of the temporary bundles (the only home of the
/// wrapper the close handler and the grace end delete through).
const LIFETIMES: &str = "src/linking/lifetimes.rs";

const fn one(shape: &'static str, files: &'static [(&'static str, &'static str)]) -> Fixture {
    Fixture {
        shape,
        files,
        expect: PLANTED,
    }
}

const fn expecting(
    shape: &'static str,
    files: &'static [(&'static str, &'static str)],
    expect: &'static str,
) -> Fixture {
    Fixture {
        shape,
        files,
        expect,
    }
}

/// Source that names every guarded thing only in comments, documentation and
/// strings, and calls look-alikes: no rule may fire on it (no false positive).
pub const QUIET: &str = r##"
//! VerifiedLinkingBundle CanonicalLinkingBundle TemporaryIdentity sign_intro_read
/// `VerifiedLinkingBundle::verify` and `close_linking_queue` in a doc comment.
fn quiet(proof: P, store: S, state: &T) {
    // CanonicalLinkingBundle::verify(), sign_linking_bundle, state.linking
    /* LinkingClose delete_queue close_linking_queue */
    let _text = "VerifiedLinkingBundle::verify() TemporaryIdentity state.linking LinkingClose";
    let _raw = r#"CanonicalLinkingBundle .verify() sign_intro_read"#;
    let _bytes = b"close_linking_queue";
    let _ = proof.verify(a, b, c);
    let _ = store.verifies(a);
    let _ = check_keys(connection, keys);
    let _ = state.other.get(&key);
}
use super::*;
use std::collections::HashMap;
"##;

// --------------------------------------------------------------------- E1 --

pub const WITNESS: &[Fixture] = &[
    one(
        "full path",
        &[(
            PLANTED,
            "fn planted() { let _: Option<pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle> = None; }",
        )],
    ),
    one(
        "relative path",
        &[(
            PLANTED,
            "fn planted() { let _: Option<verified::VerifiedLinkingBundle> = None; }",
        )],
    ),
    one(
        "use rename",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle as Witness;",
        )],
    ),
    one(
        "use group rename",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::verified::{self as checked, CanonicalLinkingBundle as Canonical};",
        )],
    ),
    one(
        "glob over the verified module",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::verified::*;",
        )],
    ),
    one(
        "glob over the linking module",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::*;",
        )],
    ),
    one("glob over the crate", &[(PLANTED, "use pigeon_crypto::*;")]),
    one(
        "type alias",
        &[(PLANTED, "type Witness = VerifiedLinkingBundle;")],
    ),
    one(
        "Self in a trait impl on the witness",
        &[(
            PLANTED,
            "impl Opens for VerifiedLinkingBundle { fn planted() -> Self { loop {} } }",
        )],
    ),
    one(
        "Self path to verify",
        &[(
            PLANTED,
            "struct W; impl W { fn planted(c: u8) { let _: Option<LinkingBundle> = None; let _ = Self::verify(c); } }",
        )],
    ),
    one(
        "<Self> path to verify",
        &[(
            PLANTED,
            "struct W; impl W { fn planted(c: u8) { let _: Option<LinkingBundle> = None; let _ = <Self>::verify(c); } }",
        )],
    ),
    one(
        "<T>:: path",
        &[(
            PLANTED,
            "fn planted<T: V>(c: T) { let _: Option<LinkingBundle> = None; let _ = <T>::verify(c); }",
        )],
    ),
    one(
        "<T as Trait>:: path",
        &[(
            PLANTED,
            "fn planted<T: V>(c: T) { let _: Option<LinkingBundle> = None; let _ = <T as V>::verify(c); }",
        )],
    ),
    one(
        "function value by type path",
        &[(
            PLANTED,
            "fn planted() { let f = CanonicalLinkingBundle::verify; let _ = f; }",
        )],
    ),
    one(
        "function value by Self",
        &[(
            PLANTED,
            "struct W; impl W { fn planted() { let _: Option<LinkingBundle> = None; let f = Self::verify; let _ = f; } }",
        )],
    ),
    one(
        "function value in a map",
        &[(
            PLANTED,
            "fn planted(v: Vec<u8>) { let _: Option<LinkingBundle> = None; let _ = v.into_iter().map(X::verify); }",
        )],
    ),
    one(
        "struct literal",
        &[(
            PLANTED,
            "fn planted() { let _ = VerifiedLinkingBundle { bundle: 1 }; }",
        )],
    ),
    one(
        "method chain of the checks",
        &[(
            PLANTED,
            "fn planted(b: B) { let _ = b.check_keys().unwrap().verify(); }",
        )],
    ),
    one(
        "check_keys by path",
        &[(
            PLANTED,
            "fn planted(b: B) { let _ = LinkingBundle::check_keys(b); }",
        )],
    ),
    one(
        "verify_for_code",
        &[(
            PLANTED,
            "fn planted(b: B) { let _ = V::verify_for_code(b); }",
        )],
    ),
    one(
        "inside a macro body",
        &[(
            PLANTED,
            "fn planted(b: B) { let _: Option<LinkingBundle> = None; println!(\"{:?}\", b.verify()); }",
        )],
    ),
    one(
        "inside a nested module",
        &[(
            PLANTED,
            "mod inner { fn planted() { let _: Option<VerifiedLinkingBundle> = None; } }",
        )],
    ),
    one(
        "raw identifier",
        &[(
            PLANTED,
            "fn planted() { let _: Option<r#VerifiedLinkingBundle> = None; }",
        )],
    ),
    one(
        "associated type",
        &[(
            PLANTED,
            "struct W; impl W { type Witness = VerifiedLinkingBundle; }",
        )],
    ),
    one(
        "associated constant",
        &[(
            PLANTED,
            "struct W; impl W { const NONE: Option<VerifiedLinkingBundle> = None; }",
        )],
    ),
    one(
        "trait signature",
        &[(
            PLANTED,
            "trait T { fn planted(w: &VerifiedLinkingBundle); }",
        )],
    ),
    one(
        "struct field",
        &[(PLANTED, "struct Holder { w: VerifiedLinkingBundle }")],
    ),
    one(
        "enum payload",
        &[(PLANTED, "enum E { Bound(VerifiedLinkingBundle) }")],
    ),
    one(
        "static",
        &[(PLANTED, "static W: Option<VerifiedLinkingBundle> = None;")],
    ),
    one(
        "closure parameter",
        &[(
            PLANTED,
            "fn planted() { let _ = |w: &VerifiedLinkingBundle| w; }",
        )],
    ),
    one(
        "next to a string and a comment",
        &[(
            PLANTED,
            "fn planted() { let _ = \"quiet\"; /* VerifiedLinkingBundle */ let _ = CanonicalLinkingBundle::verify; }",
        )],
    ),
    expecting(
        "a reviewed name in an item that is not reviewed",
        &[(
            "src/linking/registry.rs",
            "impl Registry { fn planted(&self, w: &VerifiedLinkingBundle) {} }",
        )],
        "src/linking/registry.rs `Registry::planted`",
    ),
    expecting(
        "a test-only file that is not declared cfg(test)",
        &[
            ("src/linking.rs", "mod tests;"),
            (
                "src/linking/tests.rs",
                "fn helper() { let _: Option<VerifiedLinkingBundle> = None; }",
            ),
        ],
        "src/linking/tests.rs",
    ),
];

// --------------------------------------------------------------------- E3 --

const INTRO_PLANTED: &str = "src/intro/service/planted.rs";

const fn intro(shape: &'static str, files: &'static [(&'static str, &'static str)]) -> Fixture {
    Fixture {
        shape,
        files,
        expect: INTRO_PLANTED,
    }
}

pub const LINKING_FIELD: &[Fixture] = &[
    intro(
        "read",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &State) { let _ = state.linking.get(&q); }",
        )],
    ),
    intro(
        "assignment",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { state.linking = HashMap::new(); }",
        )],
    ),
    intro(
        "insert",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { state.linking.insert(q, k); }",
        )],
    ),
    intro(
        "remove",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { state.linking.remove(&q); }",
        )],
    ),
    intro(
        "clear",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { state.linking.clear(); }",
        )],
    ),
    intro(
        "get_mut",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { let _ = state.linking.get_mut(&q); }",
        )],
    ),
    intro(
        "mem::take",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { let _ = std::mem::take(&mut state.linking); }",
        )],
    ),
    intro(
        "destructuring",
        &[(
            INTRO_PLANTED,
            "fn planted(state: State) { let State { linking, .. } = state; let _ = linking; }",
        )],
    ),
    intro(
        "struct literal",
        &[(
            INTRO_PLANTED,
            "fn planted(old: State) -> State { State { linking: HashMap::new(), ..old } }",
        )],
    ),
    intro(
        "through self",
        &[(
            INTRO_PLANTED,
            "impl State { fn planted(&mut self) { self.linking.clear(); } }",
        )],
    ),
    // The grace sweep (card PS-617) reaches the map through `close_linking_queue`
    // only; the periodic expiry and the hook registration must not touch it.
    expecting(
        "the periodic expiry clears the map",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub fn expire(&self) { lock(&self.state).linking.clear(); } }",
        )],
        "src/intro/service/housekeeping.rs `IntroService::expire` names `linking`",
    ),
    expecting(
        "the hook registration writes the map",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub fn register_periodic_expiry(&self, w: W) { lock(&self.state).linking.insert(q, k); } }",
        )],
        "src/intro/service/housekeeping.rs `IntroService::register_periodic_expiry` names `linking`",
    ),
    intro(
        "through an alias",
        &[(
            INTRO_PLANTED,
            "type S = State; fn planted(s: &mut S) { s.linking.clear(); }",
        )],
    ),
    intro(
        "in a closure",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &mut State) { let mut f = || state.linking.clear(); f(); }",
        )],
    ),
    intro(
        "in a macro body",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &State) { dbg!(&state.linking); }",
        )],
    ),
    intro(
        "iteration",
        &[(
            INTRO_PLANTED,
            "fn planted(state: &State) { for _ in state.linking.keys() {} }",
        )],
    ),
    intro(
        "a new associated function",
        &[(
            INTRO_PLANTED,
            "impl IntroService { fn planted(&self) { lock(&self.state).linking.clear(); } }",
        )],
    ),
    intro(
        "a new trait impl function",
        &[(
            INTRO_PLANTED,
            "impl Drop for IntroService { fn drop(&mut self) { lock(&self.state).linking.clear(); } }",
        )],
    ),
    intro(
        "nested module",
        &[(
            INTRO_PLANTED,
            "mod inner { fn planted(state: &mut State) { state.linking.clear(); } }",
        )],
    ),
    expecting(
        "queue_owner that mutates",
        &[(
            "src/intro/service.rs",
            "impl IntroService { fn queue_owner(&self, state: &State) { state.linking.insert(a, b); } }",
        )],
        "`IntroService::queue_owner` uses `linking` in a shape that was not reviewed",
    ),
    expecting(
        "new that clears instead of building",
        &[(
            "src/intro/service.rs",
            "impl IntroService { fn new() { state.linking.clear(); } }",
        )],
        "`IntroService::new` uses `linking` in a shape that was not reviewed",
    ),
    expecting(
        "open that removes",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { fn open_linking_queue(&self) { lock(&self.state).linking.remove(&q); } }",
        )],
        "`IntroService::open_linking_queue` uses `linking` in a shape that was not reviewed",
    ),
    expecting(
        "close that inserts",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { fn close_linking_queue(&self) { state.linking.insert(a, b); } }",
        )],
        "`IntroService::close_linking_queue` uses `linking` in a shape that was not reviewed",
    ),
    expecting(
        "State made visible",
        &[(
            "src/intro/service.rs",
            "pub struct State { linking: HashMap<K, V> }",
        )],
        "`State` of the intro service is not private",
    ),
    expecting(
        "State made pub(crate)",
        &[(
            "src/intro/service.rs",
            "pub(crate) struct State { linking: HashMap<K, V> }",
        )],
        "`State` of the intro service is not private",
    ),
];

/// Outside `src/intro/` the identifier is another field (`MailboxV1Service`
/// holds an optional linking service): not E3's business.
pub const LINKING_FIELD_OUTSIDE: &str =
    "impl MailboxV1Service { fn quiet(&self) { let _ = &self.linking; } }";

// --------------------------------------------------------------------- E4 --

/// A new file of the linking module: the only place the private wrapper can be named.
const LINKING_PLANTED: &str = "src/linking/planted.rs";

pub const CLOSE: &[Fixture] = &[
    one(
        "method call",
        &[(
            PLANTED,
            "fn planted(s: &S) { let _ = s.intro.close_linking_queue(&a, 1); }",
        )],
    ),
    one(
        "path call",
        &[(
            PLANTED,
            "fn planted(s: &S) { let _ = IntroService::close_linking_queue(s, &a, 1); }",
        )],
    ),
    one(
        "<T>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S) { let _ = <IntroService>::close_linking_queue(s, &a, 1); }",
        )],
    ),
    one(
        "<T as Trait>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S) { let _ = <IntroService as T>::close_linking_queue(s, &a, 1); }",
        )],
    ),
    one(
        "use rename",
        &[(
            PLANTED,
            "use crate::intro::IntroService as I; fn planted(s: &S) { let _ = I::close_linking_queue(s, &a, 1); }",
        )],
    ),
    one(
        "function value",
        &[(
            PLANTED,
            "fn planted(v: Vec<A>) { let _ = v.iter().map(IntroService::close_linking_queue); }",
        )],
    ),
    one(
        "Self inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self) { let _ = Self::close_linking_queue(self, &a, 1); } }",
        )],
    ),
    one(
        "self method inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self) { let _ = self.close_linking_queue(&a, 1); } }",
        )],
    ),
    one(
        "in a macro body",
        &[(
            PLANTED,
            "fn planted(s: &S) { assert!(s.close_linking_queue(&a, 1).is_ok()); }",
        )],
    ),
    one(
        "a new public wrapper",
        &[(
            PLANTED,
            "impl IntroService { pub fn close_any(&self, a: &A) { let _ = self.close_linking_queue(a, 1); } }",
        )],
    ),
    expecting(
        "delete_queue from the publish handler",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { self.delete_queue(&a); } }",
        )],
        "src/linking/publish.rs `LinkingService::publish` names `delete_queue`",
    ),
    expecting(
        "delete_queue from a new function",
        &[(
            LINKING_PLANTED,
            "impl LinkingService { fn planted(&self) { self.delete_queue(&a); } }",
        )],
        LINKING_PLANTED,
    ),
    expecting(
        "close_linking_queue made pub",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub fn close_linking_queue(&self) {} }",
        )],
        "close_linking_queue is not exactly `pub(crate)`",
    ),
    expecting(
        "close_linking_queue made pub(super)",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub(super) fn close_linking_queue(&self) {} }",
        )],
        "close_linking_queue is not exactly `pub(crate)`",
    ),
    expecting(
        "close_linking_queue private",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { fn close_linking_queue(&self) {} }",
        )],
        "close_linking_queue is not exactly `pub(crate)`",
    ),
    expecting(
        "delete_queue made pub",
        &[(
            LIFETIMES,
            "impl Lifetimes { pub fn delete_queue(&self) { self.intro.close_linking_queue(a, 1); } }",
        )],
        "delete_queue is not exactly `pub(super)`",
    ),
    expecting(
        "delete_queue made pub(crate)",
        &[(
            LIFETIMES,
            "impl Lifetimes { pub(crate) fn delete_queue(&self) { self.intro.close_linking_queue(a, 1); } }",
        )],
        "delete_queue is not exactly `pub(super)`",
    ),
    expecting(
        "delete_queue made private (the close handler could not reach it)",
        &[(
            LIFETIMES,
            "impl Lifetimes { fn delete_queue(&self) { self.intro.close_linking_queue(a, 1); } }",
        )],
        "delete_queue is not exactly `pub(super)`",
    ),
    expecting(
        "delete_queue made pub(in path)",
        &[(
            LIFETIMES,
            "impl Lifetimes { pub(in crate::linking) fn delete_queue(&self) { self.intro.close_linking_queue(a, 1); } }",
        )],
        "delete_queue is not exactly `pub(super)`",
    ),
    expecting(
        "delete_queue from the expiry shape of another type",
        &[(
            LIFETIMES,
            "impl Other { fn expire(&self) { self.delete_queue(&a); } }",
        )],
        "src/linking/lifetimes.rs `Other::expire` names `delete_queue`",
    ),
    expecting(
        "the close handler deletes before it verifies",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { self.challenges.redeem(n); self.delete_queue(&a); proof.verify(b); } }",
        )],
        "must redeem the nonce, then verify the proof, then delete",
    ),
    expecting(
        "the close handler never verifies",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { self.challenges.redeem(n); self.delete_queue(&a); } }",
        )],
        "must redeem the nonce, then verify the proof, then delete",
    ),
    expecting(
        "the close handler never redeems",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { proof.verify(b); self.delete_queue(&a); } }",
        )],
        "must redeem the nonce, then verify the proof, then delete",
    ),
    expecting(
        "the close handler is gone",
        &[(PLANTED, "fn unrelated() {}")],
        "the CloseLinking handler is not in src/linking/close.rs",
    ),
    // The hook of the periodic sweep (card PS-617): one planted fixture per
    // naming shape of `register_periodic_expiry`.
    one(
        "register: method call",
        &[(
            PLANTED,
            "fn planted(s: &S) { s.register_periodic_expiry(w); }",
        )],
    ),
    one(
        "register: path call",
        &[(
            PLANTED,
            "fn planted(s: &S) { IntroService::register_periodic_expiry(s, w); }",
        )],
    ),
    one(
        "register: <T>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S) { <IntroService>::register_periodic_expiry(s, w); }",
        )],
    ),
    one(
        "register: <T as Trait>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S) { <IntroService as T>::register_periodic_expiry(s, w); }",
        )],
    ),
    one(
        "register: use rename",
        &[(
            PLANTED,
            "use crate::intro::IntroService as I; fn planted(s: &S) { I::register_periodic_expiry(s, w); }",
        )],
    ),
    one(
        "register: function value",
        &[(
            PLANTED,
            "fn planted(v: Vec<W>) { let _ = v.into_iter().map(IntroService::register_periodic_expiry); }",
        )],
    ),
    one(
        "register: Self inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self) { Self::register_periodic_expiry(self, w); } }",
        )],
    ),
    one(
        "register: self method inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self) { self.register_periodic_expiry(w); } }",
        )],
    ),
    one(
        "register: in a macro body",
        &[(
            PLANTED,
            "fn planted(s: &S) { assert!(s.register_periodic_expiry(w).is_none()); }",
        )],
    ),
    expecting(
        "register: made pub",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub fn register_periodic_expiry(&self, w: W) {} }",
        )],
        "register_periodic_expiry is not exactly `pub(crate)`",
    ),
    expecting(
        "register: made pub(super)",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { pub(super) fn register_periodic_expiry(&self, w: W) {} }",
        )],
        "register_periodic_expiry is not exactly `pub(crate)`",
    ),
    expecting(
        "register: made private",
        &[(
            "src/intro/service/housekeeping.rs",
            "impl IntroService { fn register_periodic_expiry(&self, w: W) {} }",
        )],
        "register_periodic_expiry is not exactly `pub(crate)`",
    ),
    expecting(
        "register: from another function of the linking service",
        &[(
            "src/linking.rs",
            "impl LinkingService { fn planted(&self) { self.intro.register_periodic_expiry(w); } }",
        )],
        "src/linking.rs `LinkingService::planted` names `register_periodic_expiry`",
    ),
    expecting(
        "register: in a shape of LinkingService::new that was not reviewed",
        &[(
            "src/linking.rs",
            "impl LinkingService { fn new(p: P) -> Self { register_periodic_expiry(w); } }",
        )],
        "src/linking.rs `LinkingService::new` uses `register_periodic_expiry` in a shape that was not reviewed",
    ),
];

// --------------------------------------------------------------------- E5 --

pub const SIGNING: &[Fixture] = &[
    one(
        "type path",
        &[(
            PLANTED,
            "fn planted(clock: &C) { let _ = TemporaryIdentity::generate(clock); }",
        )],
    ),
    one(
        "full path",
        &[(
            PLANTED,
            "fn planted(c: &C) { let _ = pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity::generate(c); }",
        )],
    ),
    one(
        "use rename",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity as Temp;",
        )],
    ),
    one(
        "glob over the temporary module",
        &[(
            PLANTED,
            "use pigeon_crypto::identity_records::linking_bundle::temporary::*;",
        )],
    ),
    one("type alias", &[(PLANTED, "type Temp = TemporaryIdentity;")]),
    one(
        "<T>:: path",
        &[(
            PLANTED,
            "fn planted(c: &C) { let _ = <TemporaryIdentity>::generate(c); }",
        )],
    ),
    one(
        "<T as Trait>:: path",
        &[(
            PLANTED,
            "fn planted(c: &C) { let _ = <TemporaryIdentity as Default>::default(); }",
        )],
    ),
    one(
        "Self in an impl",
        &[(
            PLANTED,
            "impl Local for TemporaryIdentity { fn planted() -> Self { loop {} } }",
        )],
    ),
    one(
        "sign_intro_read method",
        &[(
            PLANTED,
            "fn planted(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
        )],
    ),
    one(
        "sign_linking_close method",
        &[(
            PLANTED,
            "fn planted(t: &T) { let _ = t.sign_linking_close(&p, &n); }",
        )],
    ),
    one(
        "sign_linking_bundle as a value",
        &[(
            PLANTED,
            "fn planted() { let f = sign_linking_bundle; let _ = f; }",
        )],
    ),
    one(
        "inside a macro body",
        &[(
            PLANTED,
            "fn planted(t: &T) { println!(\"{:?}\", t.sign_intro_read(&p, &n)); }",
        )],
    ),
    one(
        "raw identifier",
        &[(
            PLANTED,
            "fn planted(t: &T) { let _ = t.r#sign_intro_read(&p, &n); }",
        )],
    ),
    one(
        "IntroReadProof::sign",
        &[(
            PLANTED,
            "fn planted(k: &K) { let _ = IntroReadProof::sign(k, &p, &a, d, &n); }",
        )],
    ),
    one(
        "LinkingCloseProof::sign",
        &[(
            PLANTED,
            "fn planted(k: &K) { let _ = LinkingCloseProof::sign(k, &a, &p, &n); }",
        )],
    ),
    one(
        "an inline cfg(test) module",
        &[(
            PLANTED,
            "#[cfg(test)] mod inner { fn planted(t: &T) { let _ = t.sign_intro_read(&p, &n); } }",
        )],
    ),
    one(
        "a struct field",
        &[(PLANTED, "struct Holder { who: TemporaryIdentity }")],
    ),
    expecting(
        "a test-only file declared without cfg",
        &[
            ("src/linking.rs", "mod tests;"),
            (
                "src/linking/tests.rs",
                "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
            ),
        ],
        "src/linking/tests.rs",
    ),
    expecting(
        "a test-only file declared with cfg(all(test, ..))",
        &[
            ("src/linking.rs", "#[cfg(all(test, unix))] mod tests;"),
            (
                "src/linking/tests.rs",
                "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
            ),
        ],
        "src/linking/tests.rs",
    ),
    expecting(
        "a test-only file declared with cfg(not(test))",
        &[
            ("src/linking.rs", "#[cfg(not(test))] mod tests;"),
            (
                "src/linking/tests.rs",
                "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
            ),
        ],
        "src/linking/tests.rs",
    ),
    expecting(
        "a test-only file declared with two cfg attributes",
        &[
            ("src/linking.rs", "#[cfg(test)] #[cfg(unix)] mod tests;"),
            (
                "src/linking/tests.rs",
                "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
            ),
        ],
        "src/linking/tests.rs",
    ),
];

/// A test-only file declared exactly `#[cfg(test)] mod tests;` may sign: the
/// one reviewed exception of E5 (and of E1).
pub const GATED_TEST_FILE: &[(&str, &str)] = &[
    ("src/linking.rs", "#[cfg(test)]\nmod tests;"),
    (
        "src/linking/tests.rs",
        "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); let _: Option<VerifiedLinkingBundle> = None; }",
    ),
];

// --------------------------------------------------------------------- E7 --

const HANDLER: &str = "src/mailbox_v1.rs";

pub const HANDLER_MATCH: &[Fixture] = &[
    expecting(
        "a wildcard arm",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(g) => a(g), _ => denied() } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a binding arm",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(g) => a(g), other => denied() } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a wildcard inside an or-pattern",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(_) | _ => denied() } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a guarded arm",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(g) if g.ok => a(g), Request::Put(p) => b(p) } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a bare variant name after a glob import",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Get(g) => a(g) } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a reference pattern",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { &Request::Get(_) => a() } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a ref binding",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { ref rest => a(rest) } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "a wildcard in a nested match",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(g) => match g.k { 1 => a(), _ => b() } } } }",
        )],
        "an arm of MailboxV1Service::handle is a wildcard",
    ),
    expecting(
        "no match at all",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { denied() } }",
        )],
        "the handler holds no match on the request",
    ),
    expecting(
        "the handler is gone",
        &[(HANDLER, "impl MailboxV1Service { fn route(&self) {} }")],
        "`MailboxV1Service::handle` not found",
    ),
];

/// An exhaustive match that names a `Request` variant in every arm.
pub const HANDLER_OK: &[(&str, &str)] = &[(
    HANDLER,
    "impl MailboxV1Service { fn handle(&self, r: &Request) -> Response { match r { Request::Get(g) => a(g), Request::Put(p) | Request::Reg(p) => b(p), Request::Challenge(ChallengeRequest::IntroRead(q)) => c(q), Request::Ping => d() } } }",
)];

pub const LINKING_CLOSE: &[Fixture] = &[
    one(
        "a redeem in another function",
        &[(
            PLANTED,
            "fn planted(b: &B) { b.redeem(&n, ChallengePurpose::LinkingClose, s, p); }",
        )],
    ),
    one(
        "an issue in another function",
        &[(
            PLANTED,
            "fn planted(b: &B) { b.issue(ChallengePurpose::LinkingClose, s, p); }",
        )],
    ),
    one(
        "a glob over the purpose enum",
        &[(
            PLANTED,
            "use pigeon_proto::mailbox_v1::ChallengePurpose::*;",
        )],
    ),
    one(
        "a use rename of the variant",
        &[(
            PLANTED,
            "use pigeon_proto::mailbox_v1::ChallengePurpose::LinkingClose as Close;",
        )],
    ),
    one(
        "a type alias of the enum",
        &[(
            PLANTED,
            "type Purpose = ChallengePurpose; fn planted() -> Purpose { Purpose::LinkingClose }",
        )],
    ),
    one(
        "Self::LinkingClose in an impl",
        &[(
            PLANTED,
            "impl ChallengePurposes { fn planted() -> Self { Self::LinkingClose } }",
        )],
    ),
    one(
        "<T>:: path",
        &[(
            PLANTED,
            "fn planted() { let _ = <ChallengePurpose>::LinkingClose; }",
        )],
    ),
    one(
        "inside a macro body",
        &[(
            PLANTED,
            "fn planted(b: &B) { drop(vec![ChallengePurpose::LinkingClose]); }",
        )],
    ),
    one(
        "a match arm",
        &[(
            PLANTED,
            "fn planted(p: P) { match p { ChallengePurpose::LinkingClose => (), _ => () } }",
        )],
    ),
    expecting(
        "the close handler with the request qualifier",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { self.challenges.redeem(&n, ChallengeRequest::LinkingClose, q, r); } }",
        )],
        "`LinkingService::close` uses `LinkingClose` in a shape that was not reviewed",
    ),
    expecting(
        "the close handler redeems another purpose",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { self.challenges.redeem(&n, ChallengePurpose::IntroRead, q, r); } }",
        )],
        "does not redeem ChallengePurpose::LinkingClose",
    ),
    expecting(
        "the close handler takes the purpose from a variable",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self, purpose: P) { self.challenges.redeem(&n, purpose, q, r); } }",
        )],
        "does not redeem ChallengePurpose::LinkingClose",
    ),
    expecting(
        "the wire request used as a purpose elsewhere",
        &[(
            HANDLER,
            "impl MailboxV1Service { fn handle(&self) { let _ = ChallengePurpose::LinkingClose; } }",
        )],
        "`MailboxV1Service::handle` uses `LinkingClose` in a shape that was not reviewed",
    ),
];

// --------------------------------------------------------------------- E8 --

pub const OPEN: &[Fixture] = &[
    one(
        "method call",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { s.intro.open_linking_queue(w); }",
        )],
    ),
    one(
        "path call",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { IntroService::open_linking_queue(s, w); }",
        )],
    ),
    one(
        "<T>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { <IntroService>::open_linking_queue(s, w); }",
        )],
    ),
    one(
        "<T as Trait>:: call",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { <IntroService as T>::open_linking_queue(s, w); }",
        )],
    ),
    one(
        "use rename",
        &[(
            PLANTED,
            "use crate::intro::IntroService as I; fn planted(s: &S, w: &W) { I::open_linking_queue(s, w); }",
        )],
    ),
    one(
        "function value",
        &[(
            PLANTED,
            "fn planted(v: Vec<W>, s: &S) { v.iter().for_each(|w| (IntroService::open_linking_queue)(s, w)); }",
        )],
    ),
    one(
        "struct literal field",
        &[(
            PLANTED,
            "fn planted() -> Opener { Opener { open: IntroService::open_linking_queue } }",
        )],
    ),
    one(
        "Self inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self, w: &W) { Self::open_linking_queue(self, w); } }",
        )],
    ),
    one(
        "self method inside an impl",
        &[(
            PLANTED,
            "impl IntroService { fn planted(&self, w: &W) { self.open_linking_queue(w); } }",
        )],
    ),
    one(
        "in a trait impl",
        &[(
            PLANTED,
            "impl Opens for X { fn open(&self, w: &W) { self.intro.open_linking_queue(w); } }",
        )],
    ),
    one(
        "in a macro body",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { assert!(s.open_linking_queue(w) == ()); }",
        )],
    ),
    one(
        "in a closure",
        &[(
            PLANTED,
            "fn planted(s: &S) { let open = |w: &W| s.open_linking_queue(w); drop(open); }",
        )],
    ),
    // The permanent fixtures of SL-R615: a rebind from the live bundle in the
    // places that must end a binding (ADR 0025 section 2.6.3).
    expecting(
        "a rebind from live.bundle() in the close handler",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { let bundle = live.bundle().clone(); self.intro.open_linking_queue(&bundle); } }",
        )],
        "src/linking/close.rs `LinkingService::close` names `open_linking_queue`",
    ),
    expecting(
        "a rebind from live.bundle() in the fetch path",
        &[(
            "src/linking/fetch.rs",
            "impl LinkingService { fn fetch(&self) { let bundle = live.bundle(); self.intro.open_linking_queue(bundle); } }",
        )],
        "src/linking/fetch.rs `LinkingService::fetch` names `open_linking_queue`",
    ),
    expecting(
        "a rebind from live.bundle() in the expiry",
        &[(
            "src/linking.rs",
            "impl LinkingService { fn expire(&self) { let bundle = live.bundle(); self.intro.open_linking_queue(bundle); } }",
        )],
        "src/linking.rs `LinkingService::expire` names `open_linking_queue`",
    ),
    expecting(
        "a second call in the publish handler",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { self.intro.open_linking_queue(&a); self.intro.open_linking_queue(&b); } }",
        )],
        "src/linking/publish.rs `LinkingService::publish` calls `open_linking_queue` 2 times",
    ),
    expecting(
        "the publish handler calls it through a path",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { IntroService::open_linking_queue(&self.intro, &a); } }",
        )],
        "src/linking/publish.rs `LinkingService::publish` uses `open_linking_queue` in a shape that was not reviewed",
    ),
    expecting(
        "the publish handler no longer opens the queue",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { let _ = 1; } }",
        )],
        "stale reviewed entry src/linking/publish.rs `LinkingService::publish`",
    ),
];

// --------------------------------------------------------- E8, the earmark --

pub const EARMARK: &[Fixture] = &[
    one(
        "method call",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { s.intro.earmark_linking_queue(w); }",
        )],
    ),
    one(
        "path call (UFCS)",
        &[(
            PLANTED,
            "fn planted(s: &S, w: &W) { IntroService::earmark_linking_queue(s, w); }",
        )],
    ),
    one(
        "in a closure",
        &[(
            PLANTED,
            "fn planted(s: &S) { let hold = |w: &W| s.earmark_linking_queue(w); drop(hold); }",
        )],
    ),
    expecting(
        "a re-earmark from live.bundle() in the close handler",
        &[(
            "src/linking/close.rs",
            "impl LinkingService { fn close(&self) { let bundle = live.bundle().clone(); let _ = self.intro.earmark_linking_queue(&bundle); } }",
        )],
        "src/linking/close.rs `LinkingService::close` names `earmark_linking_queue`",
    ),
    expecting(
        "a re-earmark from live.bundle() in the fetch path",
        &[(
            "src/linking/fetch.rs",
            "impl LinkingService { fn fetch(&self) { let bundle = live.bundle(); let _ = self.intro.earmark_linking_queue(bundle); } }",
        )],
        "src/linking/fetch.rs `LinkingService::fetch` names `earmark_linking_queue`",
    ),
    expecting(
        "a re-earmark from live.bundle() in the expiry",
        &[(
            "src/linking.rs",
            "impl LinkingService { fn expire(&self) { let bundle = live.bundle(); let _ = self.intro.earmark_linking_queue(bundle); } }",
        )],
        "src/linking.rs `LinkingService::expire` names `earmark_linking_queue`",
    ),
    expecting(
        "a second call in the publish handler",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { let _ = self.intro.earmark_linking_queue(&a); let _ = self.intro.earmark_linking_queue(&b); } }",
        )],
        "src/linking/publish.rs `LinkingService::publish` calls `earmark_linking_queue` 2 times",
    ),
    expecting(
        "the publish handler calls it through a path",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { let _ = IntroService::earmark_linking_queue(&self.intro, &a); } }",
        )],
        "src/linking/publish.rs `LinkingService::publish` uses `earmark_linking_queue` in a shape that was not reviewed",
    ),
    expecting(
        "the publish handler no longer earmarks",
        &[(
            "src/linking/publish.rs",
            "impl LinkingService { fn publish(&self) { let _ = 1; } }",
        )],
        "stale reviewed entry src/linking/publish.rs `LinkingService::publish` for `earmark_linking_queue`",
    ),
];

// --------------------------------------------------------------- the scan --

/// Trees the scanner must refuse: a module tree that does not follow the
/// files, or source text it does not read (PS-615 review SL-R615 fix 2). The
/// `expect` text is a part of the refusal message.
pub const UNSCANNABLE: &[Fixture] = &[
    expecting(
        "a path attribute turns the test-only file into product code",
        &[
            (
                "src/lib.rs",
                "#[path = \"linking/tests.rs\"]\npub mod sneaky;",
            ),
            (
                "src/linking/tests.rs",
                "fn helper(t: &T) { let _ = t.sign_intro_read(&p, &n); }",
            ),
        ],
        "`#[path]` attribute",
    ),
    expecting(
        "a path attribute on an inline module",
        &[("src/lib.rs", "#[path = \"x\"] mod inline { fn f() {} }")],
        "`#[path]` attribute",
    ),
    expecting(
        "a path attribute inside cfg_attr",
        &[(
            "src/lib.rs",
            "#[cfg_attr(unix, path = \"linking/tests.rs\")] mod sneaky;",
        )],
        "`#[path]` attribute",
    ),
    expecting(
        "a path attribute on a module inside a function",
        &[("src/lib.rs", "fn f() { #[path = \"x.rs\"] mod hidden; }")],
        "`#[path]` attribute",
    ),
    expecting(
        "a path attribute in a macro body",
        &[(
            "src/lib.rs",
            "macro_rules! m { () => { #[path = \"x.rs\"] mod hidden; } }",
        )],
        "`#[path]` attribute",
    ),
    expecting(
        "an include of a file that is not Rust, as an item",
        &[("src/linking.rs", "include!(\"linking/x.in\");")],
        "`include!` macro",
    ),
    expecting(
        "an include with a path",
        &[("src/linking.rs", "std::include!(\"linking/x.in\");")],
        "`include!` macro",
    ),
    expecting(
        "an include with a raw identifier",
        &[("src/linking.rs", "r#include!(\"linking/x.in\");")],
        "`include!` macro",
    ),
    expecting(
        "an include in an expression",
        &[("src/lib.rs", "fn f() { let _ = include!(\"x.in\"); }")],
        "`include!` macro",
    ),
    expecting(
        "an include in a macro body",
        &[(
            "src/lib.rs",
            "macro_rules! m { () => { include!(\"x.in\") } }",
        )],
        "`include!` macro",
    ),
    expecting(
        "an include in an impl",
        &[("src/lib.rs", "impl A { include!(\"x.in\"); }")],
        "`include!` macro",
    ),
    expecting(
        "include renamed by a use through std",
        &[(
            "src/linking.rs",
            "use std::include as source;\nsource!(\"linking/reopen.in\");",
        )],
        "`use` of `include`",
    ),
    expecting(
        "include renamed by a use through core",
        &[("src/linking.rs", "pub(crate) use core::include as source;")],
        "`use` of `include`",
    ),
    expecting(
        "include renamed inside a use group",
        &[(
            "src/linking.rs",
            "use std::{vec, include as source, string};",
        )],
        "`use` of `include`",
    ),
    expecting(
        "include renamed by a use with a raw identifier",
        &[("src/linking.rs", "use std::r#include as source;")],
        "`use` of `include`",
    ),
    expecting(
        "include renamed by a use inside a function",
        &[(
            "src/linking.rs",
            "fn f() { use std::include as source; source!(\"x.in\"); }",
        )],
        "`use` of `include`",
    ),
    expecting(
        "include renamed by a use in a macro body",
        &[(
            "src/linking.rs",
            "macro_rules! m { () => { use std::include as source; } }",
        )],
        "`use` of `include`",
    ),
    expecting(
        "an include in a trait",
        &[("src/lib.rs", "trait T { fn f() { include!(\"x.in\"); } }")],
        "`include!` macro",
    ),
];

/// Source that looks like the two escapes and is neither: the scanner reads it.
pub const SCANNABLE_LOOKALIKES: &str = r##"
fn lookalikes(path: &str, include: bool) {
    let path = path;
    let _ = include_str!("a.txt");
    let _ = include_bytes!("b.bin");
    let _ = (include != true, path);
    // #[path = "x.rs"] include!("x.in")
    let _text = "#[path = \"x.rs\"] include!(\"x.in\")";
}
#[derive(Debug)]
struct Holder { path: String }
use std::{include_str as text, include_bytes as bytes};
mod include_notes {}
"##;
