// SPDX-License-Identifier: AGPL-3.0-only
//! The repeat of the first call of an operation on the first-call race answer
//! (ADR 0008 section 2.7, The bus and Create; holder SL-HOLD-PS1173 as amended by
//! SL-HOLD-PS1173-r2, closing residual R-FCR).
//!
//! `gnome-keyring` 42.1 makes the record of a caller from an idle callback queued
//! by its first message. A handler that runs before that idle fails: `ReadAlias`
//! answers the object path `/`, `Service.SearchItems` answers `UnknownMethod`. The
//! daemon lives, so the call can be sent again once the idle has run.
//!
//! - Only the two calls of [`FirstCall`] can be repeated, and only on their race
//!   answer ([`is_a_race_answer`]). Neither carries a value: their bodies are the
//!   alias `default` or the attribute map of a search.
//! - At most [`RACE_REPEATS`] repeats, each after [`RACE_PAUSE`], under the
//!   unchanged call bound and operation deadline of the bus.
//! - `zbus` 6.2.1 keeps no sender of an `UnknownMethod` error reply, so the race
//!   error of `SearchItems` pins nothing while a repeat is left; its repeat goes to
//!   the well-known name again, and the first reply that is not a race answer pins
//!   its sender. Nothing of a race answer is ever used.

use std::collections::HashMap;
use std::thread;
use std::time::Duration;

use zbus::{Message, OwnedObjectPath};

use super::super::classify::{BusFailure, UNKNOWN_METHOD, failure_of_a_pinned_call};
use super::super::service_calls::{
    DEFAULT_ALIAS, NO_OBJECT, SERVICE_INTERFACE, SERVICE_PATH, parse_reply,
};
use super::Bus;
use crate::keystore::{FactorSourceError, TemporaryReason};

/// The most repeats of one first call: three sends in all (holder SL-HOLD-PS1173
/// section 1, from the loaded pair of PS-1100). The second repeat covers a second
/// race inside one load spike.
pub(super) const RACE_REPEATS: u32 = 2;

/// The pause before each repeat (holder SL-HOLD-PS1173 section 1): about fifty
/// times the race window measured in the daemon log, and above the scheduler
/// latency under the load of the pair, so the daemon runs its pending idle first.
pub(super) const RACE_PAUSE: Duration = Duration::from_millis(50);

/// The method of [`FirstCall::DefaultAlias`].
const READ_ALIAS: &str = "ReadAlias";
/// The method of [`FirstCall::ServiceSearch`].
const SEARCH_ITEMS: &str = "SearchItems";

/// The answer a `SearchItems` race error becomes once no repeat is left: the
/// answer of `Named(UnknownMethod)` in every table of `classify`, in a form that
/// `delete_outcome_of` can never read as `Deleted` (holder H5).
const EXHAUSTED_SEARCH: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified));

/// A first call of an operation that may be sent again. Its object path, interface,
/// method and body all come from the variant, so no other call can be repeated.
#[derive(Clone, Copy)]
pub(in super::super) enum FirstCall<'a> {
    /// `ReadAlias("default")` on the Service object.
    DefaultAlias,
    /// `Service.SearchItems` with these attributes.
    ServiceSearch(&'a HashMap<&'a str, &'a str>),
}

impl FirstCall<'_> {
    /// The kind of this call, without its body.
    pub(super) const fn kind(self) -> FirstCallKind {
        match self {
            Self::DefaultAlias => FirstCallKind::DefaultAlias,
            Self::ServiceSearch(_) => FirstCallKind::ServiceSearch,
        }
    }
}

/// The kind of a [`FirstCall`]: what the owner pin is armed for before a send.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FirstCallKind {
    /// `ReadAlias("default")`.
    DefaultAlias,
    /// `Service.SearchItems`.
    ServiceSearch,
}

impl FirstCallKind {
    /// Where a call of this kind goes and what it asks.
    pub(super) const fn target(self) -> CallTarget {
        let method = match self {
            Self::DefaultAlias => READ_ALIAS,
            Self::ServiceSearch => SEARCH_ITEMS,
        };
        CallTarget {
            path: SERVICE_PATH,
            interface: SERVICE_INTERFACE,
            method,
        }
    }

    /// The kind whose calls go to `target`, if any.
    fn of(target: CallTarget) -> Option<Self> {
        [Self::DefaultAlias, Self::ServiceSearch]
            .into_iter()
            .find(|kind| kind.target() == target)
    }
}

/// The object path, interface and method of one call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct CallTarget {
    /// The object path the call goes to.
    pub(super) path: &'static str,
    /// The interface of the method.
    pub(super) interface: &'static str,
    /// The method.
    pub(super) method: &'static str,
}

/// Whether `answer` to a call of `target` is the first-call race answer (holder
/// SL-HOLD-PS1173-r2 R3): `ReadAlias("default")` returning the object path `/`, or
/// `Service.SearchItems` failing with `UnknownMethod`. Every other answer, and every
/// other call, is not. `zbus` keeps no sender of that error, so none is checked.
pub(super) fn is_a_race_answer(target: CallTarget, answer: &Result<Message, BusFailure>) -> bool {
    match (FirstCallKind::of(target), answer) {
        (Some(FirstCallKind::DefaultAlias), Ok(reply)) => names_no_object(reply),
        (Some(FirstCallKind::ServiceSearch), Err(BusFailure::Named(name))) => {
            name == UNKNOWN_METHOD
        }
        _ => false,
    }
}

/// Whether the body of `reply` is the object path `/`.
fn names_no_object(reply: &Message) -> bool {
    parse_reply::<OwnedObjectPath>(reply).is_ok_and(|path| path.as_str() == NO_OBJECT)
}

/// Whether a repeat is left after attempt `attempt` (attempt 0 is the first send).
/// The one source of the bound: [`step`] and the arming of the owner pin both read
/// it, so the last attempt is never armed and its race error pins nothing more.
pub(super) const fn repeat_left(attempt: u32) -> bool {
    attempt < RACE_REPEATS
}

/// What follows attempt `attempt` of a first call.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// Send the call again after [`RACE_PAUSE`].
    Repeat,
    /// Return the answer of this attempt.
    Stop,
}

/// A race answer with a repeat left is sent again; anything else stops.
pub(super) const fn step(attempt: u32, race: bool) -> Step {
    if race && repeat_left(attempt) {
        Step::Repeat
    } else {
        Step::Stop
    }
}

/// The answer of attempt `attempt`. A repeat follows a race answer, so an owner was
/// there a call ago: a missing service on a repeat is an owner that left, never
/// `Absent` (holder SL-HOLD-PS1173-r2 R4b; ADR 0008 section 2.3 rule 3).
pub(super) fn answer_of_an_attempt(
    attempt: u32,
    answer: Result<Message, BusFailure>,
) -> Result<Message, BusFailure> {
    if attempt == 0 {
        answer
    } else {
        answer.map_err(failure_of_a_pinned_call)
    }
}

/// The answer of a first call once it stops: a `SearchItems` race error left after
/// the repeats becomes [`EXHAUSTED_SEARCH`]; every other answer, a `ReadAlias` `/`
/// included, is returned as it is (holder SL-HOLD-PS1173 R5).
pub(super) fn final_answer(
    kind: FirstCallKind,
    answer: Result<Message, BusFailure>,
) -> Result<Message, BusFailure> {
    if kind == FirstCallKind::ServiceSearch && is_a_race_answer(kind.target(), &answer) {
        Err(EXHAUSTED_SEARCH)
    } else {
        answer
    }
}

/// The repeating entry of the bus: every send still goes through [`Bus::call`], the
/// one call site (holder SL-HOLD-PS1173-r2 Q3).
impl Bus {
    /// The first `ReadAlias("default")` or `Service.SearchItems` of an operation,
    /// sent again on its first-call race answer (ADR 0008 section 2.7 Create, holder
    /// SL-HOLD-PS1173 as amended by SL-HOLD-PS1173-r2): at most
    /// [`RACE_REPEATS`] times, each after [`RACE_PAUSE`] on the worker
    /// thread of the operation, where nothing else is in flight. A `ReadAlias`
    /// repeat goes to the owner its `/` reply pinned; a `SearchItems` repeat goes to
    /// the well-known name, since its race error pinned nothing. The same call later
    /// in the operation is sent once.
    ///
    /// The loop bounds the sends at `RACE_REPEATS + 1` by itself: the attempts with
    /// a repeat left run in it and the last attempt runs after it, so a fault in
    /// [`step`] can never send the call without end (review SL-REV-GM139-C F1).
    pub(in super::super) async fn call_first(
        &self,
        first: FirstCall<'_>,
    ) -> Result<Message, BusFailure> {
        // Read once, before the first send: a `ReadAlias` `/` pins its sender, and
        // its repeats must still follow.
        if self.service_owner.holds_a_first_answer() {
            return self.send_once(first).await;
        }
        let kind = first.kind();
        for attempt in 0..RACE_REPEATS {
            let answer = self.send_attempt(first, attempt).await;
            let race = is_a_race_answer(kind.target(), &answer);
            if step(attempt, race) == Step::Stop {
                return final_answer(kind, answer);
            }
            thread::sleep(RACE_PAUSE);
            super::call_seam::before_a_repeat(kind.target().method);
        }
        let last = self.send_attempt(first, RACE_REPEATS).await;
        final_answer(kind, last)
    }

    /// Attempt `attempt` of `first`: the owner pin is armed for it while a repeat is
    /// left ([`repeat_left`]) and disarmed once its answer is in.
    async fn send_attempt(
        &self,
        first: FirstCall<'_>,
        attempt: u32,
    ) -> Result<Message, BusFailure> {
        if repeat_left(attempt) {
            self.service_owner.arm(first.kind());
        }
        let answer = self.send_once(first).await;
        self.service_owner.disarm();
        answer_of_an_attempt(attempt, answer)
    }

    /// One send of `first` through [`Self::call`]: its target and body come from
    /// the variant.
    async fn send_once(&self, first: FirstCall<'_>) -> Result<Message, BusFailure> {
        let CallTarget {
            path,
            interface,
            method,
        } = first.kind().target();
        match first {
            FirstCall::DefaultAlias => self.call(path, interface, method, &DEFAULT_ALIAS).await,
            FirstCall::ServiceSearch(attributes) => {
                self.call(path, interface, method, attributes).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::classify::{availability_of, delete_outcome_of, store_error_of};
    use super::super::CALL_BOUND;
    use super::*;
    use crate::keystore::Availability;

    const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
    const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
    const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
    const NO_REPLY: &str = "org.freedesktop.DBus.Error.NoReply";
    const COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/login";
    const ITEM_PATH: &str = "/org/freedesktop/secrets/collection/login/1";
    const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
    const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";
    const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

    fn a_call() -> Message {
        Message::method_call(SERVICE_PATH, "Probe")
            .destination(":1.2")
            .build(&())
            .expect("a valid message")
    }

    /// A method return from a unique name, holding `body`.
    fn a_reply_holding<Body>(body: &Body) -> Message
    where
        Body: serde::Serialize + zbus::DynamicType,
    {
        Message::method_return(&a_call().header())
            .sender(":1.7")
            .build(body)
            .expect("a valid reply")
    }

    fn a_path_reply(path: &str) -> Message {
        a_reply_holding(&OwnedObjectPath::try_from(path).expect("a valid object path"))
    }

    /// An error reply named `name` from a unique name, through the conversion the
    /// `zbus` socket reader applies to every error reply.
    fn an_error_reply(name: &str) -> Result<Message, BusFailure> {
        let reply = Message::error(&a_call().header(), name)
            .sender(":1.7")
            .build(&("detail that must not travel",))
            .expect("a valid reply");
        Err(BusFailure::of_zbus_error(&zbus::Error::from(reply)))
    }

    fn target(path: &'static str, interface: &'static str, method: &'static str) -> CallTarget {
        CallTarget {
            path,
            interface,
            method,
        }
    }

    const DEFAULT_ALIAS: CallTarget = FirstCallKind::DefaultAlias.target();
    const SERVICE_SEARCH: CallTarget = FirstCallKind::ServiceSearch.target();

    #[test]
    fn a_race_error_arrives_as_its_name() {
        assert_eq!(
            an_error_reply(UNKNOWN_METHOD).err(),
            Some(BusFailure::Named(UNKNOWN_METHOD.to_owned()))
        );
    }

    #[test]
    fn the_race_answer_is_only_the_two_rows() {
        assert!(is_a_race_answer(
            DEFAULT_ALIAS,
            &Ok(a_path_reply(NO_OBJECT))
        ));
        assert!(is_a_race_answer(
            SERVICE_SEARCH,
            &an_error_reply(UNKNOWN_METHOD)
        ));
        let not_an_alias_race = [
            Ok(a_path_reply(COLLECTION_PATH)),
            Ok(a_reply_holding(&("/",))),
            an_error_reply(UNKNOWN_METHOD),
            Err(BusFailure::Stalled),
        ];
        for (row, answer) in not_an_alias_race.iter().enumerate() {
            assert!(!is_a_race_answer(DEFAULT_ALIAS, answer), "alias row {row}");
        }
        let not_a_search_race = [
            Ok(a_reply_holding(&(
                Vec::<OwnedObjectPath>::new(),
                Vec::<OwnedObjectPath>::new(),
            ))),
            Ok(a_path_reply(NO_OBJECT)),
            an_error_reply(IS_LOCKED),
            an_error_reply(SERVICE_UNKNOWN),
            an_error_reply(NAME_HAS_NO_OWNER),
            an_error_reply(NO_REPLY),
            Err(BusFailure::Stalled),
            Err(BusFailure::Unclassified),
            Err(BusFailure::OwnerLeft),
            Err(BusFailure::NoBus),
        ];
        for (row, answer) in not_a_search_race.iter().enumerate() {
            assert!(
                !is_a_race_answer(SERVICE_SEARCH, answer),
                "search row {row}"
            );
        }
    }

    #[test]
    fn no_other_call_has_a_race_answer() {
        let other_calls = [
            target(SERVICE_PATH, SERVICE_INTERFACE, "OpenSession"),
            target(COLLECTION_PATH, COLLECTION_INTERFACE, "CreateItem"),
            target(ITEM_PATH, ITEM_INTERFACE, "Delete"),
            target(ITEM_PATH, ITEM_INTERFACE, "GetSecret"),
            target(SERVICE_PATH, PROPERTIES_INTERFACE, "Get"),
            target(COLLECTION_PATH, COLLECTION_INTERFACE, SEARCH_ITEMS),
            target(SERVICE_PATH, PROPERTIES_INTERFACE, SEARCH_ITEMS),
            target(COLLECTION_PATH, SERVICE_INTERFACE, READ_ALIAS),
        ];
        for other in other_calls {
            for answer in [an_error_reply(UNKNOWN_METHOD), Ok(a_path_reply(NO_OBJECT))] {
                assert!(!is_a_race_answer(other, &answer), "{}", other.method);
            }
        }
    }

    #[test]
    fn the_steps_repeat_a_race_answer_at_most_twice() {
        assert!(repeat_left(0));
        assert!(repeat_left(1));
        assert!(!repeat_left(2));
        assert_eq!(step(0, true), Step::Repeat);
        assert_eq!(step(1, true), Step::Repeat);
        assert_eq!(step(2, true), Step::Stop);
        assert_eq!(step(3, true), Step::Stop);
        for attempt in 0..=3 {
            assert_eq!(step(attempt, false), Step::Stop, "attempt {attempt}");
        }
    }

    #[test]
    fn the_race_repeats_and_pause_are_the_holder_values() {
        assert_eq!(RACE_REPEATS, 2);
        assert_eq!(RACE_PAUSE, Duration::from_millis(50));
        assert!(RACE_PAUSE * RACE_REPEATS < CALL_BOUND);
    }

    #[test]
    fn an_exhausted_race_answer_is_never_deleted() {
        let unknown_method = BusFailure::Named(UNKNOWN_METHOD.to_owned());
        let exhausted = final_answer(FirstCallKind::ServiceSearch, an_error_reply(UNKNOWN_METHOD))
            .expect_err("the race error stays an error");

        assert_eq!(exhausted, EXHAUSTED_SEARCH);
        assert_eq!(delete_outcome_of(&exhausted), Err(EXHAUSTED_SEARCH));
        assert_eq!(
            store_error_of(&exhausted),
            FactorSourceError::Temporary(TemporaryReason::Unclassified)
        );
        assert_eq!(store_error_of(&exhausted), store_error_of(&unknown_method));
        assert_eq!(
            availability_of(&exhausted),
            Availability::Temporary(TemporaryReason::Unclassified)
        );
        assert_eq!(
            availability_of(&exhausted),
            availability_of(&unknown_method)
        );
    }

    #[test]
    fn a_final_answer_other_than_the_search_race_is_kept() {
        let alias = final_answer(FirstCallKind::DefaultAlias, Ok(a_path_reply(NO_OBJECT)))
            .expect("the alias / is returned as it is");
        assert!(names_no_object(&alias));
        assert_eq!(
            final_answer(FirstCallKind::ServiceSearch, an_error_reply(IS_LOCKED)).err(),
            Some(BusFailure::Named(IS_LOCKED.to_owned()))
        );
        assert_eq!(
            final_answer(FirstCallKind::DefaultAlias, an_error_reply(UNKNOWN_METHOD)).err(),
            Some(BusFailure::Named(UNKNOWN_METHOD.to_owned()))
        );
    }

    #[test]
    fn a_repeat_that_finds_no_owner_is_owner_left() {
        for name in [SERVICE_UNKNOWN, NAME_HAS_NO_OWNER] {
            let missing = BusFailure::Named(name.to_owned());
            for attempt in [1, 2] {
                assert_eq!(
                    answer_of_an_attempt(attempt, Err(missing.clone())).err(),
                    Some(BusFailure::OwnerLeft),
                    "{name} at attempt {attempt}"
                );
            }
            assert_eq!(
                answer_of_an_attempt(0, Err(missing.clone())).err(),
                Some(missing),
                "the first send keeps {name}"
            );
        }
        assert_eq!(
            answer_of_an_attempt(1, Err(BusFailure::Stalled)).err(),
            Some(BusFailure::Stalled)
        );
        assert_eq!(
            availability_of(&BusFailure::OwnerLeft),
            Availability::Temporary(TemporaryReason::ServiceUnavailable)
        );
    }
}
