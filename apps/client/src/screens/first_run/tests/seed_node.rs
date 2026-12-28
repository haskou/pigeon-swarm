// SPDX-License-Identifier: AGPL-3.0-only
//! The node of the seed: where it is held, and when it is dropped.
//!
//! These tests call [`handle`], the function every control of the page ends
//! in, with a place for the node that the test owns. So they see what a test
//! of the page cannot: that the node is gone from the memory of the flow, and
//! not only from the markup, once the seed screen is left.

use dioxus::html::{SerializedFormData, SerializedFormObject};
use dioxus::prelude::*;

use super::{every_state, gate, with_node};
use crate::model::first_run::{FirstRun, SeedShown, Session, Stage};
use crate::port::doubles::{Call, Script, ScriptedBackend, group};
use crate::port::first_run::SeedFault;
use crate::screens::first_run::handlers::{Control, handle};
use crate::screens::first_run::seed_slot::SeedSlot;
use crate::test_probes::english;

/// The fields every form of the flow finds its own among.
const FIELDS: [(&str, &str); 8] = [
    (
        "node-address",
        "/dns4/node.test/tcp/4001/p2p/12D3KooWTestNode",
    ),
    ("password", "long enough words"),
    ("password-repeat", "long enough words"),
    ("written-down", "yes"),
    ("group-answer", "gggg"),
    ("display-name", "Ada"),
    ("username", "ada"),
    ("findable", "by-name"),
];

/// Runs `test` where a node can be built, as a handler of the page runs.
fn in_a_runtime<T>(test: impl FnOnce() -> T) -> T {
    VirtualDom::new(|| rsx! {}).in_runtime(test)
}

/// The data of a submit that carries `fields`.
fn submit_of(fields: &[(&str, &str)]) -> FormData {
    let values = fields
        .iter()
        .map(|(key, text)| SerializedFormObject {
            key: (*key).to_owned(),
            text: Some((*text).to_owned()),
            file: None,
        })
        .collect();
    FormData::new(SerializedFormData::new(String::new(), values))
}

/// The flow without a page: its model, its backend and the place of its seed
/// node, as the root of the flow holds them.
struct Bench {
    model: FirstRun,
    backend: ScriptedBackend,
    slot: SeedSlot,
}

impl Bench {
    /// The flow at `stage` with `session`, over a backend that answers from
    /// `script`. The place of the node is empty.
    fn at(stage: Stage, session: Session, script: Script) -> Self {
        Self {
            model: FirstRun::at(stage, session),
            backend: ScriptedBackend::new(script),
            slot: SeedSlot::empty(),
        }
    }

    /// The flow with a seed on screen, after a real "Show my seed".
    fn with_seed_shown() -> Self {
        let mut bench = Self::at(gate(), with_node(), Script::all_good());
        bench.press(Control::SeedShow, &[]);
        assert!(
            matches!(bench.model.stage(), Stage::SeedShown(_)),
            "{:?}",
            bench.model.stage()
        );
        bench
    }

    /// The flow with the question that stops the setup over the seed.
    fn with_seed_covered() -> Self {
        let mut bench = Self::with_seed_shown();
        bench.press(Control::SeedShownCancel, &[]);
        assert!(matches!(
            bench.model.stage(),
            Stage::SeedShown(SeedShown::CancelAsked { .. })
        ));
        bench
    }

    /// The submit of the form of `control` with `fields`, as the page hands
    /// it over. What the handler leaves to the driver is dropped: no test
    /// here needs it.
    fn press(&mut self, control: Control, fields: &[(&str, &str)]) {
        let form = submit_of(fields);
        drop(handle(
            control,
            &mut self.model,
            &form,
            &self.backend,
            &self.slot,
            &english(),
        ));
    }

    /// `true` while the seed is on screen.
    fn seed_on_screen(&self) -> bool {
        matches!(self.model.stage(), Stage::SeedShown(_))
    }
}

/// A node that stands for a seed node somebody forgot to drop.
fn left_over() -> Element {
    rsx! {
        p { "left over" }
    }
}

#[test]
fn show_my_seed_puts_the_node_in_its_place() {
    in_a_runtime(|| {
        let bench = Bench::with_seed_shown();
        assert!(!bench.slot.is_empty());
        assert_eq!(bench.backend.calls(), [Call::RevealSeed]);
    });
}

#[test]
fn the_node_stays_for_as_long_as_the_seed_screen_does() {
    in_a_runtime(|| {
        let mut bench = Bench::with_seed_shown();
        // Continue without the tick: the person still has to write it down.
        bench.press(Control::SeedContinue, &[]);
        assert!(bench.seed_on_screen());
        assert!(!bench.slot.is_empty());
        // The question and its "Keep going".
        bench.press(Control::SeedShownCancel, &[]);
        assert!(bench.seed_on_screen());
        assert!(!bench.slot.is_empty());
        bench.press(Control::SeedShownKeepGoing, &[]);
        assert!(bench.seed_on_screen());
        assert!(!bench.slot.is_empty());
    });
}

#[test]
fn continue_with_the_tick_drops_the_node() {
    in_a_runtime(|| {
        let mut bench = Bench::with_seed_shown();
        bench.press(Control::SeedContinue, &[("written-down", "yes")]);
        assert!(matches!(bench.model.stage(), Stage::CheckNotes(_)));
        assert!(bench.slot.is_empty());
    });
}

#[test]
fn stop_setup_over_the_seed_drops_the_node() {
    in_a_runtime(|| {
        let mut bench = Bench::with_seed_covered();
        bench.press(Control::SeedShownStop, &[]);
        assert!(matches!(bench.model.stage(), Stage::Welcome(_)));
        assert!(bench.slot.is_empty());
    });
}

#[test]
fn a_stop_the_seed_screen_does_not_take_leaves_the_seed_where_it_is() {
    in_a_runtime(|| {
        // "Stop setup" without the question is refused: the screen stays, and
        // so does the seed the person is writing down.
        let mut bench = Bench::with_seed_shown();
        bench.press(Control::SeedShownStop, &[]);
        assert!(matches!(
            bench.model.stage(),
            Stage::SeedShown(SeedShown::Shown { .. })
        ));
        assert!(!bench.slot.is_empty());
    });
}

#[test]
fn the_node_never_outlives_the_seed_screen_whatever_the_control() {
    in_a_runtime(|| {
        for covered in [false, true] {
            for control in Control::ALL {
                let mut bench = if covered {
                    Bench::with_seed_covered()
                } else {
                    Bench::with_seed_shown()
                };
                bench.press(control, &FIELDS);
                assert_eq!(
                    bench.slot.is_empty(),
                    !bench.seed_on_screen(),
                    "{control:?} with the question {covered}: {:?}",
                    bench.model.stage()
                );
            }
        }
    });
}

#[test]
fn a_node_that_was_left_over_goes_with_the_next_control_of_any_other_screen() {
    in_a_runtime(|| {
        for (name, stage, session) in every_state() {
            if matches!(stage, Stage::SeedShown(_)) {
                continue;
            }
            for control in Control::ALL {
                let mut bench = Bench::at(stage.clone(), session.clone(), Script::all_good());
                bench.slot.hold(left_over());
                bench.press(control, &FIELDS);
                assert_eq!(
                    bench.slot.is_empty(),
                    !bench.seed_on_screen(),
                    "{name} after {control:?}"
                );
            }
        }
    });
}

#[test]
fn a_seed_that_could_not_be_shown_leaves_no_node() {
    in_a_runtime(|| {
        for fault in [SeedFault::CouldNotMake, SeedFault::AlreadyShown] {
            let mut script = Script::all_good();
            script.reveal = Err(fault);
            let mut bench = Bench::at(gate(), with_node(), script);
            bench.slot.hold(left_over());
            bench.press(Control::SeedShow, &[]);
            assert!(matches!(bench.model.stage(), Stage::SeedGate(_)));
            assert!(bench.slot.is_empty());
        }
    });
}

#[test]
fn a_new_seed_takes_the_place_of_the_one_before() {
    in_a_runtime(|| {
        let mut bench = Bench::with_seed_shown();
        bench.press(Control::SeedContinue, &[("written-down", "yes")]);
        bench.press(Control::CheckStartAgain, &[]);
        assert!(bench.slot.is_empty());
        bench.backend.rewrite(|script| script.reveal = Ok(group(2)));
        bench.press(Control::SeedShow, &[]);
        assert!(bench.seed_on_screen());
        assert!(!bench.slot.is_empty());
    });
}
