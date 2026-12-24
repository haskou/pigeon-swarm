// SPDX-License-Identifier: AGPL-3.0-only
//! The test double of the saved nodes: it answers a check when the test says
//! so, and counts the checks it saw.

use std::cell::RefCell;
use std::rc::Rc;
use std::task::{Poll, Waker};

use super::{NodeAnswer, SavedNodes};
use crate::port::doubles::{PLANTED_NODE_ID, node_address};
use crate::port::first_run::{NodeId, PortFuture, SavedNode};

/// The node saved at `name_and_port` with the id [`PLANTED_NODE_ID`].
pub(crate) fn saved_node(name_and_port: &str) -> SavedNode {
    SavedNode::new(
        node_address(name_and_port),
        name_and_port.to_owned(),
        NodeId::new(PLANTED_NODE_ID.to_owned()),
    )
}

/// One check: the answer the test gave it, and who waits for it.
#[derive(Default)]
struct Asked {
    answer: Option<NodeAnswer>,
    waiting: Option<Waker>,
}

/// Saved nodes whose checks stay open until [`HeldNodes::answer`].
pub(crate) struct HeldNodes {
    nodes: Vec<SavedNode>,
    /// The checks in the order they were asked: the place and its state.
    asked: RefCell<Vec<(usize, Rc<RefCell<Asked>>)>>,
}

impl HeldNodes {
    /// The nodes at `names`, in the order of the file.
    pub(crate) fn at(names: &[&str]) -> Self {
        Self {
            nodes: names.iter().map(|name| saved_node(name)).collect(),
            asked: RefCell::default(),
        }
    }

    /// The places that were asked, in order, one entry for each check.
    pub(crate) fn asked(&self) -> Vec<usize> {
        self.asked
            .borrow()
            .iter()
            .map(|(place, _)| *place)
            .collect()
    }

    /// Answers every check of the node at `place` with `answer`.
    pub(crate) fn answer(&self, place: usize, answer: NodeAnswer) {
        for (_, check) in self.asked.borrow().iter().filter(|(at, _)| *at == place) {
            let mut check = check.borrow_mut();
            check.answer = Some(answer);
            if let Some(waiting) = check.waiting.take() {
                waiting.wake();
            }
        }
    }
}

impl SavedNodes for HeldNodes {
    fn nodes(&self) -> Vec<SavedNode> {
        self.nodes.clone()
    }

    fn check(&self, place: usize) -> PortFuture<NodeAnswer> {
        let check = Rc::new(RefCell::new(Asked::default()));
        self.asked.borrow_mut().push((place, Rc::clone(&check)));
        Box::pin(std::future::poll_fn(move |context| {
            let mut check = check.borrow_mut();
            if let Some(answer) = check.answer {
                return Poll::Ready(answer);
            }
            check.waiting = Some(context.waker().clone());
            Poll::Pending
        }))
    }
}
