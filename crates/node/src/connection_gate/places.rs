// SPDX-License-Identifier: AGPL-3.0-only
//! Places that are given out and come back by themselves: whoever got one holds it, and it is
//! free as soon as that is dropped.

use std::sync::{Arc, Weak};

/// The places of one kind. What is held is counted anew each time, from the places that still
/// live, so there is no count that a missed event could falsify.
pub(crate) struct Places<P> {
    most: u32,
    given: Vec<Weak<P>>,
}

impl<P> Places<P> {
    /// `most` places, all free. Whoever gives one out checks first that there is one.
    pub(crate) const fn new(most: u32) -> Self {
        Self {
            most,
            given: Vec::new(),
        }
    }

    /// How many there are.
    pub(crate) const fn most(&self) -> u32 {
        self.most
    }

    /// The places that still live. The others are forgotten.
    pub(crate) fn held(&mut self) -> Vec<Arc<P>> {
        let held: Vec<Arc<P>> = self.given.iter().filter_map(Weak::upgrade).collect();
        self.given = held.iter().map(Arc::downgrade).collect();
        held
    }

    /// Counts the places that `is_moved` says no more, although they still live.
    pub(crate) fn forget(&mut self, is_moved: impl Fn(&P) -> bool) {
        self.given
            .retain(|given| given.upgrade().is_some_and(|place| !is_moved(&place)));
    }

    /// Gives out `place`.
    pub(crate) fn give(&mut self, place: P) -> Arc<P> {
        let place = Arc::new(place);
        self.given.push(Arc::downgrade(&place));
        place
    }
}
