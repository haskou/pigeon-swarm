// SPDX-License-Identifier: AGPL-3.0-only
//! The connection that takes the place of a spent one (ADR 0021 section 2.14).
//!
//! In a private network a connection of class N proved the account, and one that is lost does not
//! dial again by itself: it holds no way to the device key ([`IntroNode::is_spent`]). The receiver
//! opens another one here, in the same network and with a proof of its own, before the next request
//! that needs it. A request that was out on the lost connection failed there and is not sent again
//! by this module.
//!
//! The program waits for the inbox in short windows, and on a slow line no dial ends in one. So a
//! dial that a dropped call left out stays here, and the next call goes on with it.
//!
//! [`IntroNode::is_spent`]: crate::port::IntroNode::is_spent

use std::pin::Pin;

use crate::error::SdkError;

/// A dial that is out.
type Dial<'profile, T> = Pin<Box<dyn Future<Output = Result<T, SdkError>> + 'profile>>;

/// The way to a new connection `T` in the network and to the node of the spent one.
pub(in crate::messenger) struct Renewal<'profile, T> {
    dials: Box<dyn Fn() -> Dial<'profile, T> + 'profile>,
    out: Option<Dial<'profile, T>>,
}

impl<'profile, T: 'profile> Renewal<'profile, T> {
    /// A renewal that dials with `dials`, which makes the entry of the network anew each time.
    pub(in crate::messenger) fn of<F>(dials: impl Fn() -> F + 'profile) -> Self
    where
        F: Future<Output = Result<T, SdkError>> + 'profile,
    {
        Self {
            dials: Box::new(move || Box::pin(dials())),
            out: None,
        }
    }

    /// A receiver of a unit test that opens no connection.
    #[cfg(test)]
    pub(super) fn none() -> Self {
        Self::of(|| std::future::ready(Err(SdkError::NoNodeAddress)))
    }

    /// The new connection: goes on with the dial that is out, or starts one. A call that is
    /// dropped leaves the dial out.
    ///
    /// # Errors
    /// The errors of the dial, [`SdkError::OwnDeviceRemoved`] for a device that was removed
    /// before it began. The next call dials again.
    pub(super) async fn connection(&mut self) -> Result<T, SdkError> {
        let dialled = self
            .out
            .get_or_insert_with(|| (self.dials)())
            .as_mut()
            .await;
        self.out = None;
        dialled
    }

    /// Drops the dial that is out, whose proof a removed device must not send.
    pub(super) fn forget(&mut self) {
        self.out = None;
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, rc::Rc};

    use pigeon_crypto::clock::{Timer as _, timeout};
    use pigeon_platform::timer::TokioTimer;

    use super::*;

    const WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

    /// A renewal whose dials take `takes`, each with its number as the connection, and the count of
    /// the dials that began.
    fn slow(takes: std::time::Duration) -> (Renewal<'static, usize>, Rc<Cell<usize>>) {
        let began = Rc::new(Cell::new(0));
        let count = Rc::clone(&began);
        let renewal = Renewal::of(move || {
            let count = Rc::clone(&count);
            async move {
                count.set(count.get() + 1);
                let number = count.get();
                TokioTimer.sleep(takes).await;
                Ok(number)
            }
        });
        (renewal, began)
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_takes_three_windows_is_one_dial() {
        let (mut renewal, began) = slow(WINDOW * 5 / 2);

        for _ in 0..2 {
            let cut = timeout(&TokioTimer, WINDOW, renewal.connection()).await;
            assert!(cut.is_err(), "the window ends first");
        }
        let opened = timeout(&TokioTimer, WINDOW, renewal.connection()).await;

        assert_eq!(opened.unwrap().unwrap(), 1);
        assert_eq!(began.get(), 1);
    }

    #[tokio::test]
    async fn a_dial_that_failed_is_followed_by_another_one() {
        let began = Cell::new(0);
        let mut renewal = Renewal::of(|| {
            began.set(began.get() + 1);
            std::future::ready(if began.get() == 1 {
                Err(SdkError::NoNodeAddress)
            } else {
                Ok(())
            })
        });

        assert_eq!(renewal.connection().await, Err(SdkError::NoNodeAddress));
        assert_eq!(renewal.connection().await, Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_ended_or_was_forgotten_is_not_gone_on_with() {
        let (mut renewal, began) = slow(WINDOW / 2);
        assert_eq!(renewal.connection().await.unwrap(), 1);
        assert_eq!(renewal.connection().await.unwrap(), 2);

        let cut = timeout(&TokioTimer, WINDOW / 4, renewal.connection()).await;
        assert!(cut.is_err());
        renewal.forget();

        assert_eq!(renewal.connection().await.unwrap(), 4);
        assert_eq!(began.get(), 4);
    }
}
