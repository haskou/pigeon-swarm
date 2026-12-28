// SPDX-License-Identifier: AGPL-3.0-only
//! An exchange with the node that outlives the call that waited for it (ADR 0021 section 2.14, "The
//! client connection").
//!
//! An exchange is two requests: one that asks for a number, and one that is signed over it or, for
//! a blob of an intro queue, carries it as a ticket. The program waits for the inbox in short
//! windows, and on a slow line no exchange fits in one. So the request that is out stays in a
//! [`Slot`] of the connection when its call is dropped, and the next call for the same thing goes
//! on with it. The confirm of the mailbox needs no number, so it is the signed request alone
//! ([`Slot::go_on_signed`]).
//!
//! | state | event | next |
//! | --- | --- | --- |
//! | empty | call | the number is asked for; the 60 s of the exchange start |
//! | number out | call dropped | stays out |
//! | number out | answer in 30 s, on the connection that still is up | signed with the key of this call, and sent |
//! | number out since an earlier call | answer later than 30 s, or its connection is gone | asked anew, once |
//! | signed request out | call dropped | stays out |
//! | signed request out | answer | empty; the answer |
//! | sent by an earlier call | any other error than a time limit | asked anew, once |
//! | the same, with no number | the node refuses it | empty; the refusal |
//! | sent by this call | error | empty; the error |
//! | any | 30 s of the request or 60 s of the exchange are over | empty; timed out |
//! | any | call for another thing, or [`Slot::clear`] | dropped |
//!
//! Every time counts from a sending and not from the call that waits, so a node that answers
//! nothing holds one stream for one limit however often it is asked for. "Once" is once for the
//! exchange and not for a call, and the 60 s do not start again.
//!
//! What stays holds the public name of the thing (for a delivery the sealed blob), the number of
//! the node or its answer, and no key: a key is lent for one call, and only the call that has it
//! signs. The names must reach no log, so nothing here is `Debug`.

use libp2p::PeerId;
use pigeon_crypto::clock::TimerSleep;
use pigeon_sdk::{error::TransportError, port::READ_LIMIT};
use tokio::select;

use crate::transport::{ClientCodec, Connection, Sent, limit_from_now};

#[cfg(test)]
mod tests;

/// The two requests of an exchange and what their answers are. It holds the key of one call, and
/// signs one time.
pub(crate) trait Exchange<C: ClientCodec> {
    /// What the first answer gives to sign over.
    type Number;
    /// What the exchange is for.
    type Answer;
    /// Why there is no answer: the connection, or what else the node said.
    type Error: From<TransportError>;

    /// The request for the number: it proves nothing, so it needs no key.
    fn number_request(&self) -> C::Request;

    /// The number of `response`, or what else the node said.
    fn number_of(response: C::Response) -> Result<Self::Number, Self::Error>;

    /// The request signed over `number` and `node`, the peer id the handshake proved.
    fn signed(self, node: &PeerId, number: Self::Number) -> Result<C::Request, TransportError>;

    /// The answer in `response`, or what else the node said.
    fn answer_of(response: C::Response) -> Result<Self::Answer, Self::Error>;
}

/// The number came too late to be signed over, or the connection it was given to is gone.
#[derive(Debug, thiserror::Error)]
#[error("the number of the node is not valid any more")]
struct NumberIsGone;

/// Which request of the exchange is out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Number,
    Signed,
}

/// The response to one request of the exchange.
struct Response<R> {
    body: R,
    /// The identity this client had when the request was sent.
    to: PeerId,
    /// The request was still inside its limit when the call took the answer.
    in_time: bool,
}

/// The exchange for `of`.
struct Held<C: ClientCodec, K> {
    of: K,
    /// The end of the whole exchange.
    limit: TimerSleep,
    /// A request of an earlier call failed and the exchange began again.
    asked_again: bool,
    out: Option<(Step, Sent<C::Response>)>,
}

/// The one exchange of its kind that a connection holds. Boxed, so that a connection that holds
/// none stays small.
pub(crate) struct Slot<C: ClientCodec, K>(Option<Box<Held<C, K>>>);

impl<C: ClientCodec, K: PartialEq> Slot<C, K> {
    /// A slot that holds nothing.
    pub(crate) const fn empty() -> Self {
        Self(None)
    }

    /// Drops what an earlier call left out: the next one asks anew.
    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }

    /// Goes on with the exchange for `of` that an earlier call left out, or begins it. A call that
    /// is dropped leaves the exchange here; one that ends leaves nothing.
    ///
    /// # Errors
    /// [`TransportError::TimedOut`] when a request or the exchange is over its time; what the node
    /// said when it is not the answer; the errors of the connection.
    pub(crate) async fn go_on<E: Exchange<C>>(
        &mut self,
        connection: &mut Connection<C>,
        of: K,
        exchange: E,
    ) -> Result<E::Answer, E::Error> {
        let ended = self.held(of).run(connection, exchange).await;
        self.0 = None;
        ended
    }

    /// As [`Slot::go_on`] for a thing that is one signed `request`. A request for `of` that an
    /// earlier call sent goes on, also when this one was signed at another time. What the node
    /// answers is the end, a refusal too: only the caller knows what to sign then.
    ///
    /// # Errors
    /// [`TransportError::TimedOut`] when the request is over its time; the errors of the
    /// connection.
    pub(crate) async fn go_on_signed(
        &mut self,
        connection: &mut Connection<C>,
        of: K,
        request: C::Request,
    ) -> Result<C::Response, TransportError> {
        let ended = self.held(of).run_signed(connection, request).await;
        self.0 = None;
        ended
    }

    /// The exchange for `of`: the one that is out, else a new one.
    fn held(&mut self, of: K) -> &mut Held<C, K> {
        self.0.take_if(|held| held.of != of);
        self.0.get_or_insert_with(|| Box::new(Held::new(of)))
    }
}

impl<C: ClientCodec, K> Held<C, K> {
    fn new(of: K) -> Self {
        Self {
            of,
            limit: limit_from_now(READ_LIMIT),
            asked_again: false,
            out: None,
        }
    }

    async fn run<E: Exchange<C>>(
        &mut self,
        connection: &mut Connection<C>,
        exchange: E,
    ) -> Result<E::Answer, E::Error> {
        if self.is_out(Step::Signed) {
            match self.response().await {
                Err(error) => self.ask_again(error)?,
                Ok(response) => match E::answer_of(response.body) {
                    Err(_) if self.asks_anew_once() => {}
                    answer => return answer,
                },
            }
        }
        let number = self.number(connection, &exchange).await?;
        let request = exchange.signed(connection.peer(), number)?;
        self.send(connection, Step::Signed, request).await?;
        E::answer_of(self.response().await?.body)
    }

    async fn run_signed(
        &mut self,
        connection: &mut Connection<C>,
        request: C::Request,
    ) -> Result<C::Response, TransportError> {
        if self.is_out(Step::Signed) {
            match self.response().await {
                Err(error) => self.ask_again(error)?,
                Ok(response) => return Ok(response.body),
            }
        }
        self.send(connection, Step::Signed, request).await?;
        Ok(self.response().await?.body)
    }

    /// The number to sign over, from the request that is out or from a new one.
    async fn number<E: Exchange<C>>(
        &mut self,
        connection: &mut Connection<C>,
        exchange: &E,
    ) -> Result<E::Number, E::Error> {
        loop {
            let is_of_an_earlier_call = self.is_out(Step::Number);
            if !is_of_an_earlier_call {
                self.send(connection, Step::Number, exchange.number_request())
                    .await?;
            }
            let response = self.response().await.and_then(|answered| {
                if answered.in_time && connection.is_up_as(&answered.to) {
                    Ok(answered.body)
                } else {
                    Err(TransportError::request(NumberIsGone))
                }
            });
            match response {
                Err(error) if is_of_an_earlier_call => self.ask_again(error)?,
                response => match E::number_of(response?) {
                    Err(_) if is_of_an_earlier_call && self.asks_anew_once() => {}
                    number => return number,
                },
            }
        }
    }

    fn is_out(&self, step: Step) -> bool {
        self.out.as_ref().is_some_and(|(out, _)| *out == step)
    }

    /// The request of an earlier call ended with `error`: the exchange begins again, once, unless a
    /// time limit ended it.
    fn ask_again(&mut self, error: TransportError) -> Result<(), TransportError> {
        if !matches!(error, TransportError::TimedOut) && self.asks_anew_once() {
            Ok(())
        } else {
            Err(error)
        }
    }

    /// Whether the exchange may begin again: true one time.
    const fn asks_anew_once(&mut self) -> bool {
        !std::mem::replace(&mut self.asked_again, true)
    }

    async fn send(
        &mut self,
        connection: &mut Connection<C>,
        step: Step,
        request: C::Request,
    ) -> Result<(), TransportError> {
        self.out = Some((step, connection.send(request).await?));
        Ok(())
    }

    /// The response to the request that is out, which is out no more. A call dropped here leaves
    /// it.
    async fn response(&mut self) -> Result<Response<C::Response>, TransportError> {
        let Some((_, sent)) = self.out.as_mut() else {
            // Every caller sent a request before it.
            return Err(TransportError::UnexpectedResponse);
        };
        let ended = select! {
            // An answer that is there counts, also when a limit passed while nobody waited.
            biased;
            answered = sent.answered() => answered.map(|answered| Response {
                body: answered.response,
                to: answered.to,
                in_time: !sent.is_late(),
            }),
            () = &mut self.limit => Err(TransportError::TimedOut),
        };
        self.out = None;
        ended
    }
}
