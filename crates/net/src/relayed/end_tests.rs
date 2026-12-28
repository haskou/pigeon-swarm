// SPDX-License-Identifier: AGPL-3.0-only
//! What is left of a circuit that is over: nothing. The relay that carries it is a stranger,
//! so an end that waits for the relay has to stop waiting. The clock is paused.

use libp2p::futures::{AsyncReadExt as _, AsyncWriteExt as _, io::Cursor};

use super::*;

const LIMITS: CircuitLimits = CircuitLimits {
    bytes: 4,
    life: Duration::from_secs(30),
};

/// A relay that says nothing and takes nothing.
struct Stalled;

impl AsyncRead for Stalled {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

impl AsyncWrite for Stalled {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// A circuit from which `bytes` come and then its end.
fn circuit(bytes: usize) -> MeteredCircuit<Cursor<Vec<u8>>> {
    MeteredCircuit::new(Cursor::new(vec![7; bytes]), LIMITS, Arc::default())
}

/// The kind of the error in `done`, `None` when it went well.
fn kind<T>(done: io::Result<T>) -> Option<io::ErrorKind> {
    done.err().map(|error| error.kind())
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_stream_behind_the_last_allowed_byte_is_no_error() {
    let mut read = Vec::new();

    // One byte more than there is, so that a circuit without an end does not read for ever.
    let ended = circuit(4).take(5).read_to_end(&mut read).await;

    assert_eq!((ended.ok(), read.len()), (Some(4), 4));
}

#[tokio::test(start_paused = true)]
async fn a_circuit_that_passed_its_limit_does_nothing_more() {
    let over = Some(io::ErrorKind::QuotaExceeded);
    for reads in [true, false] {
        let mut circuit = circuit(5);
        circuit.read_exact(&mut [0; 4]).await.unwrap();
        let ended = if reads {
            circuit.read(&mut [0]).await
        } else {
            circuit.write(&[0]).await
        };
        assert_eq!(kind(ended), over, "reads: {reads}");

        assert_eq!(kind(circuit.read(&mut [0]).await), over, "reads: {reads}");
        assert_eq!(kind(circuit.write(&[0]).await), over, "reads: {reads}");
        assert_eq!(kind(circuit.flush().await), over, "reads: {reads}");
        assert_eq!(kind(circuit.close().await), over, "reads: {reads}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_nothing_holds_no_end_beyond_the_life_of_the_circuit() {
    for step in ["write", "flush", "close"] {
        let mut circuit = MeteredCircuit::new(Stalled, LIMITS, Arc::default());
        let begun = tokio::time::Instant::now();
        let work = async {
            match step {
                "write" => circuit.write(&[0]).await.map(|_| ()),
                "flush" => circuit.flush().await,
                _ => circuit.close().await,
            }
        };

        let ended = tokio::time::timeout(Duration::from_secs(3_600), work).await;

        let ended = ended.expect("it waits for the relay");
        assert_eq!(kind(ended), Some(io::ErrorKind::TimedOut), "{step}");
        assert_eq!(begun.elapsed(), LIMITS.life, "{step}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_open_circuit_flushes_and_closes() {
    let mut circuit = circuit(0);

    assert!(circuit.flush().await.is_ok());
    assert!(circuit.close().await.is_ok());
}
