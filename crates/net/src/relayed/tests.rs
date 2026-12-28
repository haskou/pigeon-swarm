// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the end of a circuit: what it counts, the byte at which it ends, the
//! moment at which it ends, and that both hold for an end that only waits. The clock is
//! paused. The numbers are written out here, not taken from the code under test.

use std::future::poll_fn;

use libp2p::{
    Transport as _,
    core::{
        Endpoint,
        transport::{
            DialOpts, ListenerId, MemoryTransport, PortUse, TransportEvent, memory::Channel,
        },
    },
    futures::{
        AsyncReadExt as _, AsyncWriteExt as _,
        future::{join, poll_immediate},
    },
};

use super::*;

const KIB: u64 = 1024;
/// The limits of the design.
const LIMITS: CircuitLimits = CircuitLimits {
    bytes: 128 * KIB,
    life: Duration::from_secs(30),
};

/// The other side of a circuit: bytes to read, and the bytes that were written to it.
#[derive(Default)]
struct Relay {
    to_read: Vec<u8>,
    written: Vec<u8>,
}

impl AsyncRead for Relay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let length = self.to_read.len().min(bytes.len());
        if length == 0 {
            return Poll::Pending;
        }
        bytes[..length].copy_from_slice(&self.to_read[..length]);
        self.to_read.drain(..length);
        Poll::Ready(Ok(length))
    }
}

impl AsyncWrite for Relay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A circuit from which `to_read` bytes come, with its counter.
fn circuit(to_read: u64, limits: CircuitLimits) -> (MeteredCircuit<Relay>, Arc<AtomicU64>) {
    let relayed_bytes = Arc::new(AtomicU64::new(0));
    let relay = Relay {
        to_read: vec![7; usize::try_from(to_read).unwrap()],
        written: Vec::new(),
    };
    let circuit = MeteredCircuit::new(relay, limits, Arc::clone(&relayed_bytes));
    (circuit, relayed_bytes)
}

/// Reads until the circuit has nothing more or fails: the bytes, and whether it failed.
async fn read_all(circuit: &mut MeteredCircuit<Relay>) -> (u64, bool) {
    let mut read = 0;
    let mut chunk = [0; 1000];
    while let Some(done) = poll_immediate(circuit.read(&mut chunk)).await {
        match done {
            Ok(length) if length > 0 => {
                read += length as u64;
                assert!(read <= 2 * LIMITS.bytes, "the circuit never ends");
            }
            Ok(_) | Err(_) => return (read, true),
        }
    }
    (read, false)
}

/// Writes `bytes` bytes: how many the circuit took, and whether it failed.
async fn write_all(circuit: &mut MeteredCircuit<Relay>, bytes: u64) -> (u64, bool) {
    let chunk = [9; 1000];
    let mut written = 0;
    while written < bytes {
        let length = usize::try_from((bytes - written).min(1000)).unwrap();
        match circuit.write(&chunk[..length]).await {
            Ok(length) if length > 0 => written += length as u64,
            Ok(_) | Err(_) => return (written, true),
        }
    }
    (written, false)
}

#[test]
fn a_node_lets_128_kibibytes_through_a_circuit_for_30_seconds_on_six_streams() {
    assert_eq!(CircuitLimits::default(), LIMITS);
    assert_eq!(CIRCUIT_STREAMS, 6);
    let yamux = format!("{:?}", circuit_yamux());
    assert!(yamux.contains("max_num_streams: 6,"), "{yamux}");
}

#[tokio::test(start_paused = true)]
async fn each_byte_is_counted_once_in_both_directions() {
    let (mut circuit, relayed_bytes) = circuit(1_234, LIMITS);
    assert_eq!(read_all(&mut circuit).await, (1_234, false));
    assert_eq!(relayed_bytes.load(Ordering::SeqCst), 1_234);

    assert_eq!(write_all(&mut circuit, 4_321).await, (4_321, false));
    circuit.flush().await.unwrap();

    assert_eq!(relayed_bytes.load(Ordering::SeqCst), 5_555);
}

#[tokio::test(start_paused = true)]
async fn the_last_byte_of_the_limit_passes_and_the_next_one_ends_the_circuit() {
    let limit = LIMITS.bytes;
    for (read, written) in [(limit, 0), (0, limit), (limit / 4, 3 * limit / 4)] {
        let (mut whole, relayed_bytes) = circuit(read, LIMITS);
        assert_eq!(read_all(&mut whole).await, (read, false));
        assert_eq!(write_all(&mut whole, written).await, (written, false));
        assert_eq!(relayed_bytes.load(Ordering::SeqCst), limit);
        assert_eq!(write_all(&mut whole, 1).await, (0, true), "one byte more");
        assert_eq!(whole.circuit.written.len() as u64, written);
    }

    let (mut more, relayed_bytes) = circuit(limit + 1, LIMITS);
    assert_eq!(read_all(&mut more).await, (limit, true), "one byte more");
    assert_eq!(relayed_bytes.load(Ordering::SeqCst), limit);
}

#[tokio::test(start_paused = true)]
async fn a_circuit_ends_after_its_life_in_a_task_that_only_waits() {
    let (mut circuit, _) = circuit(0, LIMITS);
    let begun = tokio::time::Instant::now();
    let mut byte = [0];

    // The limit of the test is far behind the life, and the paused clock jumps to it when
    // the circuit wakes nobody.
    let limit = Duration::from_secs(3_600);
    let ended = tokio::time::timeout(limit, circuit.read(&mut byte)).await;

    assert!(matches!(ended, Ok(Err(_))), "the read ended with {ended:?}");
    assert_eq!(begun.elapsed(), Duration::from_secs(30));
    assert!(circuit.write(&[1]).await.is_err(), "a write after the end");
    assert!(circuit.flush().await.is_err(), "a flush after the end");
}

#[tokio::test(start_paused = true)]
async fn traffic_does_not_make_the_life_of_a_circuit_longer() {
    let (mut circuit, _) = circuit(0, LIMITS);
    for second in 0..30 {
        let written = circuit.write(&[1]).await;
        assert!(written.is_ok(), "second {second}: {written:?}");
        tokio::time::advance(Duration::from_secs(1)).await;
    }

    assert!(circuit.write(&[1]).await.is_err(), "a write in second 30");
}

/// The two ends of a stream in memory.
async fn pipe() -> (Channel<Vec<u8>>, Channel<Vec<u8>>) {
    let mut transport = MemoryTransport::default();
    transport
        .listen_on(ListenerId::next(), "/memory/0".parse().unwrap())
        .unwrap();
    let event = poll_fn(|cx| Pin::new(&mut transport).poll(cx)).await;
    let TransportEvent::NewAddress { listen_addr, .. } = event else {
        panic!("{event:?}");
    };
    let options = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let dial = transport.dial(listen_addr, options).unwrap();
    let (near, event) = join(dial, poll_fn(|cx| Pin::new(&mut transport).poll(cx))).await;
    let TransportEvent::Incoming { upgrade, .. } = event else {
        panic!("{event:?}");
    };
    (near.unwrap(), upgrade.await.unwrap())
}

/// The result of `work`, which has a thread of its own: an end that never waits for the
/// other cannot be stopped from inside its task.
fn within_ten_seconds<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    let (sender, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = sender.send(runtime.block_on(work));
    });
    result
        .recv_timeout(Duration::from_secs(10))
        .expect("the two ends finish")
}

#[test]
fn both_ends_count_the_same_bytes_of_the_handshake_and_of_what_follows() {
    let counts = within_ten_seconds(counts_of_both_ends());
    assert_eq!(counts[0], counts[1]);
    // The two key shares of X25519MLKEM768 are 2 336 bytes, beside the 3 001 of this test.
    assert!(counts[0] > 5_337, "{counts:?}");
}

/// What each end counted of a handshake and of 3 001 bytes.
async fn counts_of_both_ends() -> [u64; 2] {
    let counter = || Arc::new(AtomicU64::new(0));
    let (near_count, far_count) = (counter(), counter());
    let end = |seed, count: &Arc<AtomicU64>| {
        let keypair = Keypair::ed25519_from_bytes([seed; 32]).unwrap();
        CircuitUpgrade::new(&keypair, LIMITS, Arc::clone(count)).unwrap()
    };
    let (near, far) = pipe().await;

    let (dialed, accepted) = join(
        end(1, &near_count).upgrade_outbound(near, "/tls/1.0.0"),
        end(2, &far_count).upgrade_inbound(far, "/tls/1.0.0"),
    )
    .await;
    let ((_, mut dialed), (_, mut accepted)) = (dialed.unwrap(), accepted.unwrap());
    let exchange = async {
        dialed.write_all(&[5; 3_000]).await.unwrap();
        dialed.flush().await.unwrap();
        let mut read = [0; 3_000];
        accepted.read_exact(&mut read).await.unwrap();
        accepted.write_all(&[6]).await.unwrap();
        accepted.flush().await.unwrap();
        dialed.read_exact(&mut read[..1]).await.unwrap();
    };
    exchange.await;

    [&near_count, &far_count].map(|count| count.load(Ordering::SeqCst))
}
