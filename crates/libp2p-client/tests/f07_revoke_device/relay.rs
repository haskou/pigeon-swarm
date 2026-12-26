// SPDX-License-Identifier: AGPL-3.0-only
//! A TCP relay in front of one node: the traffic between the devices and the
//! node, in both directions, as the bytes that cross the loopback address. The
//! devices dial the relay, which dials the node, so the libp2p handshake runs
//! end to end through it and the relay sees only what a wire tap would: the
//! encrypted stream. The canary scan reads these bytes (the place "traffic" of
//! spec section 7.3).
//!
//! The relay uses blocking sockets and threads of its own, one for each direction of a
//! connection and one that holds back what the node sends. Only the last one has a runtime, for its
//! timer.
//!
//! [`Relay::slow_down`] makes it a slow line from then on, for what the node sends.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use pigeon_crypto::{clock::Timer as _, local_protection::MonotonicClock as _};
use pigeon_platform::{monotonic::SuspendCountingClock, timer::TokioTimer};

/// The bytes read per call.
const CHUNK: usize = 16 * 1024;

/// How slow the way from the node to the devices is.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slowness {
    /// Each byte arrives this much later than it was sent. Bytes on their way do not wait for each
    /// other, so an answer in many pieces is as late as one in a single piece.
    pub delay: Duration,
    /// The bytes that pass in a second, for all connections together; `None` has no limit.
    pub bytes_per_second: Option<u32>,
}

/// The one line from the node to the devices, shared by the connections.
#[derive(Default)]
struct Line {
    slowness: Slowness,
    /// When the last byte that was sent has passed the limit of the line.
    free_at: Duration,
    /// The bytes that arrived at the devices.
    arrived: usize,
}

impl Line {
    /// When `bytes` that the node sends at `now` arrive.
    fn arrival(&mut self, now: Duration, bytes: usize) -> Duration {
        let passing = self
            .slowness
            .bytes_per_second
            .map_or(Duration::ZERO, |rate| {
                Duration::from_secs(1) * u32::try_from(bytes).unwrap() / rate
            });
        self.free_at = self.free_at.max(now) + passing;
        self.free_at + self.slowness.delay
    }
}

/// A relay in front of a node: its address, every byte that crossed it, and its connections.
pub struct Relay {
    address: String,
    loopback: String,
    captured: Arc<Mutex<Vec<u8>>>,
    stopped: Arc<AtomicBool>,
    open: Arc<AtomicUsize>,
    taken: Arc<AtomicUsize>,
    line: Arc<Mutex<Line>>,
}

/// One connection through the relay, counted until both of its directions ended.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(open: &Arc<AtomicUsize>) -> Arc<Self> {
        open.fetch_add(1, Ordering::SeqCst);
        Arc::new(Self(Arc::clone(open)))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Relay {
    /// A relay in front of the node at `node_address`
    /// (`/ip4/127.0.0.1/tcp/<port>/p2p/<peer-id>`).
    pub fn in_front_of(node_address: &str) -> Self {
        let (prefix, rest) = node_address
            .split_once("/tcp/")
            .expect("a loopback tcp address");
        let (port, peer) = rest.split_once('/').expect("an address with a peer id");
        let upstream = format!("127.0.0.1:{port}");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let own_port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let open = Arc::new(AtomicUsize::new(0));
        let (taken, line) = (Arc::default(), Arc::default());
        let accepting = Accepting {
            captured: Arc::clone(&captured),
            stopped: Arc::clone(&stopped),
            open: Arc::clone(&open),
            taken: Arc::clone(&taken),
            line: Arc::clone(&line),
        };
        thread::spawn(move || accepting.run(&listener, &upstream));
        Self {
            address: format!("{prefix}/tcp/{own_port}/{peer}"),
            loopback: format!("127.0.0.1:{own_port}"),
            captured,
            stopped,
            open,
            taken,
            line,
        }
    }

    /// What the node sends from now on arrives as late as `slowness` says; the default is a line
    /// with no delay and no limit. What is on its way already keeps its time.
    pub fn slow_down(&self, slowness: Slowness) {
        self.line.lock().unwrap().slowness = slowness;
    }

    /// The bytes of the node that arrived at the devices so far.
    pub fn arrived(&self) -> usize {
        self.line.lock().unwrap().arrived
    }

    /// How many connections the relay took so far, the ones that ended included.
    pub fn taken_connections(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }

    /// The address the devices dial.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Every byte that crossed the relay so far, both directions.
    pub fn captured(&self) -> Vec<u8> {
        self.captured.lock().unwrap().clone()
    }

    /// How many connections through the relay are open now.
    pub fn open_connections(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wakes the accept call so that the thread sees the flag.
        let _ = TcpStream::connect(&self.loopback);
    }
}

/// What the thread that takes the connections shares with the [`Relay`].
struct Accepting {
    captured: Arc<Mutex<Vec<u8>>>,
    stopped: Arc<AtomicBool>,
    open: Arc<AtomicUsize>,
    taken: Arc<AtomicUsize>,
    line: Arc<Mutex<Line>>,
}

impl Accepting {
    fn run(&self, listener: &TcpListener, upstream: &str) {
        while let Ok((client, _)) = listener.accept() {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            let Ok(node) = TcpStream::connect(upstream) else {
                continue;
            };
            // Small writes of the handshake go out at once: with Nagle's delay and the delayed
            // acknowledgement of the peer every small frame waits 40 ms, as the libp2p sockets of
            // the node and the devices (`nodelay`) do not.
            let _ = client.set_nodelay(true);
            let _ = node.set_nodelay(true);
            let (Ok(client_other), Ok(node_other)) = (client.try_clone(), node.try_clone()) else {
                continue;
            };
            self.taken.fetch_add(1, Ordering::SeqCst);
            let one = Counted::new(&self.open);
            let (log, counted) = (Arc::clone(&self.captured), Arc::clone(&one));
            thread::spawn(move || {
                copy_capturing(client, node_other, &log);
                drop(counted);
            });
            let (log, line) = (Arc::clone(&self.captured), Arc::clone(&self.line));
            thread::spawn(move || {
                copy_over_the_line(node, client_other, &log, &line);
                drop(one);
            });
        }
    }
}

/// Copies what `from` sends to `to` until one of them ends, then ends both.
fn copy_capturing(mut from: TcpStream, mut to: TcpStream, captured: &Mutex<Vec<u8>>) {
    let mut buffer = vec![0_u8; CHUNK];
    while let Ok(read @ 1..) = from.read(&mut buffer) {
        captured.lock().unwrap().extend_from_slice(&buffer[..read]);
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}

/// [`copy_capturing`] from the node to a device, each piece at the time `line` gives it. The node
/// is read at once, as by a line that holds what is on its way.
fn copy_over_the_line(
    mut node: TcpStream,
    mut device: TcpStream,
    captured: &Mutex<Vec<u8>>,
    line: &Arc<Mutex<Line>>,
) {
    let clock = SuspendCountingClock::process();
    let (sent, on_the_way) = mpsc::channel::<(Duration, Vec<u8>)>();
    let (writing, both) = (Arc::clone(line), node.try_clone().unwrap());
    let writer = thread::spawn(move || {
        let clock = SuspendCountingClock::process();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        for (arrival, piece) in on_the_way {
            runtime.block_on(TokioTimer.sleep(arrival.saturating_sub(clock.now())));
            if device.write_all(&piece).is_err() {
                break;
            }
            writing.lock().unwrap().arrived += piece.len();
        }
        let _ = device.shutdown(Shutdown::Both);
        let _ = both.shutdown(Shutdown::Both);
    });
    let mut buffer = vec![0_u8; CHUNK];
    while let Ok(read @ 1..) = node.read(&mut buffer) {
        captured.lock().unwrap().extend_from_slice(&buffer[..read]);
        let arrival = line.lock().unwrap().arrival(clock.now(), read);
        if sent.send((arrival, buffer[..read].to_vec())).is_err() {
            break;
        }
    }
    drop(sent);
    let _ = writer.join();
}
