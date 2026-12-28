// SPDX-License-Identifier: AGPL-3.0-only
//! The joiner: what it copies, what it keeps in memory, and each way a path ends
//! at the forwarder.

use std::time::Duration;

use libp2p::futures::{
    AsyncReadExt as _, AsyncWriteExt as _,
    future::{join, join3},
};
use tokio::time::{Instant, sleep, timeout};

use super::{
    super::{JoinLimits, PathEnd, PathMeter, join as join_hops},
    pipe::{End, WINDOW, Watch, pipe},
};

const LIMITS: JoinLimits = JoinLimits {
    bytes: 1 << 20,
    life: Duration::from_secs(600),
    idle: Duration::from_secs(30),
};

/// A guard of the paused clock, above every limit of a path.
const GUARD: Duration = Duration::from_secs(3600);

/// The bytes of a day, and the count of what was passed on.
struct Day {
    left: u64,
    passed_on: u64,
}

impl Day {
    const fn of(left: u64) -> Self {
        Self { left, passed_on: 0 }
    }
}

impl PathMeter for Day {
    fn take(&mut self, wanted: u64) -> u64 {
        let taken = wanted.min(self.left);
        self.left -= taken;
        taken
    }

    fn passed_on(&mut self, bytes: u64) {
        self.passed_on += bytes;
    }
}

/// The two hops of a forwarder, and the ends of requester and target.
struct Hops {
    requester: End,
    target: End,
    near: End,
    far: End,
}

impl Hops {
    fn new(room: usize) -> Self {
        let (requester, near) = pipe(room);
        let (target, far) = pipe(room);
        Self {
            requester,
            target,
            near,
            far,
        }
    }

    /// The forwarder's ends, as the test sees them.
    fn watches(&self) -> (Watch, Watch) {
        (self.near.watch(), self.far.watch())
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..=250_u8)
        .map(|byte| byte ^ seed)
        .cycle()
        .take(len)
        .collect()
}

/// Joins the hops until the path ends.
async fn run(near: End, far: End, limits: &JoinLimits, day: &mut Day) -> PathEnd {
    let ended = timeout(GUARD, join_hops(near, far, limits, day)).await;
    ended.expect("a path that ends")
}

async fn write(stream: &mut End, bytes: &[u8]) {
    // The other side may end first: what arrived is what counts.
    let _ = stream.write_all(bytes).await;
}

async fn read_to_end(stream: &mut End) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    bytes
}

#[tokio::test(start_paused = true)]
async fn both_directions_arrive_in_order_and_each_byte_counts_once() {
    let hops = Hops::new(1000);
    let (forth, back) = (pattern(70_000, 0), pattern(90_001, 0xff));
    let mut day = Day::of(u64::MAX);
    let (mut from_target, mut to_target) = hops.requester.split();
    let (mut from_requester, mut to_requester) = hops.target.split();
    let ends = async {
        let mut at_target = vec![0; forth.len()];
        let mut at_requester = vec![0; back.len()];
        let writes = join(to_target.write_all(&forth), to_requester.write_all(&back));
        let reads = join(
            from_requester.read_exact(&mut at_target),
            from_target.read_exact(&mut at_requester),
        );
        // Neither end waits for the other to finish first.
        let whole = timeout(Duration::from_secs(1), join(writes, reads)).await;
        drop((from_target, to_target));
        (whole.is_ok(), at_target == forth, at_requester == back)
    };

    let (arrived, end) = join(ends, run(hops.near, hops.far, &LIMITS, &mut day)).await;

    assert_eq!(arrived, (true, true, true));
    assert_eq!(end, PathEnd::HopClosed);
    assert_eq!(day.passed_on, 160_001);
}

#[tokio::test(start_paused = true)]
async fn when_one_hop_closes_the_other_gets_what_was_sent_and_then_its_end() {
    for requester_closes in [true, false] {
        let hops = Hops::new(WINDOW);
        let (mut closes, mut stays) = if requester_closes {
            (hops.requester, hops.target)
        } else {
            (hops.target, hops.requester)
        };
        write(&mut closes, b"the last bytes").await;
        drop(closes);
        let mut day = Day::of(u64::MAX);
        let start = Instant::now();

        let ended = run(hops.near, hops.far, &LIMITS, &mut day);
        let (end, seen) = join(ended, read_to_end(&mut stays)).await;

        assert_eq!(seen, b"the last bytes", "{requester_closes}");
        assert_eq!(end, PathEnd::HopClosed);
        assert_eq!(start.elapsed(), Duration::ZERO, "a closed hop ends at once");
    }
}

/// Passes `forth` and `back` bytes on: what arrived, and how the path ended.
async fn passed(limits: &JoinLimits, day: &mut Day, forth: usize, back: usize) -> (u64, PathEnd) {
    let mut hops = Hops::new(WINDOW);
    write(&mut hops.requester, &pattern(forth, 1)).await;
    write(&mut hops.target, &pattern(back, 2)).await;
    let ended = run(hops.near, hops.far, limits, day);
    let (requester, target) = (&mut hops.requester, &mut hops.target);
    let (end, near, far) = join3(ended, read_to_end(requester), read_to_end(target)).await;
    ((near.len() + far.len()) as u64, end)
}

#[tokio::test(start_paused = true)]
async fn a_path_carries_its_bytes_in_both_directions_together_and_not_one_more() {
    let limits = JoinLimits {
        bytes: 100_000,
        ..LIMITS
    };
    for (forth, back) in [(100_001, 0), (0, 100_001), (40_000, 60_001)] {
        let mut day = Day::of(u64::MAX);
        let (arrived, end) = passed(&limits, &mut day, forth, back).await;
        assert_eq!((arrived, end), (100_000, PathEnd::PathBytes));
        assert_eq!(day.passed_on, 100_000);
    }
    // One byte less, and the path is only idle.
    let mut day = Day::of(u64::MAX);
    let (arrived, end) = passed(&limits, &mut day, 99_999, 0).await;
    assert_eq!((arrived, end), (99_999, PathEnd::Idle));
}

#[tokio::test(start_paused = true)]
async fn a_path_closes_when_the_bytes_of_the_day_are_used_up() {
    for (forth, back) in [(70_001, 0), (0, 70_001), (30_000, 40_001)] {
        let mut day = Day::of(70_000);
        let (arrived, end) = passed(&LIMITS, &mut day, forth, back).await;
        assert_eq!((arrived, end), (70_000, PathEnd::DayBytes));
        assert_eq!((day.left, day.passed_on), (0, 70_000));
    }
}

#[tokio::test(start_paused = true)]
async fn a_path_without_a_byte_ends_after_30_seconds_and_any_byte_starts_them_again() {
    for from_requester in [true, false] {
        let mut hops = Hops::new(WINDOW);
        let mut day = Day::of(u64::MAX);
        let start = Instant::now();
        let single = async {
            for _ in 0..3 {
                sleep(Duration::from_secs(29)).await;
                let end = if from_requester {
                    &mut hops.requester
                } else {
                    &mut hops.target
                };
                write(end, &[7]).await;
            }
        };
        let ((), end) = join(single, run(hops.near, hops.far, &LIMITS, &mut day)).await;
        assert_eq!(end, PathEnd::Idle, "{from_requester}");
        assert_eq!(start.elapsed().as_secs(), 3 * 29 + 30);
    }
}

#[tokio::test(start_paused = true)]
async fn a_path_ends_after_its_life_also_while_it_carries_bytes() {
    let mut hops = Hops::new(WINDOW);
    let mut day = Day::of(u64::MAX);
    let start = Instant::now();
    let busy = async {
        for _ in 0..62 {
            sleep(Duration::from_secs(10)).await;
            write(&mut hops.requester, &[7]).await;
        }
    };
    let ended = async {
        let end = run(hops.near, hops.far, &LIMITS, &mut day).await;
        (end, start.elapsed().as_secs())
    };
    let ((), ended) = join(busy, ended).await;
    assert_eq!(ended, (PathEnd::TooOld, 600));
}

/// The memory of a path: a reader that takes nothing leaves the forwarder with
/// one buffer, and the sender waits.
#[tokio::test(start_paused = true)]
async fn a_reader_that_takes_nothing_leaves_64_kib_in_memory_until_the_path_is_idle() {
    for requester_stalls in [true, false] {
        let hops = Hops::new(1000);
        let (near, far) = hops.watches();
        let (_stalls, mut sends, reads_from, writes_to) = if requester_stalls {
            (hops.requester, hops.target, far, near)
        } else {
            (hops.target, hops.requester, near, far)
        };
        let mut day = Day::of(u64::MAX);
        let start = Instant::now();
        let bytes = pattern(500_000, 3);

        let ended = run(hops.near, hops.far, &LIMITS, &mut day);
        let ((), end) = join(write(&mut sends, &bytes), ended).await;

        assert_eq!(writes_to.written().len(), 1000, "the room of the reader");
        let kept = reads_from.read() - writes_to.written().len();
        assert!(kept <= 65_536, "{kept} bytes in memory");
        assert_eq!((end, start.elapsed().as_secs()), (PathEnd::Idle, 30));
        assert_eq!(day.passed_on, 1000, "what was not written does not count");
    }
}

/// An accepted stream of a node ends without progress. Blocks go one way, and
/// the hop that only takes them has to stay.
#[tokio::test(start_paused = true)]
async fn bytes_in_one_direction_are_progress_of_both_hops() {
    for from_requester in [true, false] {
        let mut hops = Hops::new(WINDOW);
        let (near, far) = hops.watches();
        let mut day = Day::of(u64::MAX);
        let sender = if from_requester {
            &mut hops.requester
        } else {
            &mut hops.target
        };
        write(sender, &[7]).await;
        run(hops.near, hops.far, &LIMITS, &mut day).await;
        let reported = (near.progress() > 0, far.progress() > 0);
        assert_eq!(reported, (true, true), "{from_requester}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_path_closes_both_hops() {
    let hops = Hops::new(WINDOW);
    let (near, far) = hops.watches();
    let start = Instant::now();
    let end = run(hops.near, hops.far, &LIMITS, &mut Day::of(1)).await;
    assert_eq!((end, start.elapsed().as_secs()), (PathEnd::Idle, 30));
    assert!(near.is_closed() && far.is_closed());
}
