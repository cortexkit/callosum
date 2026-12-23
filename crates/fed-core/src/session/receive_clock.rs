//! The clock for waiting for an answer on a session.
//!
//! A session carries one frame after the other. While a long frame arrives, no
//! other answer can, so a wait that runs out in that time says nothing about
//! the peer: it may have answered long ago. The driver therefore notes when a
//! long frame arrives, and an [`AnswerDeadline`] doesn't count that time.
//!
//! A frame is long if it needs more than one record. Small frames never stop
//! the clock, so a peer that sends keepalives and notices but doesn't answer is
//! still given up in time.

use std::{future::Future, time::Duration};

use tokio::{
    sync::watch,
    time::{sleep_until, Instant},
};

/// How long the clock stands still after the last byte of a long frame, so that
/// the finished answer still reaches its caller.
const AFTER_LAST_BYTE: Duration = Duration::from_secs(1);

/// How long the next record of a long frame may take. After that the frame no
/// longer counts as arriving.
pub(super) const RECORD_GAP: Duration = Duration::from_secs(5);

/// The most time that one wait leaves out, however much arrives.
const LEFT_OUT_MAX: Duration = Duration::from_secs(10 * 60);

/// What the driver knows about long inbound frames.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Receiving {
    /// How long the clock has stood still before `stretch`.
    earlier: Duration,
    /// The latest time in which the clock stands still, from start to end. The
    /// end may lie in the future.
    stretch: Option<(Instant, Instant)>,
    /// When the last record of a long frame arrived.
    pub(super) last_record: Option<Instant>,
    /// Whether that frame is still incomplete.
    pub(super) in_frame: bool,
}

impl Receiving {
    /// How long the clock has stood still up to `now`.
    fn stood_still(&self, now: Instant) -> Duration {
        let latest = self.stretch.map_or(Duration::ZERO, |(start, end)| {
            end.min(now).saturating_duration_since(start)
        });
        self.earlier + latest
    }

    /// Let the clock stand still from `now` until `end`. True if it runs on
    /// earlier than it would have.
    fn stand_still(&mut self, now: Instant, end: Instant) -> bool {
        match &mut self.stretch {
            Some((_, planned)) if now <= *planned => {
                let sooner = end < *planned;
                *planned = end;
                sooner
            }
            _ => {
                self.earlier = self.stood_still(now);
                self.stretch = Some((now, end));
                false
            }
        }
    }
}

/// The driver's side of the clock.
pub(super) struct ReceiveMeter {
    clock: watch::Sender<Receiving>,
    /// A long frame has begun and isn't complete.
    in_frame: bool,
    /// Events the driver still has to hand over until the last long frame is
    /// with the session's owner.
    undelivered: usize,
    /// A long frame waits for memory on this device.
    held: bool,
}

impl ReceiveMeter {
    pub(super) fn new() -> Self {
        Self {
            clock: watch::channel(Receiving::default()).0,
            in_frame: false,
            undelivered: 0,
            held: false,
        }
    }

    pub(super) fn clock(&self) -> ReceiveClock {
        ReceiveClock(self.clock.subscribe())
    }

    /// Note what a record brought: whether it completed a frame, whether the
    /// frame it leaves unfinished needs another record, and how many events
    /// now wait to be handed over.
    pub(super) fn record(&mut self, completed: bool, needs_more: bool, events: usize) {
        if !self.in_frame && !needs_more {
            return;
        }
        if self.in_frame && completed {
            self.undelivered = events;
        }
        self.in_frame = needs_more || self.in_frame && !completed;
        // The driver has read again. `before_wait` finds out if it stops anew.
        self.held = false;
        let now = Instant::now();
        self.clock.send_if_modified(|clock| {
            clock.last_record = Some(now);
            clock.in_frame = self.in_frame;
            clock.stand_still(now, now + self.grace())
        });
    }

    /// Note that one event has been handed over.
    pub(super) fn delivered(&mut self) {
        self.undelivered = self.undelivered.saturating_sub(1);
    }

    /// Call once before each wait of the driver. `in_progress`: a frame is
    /// incomplete. `stopped`: the driver doesn't read now, because it waits for
    /// memory or for the session's owner. `full`: the owner's queue holds as
    /// many bytes as it may.
    ///
    /// A long frame that waits for this device isn't late because of the peer,
    /// so the clock stands still until the driver reads again.
    pub(super) fn before_wait(&mut self, in_progress: bool, stopped: bool, full: bool) {
        let ended = self.in_frame && !in_progress;
        self.in_frame &= in_progress;
        let held = stopped && (self.in_frame || self.undelivered > 0 || full);
        if held == self.held && !ended {
            return;
        }
        self.held = held;
        let now = Instant::now();
        let end = if held {
            super::far_future()
        } else {
            now + self.grace()
        };
        self.clock.send_if_modified(|clock| {
            clock.in_frame = self.in_frame;
            clock.stand_still(now, end)
        });
    }

    fn grace(&self) -> Duration {
        if self.in_frame {
            RECORD_GAP
        } else {
            AFTER_LAST_BYTE
        }
    }
}

impl Drop for ReceiveMeter {
    /// Nothing arrives after the driver has ended. What it has read may still
    /// be on its way to the caller.
    fn drop(&mut self) {
        let now = Instant::now();
        self.clock.send_if_modified(|clock| match clock.stretch {
            Some((_, end)) if end > now + AFTER_LAST_BYTE => {
                clock.stand_still(now, now + AFTER_LAST_BYTE)
            }
            _ => false,
        });
    }
}

/// Says how long the frames of one session have kept answers waiting. Get it
/// from [`SessionHandle::receive_clock`](super::SessionHandle::receive_clock).
#[derive(Clone, Debug)]
pub struct ReceiveClock(watch::Receiver<Receiving>);

impl ReceiveClock {
    pub(super) fn now(&mut self) -> Receiving {
        *self.0.borrow_and_update()
    }

    /// Wait until the clock runs on earlier than it said. Never returns once
    /// the driver has ended.
    pub(super) async fn sooner(&mut self) {
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The end of a wait for an answer that leaves out the time in which long
/// frames arrive.
///
/// Time doesn't count while a frame that needs more than one record is
/// arriving, whatever it belongs to, and for one second after its last byte. It
/// counts again once no record has come for 5 seconds. One wait leaves out 10
/// minutes at most.
#[derive(Clone, Debug)]
pub struct AnswerDeadline {
    /// The deadline if every moment counted.
    plain: Instant,
    clock: ReceiveClock,
    /// How long `clock` had stood still when this wait began to follow it.
    mark: Duration,
    /// Time left out on the clocks followed before.
    earlier: Duration,
}

impl AnswerDeadline {
    /// A wait that starts now and ends at `plain`, or later if long frames
    /// arrive on the session that `clock` belongs to.
    pub fn new(plain: Instant, clock: &ReceiveClock) -> Self {
        let mut clock = clock.clone();
        let mark = clock.now().stood_still(Instant::now());
        Self {
            plain,
            clock,
            mark,
            earlier: Duration::ZERO,
        }
    }

    /// Go on with the clock of another session, on which the answer is expected
    /// from now on. The time left out so far stays left out.
    pub fn follow(&mut self, clock: &ReceiveClock) {
        let earlier = self.left_out(self.clock.clone().now(), Instant::now());
        *self = Self {
            earlier,
            ..Self::new(self.plain, clock)
        };
    }

    fn left_out(&self, clock: Receiving, now: Instant) -> Duration {
        let here = clock.stood_still(now).saturating_sub(self.mark);
        (self.earlier + here).min(LEFT_OUT_MAX)
    }

    /// Whether the wait is over.
    pub fn has_passed(&self) -> bool {
        let now = Instant::now();
        self.plain + self.left_out(self.clock.clone().now(), now) <= now
    }

    /// Wait until the deadline has passed.
    pub async fn passed(&mut self) {
        loop {
            let now = Instant::now();
            let clock = self.clock.now();
            let left_out = self.left_out(clock, now);
            let end = self.plain + left_out;
            if end <= now {
                return;
            }
            let standing = clock.stretch.map_or(Duration::ZERO, |(_, until)| {
                until.saturating_duration_since(now)
            });
            // If the clock stands still for longer meanwhile, the next turn of
            // the loop finds that out.
            tokio::select! {
                () = sleep_until(end + standing.min(LEFT_OUT_MAX - left_out)) => {}
                () = self.clock.sooner() => {}
            }
        }
    }

    /// Wait for `answer`, or give up when the deadline has passed.
    pub async fn limit<T>(&mut self, answer: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            answer = answer => Some(answer),
            () = self.passed() => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::sleep;

    const PATIENCE: Duration = Duration::from_secs(20);

    fn secs(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// Start a wait of [`PATIENCE`]; the task returns how long it lasted.
    fn wait(meter: &ReceiveMeter) -> tokio::task::JoinHandle<Duration> {
        let start = Instant::now();
        let mut deadline = AnswerDeadline::new(start + PATIENCE, &meter.clock());
        tokio::spawn(async move {
            deadline.passed().await;
            assert!(deadline.has_passed());
            start.elapsed()
        })
    }

    /// Timers have a resolution of one millisecond.
    fn assert_lasted(actual: Duration, expected: Duration) {
        assert!(
            actual >= expected && actual <= expected + Duration::from_millis(5),
            "lasted {actual:?} instead of {expected:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_leaves_out_a_long_frame_and_one_second_after_it() {
        let mut meter = ReceiveMeter::new();
        let waited = wait(&meter);
        sleep(secs(19)).await;
        for _ in 0..30 {
            meter.record(false, true, 0);
            sleep(secs(1)).await;
        }
        meter.record(true, false, 0);
        // The frame took 30 s.
        assert_lasted(waited.await.unwrap(), PATIENCE + secs(30) + AFTER_LAST_BYTE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_that_stops_arriving_stops_counting_as_one() {
        let mut meter = ReceiveMeter::new();
        let waited = wait(&meter);
        meter.record(false, true, 0);
        sleep(secs(2)).await;
        meter.record(false, true, 0);
        assert_lasted(waited.await.unwrap(), PATIENCE + secs(2) + RECORD_GAP);
    }

    #[tokio::test(start_paused = true)]
    async fn small_frames_leave_the_clock_running() {
        let mut meter = ReceiveMeter::new();
        let waited = wait(&meter);
        while !waited.is_finished() {
            meter.record(true, false, 1);
            meter.before_wait(false, true, false);
            meter.delivered();
            meter.before_wait(false, false, false);
            sleep(Duration::from_millis(500)).await;
        }
        assert_lasted(waited.await.unwrap(), PATIENCE);
    }

    #[tokio::test(start_paused = true)]
    async fn one_wait_leaves_out_ten_minutes_at_most() {
        let mut meter = ReceiveMeter::new();
        let early = wait(&meter);
        sleep(secs(10)).await;
        let mut late = None;
        while !early.is_finished() {
            meter.record(false, true, 0);
            sleep(secs(4)).await;
            late.get_or_insert_with(|| wait(&meter));
        }
        assert_lasted(early.await.unwrap(), PATIENCE + secs(600));
        // Each wait has its own ten minutes.
        assert!(!late.unwrap().is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_goes_on_with_the_clock_of_the_next_session() {
        let start = Instant::now();
        let mut first = ReceiveMeter::new();
        let mut deadline = AnswerDeadline::new(start + PATIENCE, &first.clock());
        first.record(false, true, 0);
        sleep(secs(3)).await;
        drop(first);
        sleep(secs(10)).await;
        // The first session left out 3 s and the second after its driver ended.
        let mut second = ReceiveMeter::new();
        second.record(false, true, 0);
        sleep(secs(4)).await;
        deadline.follow(&second.clock());
        sleep(secs(1)).await;
        second.record(true, false, 0);
        deadline.passed().await;
        assert_lasted(
            start.elapsed(),
            PATIENCE + secs(3) + AFTER_LAST_BYTE + secs(1) + AFTER_LAST_BYTE,
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_frame_keeps_the_clock_still_until_it_is_handed_over() {
        let mut meter = ReceiveMeter::new();
        let waited = wait(&meter);
        meter.record(false, true, 0);
        meter.record(true, false, 2);
        meter.before_wait(false, true, false);
        sleep(secs(40)).await;
        meter.delivered();
        meter.before_wait(false, true, false);
        sleep(secs(40)).await;
        meter.delivered();
        meter.before_wait(false, false, false);
        assert_lasted(waited.await.unwrap(), PATIENCE + secs(80) + AFTER_LAST_BYTE);
    }
}
