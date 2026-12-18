//! Notices when this process wakes from a VM suspend, so warehouse pools can be dropped and
//! reopened instead of reusing sockets that slept.
//!
//! A suspended VM (a cloud machine suspended while idle) stops its monotonic
//! clock: [`Instant`] does not advance while the machine sleeps, but the wall clock is right
//! again the moment it wakes. Idle timeouts measured in `Instant` never fire for a socket that
//! slept for hours, while the NAT on its path has long forgotten it, so the first write hangs
//! until TCP gives up. A [`Detector`] compares the two clocks each time it is asked: when the
//! wall clock moved further than the monotonic clock since the last look, the process slept.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// How much further the wall clock must run than the monotonic clock to count as a suspend.
/// Above any clock step NTP makes on a healthy machine; a false alarm only costs fresh
/// connections.
pub const SUSPEND_THRESHOLD: Duration = Duration::from_secs(10);

/// The detector for this process.
pub static PROCESS: Detector = Detector::new(SUSPEND_THRESHOLD);

/// Watches the gap between the wall clock and the monotonic clock.
#[derive(Debug)]
pub struct Detector {
    threshold: Duration,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    last_look: Option<(SystemTime, Instant)>,
    woke_at: Option<Instant>,
}

impl Detector {
    /// A detector that counts a suspend when the wall clock outruns the monotonic clock by more
    /// than `threshold` between two looks.
    pub const fn new(threshold: Duration) -> Self {
        Self {
            threshold,
            state: Mutex::new(State {
                last_look: None,
                woke_at: None,
            }),
        }
    }

    /// Looks at both clocks now and returns when the process last woke, if it ever did.
    ///
    /// Call it once when a pool cache is made: a suspend before the first look goes unseen.
    pub fn check(&self) -> Option<Instant> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // WHY: read the clocks under the lock, so two callers never record looks out of order.
        state.look(SystemTime::now(), Instant::now(), self.threshold)
    }

    /// [`Detector::check`] with the clocks given, for tests.
    pub fn observe(&self, wall: SystemTime, mono: Instant) -> Option<Instant> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.look(wall, mono, self.threshold)
    }
}

impl State {
    fn look(&mut self, wall: SystemTime, mono: Instant, threshold: Duration) -> Option<Instant> {
        if let Some((last_wall, last_mono)) = self.last_look {
            // WHY: a wall clock stepped backwards reads as no time passed, never as a suspend.
            let wall_gap = wall.duration_since(last_wall).unwrap_or_default();
            let mono_gap = mono.saturating_duration_since(last_mono);
            if wall_gap.saturating_sub(mono_gap) > threshold {
                self.woke_at = Some(mono);
            }
        }
        self.last_look = Some((wall, mono));
        self.woke_at
    }
}
