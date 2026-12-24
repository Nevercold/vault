use vault_state::Id;

use crate::Error;

const MAX_MILLIS: u64 = (1 << 48) - 1;
const MAX_COUNTER: u64 = (1 << 32) - 1;
/// How far a clock may be ahead of the local time, in milliseconds. Devices
/// follow later clocks, so another member could otherwise use up all of them.
const MAX_DRIFT: u64 = 24 * 60 * 60 * 1000;

/// Hybrid logical clock. The field order defines the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Clock {
    pub millis: u64,
    pub counter: u64,
    pub device_id: Id,
}

impl Clock {
    pub(crate) fn check(self) -> Result<Clock, Error> {
        if self.millis > MAX_MILLIS || self.counter > MAX_COUNTER {
            return Err(Error::Clock);
        }
        Ok(self)
    }

    pub(crate) fn is_plausible(&self, now_millis: u64) -> bool {
        self.millis <= now_millis.saturating_add(MAX_DRIFT)
    }
}

/// Creates clocks for the writes of one device.
#[derive(Debug, Clone)]
pub struct ClockSource {
    device_id: Id,
    millis: u64,
    counter: u64,
}

impl ClockSource {
    pub fn new(device_id: Id) -> Self {
        ClockSource {
            device_id,
            millis: 0,
            counter: 0,
        }
    }

    /// Has to be called for every item received or loaded. Ignores clocks that
    /// are too far ahead.
    pub fn observe(&mut self, clock: &Clock, now_millis: u64) {
        if clock.is_plausible(now_millis) {
            (self.millis, self.counter) =
                (self.millis, self.counter).max((clock.millis, clock.counter));
        }
    }

    pub fn tick(&mut self, now_millis: u64) -> Result<Clock, Error> {
        (self.millis, self.counter) = if now_millis > self.millis {
            (now_millis, 0)
        } else if self.counter < MAX_COUNTER {
            (self.millis, self.counter + 1)
        } else {
            (self.millis.saturating_add(1), 0)
        };
        Clock {
            millis: self.millis,
            counter: self.counter,
            device_id: self.device_id,
        }
        .check()
    }
}
