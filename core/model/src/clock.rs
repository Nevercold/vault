use vault_state::Id;

use crate::Error;

const MAX_MILLIS: u64 = (1 << 48) - 1;
const MAX_COUNTER: u64 = (1 << 32) - 1;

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

    /// Has to be called for every item received or loaded.
    pub fn observe(&mut self, clock: &Clock) {
        (self.millis, self.counter) =
            (self.millis, self.counter).max((clock.millis, clock.counter));
    }

    pub fn tick(&mut self, now_millis: u64) -> Result<Clock, Error> {
        let clock = Clock {
            millis: now_millis.max(self.millis),
            counter: if now_millis > self.millis {
                0
            } else {
                self.counter + 1
            },
            device_id: self.device_id,
        }
        .check()?;
        self.observe(&clock);
        Ok(clock)
    }
}
