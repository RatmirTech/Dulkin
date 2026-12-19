//! Anti-replay filter for the data plane.
//!
//! UDP delivers out of order, so packets are accepted inside a sliding window instead of
//! strictly by sequence number, in the same way IPsec and WireGuard do it.

pub const WINDOW: u64 = 128;

#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    top: u64,
    seen: [u64; 2],
    started: bool,
}

impl ReplayWindow {
    /// Returns `true` the first time `seq` is seen within the window.
    pub fn check_and_insert(&mut self, seq: u64) -> bool {
        if !self.started {
            self.started = true;
            self.top = seq;
            self.seen = [0; 2];
            return true;
        }
        match seq.cmp(&self.top) {
            std::cmp::Ordering::Greater => {
                let shift = (seq - self.top).min(WINDOW);
                self.shift_left(shift as u32);
                if shift < WINDOW {
                    self.set(shift as u32 - 1);
                }
                self.top = seq;
                true
            }
            std::cmp::Ordering::Less => {
                let back = self.top - seq - 1;
                if back >= WINDOW || self.get(back as u32) {
                    return false;
                }
                self.set(back as u32);
                true
            }
            std::cmp::Ordering::Equal => false,
        }
    }

    fn set(&mut self, index: u32) {
        if index < 64 {
            self.seen[0] |= 1 << index;
        } else {
            self.seen[1] |= 1 << (index - 64);
        }
    }

    fn get(&self, index: u32) -> bool {
        if index < 64 {
            self.seen[0] >> index & 1 == 1
        } else {
            self.seen[1] >> (index - 64) & 1 == 1
        }
    }

    fn shift_left(&mut self, n: u32) {
        let bits = u128::from(self.seen[1]) << 64 | u128::from(self.seen[0]);
        let bits = if n >= 128 { 0 } else { bits << n };
        self.seen = [bits as u64, (bits >> 64) as u64];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_traffic_is_accepted_once() {
        let mut window = ReplayWindow::default();
        for seq in 0..10 {
            assert!(window.check_and_insert(seq));
        }
        for seq in 0..10 {
            assert!(!window.check_and_insert(seq));
        }
    }

    #[test]
    fn reordered_traffic_inside_the_window_is_accepted() {
        let mut window = ReplayWindow::default();
        assert!(window.check_and_insert(100));
        assert!(window.check_and_insert(104));
        assert!(window.check_and_insert(102));
        assert!(window.check_and_insert(101));
        assert!(!window.check_and_insert(102));
        assert!(window.check_and_insert(227));
        assert!(!window.check_and_insert(98));
        assert!(!window.check_and_insert(100));
    }

    #[test]
    fn old_and_replayed_packets_are_refused() {
        let mut window = ReplayWindow::default();
        assert!(window.check_and_insert(1));
        assert!(window.check_and_insert(WINDOW + 2));
        assert!(!window.check_and_insert(1));
        assert!(window.check_and_insert(WINDOW + 1));
        assert!(window.check_and_insert(u64::MAX));
        assert!(!window.check_and_insert(0));
        assert!(!window.check_and_insert(u64::MAX));
    }
}
