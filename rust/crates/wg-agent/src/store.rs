//! The agent keeps the last events in memory, each with a sequence number, so a client
//! can ask "events after number N" and never miss or repeat one.

use serde::Serialize;
use std::collections::VecDeque;
use wg_guard::GuardEvent;

pub const KEEP: usize = 1000;

#[derive(Debug, Clone, Serialize)]
pub struct Stored {
    pub seq: u64,
    #[serde(flatten)]
    pub event: GuardEvent,
}

#[derive(Debug, Default)]
pub struct EventStore {
    next: u64,
    events: VecDeque<Stored>,
    pub alerts_total: u64,
    pub last_alert: Option<Stored>,
}

/// Info events are routine; everything else is an alert.
pub fn is_alert(kind: &str) -> bool {
    kind != "info"
}

impl EventStore {
    pub fn push(&mut self, event: GuardEvent) -> u64 {
        self.next += 1;
        let s = Stored {
            seq: self.next,
            event,
        };
        if is_alert(s.event.kind) {
            self.alerts_total += 1;
            self.last_alert = Some(s.clone());
        }
        self.events.push_back(s);
        while self.events.len() > KEEP {
            self.events.pop_front();
        }
        self.next
    }

    /// Events with seq > `after`, oldest first, at most `limit`.
    pub fn since(&self, after: u64, limit: usize, alerts_only: bool) -> Vec<Stored> {
        self.events
            .iter()
            .filter(|s| s.seq > after && (!alerts_only || is_alert(s.event.kind)))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn last_seq(&self) -> u64 {
        self.next
    }

    pub fn total(&self) -> u64 {
        self.next
    }
}
