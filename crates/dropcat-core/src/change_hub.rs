use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dropcat_web::{ChangeEvent, ChangeReceiver};

/// Lightweight topic bitmask for state change notifications.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChangeTopic(u32);

impl ChangeTopic {
    pub const NONE: Self = Self(0);
    pub const DEVICES: Self = Self(1 << 0);
    pub const MESSAGES: Self = Self(1 << 1);
    pub const UNREAD: Self = Self(1 << 2);
    pub const PAIRING: Self = Self(1 << 3);
    pub const DISCOVERY: Self = Self(1 << 4);
    pub const FILES: Self = Self(1 << 5);
    pub const GROUPS: Self = Self(1 << 6);
    pub const RELAY: Self = Self(1 << 7);
    pub const SETTINGS: Self = Self(1 << 8);
    pub const WEB: Self = Self(1 << 9);
    pub const STATE: Self = Self(
        Self::DEVICES.0
            | Self::MESSAGES.0
            | Self::UNREAD.0
            | Self::PAIRING.0
            | Self::FILES.0
            | Self::GROUPS.0
            | Self::RELAY.0,
    );

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn to_names(self) -> Vec<String> {
        let mut names = Vec::new();
        for (bit, name) in [
            (Self::DEVICES, "devices"),
            (Self::MESSAGES, "messages"),
            (Self::UNREAD, "unread"),
            (Self::PAIRING, "pairing"),
            (Self::DISCOVERY, "discovery"),
            (Self::FILES, "files"),
            (Self::GROUPS, "groups"),
            (Self::RELAY, "relay"),
            (Self::SETTINGS, "settings"),
            (Self::WEB, "web"),
        ] {
            if (self.0 & bit.0) != 0 {
                names.push(name.to_owned());
            }
        }
        names
    }
}

struct SubscriberSlot {
    pending_topics: ChangeTopic,
    latest_revision: u64,
    closed: bool,
}

/// Process-local lazy change notification hub.
///
/// Key invariant: when `subscriber_count == 0` (Web disabled, or Web enabled with
/// zero browser tabs connected), `notify()` performs ONLY a single atomic increment
/// and returns immediately with zero locks, zero allocations, and zero forwarding.
pub struct ChangeHub {
    instance_id: String,
    revision: AtomicU64,
    subscriber_count: AtomicUsize,
    next_sub_id: AtomicU64,
    subscribers: Mutex<HashMap<u64, Arc<(Mutex<SubscriberSlot>, Condvar)>>>,
}

impl ChangeHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            instance_id: generate_instance_id(),
            revision: AtomicU64::new(0),
            subscriber_count: AtomicUsize::new(0),
            next_sub_id: AtomicU64::new(1),
            subscribers: Mutex::new(HashMap::new()),
        })
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscriber_count.load(Ordering::Acquire)
    }

    /// Records a change revision. Zero allocations and zero locks when nobody is subscribed.
    pub fn notify(&self, topic: ChangeTopic) -> u64 {
        let rev = self.revision.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if self.subscriber_count.load(Ordering::Acquire) == 0 {
            return rev;
        }
        let slots: Vec<Arc<(Mutex<SubscriberSlot>, Condvar)>> = {
            let guard = self
                .subscribers
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.values().cloned().collect()
        };
        for slot in slots {
            let (lock, cvar) = &*slot;
            let mut state = lock.lock().unwrap_or_else(|poison| poison.into_inner());
            state.pending_topics = state.pending_topics.union(topic);
            state.latest_revision = state.latest_revision.max(rev);
            cvar.notify_one();
        }
        rev
    }

    pub fn subscribe(self: &Arc<Self>) -> HubSubscription {
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new((
            Mutex::new(SubscriberSlot {
                pending_topics: ChangeTopic::NONE,
                latest_revision: self.current_revision(),
                closed: false,
            }),
            Condvar::new(),
        ));
        {
            let mut guard = self
                .subscribers
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.insert(id, Arc::clone(&slot));
            self.subscriber_count.store(guard.len(), Ordering::Release);
        }
        HubSubscription {
            hub: Arc::clone(self),
            id,
            slot,
        }
    }
}

pub struct HubSubscription {
    hub: Arc<ChangeHub>,
    id: u64,
    slot: Arc<(Mutex<SubscriberSlot>, Condvar)>,
}

impl ChangeReceiver for HubSubscription {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<ChangeEvent> {
        let (lock, cvar) = &*self.slot;
        let mut guard = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        if guard.pending_topics.is_empty() && !guard.closed {
            let (new_guard, _) = cvar
                .wait_timeout(guard, timeout)
                .unwrap_or_else(|poison| poison.into_inner());
            guard = new_guard;
        }
        if guard.pending_topics.is_empty() {
            return None;
        }
        let topics = guard.pending_topics;
        let revision = guard.latest_revision;
        guard.pending_topics = ChangeTopic::NONE;
        Some(ChangeEvent {
            revision,
            topics: topics.to_names(),
        })
    }
}

impl Drop for HubSubscription {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.slot;
        {
            let mut state = lock.lock().unwrap_or_else(|poison| poison.into_inner());
            state.closed = true;
            cvar.notify_all();
        }
        let mut guard = self
            .hub
            .subscribers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        guard.remove(&self.id);
        self.hub
            .subscriber_count
            .store(guard.len(), Ordering::Release);
    }
}

fn generate_instance_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_subscribers_fast_path_and_coalesced_delivery() {
        let hub = ChangeHub::new();
        assert_eq!(hub.subscriber_count(), 0);
        assert_eq!(hub.notify(ChangeTopic::MESSAGES), 1);
        assert_eq!(hub.current_revision(), 1);

        let mut sub = hub.subscribe();
        assert_eq!(hub.subscriber_count(), 1);
        assert!(sub.recv_timeout(Duration::from_millis(5)).is_none());

        hub.notify(ChangeTopic::UNREAD);
        hub.notify(ChangeTopic::DISCOVERY);
        let event = sub.recv_timeout(Duration::from_millis(50)).unwrap();
        assert_eq!(event.revision, 3);
        assert!(event.topics.contains(&"unread".to_owned()));
        assert!(event.topics.contains(&"discovery".to_owned()));

        drop(sub);
        assert_eq!(hub.subscriber_count(), 0);
    }
}
