//! In-console notifications (#205): the bell icon's list and unread count.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// The most notifications kept per user; older ones are dropped.
pub const MAX_PER_USER: usize = 200;

/// One in-console notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleNotification {
    /// Id, unique per inbox.
    pub id: u64,
    /// Tenant id.
    pub tenant_id: String,
    /// Title (plain text; the console escapes it).
    pub title: String,
    /// Body (plain text).
    pub body: String,
    /// The event type name.
    pub event_type: String,
    /// When it was created, epoch seconds.
    pub created_at: i64,
    /// Whether the user has read it.
    pub read: bool,
}

/// Per-user in-console notifications.
#[derive(Debug, Default)]
pub struct ConsoleInbox {
    inner: Mutex<(u64, BTreeMap<String, Vec<ConsoleNotification>>)>,
}

impl ConsoleInbox {
    /// Adds a notification for `user_id` and returns its id.
    pub fn push(
        &self,
        user_id: &str,
        tenant_id: &str,
        title: &str,
        body: &str,
        event_type: &str,
        now_secs: i64,
    ) -> Option<u64> {
        let mut g = self.inner.lock().ok()?;
        g.0 += 1;
        let id = g.0;
        let list = g.1.entry(user_id.to_owned()).or_default();
        list.push(ConsoleNotification {
            id,
            tenant_id: tenant_id.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            event_type: event_type.to_owned(),
            created_at: now_secs,
            read: false,
        });
        if list.len() > MAX_PER_USER {
            let excess = list.len() - MAX_PER_USER;
            list.drain(..excess);
        }
        Some(id)
    }

    /// `user_id`'s notifications, newest first.
    #[must_use]
    pub fn list(&self, user_id: &str) -> Vec<ConsoleNotification> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.1.get(user_id).map(|l| l.iter().rev().cloned().collect()))
            .unwrap_or_default()
    }

    /// The bell's unread count for `user_id`.
    #[must_use]
    pub fn unread(&self, user_id: &str) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|g| {
                g.1.get(user_id)
                    .map(|l| l.iter().filter(|n| !n.read).count())
            })
            .unwrap_or(0)
    }

    /// Marks one of `user_id`'s notifications read. Returns whether it
    /// existed; a user cannot mark another user's notification.
    pub fn mark_read(&self, user_id: &str, id: u64) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        g.1.get_mut(user_id)
            .and_then(|l| l.iter_mut().find(|n| n.id == id))
            .map(|n| n.read = true)
            .is_some()
    }

    /// Marks all of `user_id`'s notifications read.
    pub fn mark_all_read(&self, user_id: &str) {
        if let Ok(mut g) = self.inner.lock()
            && let Some(l) = g.1.get_mut(user_id)
        {
            for n in l {
                n.read = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unread_counts_and_read_marks_are_per_user() {
        let inbox = ConsoleInbox::default();
        let a = inbox.push("alice", "t1", "T", "B", "alert", 1).unwrap();
        inbox.push("alice", "t1", "T2", "B", "alert", 2);
        inbox.push("bob", "t1", "T", "B", "alert", 3);
        assert_eq!(inbox.unread("alice"), 2);
        assert!(!inbox.mark_read("bob", a));
        assert!(inbox.mark_read("alice", a));
        assert_eq!(inbox.unread("alice"), 1);
        assert_eq!(inbox.list("alice")[0].title, "T2");
        inbox.mark_all_read("alice");
        assert_eq!(inbox.unread("alice"), 0);
        assert_eq!(inbox.unread("bob"), 1);
        assert_eq!(inbox.unread("nobody"), 0);
    }

    #[test]
    fn each_inbox_is_bounded() {
        let inbox = ConsoleInbox::default();
        for i in 0..(MAX_PER_USER + 5) {
            inbox.push("a", "t", &i.to_string(), "", "alert", 0);
        }
        let l = inbox.list("a");
        assert_eq!(l.len(), MAX_PER_USER);
        assert_eq!(l.last().unwrap().title, "5");
    }
}
