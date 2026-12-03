//! Process lifetimes with both endpoints recorded by a synchronised clock.

use std::collections::BTreeMap;

use palisade_core::platform::ProcessKey;
use palisade_proto::events::{
    Event, EventMode, EventType, HostId, Outcome, Sha256Hex, Sid, TenantId, Timestamp,
};

type Instance = (TenantId, HostId, ProcessKey);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Start {
    pub at: Timestamp,
    pub image: Option<Sha256Hex>,
    pub path: Option<String>,
    pub user: Sid,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lifetimes {
    starts: BTreeMap<Instance, Option<Start>>,
    exits: BTreeMap<Instance, Option<Timestamp>>,
}

// Identical replays are harmless. Conflicting records permanently disqualify this endpoint.
fn record<T: PartialEq>(records: &mut BTreeMap<Instance, Option<T>>, key: Instance, value: T) {
    records
        .entry(key)
        .and_modify(|old| {
            if old.as_ref() != Some(&value) {
                *old = None;
            }
        })
        .or_insert(Some(value));
}

impl Lifetimes {
    pub(crate) fn observe(&mut self, event: &Event) {
        if !matches!(
            event.event_type,
            EventType::ProcessCreated | EventType::ProcessExited
        ) || event.outcome != Outcome::Info
            || !event.clock_synced
            || event.aggregate.is_some()
            || event.mode == Some(EventMode::Simulate)
        {
            return;
        }
        let Some(process) = &event.process else {
            return;
        };
        let Some(key) = process
            .process_key
            .as_ref()
            .and_then(|k| k.as_str().parse::<ProcessKey>().ok())
        else {
            return;
        };
        if process.pid != Some(key.pid) {
            return;
        }
        let instance = (event.tenant_id, event.host.id, key);
        if event.event_type == EventType::ProcessExited {
            record(&mut self.exits, instance, event.ts);
            return;
        }
        if event.local_ts.unwrap_or(event.ts).unix_micros() != key.created.0 {
            return;
        }
        let Some(user) = process
            .owner_sid
            .as_ref()
            .or_else(|| event.user.as_ref()?.sid.as_ref())
        else {
            return;
        };
        let file = event.file.as_ref();
        let image = process.hashes.sha256.or_else(|| file?.hashes.sha256);
        let path = process
            .image_path_normalised
            .as_ref()
            .or_else(|| file?.path_normalised.as_ref())
            .or(process.image_path.as_ref())
            .or_else(|| file?.path.as_ref())
            .map(|path| path.as_str().to_owned());
        record(
            &mut self.starts,
            instance,
            Start {
                at: event.ts,
                image,
                path,
                user: user.clone(),
            },
        );
    }

    pub(crate) fn intervals(&self) -> impl Iterator<Item = (&Start, Timestamp)> {
        self.starts.iter().filter_map(|(key, start)| {
            let start = start.as_ref()?;
            let end = (*self.exits.get(key)?)?;
            (start.at < end).then_some((start, end))
        })
    }
}
