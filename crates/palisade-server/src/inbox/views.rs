//! Projections of the same ranked inbox. A row ID always identifies the actionable item.
use super::{EvidenceSource, Item, Kind, Status};
use crate::apps::evidence::SignaturePresence;
use crate::catalogue::Category;
use palisade_policy::model::LocationClass;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum View {
    #[default]
    Application,
    File,
    Publisher,
    Device,
    User,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reputation {
    Unknown,
    Known,
    Suspicious,
    Malicious,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Filters {
    view: View,
    status: Option<Status>,
    kind: Option<Kind>,
    group: Option<Uuid7>,
    source: Option<EvidenceSource>,
    signed: Option<bool>,
    server_device: Option<bool>,
    reputation: Option<Reputation>,
    category: Option<Category>,
    location: Option<LocationClass>,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
    hash: Option<Sha256Hex>,
    publisher: Option<String>,
    device: Option<HostId>,
    user: Option<String>,
}

impl Filters {
    pub(crate) fn parse(query: Option<&str>) -> Result<Self, String> {
        let mut values = Map::new();
        for (key, value) in crate::discovery::routes::query(query) {
            if value.is_empty() {
                return Err(format!("empty filter {key}"));
            }
            let value = if matches!(key.as_str(), "signed" | "server_device") {
                Value::Bool(
                    value
                        .parse()
                        .map_err(|_| format!("{key} must be true or false"))?,
                )
            } else {
                Value::String(value)
            };
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate filter {key}"));
            }
        }
        let filters: Self =
            serde_json::from_value(Value::Object(values)).map_err(|e| e.to_string())?;
        if filters
            .since
            .zip(filters.until)
            .is_some_and(|(start, end)| start > end)
        {
            return Err("since must be on or before until".into());
        }
        Ok(filters)
    }

    pub(super) fn matches(&self, i: &Item) -> bool {
        // A catalogue malicious verdict is explicit. Silence supplies no reputation.
        let reputation = if i.known_malicious() {
            Reputation::Malicious
        } else {
            Reputation::Unknown
        };
        self.group.is_none_or(|g| i.group == Some(g))
            && self
                .source
                .is_none_or(|v| i.dimensions.sources.contains(&v))
            && self.status.is_none_or(|v| i.status == v)
            && self.kind.is_none_or(|v| {
                i.kind == v
                    || match v {
                        Kind::HeldRecommendation => !i.linked.held_reviews.is_empty(),
                        Kind::ImportedDiscovery => !i.dimensions.imported.is_empty(),
                        Kind::NotLearned => !i.linked.not_learned_files.is_empty(),
                        _ => false,
                    }
            })
            && self
                .server_device
                .is_none_or(|v| v == i.signals.server_device)
            && self.signed.is_none_or(|signed| {
                let states = &i.dimensions.signatures;
                if signed {
                    states.len() == 1 && states.contains(&SignaturePresence::Signed)
                } else {
                    states.contains(&SignaturePresence::Unsigned)
                }
            })
            && self.reputation.is_none_or(|v| v == reputation)
            && self
                .category
                .is_none_or(|v| i.catalogue.as_ref().is_some_and(|c| c.category == v))
            && self
                .location
                .is_none_or(|v| i.dimensions.locations.contains(&v))
            && self
                .since
                .is_none_or(|v| i.last_seen.is_some_and(|t| t >= v))
            && self
                .until
                .is_none_or(|v| i.first_seen.is_some_and(|t| t <= v))
            && self
                .hash
                .is_none_or(|v| i.dimensions.files.contains(&v) || i.files.contains(&v))
            && self.publisher.as_ref().is_none_or(|v| {
                i.dimensions
                    .publishers
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(v))
            })
            && self
                .device
                .is_none_or(|v| i.dimensions.devices.contains(&v))
            && self
                .user
                .as_ref()
                .is_none_or(|v| i.dimensions.users.contains(v))
    }

    pub(crate) fn response(&self, mut items: Vec<Item>) -> Value {
        items.retain(|item| self.matches(item));
        super::rank(&mut items);
        let mut groups: BTreeMap<String, Vec<Uuid7>> = BTreeMap::new();
        let mut unreported = Vec::new();
        let mut selectable = Vec::new();
        for item in &items {
            if !item.known_malicious() && matches!(item.status, Status::Open | Status::Snoozed) {
                selectable.push(item.id);
            }
            let d = &item.dimensions;
            let keys: Vec<String> = match self.view {
                View::Application => continue,
                View::File if d.files.is_empty() => {
                    item.files.iter().map(ToString::to_string).collect()
                }
                View::File => d.files.iter().map(ToString::to_string).collect(),
                View::Publisher => d.publishers.iter().cloned().collect(),
                View::Device => d.devices.iter().map(|id| id.0.to_string()).collect(),
                View::User => d.users.iter().cloned().collect(),
            };
            if keys.is_empty() {
                unreported.push(item.id);
            }
            for key in keys {
                groups.entry(key).or_default().push(item.id);
            }
        }
        json!({ "items": items, "groups": groups, "unreported": unreported, "bulk_selectable": selectable })
    }
}
