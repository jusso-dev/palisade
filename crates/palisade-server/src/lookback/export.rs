//! Spreadsheet export of an immutable readiness snapshot.

use super::store::StoredReport;
use crate::analytics::csv_field;
use serde_json::Value;
use std::fmt::Write as _;

fn row(out: &mut String, section: &str, key: &str, field: &str, value: &str) {
    let _ = write!(
        out,
        "{},{},{},{}\r\n",
        csv_field(section),
        csv_field(key),
        csv_field(field),
        csv_field(value)
    );
}

// Keep counts numeric, unknown facts empty and lists (such as reasons) in a
// single, unambiguous JSON array cell. Nested counters get dotted names.
fn metric(out: &mut String, section: &str, key: &str, field: &str, value: &Value) {
    match value {
        Value::Object(fields) => {
            for (name, child) in fields {
                metric(out, section, key, &format!("{field}.{name}"), child);
            }
        }
        Value::String(text) => row(out, section, key, field, text),
        Value::Null => row(out, section, key, field, ""),
        other => row(out, section, key, field, &other.to_string()),
    }
}

impl StoredReport {
    /// Renders this immutable readiness report as RFC 4180 CSV (#71).
    #[must_use]
    pub fn to_csv(&self) -> Option<String> {
        self.csv()
    }

    pub(super) fn csv(&self) -> Option<String> {
        let mut out = String::from("section,key,field,value\r\n");
        let id = self.id.to_string();
        let mut metadata = |field: &str, value: &str| row(&mut out, "report", &id, field, value);
        if let Some(group) = self.group {
            metadata("group", &group.to_string());
        }
        metadata("devices_in_scope", &self.devices.to_string());
        metadata("created_at", &self.created_at.to_string());
        metadata("policy_id", &self.policy.0);
        metadata("policy_revision", &self.policy.1.to_string());
        metadata("window_from", &self.window.0.to_string());
        metadata("window_until", &self.window.1.to_string());
        for (section, value) in self.report.as_object()? {
            match section.as_str() {
                "policy" | "window" => {} // Named columns above.
                "devices" | "top_items" | "by_publisher" | "by_directory" => {
                    let key_field = if section == "devices" {
                        "device_id"
                    } else {
                        "key"
                    };
                    for record in value.as_array()? {
                        let key = record.get(key_field)?.as_str()?;
                        for (field, cell) in record.as_object()? {
                            if field != key_field {
                                metric(&mut out, section, key, field, cell);
                            }
                        }
                    }
                }
                "devices_without_events" => {
                    for device in value.as_array()? {
                        let device = device.as_str()?;
                        row(&mut out, "devices", device, "observation_days", "0");
                        row(&mut out, "devices", device, "ready", "false");
                        row(
                            &mut out,
                            "devices",
                            device,
                            "reasons",
                            r#"["insufficient_data"]"#,
                        );
                    }
                }
                "candidate" if !value.is_null() => {
                    for (field, cell) in value.as_object()? {
                        if matches!(field.as_str(), "newly_blocked" | "newly_allowed") {
                            for item in cell.as_array()? {
                                row(&mut out, "candidate", item.as_str()?, "change", field);
                            }
                        } else {
                            metric(&mut out, "report", &id, &format!("candidate.{field}"), cell);
                        }
                    }
                }
                "by_day" | "by_class" => {
                    for (key, counters) in value.as_object()? {
                        for (field, cell) in counters.as_object()? {
                            metric(&mut out, section, key, field, cell);
                        }
                    }
                }
                _ => metric(&mut out, "report", &id, section, value),
            }
        }
        Some(out)
    }
}
