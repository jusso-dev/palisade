//! JSON Schema validation for VM test scenarios against `schemas/vm/scenario.v1.json`.

use serde_json::Value;

use crate::error::{Result, VmError};

/// Canonical `$id` of the committed scenario JSON Schema.
pub const SCENARIO_SCHEMA_ID: &str = "https://palisade.invalid/schemas/vm/scenario.v1.json";

/// Embedded copy of `schemas/vm/scenario.v1.json`.
pub const SCENARIO_SCHEMA_JSON: &str = include_str!("../../../schemas/vm/scenario.v1.json");

/// Validates a parsed JSON representation of a scenario against `schemas/vm/scenario.v1.json`.
///
/// # Errors
///
/// Returns [`VmError::SchemaValidation`] with every schema violation when validation fails.
pub fn validate_scenario_json(source: &str, instance: &Value) -> Result<()> {
    let schema_val: Value = serde_json::from_str(SCENARIO_SCHEMA_JSON)
        .map_err(|e| VmError::Parse(format!("embedded scenario schema is invalid JSON: {e}")))?;
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler
        .add_resource(SCENARIO_SCHEMA_ID, schema_val)
        .map_err(|e| VmError::Parse(format!("cannot load scenario schema resource: {e}")))?;
    let index = compiler
        .compile(SCENARIO_SCHEMA_ID, &mut schemas)
        .map_err(|e| VmError::Parse(format!("cannot compile scenario schema: {e}")))?;

    match schemas.validate(instance, index) {
        Ok(()) => Ok(()),
        Err(err) => {
            let msg = format!("{err:#}");
            let errors = msg
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
            Err(VmError::SchemaValidation {
                source: source.to_owned(),
                errors,
            })
        }
    }
}
