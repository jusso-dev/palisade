//! Error types for the VM integration test harness.

use std::fmt;
use std::io;

/// An error returned by the VM test harness.
#[derive(Debug)]
pub enum VmError {
    /// A required host tool or hypervisor prerequisite is missing.
    ToolMissing {
        /// Executable or feature name.
        tool: String,
        /// Actionable installation or enablement guidance.
        install_hint: String,
    },
    /// A hypervisor backend operation failed.
    Backend {
        /// Name of the backend that reported the failure.
        backend: String,
        /// Operation being performed (for example `start` or `revert`).
        operation: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// A YAML scenario failed JSON Schema validation.
    SchemaValidation {
        /// Path or identifier of the scenario.
        source: String,
        /// Validation errors from `schemas/vm/scenario.v1.json`.
        errors: Vec<String>,
    },
    /// Parsing a YAML, JSON, or XML document failed.
    Parse(String),
    /// Template expansion encountered an unresolved or malformed placeholder.
    Template(String),
    /// A scenario or matrix assertion failed.
    Assertion(String),
    /// The guest launcher crashed or errored rather than reporting an allow/block outcome.
    LauncherError(String),
    /// A filesystem or process I/O error.
    Io {
        /// Human-readable context describing the failing operation.
        context: String,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Invalid configuration or CLI input.
    InvalidInput(String),
}

impl VmError {
    /// Wraps an [`io::Error`] with operation context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Creates a [`VmError::Backend`] error.
    #[must_use]
    pub fn backend(
        backend: impl Into<String>,
        operation: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Backend {
            backend: backend.into(),
            operation: operation.into(),
            detail: detail.into(),
        }
    }

    /// Creates a [`VmError::ToolMissing`] error with an actionable install hint.
    #[must_use]
    pub fn tool_missing(tool: impl Into<String>, install_hint: impl Into<String>) -> Self {
        Self::ToolMissing {
            tool: tool.into(),
            install_hint: install_hint.into(),
        }
    }
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ToolMissing { tool, install_hint } => {
                write!(f, "missing required host tool `{tool}`: {install_hint}")
            }
            Self::Backend {
                backend,
                operation,
                detail,
            } => write!(f, "{backend} backend `{operation}` failed: {detail}"),
            Self::SchemaValidation { source, errors } => {
                write!(
                    f,
                    "{source} failed scenario schema validation: {}",
                    errors.join("; ")
                )
            }
            Self::Parse(msg) => write!(f, "parse error: {msg}"),
            Self::Template(msg) => write!(f, "template error: {msg}"),
            Self::Assertion(msg) => write!(f, "assertion failed: {msg}"),
            Self::LauncherError(msg) => write!(f, "guest launcher error: {msg}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl std::error::Error for VmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Convenience result alias for `palisade-vmtest`.
pub type Result<T> = std::result::Result<T, VmError>;
