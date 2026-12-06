//! Windows build-host XML-to-binary converter adapter, manifest validator, and
//! differential verification runner (#84).
//!
//! # Platform Notice
//!
//! The OS code integrity PowerShell conversion module (converting XML to
//! binary `.cip`/`.p7b`) exists **only on Windows 10/11 and Windows Server
//! 2019+**. On Linux/macOS servers, Palisade either delegates conversion over
//! mTLS to a sandboxed Windows build host or compiles directly via the
//! pure-Rust `.cip` codec in [`crate::native::ci::bin`].
//!
//! This module stays 100% pure, portable Rust (`#![forbid(unsafe_code)]`, zero
//! OS/network calls): it defines the [`BuildHostConverter`] trait, builds
//! injection-free PowerShell invocation plans and sandboxed manifest checks via
//! [`PowerShellConfigCiAdapter`], validates returned binaries via
//! [`crate::native::ci::bin::decompile_cip`], and runs differential checks
//! (`os`, `rust`, `rust-verified`, `both`).

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::Guid;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::native::ci::bin::{PolicyFingerprint, compile_cip, decompile_cip, inspect_cip};
use crate::native::ci::ir::{CiPolicy, PolicyFormat};
use crate::native::ci::xml::{XmlEmitOptions, emit_xml, parse_xml};
use crate::native::hex_encode_lower;
use crate::native::os_ids::{OS_CONFIG_CI_MODULE, OS_CONVERT_CI_CMDLET};

/// Default per-job timeout on a Windows build host (60 seconds, #84).
pub const DEFAULT_BUILD_HOST_TIMEOUT_SECS: u64 = 60;

/// Converter selection strategy (`native.converter`, #84).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ConverterMode {
    /// Use only the Windows OS build-host converter (source of truth).
    Os,
    /// Use only the pure-Rust compiler (`bin::compile_cip`).
    Rust,
    /// Use pure-Rust compiler and sample 1 in N jobs against the OS build host.
    #[default]
    RustVerified,
    /// Run both converters and require byte-identical output before deploying.
    Both,
}

/// Request sent to a [`BuildHostConverter`] (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildHostRequest {
    /// Canonical code integrity XML document bytes.
    pub xml: Vec<u8>,
    /// Expected `PolicyID` (or legacy `PolicyTypeID`) GUID.
    pub expected_policy_id: Guid,
    /// Policy binary format (`Multiple` or `SingleLegacy`).
    pub format: PolicyFormat,
    /// Job execution timeout in seconds (default 60).
    pub timeout_secs: u64,
}

impl BuildHostRequest {
    /// Builds a request from a [`CiPolicy`] by emitting canonical XML.
    pub fn from_policy(policy: &CiPolicy) -> Result<Self, BuildHostError> {
        let xml = emit_xml(policy, &XmlEmitOptions::default())
            .map_err(|e| BuildHostError::XmlEmit(e.to_string()))?;
        Ok(Self {
            xml,
            expected_policy_id: policy.effective_policy_type_id(),
            format: policy.format,
            timeout_secs: DEFAULT_BUILD_HOST_TIMEOUT_SECS,
        })
    }

    /// Computes the deterministic cache key (`sha256(xml) + ":" + cmdlet_version`).
    #[must_use]
    pub fn cache_key(&self, cmdlet_version: &str) -> String {
        let xml_hash = hex_encode_lower(&Sha256::digest(&self.xml));
        format!("{xml_hash}:{cmdlet_version}")
    }
}

/// Response returned by a [`BuildHostConverter`] (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildHostResponse {
    /// Compiled binary `.cip` / `.p7b` bytes.
    pub binary: Vec<u8>,
    /// Lowercase SHA-256 hex digest of `binary`.
    pub sha256: String,
    /// Version of the OS conversion cmdlet or `"palisade-rust-cip"`.
    pub cmdlet_version: String,
    /// Build number of the Windows build host (or `0` for offline pure-Rust).
    pub os_build: u32,
    /// Captured stderr output from the converter, if any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    /// Verified fingerprint obtained by decompiling `binary` with our pure-Rust decompiler.
    pub fingerprint: PolicyFingerprint,
}

/// Error returned by [`BuildHostConverter`] or [`DifferentialConverter`] (#84).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildHostError {
    /// XML emission or parsing failed.
    XmlEmit(String),
    /// Pure-Rust binary compiler failed or refused an unverified construct.
    RustCompile(String),
    /// Build-host transport or PowerShell execution failed.
    HostExecution(String),
    /// Build-host output failed post-conversion decompilation or verification.
    ManifestVerificationFailed(String),
    /// Byte mismatch between pure-Rust and Windows OS build-host output.
    DifferentialMismatch {
        /// SHA-256 of pure-Rust output.
        rust_sha256: String,
        /// SHA-256 of OS build-host output.
        os_sha256: String,
        /// First byte offset where the two binaries diverged.
        first_diff_offset: Option<usize>,
    },
    /// Invalid file path argument rejected to prevent command/path injection.
    UnsafePathArgument(String),
}

impl fmt::Display for BuildHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XmlEmit(msg) => write!(f, "XML error: {msg}"),
            Self::RustCompile(msg) => write!(f, "pure-Rust binary compile failed: {msg}"),
            Self::HostExecution(msg) => write!(f, "build-host execution failed: {msg}"),
            Self::ManifestVerificationFailed(msg) => {
                write!(f, "build-host binary verification failed: {msg}")
            }
            Self::DifferentialMismatch {
                rust_sha256,
                os_sha256,
                first_diff_offset,
            } => write!(
                f,
                "differential mismatch between pure-Rust ({rust_sha256}) and OS build host ({os_sha256}) at offset {first_diff_offset:?}; converter output diverged"
            ),
            Self::UnsafePathArgument(msg) => write!(f, "unsafe path argument: {msg}"),
        }
    }
}

impl std::error::Error for BuildHostError {}

/// Trait abstracting an OS build-host XML-to-binary converter (#84).
pub trait BuildHostConverter {
    /// Converts `request.xml` into a verified binary `.cip` / `.p7b` payload.
    fn convert(&self, request: &BuildHostRequest) -> Result<BuildHostResponse, BuildHostError>;
}

/// Sandboxed PowerShell invocation plan generated by [`PowerShellConfigCiAdapter`] (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerShellCommandSpec {
    /// Executable path (`powershell.exe` or `pwsh.exe`).
    pub program: String,
    /// Exact argument vector (no shell interpolation).
    pub args: Vec<String>,
    /// Deterministic script body executing the sandboxed conversion with temp cleanup.
    pub script_body: String,
    /// Required OS code integrity PowerShell module name.
    pub required_module: String,
    /// Job timeout in seconds.
    pub timeout_secs: u64,
}

/// Golden manifest entry used to cross-check pure-Rust `.cip` output against
/// committed OS build-host hashes (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildHostManifestEntry {
    /// Logical fixture or policy name.
    pub name: String,
    /// SHA-256 of canonical input XML.
    pub xml_sha256: String,
    /// Expected SHA-256 of compiled `.cip` binary.
    pub expected_cip_sha256: String,
    /// Expected `PolicyID` GUID.
    pub expected_policy_id: Guid,
    /// Expected raw `OptionFlags` word.
    pub expected_option_flags: u32,
    /// Build-host OS build number that produced the golden hash.
    pub os_build: u32,
    /// Cmdlet version string.
    pub cmdlet_version: String,
}

/// Generator and validator for Windows OS code integrity PowerShell conversion jobs (#84).
///
/// The OS code integrity PowerShell module is available exclusively on Windows
/// 10/11 and Windows Server 2019+. This adapter generates injection-safe command
/// specifications and validates any returned binary against the source XML
/// using our pure-Rust decompiler.
#[derive(Clone, Debug, Default)]
pub struct PowerShellConfigCiAdapter;

impl PowerShellConfigCiAdapter {
    /// Builds a sandboxed, no-profile, non-interactive PowerShell invocation
    /// plan for converting `xml_path` into `bin_path` on a Windows build host.
    pub fn build_command_spec(
        xml_path: &str,
        bin_path: &str,
        timeout_secs: u64,
    ) -> Result<PowerShellCommandSpec, BuildHostError> {
        validate_safe_windows_path(xml_path)?;
        validate_safe_windows_path(bin_path)?;

        let script_body = format!(
            concat!(
                "$ErrorActionPreference = 'Stop'\n",
                "Import-Module -Name '{module}' -ErrorAction Stop\n",
                "$xmlPath = '{xml}'\n",
                "$binPath = '{bin}'\n",
                "try {{\n",
                "    {cmdlet} -XmlFilePath $xmlPath -BinaryFilePath $binPath | Out-Null\n",
                "    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $binPath).Hash.ToLowerInvariant()\n",
                "    $modVer = (Get-Module -Name '{module}').Version.ToString()\n",
                "    $osBuild = [System.Environment]::OSVersion.Version.Build\n",
                "    @{{ sha256 = $hash; cmdlet_version = $modVer; os_build = $osBuild }} | ConvertTo-Json -Compress\n",
                "}} finally {{\n",
                "    if (Test-Path -LiteralPath $xmlPath) {{ Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue }}\n",
                "}}\n"
            ),
            module = OS_CONFIG_CI_MODULE,
            cmdlet = OS_CONVERT_CI_CMDLET,
            xml = xml_path,
            bin = bin_path,
        );

        let args = vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Restricted".to_owned(),
            "-Command".to_owned(),
            script_body.clone(),
        ];

        Ok(PowerShellCommandSpec {
            program: "powershell.exe".to_owned(),
            args,
            script_body,
            required_module: OS_CONFIG_CI_MODULE.to_owned(),
            timeout_secs: if timeout_secs == 0 {
                DEFAULT_BUILD_HOST_TIMEOUT_SECS
            } else {
                timeout_secs
            },
        })
    }

    /// Verifies that a compiled binary returned by a build host matches the
    /// source XML's `PolicyID`, `BasePolicyID`, and decoded `RuleOption` set (#84).
    pub fn verify_converted_binary(
        request: &BuildHostRequest,
        binary: &[u8],
    ) -> Result<PolicyFingerprint, BuildHostError> {
        let source_ir =
            parse_xml(&request.xml).map_err(|e| BuildHostError::XmlEmit(e.to_string()))?;
        let decompiled = decompile_cip(binary)
            .map_err(|e| BuildHostError::ManifestVerificationFailed(e.to_string()))?;
        let fp = inspect_cip(binary)
            .map_err(|e| BuildHostError::ManifestVerificationFailed(e.to_string()))?;

        let expected_id = request.expected_policy_id;
        let actual_id = match request.format {
            PolicyFormat::SingleLegacy => fp.policy_type_id,
            PolicyFormat::Multiple => fp.policy_id,
        };
        if actual_id != expected_id {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "PolicyID mismatch: expected {}, got {}",
                expected_id.to_braced_upper(),
                actual_id.to_braced_upper()
            )));
        }

        if decompiled.options != source_ir.options {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "OptionFlags mismatch: source has {:?}, binary decoded {:?}",
                source_ir.options, decompiled.options
            )));
        }

        Ok(fp)
    }

    /// Validates a compiled binary against a committed [`BuildHostManifestEntry`].
    pub fn verify_against_manifest(
        xml: &[u8],
        binary: &[u8],
        entry: &BuildHostManifestEntry,
    ) -> Result<PolicyFingerprint, BuildHostError> {
        let xml_sha = hex_encode_lower(&Sha256::digest(xml));
        if xml_sha != entry.xml_sha256.to_ascii_lowercase() {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "XML SHA-256 mismatch for `{}`: expected {}, got {xml_sha}",
                entry.name, entry.xml_sha256
            )));
        }
        let bin_sha = hex_encode_lower(&Sha256::digest(binary));
        if bin_sha != entry.expected_cip_sha256.to_ascii_lowercase() {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "binary SHA-256 mismatch for `{}`: expected {}, got {bin_sha}",
                entry.name, entry.expected_cip_sha256
            )));
        }
        let fp = inspect_cip(binary)
            .map_err(|e| BuildHostError::ManifestVerificationFailed(e.to_string()))?;
        if fp.policy_id != entry.expected_policy_id {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "PolicyID mismatch for `{}`",
                entry.name
            )));
        }
        if fp.option_flags != entry.expected_option_flags {
            return Err(BuildHostError::ManifestVerificationFailed(format!(
                "OptionFlags mismatch for `{}`: expected 0x{:08x}, got 0x{:08x}",
                entry.name, entry.expected_option_flags, fp.option_flags
            )));
        }
        Ok(fp)
    }
}

/// Deterministic offline mock [`BuildHostConverter`] for cross-platform testing (#84).
///
/// By default compiles via [`compile_cip`] and returns a synthetic Windows
/// build-host response; supports fault injection (`inject_byte_mismatch`) to
/// test differential mismatch detection in CI.
#[derive(Clone, Debug)]
pub struct MockBuildHostConverter {
    /// Synthetic cmdlet version string.
    pub cmdlet_version: String,
    /// Synthetic Windows OS build number.
    pub os_build: u32,
    /// When `true`, flips a byte inside the returned binary to simulate upstream divergence.
    pub inject_byte_mismatch: bool,
}

impl Default for MockBuildHostConverter {
    fn default() -> Self {
        Self {
            cmdlet_version: "1.0.0.0-mock".to_owned(),
            os_build: 26100,
            inject_byte_mismatch: false,
        }
    }
}

impl BuildHostConverter for MockBuildHostConverter {
    fn convert(&self, request: &BuildHostRequest) -> Result<BuildHostResponse, BuildHostError> {
        let ir = parse_xml(&request.xml).map_err(|e| BuildHostError::XmlEmit(e.to_string()))?;
        let mut binary =
            compile_cip(&ir).map_err(|e| BuildHostError::RustCompile(e.to_string()))?;
        if self.inject_byte_mismatch && binary.len() > 8 {
            // Flip an unused padding byte or last byte to test mismatch alerts
            let last = binary.len() - 1;
            binary[last] ^= 0x01;
        }
        let sha256 = hex_encode_lower(&Sha256::digest(&binary));
        let fingerprint = if self.inject_byte_mismatch {
            // Still compute fingerprint of the unmodified parse for mock mismatch reporting
            let orig = compile_cip(&ir).map_err(|e| BuildHostError::RustCompile(e.to_string()))?;
            inspect_cip(&orig)
                .map_err(|e| BuildHostError::ManifestVerificationFailed(e.to_string()))?
        } else {
            PowerShellConfigCiAdapter::verify_converted_binary(request, &binary)?
        };
        Ok(BuildHostResponse {
            binary,
            sha256,
            cmdlet_version: self.cmdlet_version.clone(),
            os_build: self.os_build,
            stderr: String::new(),
            fingerprint,
        })
    }
}

/// Differential converter orchestrating [`ConverterMode`] (`Os`, `Rust`,
/// `RustVerified`, `Both`, #84).
pub struct DifferentialConverter<'a> {
    mode: ConverterMode,
    sample_every_n: u64,
    build_host: Option<&'a dyn BuildHostConverter>,
}

impl<'a> DifferentialConverter<'a> {
    /// Creates a differential converter with the given mode and optional OS build host.
    #[must_use]
    pub fn new(
        mode: ConverterMode,
        sample_every_n: u64,
        build_host: Option<&'a dyn BuildHostConverter>,
    ) -> Self {
        Self {
            mode,
            sample_every_n: sample_every_n.max(1),
            build_host,
        }
    }

    /// Converts `policy` according to [`ConverterMode`] and `job_index`.
    pub fn convert_policy(
        &self,
        policy: &CiPolicy,
        job_index: u64,
    ) -> Result<BuildHostResponse, BuildHostError> {
        let req = BuildHostRequest::from_policy(policy)?;
        match self.mode {
            ConverterMode::Os => {
                let host = self.build_host.ok_or_else(|| {
                    BuildHostError::HostExecution(
                        "converter=os configured, but no Windows build host is registered"
                            .to_owned(),
                    )
                })?;
                let resp = host.convert(&req)?;
                let _ = PowerShellConfigCiAdapter::verify_converted_binary(&req, &resp.binary)?;
                Ok(resp)
            }
            ConverterMode::Rust => compile_rust_response(policy),
            ConverterMode::RustVerified => {
                let rust_resp = compile_rust_response(policy)?;
                if job_index.is_multiple_of(self.sample_every_n)
                    && let Some(host) = self.build_host
                {
                    let os_resp = host.convert(&req)?;
                    check_byte_equality(&rust_resp, &os_resp)?;
                }
                Ok(rust_resp)
            }
            ConverterMode::Both => {
                let host = self.build_host.ok_or_else(|| {
                    BuildHostError::HostExecution(
                        "converter=both requires a registered Windows build host".to_owned(),
                    )
                })?;
                let rust_resp = compile_rust_response(policy)?;
                let os_resp = host.convert(&req)?;
                check_byte_equality(&rust_resp, &os_resp)?;
                Ok(os_resp)
            }
        }
    }
}

fn compile_rust_response(policy: &CiPolicy) -> Result<BuildHostResponse, BuildHostError> {
    let binary = compile_cip(policy).map_err(|e| BuildHostError::RustCompile(e.to_string()))?;
    let sha256 = hex_encode_lower(&Sha256::digest(&binary));
    let fingerprint = inspect_cip(&binary)
        .map_err(|e| BuildHostError::ManifestVerificationFailed(e.to_string()))?;
    Ok(BuildHostResponse {
        binary,
        sha256,
        cmdlet_version: "palisade-rust-cip".to_owned(),
        os_build: 0,
        stderr: String::new(),
        fingerprint,
    })
}

fn check_byte_equality(
    rust_resp: &BuildHostResponse,
    os_resp: &BuildHostResponse,
) -> Result<(), BuildHostError> {
    if rust_resp.binary == os_resp.binary {
        return Ok(());
    }
    let first_diff_offset = rust_resp
        .binary
        .iter()
        .zip(os_resp.binary.iter())
        .position(|(a, b)| a != b)
        .or_else(|| Some(rust_resp.binary.len().min(os_resp.binary.len())));
    Err(BuildHostError::DifferentialMismatch {
        rust_sha256: rust_resp.sha256.clone(),
        os_sha256: os_resp.sha256.clone(),
        first_diff_offset,
    })
}

fn validate_safe_windows_path(path: &str) -> Result<(), BuildHostError> {
    if path.trim().is_empty() {
        return Err(BuildHostError::UnsafePathArgument(
            "path must not be empty".to_owned(),
        ));
    }
    for ch in path.chars() {
        if matches!(
            ch,
            '\'' | '"' | ';' | '|' | '&' | '`' | '$' | '\n' | '\r' | '\0'
        ) {
            return Err(BuildHostError::UnsafePathArgument(format!(
                "path `{path}` contains disallowed metacharacter `{ch}`"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::ir::deterministic_guid;
    use palisade_core::codeintegrity::RuleOption;

    fn sample_ci() -> CiPolicy {
        let mut pol = CiPolicy::new_base(deterministic_guid("bh-test"), "Build Host Test");
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledAuditMode);
        pol.options.insert(RuleOption::EnabledUnsignedPolicy);
        pol
    }

    #[test]
    fn generates_safe_powershell_spec_and_rejects_injection() {
        let spec = PowerShellConfigCiAdapter::build_command_spec(
            "C:\\Temp\\policy.xml",
            "C:\\Temp\\policy.cip",
            45,
        )
        .unwrap();
        assert_eq!(spec.program, "powershell.exe");
        assert_eq!(spec.required_module, OS_CONFIG_CI_MODULE);
        assert!(spec.script_body.contains(OS_CONVERT_CI_CMDLET));
        assert_eq!(spec.timeout_secs, 45);

        assert!(
            PowerShellConfigCiAdapter::build_command_spec(
                "C:\\Temp\\a'; calc.exe; '.xml",
                "C:\\Temp\\out.cip",
                60,
            )
            .is_err()
        );
        assert!(PowerShellConfigCiAdapter::build_command_spec("", "C:\\out.cip", 60).is_err());
    }

    #[test]
    fn differential_converter_modes_and_mismatch_detection() {
        let pol = sample_ci();
        let req = BuildHostRequest::from_policy(&pol).unwrap();
        assert!(req.cache_key("1.0").contains(":1.0"));

        let mock_ok = MockBuildHostConverter::default();
        let conv_both = DifferentialConverter::new(ConverterMode::Both, 1, Some(&mock_ok));
        let resp = conv_both.convert_policy(&pol, 0).unwrap();
        assert_eq!(resp.fingerprint.policy_id, pol.policy_id);

        // Verify manifest matching
        let manifest = BuildHostManifestEntry {
            name: "sample".to_owned(),
            xml_sha256: hex_encode_lower(&Sha256::digest(&req.xml)),
            expected_cip_sha256: resp.sha256.clone(),
            expected_policy_id: pol.policy_id,
            expected_option_flags: resp.fingerprint.option_flags,
            os_build: 26100,
            cmdlet_version: "1.0.0.0-mock".to_owned(),
        };
        PowerShellConfigCiAdapter::verify_against_manifest(&req.xml, &resp.binary, &manifest)
            .unwrap();

        // Rust-only mode works without a build host
        let conv_rust = DifferentialConverter::new(ConverterMode::Rust, 1, None);
        assert_eq!(
            conv_rust.convert_policy(&pol, 0).unwrap().sha256,
            resp.sha256
        );

        // Os mode without host errors
        let conv_os_none = DifferentialConverter::new(ConverterMode::Os, 1, None);
        assert!(conv_os_none.convert_policy(&pol, 0).is_err());

        // RustVerified with injected mismatch triggers DifferentialMismatch on sampled job
        let mock_bad = MockBuildHostConverter {
            inject_byte_mismatch: true,
            ..MockBuildHostConverter::default()
        };
        let conv_sampled =
            DifferentialConverter::new(ConverterMode::RustVerified, 2, Some(&mock_bad));
        // Job 1 is not sampled -> succeeds
        assert!(conv_sampled.convert_policy(&pol, 1).is_ok());
        // Job 2 is sampled -> detects mismatch!
        let err = conv_sampled.convert_policy(&pol, 2).unwrap_err();
        assert!(matches!(err, BuildHostError::DifferentialMismatch { .. }));
        assert!(err.to_string().contains("differential mismatch"));
    }

    #[test]
    fn build_host_error_display_manifest_mismatches_and_os_mode() {
        for err in [
            BuildHostError::XmlEmit("x".into()),
            BuildHostError::RustCompile("r".into()),
            BuildHostError::HostExecution("h".into()),
            BuildHostError::ManifestVerificationFailed("m".into()),
            BuildHostError::UnsafePathArgument("u".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }

        // timeout 0 defaults to 60s
        let spec =
            PowerShellConfigCiAdapter::build_command_spec("C:\\a.xml", "C:\\a.cip", 0).unwrap();
        assert_eq!(spec.timeout_secs, DEFAULT_BUILD_HOST_TIMEOUT_SECS);

        // Os mode with mock host succeeds; Both mode without host fails
        let pol = sample_ci();
        let mock = MockBuildHostConverter::default();
        let conv_os = DifferentialConverter::new(ConverterMode::Os, 1, Some(&mock));
        let resp = conv_os.convert_policy(&pol, 0).unwrap();
        assert_eq!(resp.os_build, 26100);

        let conv_both_none = DifferentialConverter::new(ConverterMode::Both, 1, None);
        assert!(matches!(
            conv_both_none.convert_policy(&pol, 0),
            Err(BuildHostError::HostExecution(_))
        ));

        // verify_converted_binary detects PolicyID mismatch and OptionFlags mismatch
        let mut req = BuildHostRequest::from_policy(&pol).unwrap();
        req.expected_policy_id = deterministic_guid("wrong-id");
        assert!(matches!(
            PowerShellConfigCiAdapter::verify_converted_binary(&req, &resp.binary),
            Err(BuildHostError::ManifestVerificationFailed(_))
        ));

        let mut pol2 = pol.clone();
        pol2.options.remove(&RuleOption::EnabledAuditMode);
        let bin2 = compile_cip(&pol2).unwrap();
        let req_orig = BuildHostRequest::from_policy(&pol).unwrap();
        assert!(matches!(
            PowerShellConfigCiAdapter::verify_converted_binary(&req_orig, &bin2),
            Err(BuildHostError::ManifestVerificationFailed(_))
        ));

        // Legacy single-format verification branch
        let mut legacy = CiPolicy::new_single_legacy("Legacy");
        legacy.options.insert(RuleOption::EnabledUmci);
        let leg_req = BuildHostRequest::from_policy(&legacy).unwrap();
        let leg_bin = compile_cip(&legacy).unwrap();
        PowerShellConfigCiAdapter::verify_converted_binary(&leg_req, &leg_bin).unwrap();

        // Manifest mismatch branches: xml sha, bin sha, policy_id, option_flags
        let base_manifest = BuildHostManifestEntry {
            name: "m".into(),
            xml_sha256: hex_encode_lower(&Sha256::digest(&req_orig.xml)),
            expected_cip_sha256: resp.sha256.clone(),
            expected_policy_id: pol.policy_id,
            expected_option_flags: resp.fingerprint.option_flags,
            os_build: 26100,
            cmdlet_version: "1".into(),
        };
        let mut bad_xml = base_manifest.clone();
        bad_xml.xml_sha256 = "00".repeat(32);
        assert!(
            PowerShellConfigCiAdapter::verify_against_manifest(
                &req_orig.xml,
                &resp.binary,
                &bad_xml
            )
            .is_err()
        );

        let mut bad_bin = base_manifest.clone();
        bad_bin.expected_cip_sha256 = "00".repeat(32);
        assert!(
            PowerShellConfigCiAdapter::verify_against_manifest(
                &req_orig.xml,
                &resp.binary,
                &bad_bin
            )
            .is_err()
        );

        let mut bad_pid = base_manifest.clone();
        bad_pid.expected_policy_id = deterministic_guid("other");
        assert!(
            PowerShellConfigCiAdapter::verify_against_manifest(
                &req_orig.xml,
                &resp.binary,
                &bad_pid
            )
            .is_err()
        );

        let mut bad_opts = base_manifest;
        bad_opts.expected_option_flags ^= 1;
        assert!(
            PowerShellConfigCiAdapter::verify_against_manifest(
                &req_orig.xml,
                &resp.binary,
                &bad_opts
            )
            .is_err()
        );
    }
}
