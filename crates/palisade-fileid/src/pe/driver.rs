//! Kernel driver detection (#45) and static HVCI compatibility analysis (#105).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::imports::{ImportInfo, ImportedFunction};
use super::types::{DllCharacteristics, FileCharacteristics, SectionCharacteristics, Subsystem};
use super::{PeInfo, Section};

/// Kernel-mode modules compared ASCII case-insensitively.
pub const KERNEL_MODULES: [&str; 7] = [
    "ntoskrnl.exe",
    "hal.dll",
    "fltmgr.sys",
    "wdfldr.sys",
    "ndis.sys",
    "ksecdd.sys",
    "cng.sys",
];

/// Minimum PE `SectionAlignment` required for Hypervisor-Protected Code Integrity (4 KiB).
pub const HVCI_PAGE_ALIGNMENT: u32 = 0x1000;

/// Legacy kernel imports that allocate or map executable/dynamic memory and
/// violate HVCI (memory integrity) constraints (#105, #112).
///
/// Modern NX-only allocators such as `ExAllocatePool2` and `ExAllocatePool3`
/// are deliberately excluded from this list.
pub const DYNAMIC_CODE_IMPORTS: [&str; 8] = [
    "ExAllocatePool",
    "ExAllocatePoolWithTag",
    "ExAllocatePoolWithQuota",
    "ExAllocatePoolWithQuotaTag",
    "ExAllocatePoolWithTagPriority",
    "MmAllocateContiguousMemory",
    "MmProtectMdlSystemAddress",
    "ZwAllocateVirtualMemory",
];

/// One reason an image is (or looks like) a kernel driver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DriverSignal {
    /// The subsystem is `NATIVE`.
    NativeSubsystem,
    /// It imports this kernel-mode module (lowercase).
    ImportsKernelModule(String),
    /// It has an `INIT` section.
    InitSection,
    /// `IMAGE_FILE_SYSTEM` is set.
    SystemFile,
}

/// The kernel driver verdict ([`super::PeInfo::driver`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverClass {
    /// Whether the image is a kernel-mode driver.
    pub is_kernel_driver: bool,
    /// Every signal found, in a fixed order.
    pub signals: Vec<DriverSignal>,
}

/// One static Hypervisor-Protected Code Integrity (HVCI) compatibility finding (#105).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum HvciIssue {
    /// Section has both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` set.
    WritableAndExecutableSection {
        /// Section name from the PE section header.
        section_name: String,
        /// Raw `Characteristics` bitmask.
        characteristics: u32,
    },
    /// Optional header `SectionAlignment` is below [`HVCI_PAGE_ALIGNMENT`] (4 KiB) or not a power of two.
    SectionAlignmentTooSmall {
        /// Observed `SectionAlignment`.
        section_alignment: u32,
        /// Required minimum alignment ([`HVCI_PAGE_ALIGNMENT`]).
        required: u32,
    },
    /// A section's virtual address is not aligned to [`HVCI_PAGE_ALIGNMENT`], allowing code and writable data to share a page.
    SectionNotPageAligned {
        /// Section name from the PE section header.
        section_name: String,
        /// Section `VirtualAddress`.
        virtual_address: u32,
    },
    /// Section is marked `MEM_SHARED` and `MEM_WRITE`, which HVCI forbids for kernel drivers.
    SharedWritableSection {
        /// Section name from the PE section header.
        section_name: String,
        /// Raw `Characteristics` bitmask.
        characteristics: u32,
    },
    /// Driver imports a legacy executable/dynamic-memory allocation API incompatible with HVCI.
    DynamicCodeImport {
        /// Imported kernel module name.
        module: String,
        /// Imported function name.
        function: String,
    },
}

/// Static HVCI (memory integrity) readiness report for a PE driver image (#105, #112).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HvciReadinessReport {
    /// Whether PE classification identified the image as a kernel driver.
    pub is_kernel_driver: bool,
    /// `true` when zero blocking HVCI compatibility issues were found.
    pub compatible: bool,
    /// `OptionalHeader.SectionAlignment`.
    pub section_alignment: u32,
    /// Names of sections marked both writable and executable.
    pub rwx_sections: Vec<String>,
    /// Names of sections whose virtual address is not page-aligned.
    pub misaligned_sections: Vec<String>,
    /// Legacy dynamic-code/executable-pool imports detected (`module!function`).
    pub dynamic_code_imports: Vec<String>,
    /// Whether `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`/INTEGRITYCHECK`) is set.
    pub has_force_integrity: bool,
    /// Whether `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`/guard:cf`) is set.
    pub has_guard_cf: bool,
    /// Complete ordered list of blocking HVCI compatibility findings.
    pub issues: Vec<HvciIssue>,
}

/// Classifies an image from its subsystem, characteristics, sections and imports.
#[must_use]
pub fn classify(
    subsystem: Subsystem,
    characteristics: FileCharacteristics,
    sections: &[Section],
    imports: Option<&ImportInfo>,
) -> DriverClass {
    let mut signals = Vec::new();
    let native = subsystem == Subsystem::Native;
    if native {
        signals.push(DriverSignal::NativeSubsystem);
    }
    if let Some(imports) = imports {
        for module in KERNEL_MODULES {
            if imports.imports_module(module) {
                signals.push(DriverSignal::ImportsKernelModule(module.to_owned()));
            }
        }
    }
    if sections.iter().any(|s| s.raw_name.starts_with(b"INIT\0")) {
        signals.push(DriverSignal::InitSection);
    }
    if characteristics.is_system() {
        signals.push(DriverSignal::SystemFile);
    }
    let kernel_signal = signals
        .iter()
        .any(|s| !matches!(s, DriverSignal::NativeSubsystem));
    DriverClass {
        is_kernel_driver: native && kernel_signal,
        signals,
    }
}

/// Performs static HVCI (memory integrity) readiness analysis on a parsed PE image (#105).
///
/// Checks:
/// 1. No writable-and-executable (`RWX`) sections (`MEM_WRITE | MEM_EXECUTE`).
/// 2. No shared writable sections (`MEM_SHARED | MEM_WRITE`).
/// 3. `SectionAlignment >= 0x1000` (4 KiB page alignment) and power-of-two,
///    and every section's `VirtualAddress` is page-aligned.
/// 4. No imports from [`DYNAMIC_CODE_IMPORTS`] (`ExAllocatePool*`, etc.).
#[must_use]
pub fn analyze_hvci_readiness(pe: &PeInfo) -> HvciReadinessReport {
    let mut issues = Vec::new();
    let mut rwx_sections = Vec::new();
    let mut misaligned_sections = Vec::new();
    let mut dynamic_code_imports = Vec::new();

    let align = pe.optional.section_alignment;
    if align < HVCI_PAGE_ALIGNMENT || !align.is_power_of_two() {
        issues.push(HvciIssue::SectionAlignmentTooSmall {
            section_alignment: align,
            required: HVCI_PAGE_ALIGNMENT,
        });
    }

    for section in &pe.sections {
        if section.is_writable_and_executable() {
            rwx_sections.push(section.name.clone());
            issues.push(HvciIssue::WritableAndExecutableSection {
                section_name: section.name.clone(),
                characteristics: section.characteristics.0,
            });
        }
        if section
            .characteristics
            .contains(SectionCharacteristics::MEM_SHARED | SectionCharacteristics::MEM_WRITE)
        {
            issues.push(HvciIssue::SharedWritableSection {
                section_name: section.name.clone(),
                characteristics: section.characteristics.0,
            });
        }
        if !section.virtual_address.is_multiple_of(HVCI_PAGE_ALIGNMENT) {
            misaligned_sections.push(section.name.clone());
            issues.push(HvciIssue::SectionNotPageAligned {
                section_name: section.name.clone(),
                virtual_address: section.virtual_address,
            });
        }
    }

    if let Some(imports) = &pe.imports {
        for module in &imports.modules {
            for func in &module.functions {
                if let ImportedFunction::Name { name, .. } = func
                    && DYNAMIC_CODE_IMPORTS
                        .iter()
                        .any(|banned| banned.eq_ignore_ascii_case(name))
                {
                    dynamic_code_imports.push(format!("{}!{}", module.name, name));
                    issues.push(HvciIssue::DynamicCodeImport {
                        module: module.name.clone(),
                        function: name.clone(),
                    });
                }
            }
        }
    }

    let dll_chars = pe.optional.dll_characteristics;
    HvciReadinessReport {
        is_kernel_driver: pe.is_kernel_driver(),
        compatible: issues.is_empty(),
        section_alignment: align,
        rwx_sections,
        misaligned_sections,
        dynamic_code_imports,
        has_force_integrity: dll_chars.contains(DllCharacteristics::FORCE_INTEGRITY),
        has_guard_cf: dll_chars.contains(DllCharacteristics::GUARD_CF),
        issues,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::pe::imports::ImportedModule;
    use crate::pe::{Checksum, CoffHeader, DebugInfo, Machine, OptionalHeader, PeFormat};

    fn synthetic_driver(
        section_alignment: u32,
        sections: Vec<Section>,
        imported_fns: &[&str],
    ) -> PeInfo {
        let imports = if imported_fns.is_empty() {
            None
        } else {
            Some(ImportInfo {
                modules: vec![ImportedModule {
                    name: "ntoskrnl.exe".into(),
                    name_cut: false,
                    name_lossy: false,
                    functions: imported_fns
                        .iter()
                        .map(|n| ImportedFunction::Name {
                            name: (*n).to_owned(),
                            hint: 0,
                        })
                        .collect(),
                    function_count: imported_fns.len(),
                }],
                all_module_names: vec!["ntoskrnl.exe".into()],
                kernel_modules: vec!["ntoskrnl.exe"],
                function_count: imported_fns.len(),
                truncated: false,
            })
        };
        let driver = classify(
            Subsystem::Native,
            FileCharacteristics(
                FileCharacteristics::EXECUTABLE_IMAGE | FileCharacteristics::SYSTEM,
            ),
            &sections,
            imports.as_ref(),
        );
        PeInfo {
            file_size: 8192,
            e_lfanew: 0x80,
            coff: CoffHeader {
                offset: 0x84,
                machine: Machine::Amd64,
                number_of_sections: u16::try_from(sections.len()).unwrap_or(0),
                time_date_stamp: 0,
                pointer_to_symbol_table: 0,
                number_of_symbols: 0,
                size_of_optional_header: 240,
                characteristics: FileCharacteristics(
                    FileCharacteristics::EXECUTABLE_IMAGE | FileCharacteristics::SYSTEM,
                ),
            },
            optional: OptionalHeader {
                offset: 0x98,
                format: PeFormat::Pe32Plus,
                linker_version: (14, 0),
                size_of_code: 4096,
                size_of_initialized_data: 4096,
                size_of_uninitialized_data: 0,
                entry_point: 0x1000,
                base_of_code: 0x1000,
                image_base: 0x1_4000_0000,
                section_alignment,
                file_alignment: 0x200,
                os_version: (10, 0),
                image_version: (1, 0),
                subsystem_version: (10, 0),
                win32_version_value: 0,
                size_of_image: 0x3000,
                size_of_headers: 0x400,
                checksum: 0,
                checksum_offset: 0,
                subsystem: Subsystem::Native,
                dll_characteristics: DllCharacteristics(
                    DllCharacteristics::FORCE_INTEGRITY
                        | DllCharacteristics::NX_COMPAT
                        | DllCharacteristics::GUARD_CF,
                ),
                size_of_stack_reserve: 0,
                size_of_stack_commit: 0,
                size_of_heap_reserve: 0,
                size_of_heap_commit: 0,
                loader_flags: 0,
                number_of_rva_and_sizes: 16,
            },
            data_directories: Vec::new(),
            sections,
            checksum: Checksum {
                stored: 0,
                computed: None,
            },
            certificate_table: None,
            certificate_table_issue: None,
            overlay: None,
            debug: DebugInfo::default(),
            resources: None,
            version_info: None,
            imports,
            exports: None,
            manifest: None,
            manifest_id: None,
            driver,
            parse_warnings: Vec::new(),
            parse_warnings_truncated: false,
        }
    }

    fn make_section(name: &str, va: u32, chars: u32) -> Section {
        let mut raw = [0u8; 8];
        for (dst, src) in raw.iter_mut().zip(name.as_bytes()) {
            *dst = *src;
        }
        Section {
            header_offset: 0,
            name: name.to_owned(),
            raw_name: raw,
            virtual_size: 0x1000,
            virtual_address: va,
            size_of_raw_data: 0x200,
            pointer_to_raw_data: 0x400,
            characteristics: SectionCharacteristics(chars),
            entropy: None,
        }
    }

    #[test]
    fn clean_hvci_driver_passes_static_checks() {
        let pe = synthetic_driver(
            0x1000,
            vec![
                make_section(
                    ".text",
                    0x1000,
                    SectionCharacteristics::MEM_READ | SectionCharacteristics::MEM_EXECUTE,
                ),
                make_section(
                    ".data",
                    0x2000,
                    SectionCharacteristics::MEM_READ | SectionCharacteristics::MEM_WRITE,
                ),
            ],
            &["ExAllocatePool2", "FltRegisterFilter"],
        );
        let report = analyze_hvci_readiness(&pe);
        assert!(report.is_kernel_driver);
        assert!(report.compatible);
        assert!(report.has_force_integrity);
        assert!(report.has_guard_cf);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn flags_rwx_misaligned_and_dynamic_pool_imports() {
        let pe = synthetic_driver(
            0x200,
            vec![
                make_section(
                    ".rwx",
                    0x1200,
                    SectionCharacteristics::MEM_READ
                        | SectionCharacteristics::MEM_WRITE
                        | SectionCharacteristics::MEM_EXECUTE,
                ),
                make_section(
                    ".shared",
                    0x2000,
                    SectionCharacteristics::MEM_SHARED | SectionCharacteristics::MEM_WRITE,
                ),
            ],
            &["ExAllocatePoolWithTag", "MmProtectMdlSystemAddress"],
        );
        let report = analyze_hvci_readiness(&pe);
        assert!(!report.compatible);
        assert_eq!(report.rwx_sections, vec![".rwx"]);
        assert_eq!(report.misaligned_sections, vec![".rwx"]);
        assert_eq!(report.dynamic_code_imports.len(), 2);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, HvciIssue::SectionAlignmentTooSmall { .. }))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, HvciIssue::SharedWritableSection { .. }))
        );
    }
}
