//! Registry paths of the OS-native local administrator password solution's
//! policy, which the OS defines byte for byte. They name the OS vendor, so
//! this file is excluded from the banned-terms scan (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// Where the solution's settings are read from, highest priority first:
/// the management (CSP) policy, Group Policy, then local configuration.
/// Each holds a `BackupDirectory` DWORD: 0 off, 1 cloud directory, 2
/// Active Directory.
pub const PASSWORD_SOLUTION_KEYS: &[(&str, &str)] = &[
    (r"SOFTWARE\Microsoft\Policies\LAPS", "management_policy"),
    (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS",
        "group_policy",
    ),
    (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config",
        "local",
    ),
];
