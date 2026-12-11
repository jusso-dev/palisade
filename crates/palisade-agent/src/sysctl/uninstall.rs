//! Uninstall control on the device (#179).
//!
//! The process-creation gate asks [`UninstallGuard::on_process_create`]
//! about every new process. A command line that uninstalls, modifies or
//! repairs a product in the inventory (Uninstall keys under HKLM,
//! `WOW6432Node` and HKCU, and the packaged-app inventory) is decided by
//! the policy. Settings and Programs & Features both end in one of these
//! processes, or in a packaged-app removal the package-manager watcher
//! reports through [`UninstallGuard::on_package_removal`]. The product's
//! install folder is also write-protected (#183), so deleting it by hand
//! fails too.

#![forbid(unsafe_code)]

use palisade_policy::sysctl::evaluate::{
    decide_uninstall, detect_package_removal, detect_uninstall,
};
use palisade_policy::sysctl::{
    ControlDecision, ControlKind, DetectedUninstall, InstalledProduct, UninstallControl,
    UninstallRequest, UninstallVia,
};

use super::{Attempt, SysctlSink, emit_decision, permits};

/// Whether an elevation request for an operation was approved (E12).
pub trait ElevationApprovals: Send + Sync {
    /// Whether `user_sid` may run `operation` on `product` now.
    fn approved(
        &self,
        user_sid: Option<&str>,
        product: &InstalledProduct,
        detected: &DetectedUninstall,
    ) -> bool;
}

/// No elevation broker: nothing is approved.
#[derive(Debug, Default)]
pub struct NoApprovals;

impl ElevationApprovals for NoApprovals {
    fn approved(&self, _: Option<&str>, _: &InstalledProduct, _: &DetectedUninstall) -> bool {
        false
    }
}

/// The decision for one process creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallOutcome {
    /// What was detected.
    pub detected: DetectedUninstall,
    /// The decision.
    pub decision: ControlDecision,
    /// Whether the process may start.
    pub permitted: bool,
}

/// The uninstall control.
pub struct UninstallGuard<'a> {
    /// The control's settings.
    pub control: &'a UninstallControl,
    /// The installed-product inventory.
    pub products: &'a [InstalledProduct],
    /// The elevation broker.
    pub approvals: &'a dyn ElevationApprovals,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

impl UninstallGuard<'_> {
    /// Decides a new process. `None` when it is not an uninstall, modify or
    /// repair of a known product.
    #[must_use]
    pub fn on_process_create(
        &self,
        attempt: &Attempt,
        overrides: &[palisade_policy::sysctl::Override],
        now: i64,
    ) -> Option<UninstallOutcome> {
        let detected = detect_uninstall(&attempt.command_line, self.products)?;
        Some(self.decide(detected, attempt, overrides, now))
    }

    /// Decides a packaged-app removal reported by the package manager.
    #[must_use]
    pub fn on_package_removal(
        &self,
        package_name: &str,
        attempt: &Attempt,
        overrides: &[palisade_policy::sysctl::Override],
        now: i64,
    ) -> Option<UninstallOutcome> {
        let detected = detect_package_removal(package_name, self.products)?;
        Some(self.decide(detected, attempt, overrides, now))
    }

    fn decide(
        &self,
        detected: DetectedUninstall,
        attempt: &Attempt,
        overrides: &[palisade_policy::sysctl::Override],
        now: i64,
    ) -> UninstallOutcome {
        let product = &self.products[detected.product];
        let approved = self
            .approvals
            .approved(attempt.user_sid.as_deref(), product, &detected);
        let req = UninstallRequest {
            product: product.as_ref(),
            operation: detected.operation,
            elevation_approved: approved,
        };
        let decision = decide_uninstall(self.control, &req, overrides, now);
        emit_decision(self.sink, ControlKind::Uninstall, &decision, now, |e| {
            attempt.fields(
                e.with("product.name", Some(product.name.as_str()))
                    .with("product.publisher", Some(product.publisher.as_str()))
                    .with("product.version", Some(product.version.as_str()))
                    .with("product.code", product.product_code.as_deref())
                    .with(
                        "uninstall.operation",
                        Some(format!("{:?}", detected.operation).to_ascii_lowercase()),
                    )
                    .with("uninstall.via", Some(via_name(detected.via))),
            )
        });
        UninstallOutcome {
            detected,
            permitted: permits(&decision),
            decision,
        }
    }
}

/// The event name of an uninstall path.
#[must_use]
pub const fn via_name(via: UninstallVia) -> &'static str {
    match via {
        UninstallVia::WindowsInstaller => "windows_installer",
        UninstallVia::ExeUninstaller => "exe_uninstaller",
        UninstallVia::PackageRemoval => "package_removal",
    }
}
