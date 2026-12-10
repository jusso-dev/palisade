//! Optional protected process light (PPL) for the agent service (#221,
//! [ADR 0021](../../../docs/adr/0021-protected-process-light.md)).
//!
//! Palisade's default protection is the driver-backed handle protection of
//! #220. Running the agent as an antimalware PPL needs an early-launch
//! antimalware (ELAM) driver signed through the OS vendor's antimalware
//! partner program, which this project cannot get. This module is the
//! scaffold an organisation that *can* sign its own ELAM driver builds on,
//! and it holds the guardrails that keep everyone else safe:
//!
//! - **Off by default, twice over.** Protection is only asked for when the
//!   binary was built with the `ppl` Cargo feature **and** the install
//!   property `PALISADE_ENABLE_PPL=1` was given ([`decide`]). A release
//!   build has no `ppl` feature, so `PALISADE_ENABLE_PPL=1` on it changes
//!   nothing and is reported as [`Unprotected::NotBuilt`].
//! - **A protected service can always be serviced and removed.** An
//!   unprotected process cannot stop or reconfigure a protected service,
//!   so [`servicing_plan`] has the service itself clear its protection and
//!   stop, on a verified #222 unlock token, before anything else touches
//!   it, and removes the ELAM driver only after the service is gone.
//!
//! The Windows calls themselves (`InstallELAMCertificateInfo`,
//! `ChangeServiceConfig2`) are not made yet: productionising the opt-in is
//! a follow-up to #221. Everything here is platform-independent and tested
//! on every OS.

#![forbid(unsafe_code)]

use palisade_proto::pki::unlock::Operation;

/// `SERVICE_CONFIG_LAUNCH_PROTECTED`: the `ChangeServiceConfig2` info level
/// that sets a service's launch protection.
pub const SERVICE_CONFIG_LAUNCH_PROTECTED: u32 = 12;
/// `SERVICE_LAUNCH_PROTECTED_NONE`: the service starts unprotected.
pub const SERVICE_LAUNCH_PROTECTED_NONE: u32 = 0;
/// `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`: the service starts as an
/// antimalware protected process light.
pub const SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT: u32 = 3;

// The SDK's values, checked where the SDK bindings exist.
#[cfg(windows)]
const _: () = {
    use windows_sys::Win32::System::Services as svc;
    assert!(SERVICE_CONFIG_LAUNCH_PROTECTED == svc::SERVICE_CONFIG_LAUNCH_PROTECTED);
    assert!(SERVICE_LAUNCH_PROTECTED_NONE == svc::SERVICE_LAUNCH_PROTECTED_NONE);
    assert!(
        SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT
            == svc::SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT
    );
};

/// The installer property that asks for protection (`0` or `1`, default `0`).
pub const INSTALL_PROPERTY: &str = "PALISADE_ENABLE_PPL";
/// The value the installer stores it under, in the agent's settings key.
pub const SETTINGS_VALUE: &str = "EnablePpl";
/// Whether this binary was built with the `ppl` feature.
pub const BUILT_WITH_PPL: bool = cfg!(feature = "ppl");

/// What the installer asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PplRequest {
    /// `PALISADE_ENABLE_PPL=0`, or not given. The default.
    #[default]
    Off,
    /// `PALISADE_ENABLE_PPL=1`.
    On,
}

/// A `PALISADE_ENABLE_PPL` value other than `0` or `1`. It is treated as
/// `0`: an invalid value never turns protection on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPplValue;

impl std::fmt::Display for InvalidPplValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{SETTINGS_VALUE} is not 0 or 1; ignored, PPL stays off")
    }
}

impl std::error::Error for InvalidPplValue {}

impl PplRequest {
    /// Parses the stored value: missing or `"0"` is [`Self::Off`], `"1"` is
    /// [`Self::On`], anything else is an error (and the caller keeps
    /// [`Self::Off`]).
    ///
    /// # Errors
    ///
    /// [`InvalidPplValue`] for any other value.
    pub fn parse(value: Option<&str>) -> Result<Self, InvalidPplValue> {
        match value {
            None | Some("0") => Ok(Self::Off),
            Some("1") => Ok(Self::On),
            Some(_) => Err(InvalidPplValue),
        }
    }
}

/// Why the agent runs unprotected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unprotected {
    /// `PALISADE_ENABLE_PPL` is `0` or missing: the default.
    NotRequested,
    /// `PALISADE_ENABLE_PPL=1`, but this binary was built without the `ppl`
    /// feature, so it is not signed for an ELAM driver's certificate.
    NotBuilt,
}

/// How the agent service should be launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// An ordinary service.
    Unprotected(Unprotected),
    /// An antimalware protected process light.
    AntimalwareLight,
}

impl Protection {
    /// The `SERVICE_LAUNCH_PROTECTED_INFO` value for this protection.
    #[must_use]
    pub const fn launch_protected(self) -> u32 {
        match self {
            Self::Unprotected(_) => SERVICE_LAUNCH_PROTECTED_NONE,
            Self::AntimalwareLight => SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT,
        }
    }

    /// Whether the service is protected.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::AntimalwareLight)
    }
}

/// Decides the launch protection from the install request and whether the
/// binary was `built` with the `ppl` feature (normally [`BUILT_WITH_PPL`]).
/// Both must say yes.
#[must_use]
pub const fn decide(request: PplRequest, built: bool) -> Protection {
    match (request, built) {
        (PplRequest::Off, _) => Protection::Unprotected(Unprotected::NotRequested),
        (PplRequest::On, false) => Protection::Unprotected(Unprotected::NotBuilt),
        (PplRequest::On, true) => Protection::AntimalwareLight,
    }
}

/// What the installer is doing to an installed agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Servicing {
    /// Replacing the agent's binaries with another version.
    Update,
    /// Removing the agent.
    Uninstall,
}

impl Servicing {
    /// The #222 unlock-token operation a protected agent needs before it
    /// stops for this servicing.
    #[must_use]
    pub const fn required_operation(self) -> Operation {
        match self {
            Self::Update => Operation::Stop,
            Self::Uninstall => Operation::Uninstall,
        }
    }
}

/// One step of servicing an installed agent, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The protected service verifies and redeems a #222 unlock token for
    /// this operation, inside the service.
    RedeemToken(Operation),
    /// The protected service sets its own launch protection to
    /// [`SERVICE_LAUNCH_PROTECTED_NONE`]. Only the service itself can: the
    /// service control manager refuses this change from an unprotected caller.
    ClearLaunchProtection,
    /// The service stops. A protected service stops itself.
    StopService,
    /// The installer replaces the binaries.
    ReplaceBinaries,
    /// The installer registers the ELAM driver's certificate information
    /// again (`InstallELAMCertificateInfo`), for the new binaries' signer.
    RegisterElamCertificateInfo,
    /// The installer sets the launch protection to antimalware light again.
    RestoreLaunchProtection,
    /// The installer starts the service.
    StartService,
    /// The installer deletes the service.
    RemoveService,
    /// The installer removes the ELAM driver.
    RemoveElamDriver,
}

impl Step {
    /// Whether the step runs inside the protected service, rather than in
    /// the installer.
    #[must_use]
    pub const fn runs_in_service(self) -> bool {
        matches!(
            self,
            Self::RedeemToken(_) | Self::ClearLaunchProtection | Self::StopService
        )
    }
}

/// Why a protected agent refuses to be serviced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No verified unlock token authorises the operation. A protected
    /// agent cannot be stopped or removed without one: that is what PPL is
    /// for.
    NotAuthorised(Operation),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAuthorised(op) => write!(
                f,
                "a protected agent needs a verified unlock token for `{}`",
                op.label()
            ),
        }
    }
}

impl std::error::Error for Refused {}

/// The ordered steps to update or uninstall an agent running with
/// `protection`, given the operations a verified unlock token authorises.
///
/// An unprotected agent is stopped and serviced in the usual way (its own
/// #222 checks still apply). A protected one first redeems a token, clears
/// its own protection and stops itself; an uninstall removes the ELAM
/// driver only after the service is deleted, so a protected service is
/// never left registered without the driver that lets it start.
///
/// # Errors
///
/// [`Refused::NotAuthorised`] when the agent is protected and `authorised`
/// lacks [`Servicing::required_operation`].
pub fn servicing_plan(
    servicing: Servicing,
    protection: Protection,
    authorised: &[Operation],
) -> Result<Vec<Step>, Refused> {
    if !protection.is_protected() {
        return Ok(match servicing {
            Servicing::Update => vec![Step::StopService, Step::ReplaceBinaries, Step::StartService],
            Servicing::Uninstall => vec![Step::StopService, Step::RemoveService],
        });
    }
    let op = servicing.required_operation();
    if !authorised.contains(&op) {
        return Err(Refused::NotAuthorised(op));
    }
    let mut steps = vec![
        Step::RedeemToken(op),
        Step::ClearLaunchProtection,
        Step::StopService,
    ];
    steps.extend_from_slice(match servicing {
        Servicing::Update => &[
            Step::ReplaceBinaries,
            Step::RegisterElamCertificateInfo,
            Step::RestoreLaunchProtection,
            Step::StartService,
        ][..],
        Servicing::Uninstall => &[Step::RemoveService, Step::RemoveElamDriver][..],
    });
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(steps: &[Step], step: Step) -> usize {
        steps
            .iter()
            .position(|s| *s == step)
            .unwrap_or_else(|| panic!("{step:?} missing from {steps:?}"))
    }

    #[test]
    fn ppl_is_off_by_default() {
        assert_eq!(PplRequest::default(), PplRequest::Off);
        assert_eq!(PplRequest::parse(None), Ok(PplRequest::Off));
        assert_eq!(
            decide(PplRequest::default(), BUILT_WITH_PPL),
            Protection::Unprotected(Unprotected::NotRequested)
        );
        // Even a `ppl` build stays unprotected unless the property asks.
        assert_eq!(
            decide(PplRequest::Off, true),
            Protection::Unprotected(Unprotected::NotRequested)
        );
        assert_eq!(BUILT_WITH_PPL, cfg!(feature = "ppl"));
    }

    #[test]
    fn the_ppl_feature_is_not_a_default_feature() {
        let manifest: toml::Table =
            toml::from_str(include_str!("../Cargo.toml")).expect("Cargo.toml parses");
        let features = manifest["features"].as_table().expect("[features]");
        assert!(features.contains_key("ppl"), "the `ppl` feature exists");
        assert_eq!(
            features["ppl"].as_array().map(Vec::len),
            Some(0),
            "`ppl` turns on nothing else"
        );
        for (name, enables) in features {
            let enables = enables.as_array().expect("feature list");
            assert!(
                !enables.iter().any(|f| f.as_str() == Some("ppl")),
                "feature `{name}` must not turn on `ppl`"
            );
        }
    }

    #[test]
    fn only_zero_and_one_are_accepted() {
        assert_eq!(PplRequest::parse(Some("0")), Ok(PplRequest::Off));
        assert_eq!(PplRequest::parse(Some("1")), Ok(PplRequest::On));
        for bad in ["2", "yes", "true", "on", " 1", "1 ", "01", "-1"] {
            assert_eq!(
                PplRequest::parse(Some(bad)),
                Err(InvalidPplValue),
                "{bad:?}"
            );
        }
        assert!(InvalidPplValue.to_string().contains("PPL stays off"));
    }

    #[test]
    fn protection_needs_both_the_feature_and_the_property() {
        assert_eq!(
            decide(PplRequest::On, false),
            Protection::Unprotected(Unprotected::NotBuilt)
        );
        assert_eq!(decide(PplRequest::On, true), Protection::AntimalwareLight);
        assert_eq!(
            decide(PplRequest::On, false).launch_protected(),
            SERVICE_LAUNCH_PROTECTED_NONE
        );
        assert_eq!(
            decide(PplRequest::On, true).launch_protected(),
            SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT
        );
        assert_eq!(SERVICE_CONFIG_LAUNCH_PROTECTED, 12);
        assert_eq!(SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT, 3);
    }

    #[test]
    fn an_unprotected_agent_is_serviced_as_usual() {
        let off = decide(PplRequest::Off, true);
        assert_eq!(
            servicing_plan(Servicing::Uninstall, off, &[]),
            Ok(vec![Step::StopService, Step::RemoveService])
        );
        assert_eq!(
            servicing_plan(Servicing::Update, off, &[]),
            Ok(vec![
                Step::StopService,
                Step::ReplaceBinaries,
                Step::StartService
            ])
        );
    }

    #[test]
    fn a_protected_agent_needs_the_matching_unlock_token() {
        let on = Protection::AntimalwareLight;
        assert_eq!(
            servicing_plan(Servicing::Uninstall, on, &[]),
            Err(Refused::NotAuthorised(Operation::Uninstall))
        );
        // A stop token does not authorise removal, nor the reverse.
        assert_eq!(
            servicing_plan(Servicing::Uninstall, on, &[Operation::Stop]),
            Err(Refused::NotAuthorised(Operation::Uninstall))
        );
        assert_eq!(
            servicing_plan(Servicing::Update, on, &[Operation::Uninstall]),
            Err(Refused::NotAuthorised(Operation::Stop))
        );
        assert!(
            Refused::NotAuthorised(Operation::Uninstall)
                .to_string()
                .contains("`uninstall`")
        );
    }

    #[test]
    fn a_protected_agent_clears_its_own_protection_before_anything_else() {
        let on = Protection::AntimalwareLight;
        for (servicing, ops) in [
            (Servicing::Uninstall, &[Operation::Uninstall][..]),
            (Servicing::Update, &[Operation::Stop][..]),
        ] {
            let steps = servicing_plan(servicing, on, ops).unwrap();
            let op = servicing.required_operation();
            assert_eq!(
                steps[..3],
                [
                    Step::RedeemToken(op),
                    Step::ClearLaunchProtection,
                    Step::StopService
                ],
                "{servicing:?}"
            );
            // Only those first steps run inside the protected service; the
            // installer does the rest, once the service is unprotected and
            // stopped.
            assert!(steps[..3].iter().all(|s| s.runs_in_service()));
            assert!(steps[3..].iter().all(|s| !s.runs_in_service()));
        }
    }

    #[test]
    fn uninstall_removes_the_elam_driver_last() {
        let steps = servicing_plan(
            Servicing::Uninstall,
            Protection::AntimalwareLight,
            &[Operation::Uninstall],
        )
        .unwrap();
        assert!(
            position(&steps, Step::ClearLaunchProtection) < position(&steps, Step::RemoveService)
        );
        assert!(position(&steps, Step::RemoveService) < position(&steps, Step::RemoveElamDriver));
        assert_eq!(steps.last(), Some(&Step::RemoveElamDriver));
    }

    #[test]
    fn update_re_registers_before_restoring_protection() {
        let steps = servicing_plan(
            Servicing::Update,
            Protection::AntimalwareLight,
            &[Operation::Stop],
        )
        .unwrap();
        assert!(
            position(&steps, Step::ReplaceBinaries)
                < position(&steps, Step::RegisterElamCertificateInfo)
        );
        assert!(
            position(&steps, Step::RegisterElamCertificateInfo)
                < position(&steps, Step::RestoreLaunchProtection)
        );
        assert!(
            position(&steps, Step::RestoreLaunchProtection) < position(&steps, Step::StartService)
        );
    }
}
