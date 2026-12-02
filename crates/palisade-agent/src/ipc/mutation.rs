//! Additional approval for #67 mutations after the pipe has authenticated the caller.

use palisade_proto::{
    events::{HostId, TenantId, Timestamp, Uuid7},
    local::{AccessTier, CallerIdentity, Outcome, Request},
    pki::{
        daily_code::{DailyCode, DeviceSecret},
        unlock::{Operation, UnlockToken},
    },
    policy_bundle::select::Load,
};

use crate::{
    policy_cache::Active,
    tamper::{
        Guard,
        redeem::{BreakGlassCredential, BreakGlassPolicy, Device},
    },
};

/// Only the current signed policy may enable a local credential. Signed unlock
/// tokens have their own enrollment trust and do not require a policy bundle.
pub(crate) fn local_policy(
    active: &Active,
    tenant: TenantId,
    device: HostId,
    group: Uuid7,
    now: Timestamp,
) -> BreakGlassPolicy {
    use palisade_policy::bundle::TargetScope;
    if matches!(active.load(), Load::Active { signed: true, .. })
        && active.header().is_some_and(|h| {
            h.target.tenant == tenant.0
                && match h.target.scope {
                    TargetScope::Device(id) => id == device.0,
                    TargetScope::Group(id) => id == group,
                }
                && h.expires_at.is_none_or(|end| now.unix_micros() < end)
        })
    {
        BreakGlassPolicy::from_policy_settings(&active.policy().policy().document().policy.settings)
    } else {
        BreakGlassPolicy::default()
    }
}

pub(crate) fn authorize(
    request: &Request,
    caller: CallerIdentity,
    code: &str,
    guard: Option<&Guard>,
    enrollment: impl FnOnce(Timestamp) -> Option<(Device, Option<DeviceSecret>, BreakGlassPolicy)>,
) -> Result<(), Outcome> {
    let op = match request {
        Request::LogLevel { .. } | Request::DiagCollect { .. } => Operation::Diagnostics,
        Request::ServiceRestart { .. } => Operation::Stop,
        Request::CheckIn { .. }
        | Request::InventoryRescan { .. }
        | Request::CacheFlush { .. }
        | Request::GroupsRefresh { .. }
        | Request::PolicyRollback { .. } => Operation::Maintenance,
        _ => return Err(Outcome::Denied),
    };
    match caller.tier {
        AccessTier::System => return Ok(()),
        AccessTier::Interactive => return Err(Outcome::Denied),
        AccessTier::Admin => {}
    }
    let guard = guard.filter(|g| g.started()).ok_or(Outcome::Denied)?;
    if !code.is_empty() {
        let (device, secret, policy) = enrollment(
            Timestamp::from_unix_micros(guard.credential_time_micros()).ok_or(Outcome::Denied)?,
        )
        .ok_or(Outcome::Denied)?;
        let credential = if UnlockToken::from_text(code).is_ok() {
            BreakGlassCredential::UnlockToken(code)
        } else if policy.daily_code_enabled && DailyCode::parse(code).is_ok() {
            BreakGlassCredential::DailyCode(code)
        } else {
            BreakGlassCredential::CliPassword(code)
        };
        guard
            .redeem_credential(credential, &device, secret.as_ref(), &policy, op)
            .map_err(|_| Outcome::Denied)?;
    }
    guard.authorize(op).map_err(|_| Outcome::Denied)
}
