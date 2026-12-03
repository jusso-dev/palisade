//! Exercise the Windows mutation callback through the portable IPC dispatcher.

use super::*;
use crate::ipc::{dispatch, mutation, tests::hooks};
use palisade_proto::{
    local::{AccessTier, CallerIdentity, Outcome as IpcOutcome, Request},
    pki::secret_code::SecretCodeHash,
};
use redeem::BreakGlassPolicy;
use std::{cell::Cell, sync::Mutex};

const ADMIN: CallerIdentity = CallerIdentity {
    tier: AccessTier::Admin,
    signed_caller: true,
    predates_listener: true,
};

fn loglevel(code: &str) -> Request {
    Request::LogLevel {
        level: "debug".into(),
        subsystem: "comms".into(),
        duration_secs: 60,
        auth_code: code.into(),
    }
}

fn check(
    request: Request,
    caller: CallerIdentity,
    guard: Option<&Guard>,
    device: Option<&Device>,
    policy: &BreakGlassPolicy,
    expected: IpcOutcome,
) {
    let actions = Cell::new(0);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut handlers = hooks(|| None, log.clone());
    handlers.authorize_mutation = Box::new(|req, identity, code| {
        mutation::authorize(req, identity, code, guard, |_| {
            device.map(|d| (d.clone(), None, policy.clone()))
        })
    });
    handlers.admin_action = Box::new(|_| {
        actions.set(actions.get() + 1);
        Ok("{}".into())
    });
    let reply = dispatch(&request, caller, handlers);
    assert_eq!(reply.outcome, expected as i32);
    assert_eq!(actions.get(), usize::from(expected == IpcOutcome::Ok));
    let records = log.lock().unwrap();
    if expected == IpcOutcome::Reconnect {
        assert!(records.is_empty());
    } else {
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].verb, request.verb_name());
        assert_eq!(records[0].outcome, expected);
    }
}

#[test]
fn diagnostics_checks_enrollment_scope_expiry_and_revocation_before_dispatch() {
    use IpcOutcome::{Denied, Ok as Allowed};
    let rig = Rig::new("diagnostics-approval");
    let guard = rig.guard();
    let policy = BreakGlassPolicy::default();
    let device = Some(&rig.pki.device);
    let run = |request, outcome| check(request, ADMIN, Some(&guard), device, &policy, outcome);
    let stop = rig.pki.token(&[Operation::Stop], 1, HOUR);
    let diag = rig.pki.token(&[Operation::Diagnostics], 2, HOUR);

    run(loglevel(""), Denied);
    run(loglevel("invalid"), Denied);
    check(loglevel(&diag), ADMIN, None, device, &policy, Denied);
    check(loglevel(&diag), ADMIN, Some(&guard), None, &policy, Denied);
    run(loglevel(&stop), Denied);
    run(Request::ServiceRestart { auth_code: stop }, Allowed);
    run(loglevel(""), Denied);
    run(loglevel(&diag), Allowed);
    run(loglevel(&diag), Denied);
    run(loglevel(""), Allowed);
    run(loglevel("invalid"), Denied);
    run(
        Request::ServiceRestart {
            auth_code: String::new(),
        },
        Denied,
    );
    run(
        Request::CacheFlush {
            hash: true,
            catalog: false,
            auth_code: String::new(),
        },
        Denied,
    );

    guard.revoke_nonces(&[[2; 16]], NOW + DAY).unwrap();
    run(loglevel(""), Denied);
    run(loglevel(&diag), Denied);

    let reusable = rig
        .pki
        .token_with(&[Operation::Diagnostics], 4, NOW, HOUR, false);
    run(loglevel(&reusable), Allowed);
    guard.interrupt(EndReason::Resume).unwrap();
    run(loglevel(""), Denied);
    run(loglevel(&reusable), Allowed);
    guard.revoke_nonces(&[[4; 16]], NOW + DAY).unwrap();
    run(loglevel(&reusable), Denied);

    let short = rig.pki.token(&[Operation::Diagnostics], 3, 2 * MINUTE);
    run(loglevel(&short), Allowed);
    rig.clock.advance(MINUTE);
    run(loglevel(""), Denied);
    run(loglevel(&short), Denied);
}

#[test]
fn policy_password_and_system_access_respect_pipe_identity_checks() {
    use IpcOutcome::{Denied, Ok as Allowed, Reconnect};
    let rig = Rig::new("diagnostics-password");
    let guard = rig.guard();
    let password = "Synthetic-Test-Password-17!";
    let policy = BreakGlassPolicy {
        cli_password_hash: Some(
            SecretCodeHash::hash_cli_password_with_params(password, fast_argon2()).unwrap(),
        ),
        ..BreakGlassPolicy::default()
    };
    let run = |identity, code, outcome| {
        check(
            loglevel(code),
            identity,
            Some(&guard),
            Some(&rig.pki.device),
            &policy,
            outcome,
        )
    };
    run(
        CallerIdentity {
            tier: AccessTier::Interactive,
            ..ADMIN
        },
        password,
        Denied,
    );
    run(
        CallerIdentity {
            signed_caller: false,
            ..ADMIN
        },
        password,
        Denied,
    );
    run(
        CallerIdentity {
            predates_listener: false,
            ..ADMIN
        },
        password,
        Reconnect,
    );
    run(ADMIN, "invalid", Denied);
    run(ADMIN, password, Allowed);
    let system = CallerIdentity {
        tier: AccessTier::System,
        ..ADMIN
    };
    check(loglevel(""), system, None, None, &policy, Allowed);
    check(
        loglevel(""),
        CallerIdentity {
            signed_caller: false,
            ..system
        },
        None,
        None,
        &policy,
        Denied,
    );
}

#[test]
fn daily_diagnostics_code_requires_signed_policy_and_enrolled_secret() {
    use palisade_proto::{
        local::Outcome,
        pki::daily_code::{DailyCode, DeviceSecret, UtcDay},
    };
    let rig = Rig::new("ipc-daily");
    let guard = rig.guard();
    let secret = DeviceSecret::from_bytes([9; 32]);
    let ops = Operations::new(&[Operation::Diagnostics]).unwrap();
    let code = DailyCode::derive(&secret, UtcDay::from_timestamp(ts(NOW)), ops).to_text();
    let authorize = |enabled, provisioned: bool| {
        mutation::authorize(&loglevel(&code), ADMIN, &code, Some(&guard), |_| {
            let policy = BreakGlassPolicy {
                daily_code_enabled: enabled,
                ..BreakGlassPolicy::default()
            };
            Some((
                rig.pki.device.clone(),
                provisioned.then(|| DeviceSecret::from_bytes([9; 32])),
                policy,
            ))
        })
    };
    assert_eq!(authorize(false, true), Err(Outcome::Denied));
    assert_eq!(authorize(true, false), Err(Outcome::Denied));
    assert_eq!(authorize(true, true), Ok(()));
    assert_eq!(authorize(true, true), Err(Outcome::Denied));
}

#[test]
fn delayed_claim_cannot_extend_diagnostics_past_token_expiry() {
    let rig = Rig::new("ipc-delayed-claim");
    let guard = rig.guard();
    let diag = rig.pki.token(&[Operation::Diagnostics], 6, HOUR);
    rig.unlock(&diag, Operation::Diagnostics).unwrap();
    rig.clock.advance(55 * MINUTE);
    assert!(guard.claim().unwrap());
    assert!(guard.allows(Operation::Diagnostics));
    rig.clock.advance(4 * MINUTE);
    assert!(!guard.allows(Operation::Diagnostics));
}
