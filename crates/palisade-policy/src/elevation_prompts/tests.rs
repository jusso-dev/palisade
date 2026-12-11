//! Comprehensive unit tests for `palisade_policy::elevation_prompts` (#156).

use std::collections::{BTreeMap, BTreeSet};

use super::*;

fn sample_oidc_step(flow: OidcFlow) -> MfaOidcStep {
    MfaOidcStep {
        authority: "https://idp.example.test".to_owned(),
        client_id: "palisade-desktop".to_owned(),
        flow,
        use_embedded_webview: false,
        scopes: vec!["openid".to_owned(), "profile".to_owned()],
        acr_values: vec!["urn:palisade:mfa".to_owned()],
        max_age_secs: Some(300),
        send_login_hint: true,
        proxy: None,
        required_claims: BTreeMap::from([("device_compliant".to_owned(), "true".to_owned())]),
        allow_different_identity: false,
    }
}

fn sample_radius_step() -> MfaRadiusStep {
    MfaRadiusStep {
        servers: vec![RadiusServerConfig {
            host: "radius.corp.test".to_owned(),
            port: 1812,
        }],
        secret_ref: "dpapi:radius-primary".to_owned(),
        protocol: RadiusAuthProtocol::MsChapV2,
        timeout_seconds: 5,
        retries: 2,
    }
}

fn sample_prompt(steps: PromptStepExpr) -> PromptDefinition {
    PromptDefinition {
        id: "prompt-admin-tool".to_owned(),
        name: "Admin Tool Elevation".to_owned(),
        kind: PromptKind::Modal,
        title: "Elevation Required".to_owned(),
        header_style: HeaderStyle::Warning,
        body: "Approve elevation for {app} requested by {user} ({unknown} {unclosed".to_owned(),
        buttons: PromptButtons::default(),
        timeout_seconds: DEFAULT_TIMEOUT_SECS,
        secure_desktop: false,
        languages: BTreeMap::new(),
        suppress_for_minutes: 0,
        steps,
    }
}

#[test]
fn model_defaults_serde_localisation_and_templates() {
    let json = r#"{
        "id": "p-1",
        "name": "Default Prompt",
        "title": "Confirm",
        "body": "Run {app}",
        "steps": {
            "all_of": [
                { "step": { "type": "justification" } },
                { "step": { "type": "mfa_oidc", "authority": "https://idp.example.test", "client_id": "cid" } },
                { "step": { "type": "mfa_radius", "servers": [{ "host": "r.example.test" }], "secret_ref": "s1" } },
                { "step": { "type": "totp_offline" } },
                { "step": { "type": "challenge_response" } }
            ]
        }
    }"#;

    let mut def: PromptDefinition = serde_json::from_str(json).unwrap();
    assert_eq!(def.timeout_seconds, DEFAULT_TIMEOUT_SECS);
    assert_eq!(def.kind, PromptKind::Modal);
    assert_eq!(def.header_style, HeaderStyle::Standard);
    assert_eq!(def.buttons.ok_label, "Approve");
    assert_eq!(def.buttons.cancel_label, "Cancel");
    assert_eq!(def.suppress_for_minutes, 0);
    assert!(!def.secure_desktop);
    assert_eq!(def.steps.depth(), 2);

    // Check defaults inside deserialized steps.
    let mut visited = Vec::new();
    def.steps.visit_steps(&mut |s| visited.push(s.kind_name()));
    assert_eq!(
        visited,
        vec![
            "justification",
            "mfa_oidc",
            "mfa_radius",
            "totp_offline",
            "challenge_response"
        ]
    );

    // Confirm Default impls on step types.
    let j_default = JustificationStep::default();
    assert_eq!(j_default.min_length, DEFAULT_JUSTIFICATION_MIN_LEN);
    assert_eq!(j_default.other_min_length, DEFAULT_OTHER_MIN_LEN);
    assert_eq!(j_default.max_length, DEFAULT_JUSTIFICATION_MAX_LEN);
    let t_default = TotpOfflineStep::default();
    assert_eq!(t_default.digits, 6);
    assert_eq!(t_default.period_seconds, 30);
    assert_eq!(t_default.skew_steps, 1);
    let cr_default = ChallengeResponseStep::default();
    assert!(cr_default.allow_offline);
    assert!(cr_default.helpdesk_contact.is_none());

    // Localisation: exact tag, primary subtag fallback, and default fallback.
    def.languages.insert(
        "fr".to_owned(),
        PromptLocale {
            title: Some("Confirmation requise".to_owned()),
            body: Some("Lancer {app}".to_owned()),
            ok_label: Some("Valider".to_owned()),
            cancel_label: Some("Annuler".to_owned()),
        },
    );
    def.languages.insert(
        "en-AU".to_owned(),
        PromptLocale {
            title: Some("Authorise Elevation".to_owned()),
            body: None,
            ok_label: None,
            cancel_label: None,
        },
    );

    let params = BTreeMap::from([
        ("app".to_owned(), "installer.exe".to_owned()),
        ("user".to_owned(), "alice".to_owned()),
    ]);

    let fr_ca = def.resolve_text(Some("fr-CA"), &params);
    assert_eq!(fr_ca.title, "Confirmation requise");
    assert_eq!(fr_ca.body, "Lancer installer.exe");
    assert_eq!(fr_ca.ok_label, "Valider");
    assert_eq!(fr_ca.cancel_label, "Annuler");

    let en_au = def.resolve_text(Some("en-AU"), &params);
    assert_eq!(en_au.title, "Authorise Elevation");
    assert_eq!(en_au.body, "Run installer.exe");
    assert_eq!(en_au.ok_label, "Approve");

    let fallback = def.resolve_text(Some("de-DE"), &params);
    assert_eq!(fallback.title, "Confirm");

    // PredefinedReason localisation.
    let reason = PredefinedReason {
        id: "maint".to_owned(),
        label: "Maintenance".to_owned(),
        labels_by_lang: BTreeMap::from([("fr".to_owned(), "Maintenance planifiée".to_owned())]),
    };
    assert_eq!(
        reason.localized_label(Some("fr-FR")),
        "Maintenance planifiée"
    );
    assert_eq!(reason.localized_label(Some("es")), "Maintenance");
    assert_eq!(reason.localized_label(None), "Maintenance");

    // Unclosed brace and unknown placeholder rendering.
    let rendered = render_template("Run {app} for {missing} {unclosed", &params);
    assert_eq!(rendered, "Run installer.exe for {missing} {unclosed");

    // Suppressible classification.
    assert!(!PromptStep::Confirm(ConfirmStep::default()).is_suppressible());
    assert!(!PromptStep::Justification(JustificationStep::default()).is_suppressible());
    assert!(
        PromptStep::UserReauth(UserReauthStep {
            methods: vec![ReauthMethod::Password]
        })
        .is_suppressible()
    );
    assert!(PromptStep::MfaOidc(sample_oidc_step(OidcFlow::DeviceCode)).is_suppressible());
    assert!(PromptStep::MfaRadius(sample_radius_step()).is_suppressible());
    assert!(PromptStep::TotpOffline(TotpOfflineStep::default()).is_suppressible());
    assert!(!PromptStep::ChallengeResponse(ChallengeResponseStep::default()).is_suppressible());
    assert!(
        !PromptStep::DesignatedAuthoriser(DesignatedAuthoriserStep {
            principals: Vec::new(),
            mode: AuthoriserMode::AuthoriseOnly,
        })
        .is_suppressible()
    );

    // Roundtrip serialization check.
    let encoded = serde_json::to_string(&def).unwrap();
    let decoded: PromptDefinition = serde_json::from_str(&encoded).unwrap();
    assert_eq!(def, decoded);
}

#[test]
fn eval_all_of_justification_and_mfa_oidc_acceptance() {
    let def = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
            min_length: 20,
            ..JustificationStep::default()
        })),
        PromptStepExpr::Step(PromptStep::MfaOidc(sample_oidc_step(
            OidcFlow::AuthorizationCodePkce,
        ))),
    ]));

    // Only justification passes -> blocked.
    let partial = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            text: "Deploying urgent security patch for ticket".to_owned(),
            ..JustificationSubmission::default()
        }),
        ..PromptStepEvidence::default()
    };
    let r1 = evaluate_prompt(&def, PromptUserAction::Submit, &partial);
    assert_eq!(r1.outcome, PromptEvalOutcome::Unsatisfied);
    assert_eq!(r1.steps_presented, vec!["justification", "mfa_oidc"]);
    assert_eq!(r1.steps_passed, vec!["justification"]);
    assert_eq!(
        r1.failures,
        vec![StepFailureReason::NotProvided("mfa_oidc".to_owned())]
    );

    // Both pass -> satisfied!
    let full = PromptStepEvidence {
        mfa_oidc: Some(OidcVerificationSummary {
            verified: true,
            issuer: "https://idp.example.test".to_owned(),
            subject: "alice@example.test".to_owned(),
            acr: Some("urn:palisade:mfa".to_owned()),
            amr: vec!["pwd".to_owned(), "hwk".to_owned()],
            identity_matches_session: true,
        }),
        ..partial
    };
    let r2 = evaluate_prompt(&def, PromptUserAction::Submit, &full);
    assert_eq!(r2.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(r2.steps_passed, vec!["justification", "mfa_oidc"]);
    assert!(r2.failures.is_empty());

    // Cancel and Timeout return distinct outcomes.
    let cancelled = evaluate_prompt(&def, PromptUserAction::Cancel, &full);
    assert_eq!(cancelled.outcome, PromptEvalOutcome::CancelledByUser);
    assert!(cancelled.steps_passed.is_empty());

    let timed_out = evaluate_prompt(&def, PromptUserAction::Timeout, &full);
    assert_eq!(timed_out.outcome, PromptEvalOutcome::TimedOut);
    assert!(timed_out.steps_passed.is_empty());
}

#[test]
fn eval_any_of_and_suppression_cache() {
    let mut def = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep {
            prompt_text: Some("Proceed?".to_owned()),
        })),
        PromptStepExpr::AnyOf(vec![
            PromptStepExpr::Step(PromptStep::UserReauth(UserReauthStep {
                methods: vec![ReauthMethod::Password, ReauthMethod::SmartCard],
            })),
            PromptStepExpr::Step(PromptStep::TotpOffline(TotpOfflineStep::default())),
        ]),
    ]));
    def.suppress_for_minutes = 60;

    // Neither branch passes.
    let ev_fail = PromptStepEvidence {
        confirmed: Some(true),
        totp_offline: Some(false),
        ..PromptStepEvidence::default()
    };
    let out_fail = evaluate_prompt(&def, PromptUserAction::Submit, &ev_fail);
    assert_eq!(out_fail.outcome, PromptEvalOutcome::Unsatisfied);
    assert!(
        out_fail
            .failures
            .contains(&StepFailureReason::TotpNotVerified)
    );

    // Confirm declined and confirm missing.
    let out_declined = evaluate_prompt(
        &def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            confirmed: Some(false),
            ..PromptStepEvidence::default()
        },
    );
    assert!(
        out_declined
            .failures
            .contains(&StepFailureReason::ConfirmationDeclined)
    );
    let out_missing = evaluate_prompt(
        &def,
        PromptUserAction::Submit,
        &PromptStepEvidence::default(),
    );
    assert!(
        out_missing
            .failures
            .contains(&StepFailureReason::NotProvided("confirm".to_owned()))
    );

    // Second branch passes via TOTP.
    let ev_totp = PromptStepEvidence {
        confirmed: Some(true),
        totp_offline: Some(true),
        ..PromptStepEvidence::default()
    };
    let out_totp = evaluate_prompt(&def, PromptUserAction::Submit, &ev_totp);
    assert_eq!(out_totp.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(out_totp.steps_passed, vec!["confirm", "totp_offline"]);

    // Suppression skips user_reauth when suppress_for_minutes > 0, but never skips confirm!
    let ev_suppressed = PromptStepEvidence {
        confirmed: Some(true),
        suppressed_steps: BTreeSet::from(["confirm".to_owned(), "user_reauth".to_owned()]),
        ..PromptStepEvidence::default()
    };
    let out_sup = evaluate_prompt(&def, PromptUserAction::Submit, &ev_suppressed);
    assert_eq!(out_sup.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(out_sup.steps_suppressed, vec!["user_reauth"]);

    // Empty AllOf / AnyOf fail cleanly.
    let empty_all = sample_prompt(PromptStepExpr::AllOf(Vec::new()));
    assert_eq!(
        evaluate_prompt(
            &empty_all,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::EmptyStepGroup]
    );
    let empty_any = sample_prompt(PromptStepExpr::AnyOf(Vec::new()));
    assert_eq!(
        evaluate_prompt(
            &empty_any,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::EmptyStepGroup]
    );
}

#[test]
fn eval_justification_modes_ticket_email_and_phone() {
    let reasons = vec![PredefinedReason {
        id: "chg".to_owned(),
        label: "Approved change".to_owned(),
        labels_by_lang: BTreeMap::new(),
    }];

    // ReasonsListPlusOther with ticket regex, required email, and optional phone.
    let step = JustificationStep {
        mode: JustificationMode::ReasonsListPlusOther,
        min_length: 10,
        other_min_length: 30,
        max_length: 80,
        reasons: reasons.clone(),
        remember_per_app: true,
        remember_ttl_hours: Some(24),
        require_ticket_ref: true,
        ticket_ref_pattern: Some(r"^CHG-[0-9]{4,8}$".to_owned()),
        capture_email: ContactCapture::Required,
        capture_phone: ContactCapture::Optional,
    };
    let def = sample_prompt(PromptStepExpr::Step(PromptStep::Justification(step)));

    // Missing justification.
    let r_none = evaluate_prompt(
        &def,
        PromptUserAction::Submit,
        &PromptStepEvidence::default(),
    );
    assert_eq!(
        r_none.failures,
        vec![StepFailureReason::NotProvided("justification".to_owned())]
    );

    // Other selected with too-short text, missing ticket, missing email, bad phone.
    let ev_bad = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            is_other: true,
            text: "too short".to_owned(),
            ticket_ref: Some("   ".to_owned()),
            email: None,
            phone: Some("abc-not-a-phone".to_owned()),
            selected_reason_id: None,
        }),
        ..PromptStepEvidence::default()
    };
    let r_bad = evaluate_prompt(&def, PromptUserAction::Submit, &ev_bad);
    assert!(
        r_bad
            .failures
            .contains(&StepFailureReason::JustificationTooShort { actual: 9, min: 30 })
    );
    assert!(
        r_bad
            .failures
            .contains(&StepFailureReason::MissingTicketRef)
    );
    assert!(r_bad.failures.contains(&StepFailureReason::MissingEmail));
    assert!(r_bad.failures.contains(&StepFailureReason::InvalidPhone));

    // Too-long text, invalid ticket, invalid email, overly long phone.
    let ev_bad2 = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            is_other: true,
            text: "x".repeat(81),
            ticket_ref: Some("INC-123".to_owned()),
            email: Some("not-an-email".to_owned()),
            phone: Some("1".repeat(40)),
            selected_reason_id: None,
        }),
        ..PromptStepEvidence::default()
    };
    let r_bad2 = evaluate_prompt(&def, PromptUserAction::Submit, &ev_bad2);
    assert!(
        r_bad2
            .failures
            .contains(&StepFailureReason::JustificationTooLong {
                actual: 81,
                max: 80
            })
    );
    assert!(
        r_bad2
            .failures
            .contains(&StepFailureReason::InvalidTicketRef)
    );
    assert!(r_bad2.failures.contains(&StepFailureReason::InvalidEmail));
    assert!(r_bad2.failures.contains(&StepFailureReason::InvalidPhone));

    // Email with spaces / control / bad domain fails too.
    let ev_bad_email = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            is_other: false,
            selected_reason_id: Some("chg".to_owned()),
            text: String::new(),
            ticket_ref: Some("CHG-12345".to_owned()),
            email: Some("bad email@example.com".to_owned()),
            phone: Some("123".to_owned()),
        }),
        ..PromptStepEvidence::default()
    };
    let r_bad_email = evaluate_prompt(&def, PromptUserAction::Submit, &ev_bad_email);
    assert!(
        r_bad_email
            .failures
            .contains(&StepFailureReason::InvalidEmail)
    );
    assert!(
        r_bad_email
            .failures
            .contains(&StepFailureReason::InvalidPhone)
    );

    // Valid predefined reason selection + ticket + email + valid phone.
    let ev_ok = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            is_other: false,
            selected_reason_id: Some("chg".to_owned()),
            text: String::new(),
            ticket_ref: Some("CHG-12345".to_owned()),
            email: Some("alice@corp.test".to_owned()),
            phone: Some("+61 (2) 5550-1234".to_owned()),
        }),
        ..PromptStepEvidence::default()
    };
    assert_eq!(
        evaluate_prompt(&def, PromptUserAction::Submit, &ev_ok).outcome,
        PromptEvalOutcome::Satisfied
    );

    // Pure ReasonsList: missing selection, unknown selection, invalid regex, required phone missing.
    let list_def = sample_prompt(PromptStepExpr::Step(PromptStep::Justification(
        JustificationStep {
            mode: JustificationMode::ReasonsList,
            reasons,
            require_ticket_ref: true,
            ticket_ref_pattern: Some("[unclosed".to_owned()),
            capture_phone: ContactCapture::Required,
            ..JustificationStep::default()
        },
    )));
    let r_list_bad = evaluate_prompt(
        &list_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            justification: Some(JustificationSubmission {
                selected_reason_id: Some("unknown".to_owned()),
                ticket_ref: Some("CHG-1".to_owned()),
                phone: None,
                ..JustificationSubmission::default()
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert!(
        r_list_bad
            .failures
            .contains(&StepFailureReason::InvalidReasonSelection(
                "unknown".to_owned()
            ))
    );
    assert!(
        r_list_bad
            .failures
            .contains(&StepFailureReason::InvalidTicketRegex)
    );
    assert!(
        r_list_bad
            .failures
            .contains(&StepFailureReason::MissingPhone)
    );

    let r_list_none = evaluate_prompt(
        &list_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            justification: Some(JustificationSubmission {
                selected_reason_id: None,
                ticket_ref: Some("CHG-1".to_owned()),
                phone: Some("+61400111222".to_owned()),
                ..JustificationSubmission::default()
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert!(
        r_list_none
            .failures
            .contains(&StepFailureReason::InvalidReasonSelection(String::new()))
    );
}

#[test]
fn eval_user_reauth_designated_authoriser_oidc_radius_and_cr() {
    // UserReauth: allowed method + SID match vs mismatch + disallowed method.
    let reauth_def = sample_prompt(PromptStepExpr::Step(PromptStep::UserReauth(
        UserReauthStep {
            methods: vec![ReauthMethod::Password, ReauthMethod::SmartCard],
        },
    )));
    let r_reauth_bad = evaluate_prompt(
        &reauth_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            user_reauth: Some(UserReauthVerification {
                method: ReauthMethod::OsBiometricPin,
                verified_sid: "S-1-5-21-1000".to_owned(),
                session_user_sid: "S-1-5-21-2000".to_owned(),
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert!(
        r_reauth_bad
            .failures
            .contains(&StepFailureReason::DisallowedReauthMethod(
                ReauthMethod::OsBiometricPin
            ))
    );
    assert!(
        r_reauth_bad
            .failures
            .contains(&StepFailureReason::ReauthSidMismatch)
    );

    let r_reauth_ok = evaluate_prompt(
        &reauth_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            user_reauth: Some(UserReauthVerification {
                method: ReauthMethod::SmartCard,
                verified_sid: "s-1-5-21-2000".to_owned(),
                session_user_sid: "S-1-5-21-2000".to_owned(),
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert_eq!(r_reauth_ok.outcome, PromptEvalOutcome::Satisfied);

    // DesignatedAuthoriser: live group check, unauthorised rejection, authorise_only vs run_as_authoriser.
    let auth_def = sample_prompt(PromptStepExpr::Step(PromptStep::DesignatedAuthoriser(
        DesignatedAuthoriserStep {
            principals: vec![AuthoriserPrincipal {
                sid: "S-1-5-21-999-512".to_owned(),
                scope: PrincipalScope::Directory,
                display_name: Some("IT Authorisers".to_owned()),
            }],
            mode: AuthoriserMode::AuthoriseOnly,
        },
    )));

    assert_eq!(
        evaluate_prompt(
            &auth_def,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::NotProvided(
            "designated_authoriser".to_owned()
        )]
    );

    // Unverified credentials rejected.
    assert_eq!(
        evaluate_prompt(
            &auth_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                designated_authoriser: Some(AuthoriserVerification {
                    authoriser_sid: "S-1-5-21-999-1001".to_owned(),
                    verified_group_sids: vec!["S-1-5-21-999-512".to_owned()],
                    credentials_verified: false,
                }),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::AuthoriserCredentialsNotVerified]
    );

    // Not in authoriser group -> rejected!
    assert_eq!(
        evaluate_prompt(
            &auth_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                designated_authoriser: Some(AuthoriserVerification {
                    authoriser_sid: "S-1-5-21-999-1001".to_owned(),
                    verified_group_sids: vec!["S-1-5-21-999-513".to_owned()],
                    credentials_verified: true,
                }),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::AuthoriserNotAuthorized]
    );

    // In authoriser group -> succeeds with authorise_only (run_as_authoriser == false).
    let auth_ok = evaluate_prompt(
        &auth_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            designated_authoriser: Some(AuthoriserVerification {
                authoriser_sid: "S-1-5-21-999-1001".to_owned(),
                verified_group_sids: vec!["s-1-5-21-999-512".to_owned()],
                credentials_verified: true,
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert_eq!(auth_ok.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(
        auth_ok.effective_authoriser_sid.as_deref(),
        Some("S-1-5-21-999-1001")
    );
    assert!(!auth_ok.run_as_authoriser);

    // RunAsAuthoriser mode flags run_as_authoriser = true.
    let run_as_def = sample_prompt(PromptStepExpr::AllOf(vec![PromptStepExpr::Step(
        PromptStep::DesignatedAuthoriser(DesignatedAuthoriserStep {
            principals: vec![AuthoriserPrincipal {
                sid: "S-1-5-21-999-1002".to_owned(),
                scope: PrincipalScope::Local,
                display_name: None,
            }],
            mode: AuthoriserMode::RunAsAuthoriser,
        }),
    )]));
    let run_as_ok = evaluate_prompt(
        &run_as_def,
        PromptUserAction::Submit,
        &PromptStepEvidence {
            designated_authoriser: Some(AuthoriserVerification {
                authoriser_sid: "S-1-5-21-999-1002".to_owned(),
                verified_group_sids: Vec::new(),
                credentials_verified: true,
            }),
            ..PromptStepEvidence::default()
        },
    );
    assert_eq!(run_as_ok.outcome, PromptEvalOutcome::Satisfied);
    assert!(run_as_ok.run_as_authoriser);

    // OIDC unverified and identity mismatch.
    let oidc_def = sample_prompt(PromptStepExpr::Step(PromptStep::MfaOidc(sample_oidc_step(
        OidcFlow::AuthorizationCodePkce,
    ))));
    assert_eq!(
        evaluate_prompt(
            &oidc_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                mfa_oidc: Some(OidcVerificationSummary {
                    verified: false,
                    issuer: "https://idp.example.test".to_owned(),
                    subject: "alice".to_owned(),
                    acr: None,
                    amr: Vec::new(),
                    identity_matches_session: true,
                }),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::OidcNotVerified]
    );
    assert_eq!(
        evaluate_prompt(
            &oidc_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                mfa_oidc: Some(OidcVerificationSummary {
                    verified: true,
                    issuer: "https://idp.example.test".to_owned(),
                    subject: "bob".to_owned(),
                    acr: None,
                    amr: Vec::new(),
                    identity_matches_session: false,
                }),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::OidcIdentityMismatch]
    );

    // RADIUS missing, unverified, verified.
    let rad_def = sample_prompt(PromptStepExpr::Step(PromptStep::MfaRadius(
        sample_radius_step(),
    )));
    assert_eq!(
        evaluate_prompt(
            &rad_def,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::NotProvided("mfa_radius".to_owned())]
    );
    assert_eq!(
        evaluate_prompt(
            &rad_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                mfa_radius: Some(RadiusVerificationSummary {
                    verified: false,
                    server: "radius.corp.test".to_owned(),
                }),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::RadiusNotVerified]
    );
    assert_eq!(
        evaluate_prompt(
            &rad_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                mfa_radius: Some(RadiusVerificationSummary {
                    verified: true,
                    server: "radius.corp.test".to_owned(),
                }),
                ..PromptStepEvidence::default()
            }
        )
        .outcome,
        PromptEvalOutcome::Satisfied
    );

    // TOTP missing & ChallengeResponse missing / failed / passed.
    let totp_def = sample_prompt(PromptStepExpr::Step(PromptStep::TotpOffline(
        TotpOfflineStep::default(),
    )));
    assert_eq!(
        evaluate_prompt(
            &totp_def,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::NotProvided("totp_offline".to_owned())]
    );

    let cr_def = sample_prompt(PromptStepExpr::Step(PromptStep::ChallengeResponse(
        ChallengeResponseStep::default(),
    )));
    assert_eq!(
        evaluate_prompt(
            &cr_def,
            PromptUserAction::Submit,
            &PromptStepEvidence::default()
        )
        .failures,
        vec![StepFailureReason::NotProvided(
            "challenge_response".to_owned()
        )]
    );
    assert_eq!(
        evaluate_prompt(
            &cr_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                challenge_response: Some(false),
                ..PromptStepEvidence::default()
            }
        )
        .failures,
        vec![StepFailureReason::ChallengeResponseNotVerified]
    );
    assert_eq!(
        evaluate_prompt(
            &cr_def,
            PromptUserAction::Submit,
            &PromptStepEvidence {
                challenge_response: Some(true),
                ..PromptStepEvidence::default()
            }
        )
        .outcome,
        PromptEvalOutcome::Satisfied
    );
}

#[test]
fn lint_secure_desktop_browser_oidc_error_vs_device_code_ok() {
    // Browser OIDC + secure_desktop=true -> ERROR!
    let mut bad = sample_prompt(PromptStepExpr::Step(PromptStep::MfaOidc(sample_oidc_step(
        OidcFlow::AuthorizationCodePkce,
    ))));
    bad.secure_desktop = true;
    let findings = lint_prompt(&bad);
    assert!(findings.iter().any(|f| {
        f.severity == PromptLintSeverity::Error
            && f.code == PromptLintCode::SecureDesktopWithBrowserOidc
    }));
    assert!(!is_prompt_publishable(&bad));

    // Device-code OIDC + secure_desktop=true -> publishable!
    let mut ok = sample_prompt(PromptStepExpr::Step(PromptStep::MfaOidc(sample_oidc_step(
        OidcFlow::DeviceCode,
    ))));
    ok.secure_desktop = true;
    assert!(is_prompt_publishable(&ok));

    // Embedded webview + secure_desktop=true -> ERROR!
    let mut webview_step = sample_oidc_step(OidcFlow::DeviceCode);
    webview_step.use_embedded_webview = true;
    let mut bad_wv = sample_prompt(PromptStepExpr::Step(PromptStep::MfaOidc(webview_step)));
    bad_wv.secure_desktop = true;
    assert!(
        lint_prompt(&bad_wv)
            .iter()
            .any(|f| f.code == PromptLintCode::SecureDesktopWithEmbeddedWebview)
    );
}

#[test]
fn lint_warnings_and_all_validation_errors() {
    // Warnings: run_as_authoriser, biometric + secure_desktop, toast_info with interactive step.
    let mut warn_def = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::DesignatedAuthoriser(DesignatedAuthoriserStep {
            principals: vec![AuthoriserPrincipal {
                sid: "S-1-5-21-1-500".to_owned(),
                scope: PrincipalScope::Local,
                display_name: None,
            }],
            mode: AuthoriserMode::RunAsAuthoriser,
        })),
        PromptStepExpr::Step(PromptStep::UserReauth(UserReauthStep {
            methods: vec![ReauthMethod::OsBiometricPin],
        })),
    ]));
    warn_def.kind = PromptKind::ToastInfo;
    warn_def.secure_desktop = true;

    let warn_findings = lint_prompt(&warn_def);
    assert!(is_prompt_publishable(&warn_def));
    for expected in [
        PromptLintCode::RunAsAuthoriserAttribution,
        PromptLintCode::BiometricReverificationLimitation,
        PromptLintCode::SecureDesktopWithBiometric,
        PromptLintCode::ToastInfoWithInteractiveSteps,
    ] {
        assert!(
            warn_findings
                .iter()
                .any(|f| f.severity == PromptLintSeverity::Warning && f.code == expected),
            "missing warning {expected:?}"
        );
    }

    // Errors: empty fields, bad ranges, bad step configs, empty group, deep tree.
    let mut deep = PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep::default()));
    for _ in 0..=MAX_STEP_TREE_DEPTH {
        deep = PromptStepExpr::AllOf(vec![deep]);
    }
    let broken = PromptDefinition {
        id: "  ".to_owned(),
        name: String::new(),
        kind: PromptKind::Modal,
        title: String::new(),
        header_style: HeaderStyle::Standard,
        body: String::new(),
        buttons: PromptButtons::default(),
        timeout_seconds: 0,
        secure_desktop: false,
        languages: BTreeMap::new(),
        suppress_for_minutes: MAX_SUPPRESS_MINUTES + 1,
        steps: PromptStepExpr::AllOf(vec![
            deep,
            PromptStepExpr::AnyOf(Vec::new()),
            PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
                mode: JustificationMode::ReasonsList,
                min_length: 200,
                max_length: 100,
                ticket_ref_pattern: Some("(".to_owned()),
                ..JustificationStep::default()
            })),
            PromptStepExpr::Step(PromptStep::UserReauth(UserReauthStep {
                methods: Vec::new(),
            })),
            PromptStepExpr::Step(PromptStep::DesignatedAuthoriser(DesignatedAuthoriserStep {
                principals: Vec::new(),
                mode: AuthoriserMode::AuthoriseOnly,
            })),
            PromptStepExpr::Step(PromptStep::MfaOidc(MfaOidcStep {
                authority: "http://insecure.example.test".to_owned(),
                client_id: String::new(),
                ..sample_oidc_step(OidcFlow::AuthorizationCodePkce)
            })),
            PromptStepExpr::Step(PromptStep::MfaRadius(MfaRadiusStep {
                servers: Vec::new(),
                secret_ref: String::new(),
                protocol: RadiusAuthProtocol::Pap,
                timeout_seconds: 0,
                retries: 0,
            })),
            PromptStepExpr::Step(PromptStep::TotpOffline(TotpOfflineStep {
                algorithm: TotpAlgorithm::Sha256,
                digits: 9,
                period_seconds: 0,
                skew_steps: 10,
            })),
            PromptStepExpr::Step(PromptStep::ChallengeResponse(
                ChallengeResponseStep::default(),
            )),
        ]),
    };

    let err_findings = lint_prompt(&broken);
    assert!(!is_prompt_publishable(&broken));
    for expected in [
        PromptLintCode::EmptyPromptId,
        PromptLintCode::EmptyPromptName,
        PromptLintCode::EmptyTitle,
        PromptLintCode::TimeoutOutOfRange,
        PromptLintCode::SuppressMinutesOutOfRange,
        PromptLintCode::StepTreeTooDeep,
        PromptLintCode::EmptyStepGroup,
        PromptLintCode::InvalidJustificationBounds,
        PromptLintCode::EmptyReasonsList,
        PromptLintCode::InvalidTicketRegex,
        PromptLintCode::EmptyReauthMethods,
        PromptLintCode::EmptyAuthoriserPrincipals,
        PromptLintCode::InvalidOidcConfig,
        PromptLintCode::InvalidRadiusConfig,
        PromptLintCode::InvalidTotpConfig,
    ] {
        assert!(
            err_findings
                .iter()
                .any(|f| f.severity == PromptLintSeverity::Error && f.code == expected),
            "missing error {expected:?}"
        );
    }
}

#[test]
fn lint_valid_all_step_types_and_eval_edge_branches() {
    // Valid prompt exercising every happy-path branch in lint_step.
    let valid_all = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep::default())),
        PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep::default())),
        PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
            mode: JustificationMode::ReasonsListPlusOther,
            min_length: 10,
            other_min_length: 30,
            max_length: 200,
            reasons: vec![PredefinedReason {
                id: "ops".to_owned(),
                label: "Operations".to_owned(),
                labels_by_lang: BTreeMap::new(),
            }],
            require_ticket_ref: true,
            ticket_ref_pattern: Some(r"^INC-[0-9]+$".to_owned()),
            ..JustificationStep::default()
        })),
        PromptStepExpr::Step(PromptStep::UserReauth(UserReauthStep {
            methods: vec![ReauthMethod::OsBiometricPin],
        })),
        PromptStepExpr::Step(PromptStep::DesignatedAuthoriser(DesignatedAuthoriserStep {
            principals: vec![AuthoriserPrincipal {
                sid: "S-1-5-21-1-512".to_owned(),
                scope: PrincipalScope::Directory,
                display_name: None,
            }],
            mode: AuthoriserMode::AuthoriseOnly,
        })),
        PromptStepExpr::Step(PromptStep::MfaOidc(sample_oidc_step(
            OidcFlow::AuthorizationCodePkce,
        ))),
        PromptStepExpr::Step(PromptStep::MfaRadius(sample_radius_step())),
        PromptStepExpr::Step(PromptStep::TotpOffline(TotpOfflineStep::default())),
    ]));
    assert!(is_prompt_publishable(&valid_all));
    // Biometric warning without secure_desktop (no SecureDesktopWithBiometric warning).
    let findings = lint_prompt(&valid_all);
    assert!(
        findings
            .iter()
            .any(|f| f.code == PromptLintCode::BiometricReverificationLimitation)
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.code == PromptLintCode::SecureDesktopWithBiometric)
    );

    // Non-empty RADIUS server list with port = 0 triggers InvalidRadiusConfig,
    // and other_min_length > max_length triggers InvalidJustificationBounds.
    let edge_err = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
            mode: JustificationMode::FreeText,
            min_length: 5,
            other_min_length: 60,
            max_length: 50,
            ..JustificationStep::default()
        })),
        PromptStepExpr::Step(PromptStep::MfaRadius(MfaRadiusStep {
            servers: vec![RadiusServerConfig {
                host: "radius.corp.test".to_owned(),
                port: 0,
            }],
            secret_ref: "dpapi:k".to_owned(),
            protocol: RadiusAuthProtocol::Pap,
            timeout_seconds: 5,
            retries: 1,
        })),
    ]));
    let edge_findings = lint_prompt(&edge_err);
    assert!(
        edge_findings
            .iter()
            .any(|f| f.code == PromptLintCode::InvalidJustificationBounds)
    );
    assert!(
        edge_findings
            .iter()
            .any(|f| f.code == PromptLintCode::InvalidRadiusConfig)
    );

    // Duplicate step kinds deduplicate steps_presented and steps_passed;
    // require_ticket_ref without pattern accepts any non-empty ticket.
    let dup_def = sample_prompt(PromptStepExpr::AllOf(vec![
        PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep::default())),
        PromptStepExpr::Step(PromptStep::Confirm(ConfirmStep::default())),
        PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
            min_length: 5,
            require_ticket_ref: true,
            ticket_ref_pattern: None,
            ..JustificationStep::default()
        })),
    ]));
    let ev = PromptStepEvidence {
        confirmed: Some(true),
        justification: Some(JustificationSubmission {
            text: "Valid reason text".to_owned(),
            ticket_ref: Some("TICKET-99".to_owned()),
            ..JustificationSubmission::default()
        }),
        ..PromptStepEvidence::default()
    };
    let out = evaluate_prompt(&dup_def, PromptUserAction::Submit, &ev);
    assert_eq!(out.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(out.steps_presented, vec!["confirm", "justification"]);
    assert_eq!(out.steps_passed, vec!["confirm", "justification"]);
}
