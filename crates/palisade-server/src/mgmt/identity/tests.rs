//! Store, validation, role-mapping and directory tests (#204).

use super::*;

const NOW: i64 = 1_780_000_000;

fn rule(
    source: MappingSource,
    claim: Option<&str>,
    op: MatchOp,
    value: &str,
    roles: &[&str],
    exclusive: bool,
) -> MappingRule {
    MappingRule {
        id: format!("r-{value}"),
        source,
        connection_id: None,
        matcher: RuleMatch {
            claim: claim.map(str::to_owned),
            op,
            value: value.to_owned(),
        },
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        scope: MappingScope::default(),
        exclusive,
    }
}

#[test]
fn role_mapping_is_ordered_union_with_exclusive_stop() {
    let rules = vec![
        rule(
            MappingSource::OidcClaim,
            Some("groups"),
            MatchOp::Equals,
            "helpdesk",
            &["Helpdesk"],
            false,
        ),
        rule(
            MappingSource::OidcClaim,
            Some("email"),
            MatchOp::EndsWith,
            "@example.test",
            &["Auditor"],
            false,
        ),
        rule(
            MappingSource::OidcClaim,
            Some("groups"),
            MatchOp::Equals,
            "admins",
            &["Super Admin"],
            true,
        ),
        rule(
            MappingSource::OidcClaim,
            Some("groups"),
            MatchOp::Equals,
            "admins",
            &["Never"],
            false,
        ),
    ];
    let mut input = MappingInput::default();
    input
        .oidc_claims
        .insert("groups".into(), vec!["helpdesk".into(), "admins".into()]);
    input
        .oidc_claims
        .insert("email".into(), vec!["ada@example.test".into()]);
    let out = evaluate_rules(&rules, &input);
    let roles: Vec<&str> = out.grants.iter().map(|g| g.role.as_str()).collect();
    assert_eq!(roles, vec!["Helpdesk", "Auditor", "Super Admin"]);
    assert_eq!(out.stopped_by.as_deref(), Some("r-admins"));

    // Claim values compare case-sensitively; group names case-insensitively.
    let mut input = MappingInput::default();
    input
        .oidc_claims
        .insert("groups".into(), vec!["ADMINS".into()]);
    assert!(evaluate_rules(&rules, &input).grants.is_empty());
    let scim_rules = vec![rule(
        MappingSource::ScimGroup,
        None,
        MatchOp::Equals,
        "Admins",
        &["Super Admin"],
        false,
    )];
    let input = MappingInput {
        scim_groups: vec!["admins".into()],
        ..MappingInput::default()
    };
    assert_eq!(evaluate_rules(&scim_rules, &input).grants.len(), 1);
}

#[test]
fn ldap_rules_match_sids_exactly_and_respect_connection_restriction() {
    let mut r = rule(
        MappingSource::LdapGroup,
        None,
        MatchOp::Equals,
        "S-1-5-21-1-2-3-512",
        &["Super Admin"],
        false,
    );
    r.connection_id = Some("conn-a".into());
    let rules = vec![
        r,
        rule(
            MappingSource::LdapGroup,
            None,
            MatchOp::Equals,
            "CN=Helpdesk,OU=Groups,DC=corp,DC=test",
            &["Helpdesk"],
            false,
        ),
    ];
    let input = MappingInput {
        connection_id: Some("conn-a".into()),
        ldap_groups: vec![
            "S-1-5-21-1-2-3-512".into(),
            "cn=helpdesk,ou=groups,dc=corp,dc=test".into(),
        ],
        ..MappingInput::default()
    };
    assert_eq!(evaluate_rules(&rules, &input).grants.len(), 2);
    let other_conn = MappingInput {
        connection_id: Some("conn-b".into()),
        ..input.clone()
    };
    assert_eq!(evaluate_rules(&rules, &other_conn).grants.len(), 1);
    // A SID prefix of a longer SID must not match.
    let input = MappingInput {
        ldap_groups: vec!["S-1-5-21-1-2-3-5120".into()],
        ..MappingInput::default()
    };
    assert!(evaluate_rules(&rules[..1], &input).grants.is_empty());
}

#[test]
fn rule_validation_rejects_bad_rules() {
    let ok = |r: &str| r == "Auditor";
    assert!(
        validate_rules(
            &[rule(
                MappingSource::OidcClaim,
                Some("g"),
                MatchOp::Equals,
                "x",
                &["Auditor"],
                false
            )],
            ok
        )
        .is_ok()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::OidcClaim,
                Some("g"),
                MatchOp::Equals,
                "x",
                &["Nope"],
                false
            )],
            ok
        )
        .is_err()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::OidcClaim,
                Some("g"),
                MatchOp::Equals,
                "x",
                &[],
                false
            )],
            ok
        )
        .is_err()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::LdapGroup,
                Some("g"),
                MatchOp::Equals,
                "x",
                &["Auditor"],
                false
            )],
            ok
        )
        .is_err()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::LdapGroup,
                None,
                MatchOp::StartsWith,
                "S-1-5-21",
                &["Auditor"],
                false
            )],
            ok
        )
        .is_err()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::LdapGroup,
                None,
                MatchOp::Equals,
                "S-1-5-x",
                &["Auditor"],
                false
            )],
            ok
        )
        .is_err()
    );
    assert!(
        validate_rules(
            &[rule(
                MappingSource::ScimGroup,
                None,
                MatchOp::Equals,
                "",
                &["Auditor"],
                false
            )],
            ok
        )
        .is_err()
    );
}

fn oidc_spec() -> ConnectionSpec {
    ConnectionSpec {
        name: "Corp IdP".into(),
        enabled: true,
        jit_provisioning: true,
        network_allowlist: vec![],
        kind: ConnectionKind::Oidc(OidcSettings {
            issuer: "https://idp.example.test/realms/palisade".into(),
            client_id: "palisade".into(),
            client_auth: OidcClientAuthMethod::ClientSecretBasic,
            client_secret_ref: Some(SecretRef {
                name: "OIDC_CORP_SECRET".into(),
            }),
            redirect_uri: "https://palisade.example.test/api/v1/sso/oidc/x/callback".into(),
            scopes: default_oidc_scopes(),
            email_claim: default_email_claim(),
            name_claim: default_name_claim(),
            groups_claim: default_groups_claim(),
            step_up_acr_values: vec![],
        }),
    }
}

fn ldap(urls: &[&str], start_tls: bool, lab: bool, bind: LdapBind) -> ConnectionSpec {
    ConnectionSpec {
        name: "AD".into(),
        enabled: true,
        jit_provisioning: false,
        network_allowlist: vec![],
        kind: ConnectionKind::Ldap(LdapSettings {
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            start_tls,
            allow_plaintext_lab: lab,
            bind,
            base_dns: vec!["DC=corp,DC=test".into()],
            user_filter: default_user_filter(),
            group_filter: default_group_filter(),
            computer_filter: default_computer_filter(),
            page_size: 500,
            referral_chasing: false,
            global_catalog: false,
            sync_interval_mins: 60,
        }),
    }
}

#[test]
fn connection_validation_is_strict() {
    assert!(validate_spec(&oidc_spec(), NOW).is_ok());

    let mut s = oidc_spec();
    if let ConnectionKind::Oidc(o) = &mut s.kind {
        o.issuer = "http://idp.example.test".into();
    }
    assert!(validate_spec(&s, NOW).is_err());
    let mut s = oidc_spec();
    if let ConnectionKind::Oidc(o) = &mut s.kind {
        o.client_secret_ref = None;
    }
    assert!(
        validate_spec(&s, NOW)
            .unwrap_err()
            .to_string()
            .contains("client_secret_ref")
    );
    let mut s = oidc_spec();
    if let ConnectionKind::Oidc(o) = &mut s.kind {
        o.client_secret_ref = Some(SecretRef {
            name: "lower-case".into(),
        });
    }
    assert!(validate_spec(&s, NOW).is_err());

    let pw = SecretRef {
        name: "LDAP_BIND_PW".into(),
    };
    let simple = LdapBind::Simple {
        bind_dn: "svc-palisade@corp.test".into(),
        password_ref: pw,
    };
    assert!(
        validate_spec(
            &ldap(&["ldaps://dc1.corp.test"], false, false, simple.clone()),
            NOW
        )
        .is_ok()
    );
    assert!(
        validate_spec(
            &ldap(&["ldap://dc1.corp.test"], true, false, simple.clone()),
            NOW
        )
        .is_ok()
    );
    assert!(
        validate_spec(
            &ldap(&["ldap://dc1.corp.test"], false, false, simple.clone()),
            NOW
        )
        .is_err()
    );
    assert!(
        validate_spec(
            &ldap(&["ldap://dc1.corp.test"], false, true, simple.clone()),
            NOW
        )
        .is_ok()
    );
    assert!(
        validate_spec(
            &ldap(&["ldaps://dc1"], false, false, LdapBind::Anonymous),
            NOW
        )
        .is_err()
    );
    assert!(validate_spec(&ldap(&["http://dc1"], false, false, simple), NOW).is_err());
}

#[test]
fn connection_view_redacts_secrets() {
    let store = IdentityStore::default();
    let c = store
        .create_connection("c1".into(), "t1", oidc_spec(), NOW)
        .unwrap();
    store
        .set_scim_token_hash("t1", "c1", "deadbeef".into())
        .unwrap();
    let v = serde_json::to_value(store.get_connection("t1", "c1").unwrap().view()).unwrap();
    let text = v.to_string();
    assert!(
        text.contains("OIDC_CORP_SECRET"),
        "references are shown by name"
    );
    assert!(
        !text.contains("deadbeef"),
        "token hashes are never returned"
    );
    assert_eq!(v["scim_token_configured"], true);
    assert_eq!(v["kind"], "oidc");
    // Tenant isolation.
    assert!(store.get_connection("t2", &c.id).is_none());
    assert!(store.delete_connection("t2", &c.id).is_none());
    // Duplicate names conflict.
    assert!(matches!(
        store.create_connection("c2".into(), "t1", oidc_spec(), NOW),
        Err(IdentityError::Conflict(_))
    ));
}

#[test]
fn scim_token_lookup_requires_enabled_connection() {
    let store = IdentityStore::default();
    let mut spec = oidc_spec();
    spec.kind = ConnectionKind::Scim(ScimSettings {});
    store
        .create_connection("c1".into(), "t1", spec.clone(), NOW)
        .unwrap();
    store.set_scim_token_hash("t1", "c1", "h1".into()).unwrap();
    assert!(store.connection_for_scim_token("h1").is_some());
    assert!(store.connection_for_scim_token("h2").is_none());
    spec.enabled = false;
    store.update_connection("t1", "c1", spec, NOW).unwrap();
    assert!(store.connection_for_scim_token("h1").is_none());
}

fn dir_user(sid: &str, sam: &str, groups: &[&str]) -> DirectoryUser {
    DirectoryUser {
        sid: sid.into(),
        sam_account_name: sam.into(),
        upn: Some(format!("{sam}@corp.test")),
        mail: None,
        display_name: None,
        enabled: true,
        last_logon_secs: Some(NOW),
        admin_count: false,
        pwd_last_set_secs: Some(NOW),
        account_expires_secs: Some(NOW + 1000),
        member_of: groups.iter().map(|g| (*g).to_owned()).collect(),
    }
}

fn dir_group(sid: &str, name: &str, parents: &[&str]) -> DirectoryGroup {
    DirectoryGroup {
        sid: sid.into(),
        name: name.into(),
        dn: format!("CN={name},OU=Groups,DC=corp,DC=test"),
        member_of: parents.iter().map(|g| (*g).to_owned()).collect(),
    }
}

#[test]
fn directory_sync_expands_nested_groups_and_survives_failures() {
    let store = IdentityStore::default();
    let mut spec = ldap(&["ldaps://dc1"], false, false, LdapBind::Kerberos);
    spec.name = "AD".into();
    store
        .create_connection("ad".into(), "t1", spec, NOW)
        .unwrap();
    // u1 -> G-A -> G-B -> G-C, with a cycle G-C -> G-A.
    let snap = DirectorySnapshot {
        users: vec![dir_user("S-1-5-21-9-1001", "ada", &["S-1-5-21-9-2001"])],
        groups: vec![
            dir_group("S-1-5-21-9-2001", "A", &["S-1-5-21-9-2002"]),
            dir_group("S-1-5-21-9-2002", "B", &["S-1-5-21-9-2003"]),
            dir_group("S-1-5-21-9-2003", "C", &["S-1-5-21-9-2001"]),
        ],
        computers: vec![DirectoryComputer {
            sid: "S-1-5-21-9-3001".into(),
            dns_host_name: "pc1.corp.test".into(),
            ou: "OU=Workstations,DC=corp,DC=test".into(),
            member_of: vec!["S-1-5-21-9-2002".into()],
        }],
        high_usn: Some(42),
        full: true,
    };
    let st = store.apply_directory_snapshot("ad", snap, NOW);
    assert_eq!(
        (st.users, st.groups, st.computers, st.high_usn),
        (1, 3, 1, Some(42))
    );
    let eff = store.effective_group_sids("ad", "S-1-5-21-9-1001").unwrap();
    assert_eq!(eff.len(), 3);
    let pc = store.effective_group_sids("ad", "S-1-5-21-9-3001").unwrap();
    assert!(pc.contains("S-1-5-21-9-2003") && !pc.contains("S-1-5-21-9-2001") || pc.len() == 3);
    let groups = store.ldap_groups_for_login("t1", "ADA@corp.test");
    assert!(groups.contains(&"S-1-5-21-9-2003".to_owned()));
    assert!(groups.contains(&"CN=C,OU=Groups,DC=corp,DC=test".to_owned()));

    // A failed sync keeps cached data (an unreachable directory never
    // empties targeting data).
    let st = store.record_sync_failure("ad", "connection refused", NOW + 60);
    assert_eq!(st.users, 1);
    assert!(st.last_failure.is_some());
    assert_eq!(store.directory_users("ad").len(), 1);

    // Delta upserts; full replaces.
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-1002", "bob", &[])],
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    assert_eq!(store.directory_users("ad").len(), 2);
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-1002", "bob", &[])],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    assert_eq!(store.directory_users("ad").len(), 1);
}

#[test]
fn privileged_findings_cover_ism_conditions() {
    let store = IdentityStore::default();
    let mut stale = dir_user("S-1-5-21-9-1", "adm-stale", &[]);
    stale.admin_count = true;
    stale.mail = Some("adm@corp.test".into());
    stale.account_expires_secs = None;
    stale.last_logon_secs = Some(NOW - 46 * 86_400);
    stale.pwd_last_set_secs = Some(NOW - 400 * 86_400);
    let mut clean = dir_user("S-1-5-21-9-2", "adm-ok", &[]);
    clean.admin_count = true;
    let normal = dir_user("S-1-5-21-9-3", "user", &[]);
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![stale, clean, normal],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    let f = store.privileged_findings("ad", NOW);
    assert_eq!(f.len(), 1);
    assert_eq!(
        f[0].reasons,
        vec![
            "mail_set",
            "no_expiry",
            "inactive_45d",
            "not_revalidated_12m"
        ]
    );
}

#[test]
fn pending_state_is_single_use_and_expires() {
    let store = IdentityStore::default();
    let p = oidc::PendingAuth {
        connection_id: "c".into(),
        tenant_id: "t".into(),
        code_verifier: "v".into(),
        nonce: "n".into(),
        max_age_secs: None,
        acr_values: vec![],
        step_up_session: None,
        saml_request_id: None,
        browser_binding: "b".into(),
        created_at: NOW,
    };
    store.put_pending("k1".into(), p.clone(), NOW).unwrap();
    assert!(store.take_pending("k1", NOW + 1).is_some());
    assert!(store.take_pending("k1", NOW + 1).is_none());
    store.put_pending("k2".into(), p, NOW).unwrap();
    assert!(store.take_pending("k2", NOW + PENDING_TTL_SECS).is_none());
}

#[test]
fn sso_policy_validation_and_domain_allowlist() {
    let mut p = SsoPolicy::from_settings(&super::super::tenants::TenantSettings::default());
    p.allowed_email_domains = vec!["example.test".into()];
    p.idle_timeout_mins = 15;
    assert!(p.validate().is_ok());
    assert!(p.email_allowed("ada@Example.test"));
    assert!(!p.email_allowed("ada@example.test.evil.test"));
    assert!(!p.email_allowed("@example.test"));
    assert!(!p.email_allowed("ada"));
    p.allowed_email_domains = vec!["@bad".into()];
    assert!(p.validate().is_err());
    p.allowed_email_domains = vec![];
    p.idle_timeout_mins = 1;
    assert!(p.validate().is_err());
}

#[test]
fn approver_groups_resolve_scim_members() {
    let store = IdentityStore::default();
    store.put_scim_group(ScimGroup {
        id: "g1".into(),
        tenant_id: "t1".into(),
        connection_id: "c1".into(),
        display_name: "Approvers".into(),
        external_id: None,
        members: ["u1".to_owned(), "u2".to_owned()].into_iter().collect(),
        version: 1,
    });
    assert_eq!(store.approver_group_members("t1", "approvers").len(), 2);
    assert!(store.approver_group_members("t2", "approvers").is_empty());
    assert_eq!(
        store.scim_groups_for_user("t1", "u1"),
        vec!["Approvers", "g1"]
    );
    store.remove_scim_user("u1");
    assert_eq!(store.approver_group_members("t1", "g1").len(), 1);
}

#[test]
fn managed_bindings_never_touch_manual_grants() {
    let rbac = RbacStore::default();
    let manual = RoleBinding {
        id: "m1".into(),
        principal_id: "u1".into(),
        role_id: "Auditor".into(),
        scope: RoleScope {
            tenant_id: "t1".into(),
            scope_kind: ScopeKind::TenantOnly,
            group_ids: vec![],
            policy_ids: vec![],
            rule_group_ids: vec![],
        },
        valid_from_secs: 0,
        valid_until_secs: None,
        source: BindingSource::Manual,
        granted_by: None,
    };
    rbac.grant_binding(manual, None).unwrap();
    let store = IdentityStore::default();
    store.replace_rules(
        "t1",
        vec![rule(
            MappingSource::ScimGroup,
            None,
            MatchOp::Equals,
            "ops",
            &["Helpdesk"],
            false,
        )],
    );
    let mut n = 0;
    let mut next = || {
        n += 1;
        format!("b{n}")
    };
    let input = MappingInput {
        scim_groups: vec!["ops".into()],
        ..MappingInput::default()
    };
    let (_, stored) = apply_mapping(
        &store,
        &rbac,
        MappingTarget {
            tenant_id: "t1",
            tenant_ancestors: &BTreeSet::new(),
            user_id: "u1",
            source: BindingSource::Scim,
            now: NOW,
        },
        &input,
        &mut next,
    )
    .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(rbac.bindings_for_principal("u1").len(), 2);
    // Removing the group removes only the SCIM-managed binding.
    let (_, stored) = apply_mapping(
        &store,
        &rbac,
        MappingTarget {
            tenant_id: "t1",
            tenant_ancestors: &BTreeSet::new(),
            user_id: "u1",
            source: BindingSource::Scim,
            now: NOW,
        },
        &MappingInput::default(),
        &mut next,
    )
    .unwrap();
    assert!(stored.is_empty());
    let left = rbac.bindings_for_principal("u1");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].source, BindingSource::Manual);
    assert!(
        rbac.replace_managed_bindings("u1", "t1", BindingSource::Manual, vec![], &BTreeSet::new())
            .is_err()
    );
}
