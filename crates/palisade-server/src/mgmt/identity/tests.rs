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
        .set_scim_token_hash("t1", "c1", None, "deadbeef".into())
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
    assert!(matches!(
        store.delete_connection("t2", &c.id, false),
        Err(IdentityError::NotFound(_))
    ));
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
    store
        .set_scim_token_hash("t1", "c1", None, "h1".into())
        .unwrap();
    // A rotation that raced another (stale expected hash) is refused.
    assert!(matches!(
        store.set_scim_token_hash("t1", "c1", None, "h9".into()),
        Err(IdentityError::Conflict(_))
    ));
    assert!(store.connection_for_scim_token("h1").is_some());
    assert!(store.connection_for_scim_token("h2").is_none());
    spec.enabled = false;
    store
        .update_connection("t1", "c1", spec, false, NOW)
        .unwrap();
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
    let (st, _) = store.apply_directory_snapshot("ad", snap, NOW);
    assert_eq!(
        (st.users, st.groups, st.computers, st.high_usn),
        (1, 3, 1, Some(42))
    );
    let eff = store.effective_group_sids("ad", "S-1-5-21-9-1001").unwrap();
    assert_eq!(eff.len(), 3);
    let pc = store.effective_group_sids("ad", "S-1-5-21-9-3001").unwrap();
    // pc -> B -> C -> A (cycle back to A): all three, exactly.
    let want: BTreeSet<String> = ["S-1-5-21-9-2001", "S-1-5-21-9-2002", "S-1-5-21-9-2003"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(pc, want);
    let groups = store.ldap_groups_for_login("t1", "ADA@corp.test");
    let groups = &groups["ad"];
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
        store.scim_groups_for_user("t1", "u1")["c1"],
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

// ---------------------------------------------------------------------------
// Review fixes (#635)
// ---------------------------------------------------------------------------

#[test]
fn secret_refs_resolve_only_in_the_owning_tenant_and_purpose_namespace() {
    let tenant = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
    let b = SecretBinding {
        tenant_id: tenant,
        purpose: SecretPurpose::OidcClientSecret,
        name: "CORP",
    };
    assert_eq!(
        b.server_secret_name().as_deref(),
        Some("IDP_0190A1B2C3D47E5F8A9B0C1D2E3F4A5B_OIDC_CLIENT_CORP")
    );
    let env: BTreeMap<String, String> = [
        // Server-wide secrets a tenant admin must never reach.
        ("PALISADE_DB_PASSWORD", "db-pass"),
        ("PALISADE_WEBHOOK_SECRET", "hook"),
        // Another tenant's IdP secret with the same reference name.
        (
            "PALISADE_IDP_0190A1B2C3D47E5F8A9B0C1D2E3F4AFF_OIDC_CLIENT_CORP",
            "other-tenant",
        ),
        // The SAML key provisioned for this tenant.
        (
            "PALISADE_IDP_0190A1B2C3D47E5F8A9B0C1D2E3F4A5B_SAML_SP_KEY_CORP",
            "saml-key",
        ),
        // The value actually provisioned for this tenant and purpose.
        (
            "PALISADE_IDP_0190A1B2C3D47E5F8A9B0C1D2E3F4A5B_OIDC_CLIENT_CORP",
            "right",
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let resolve = |b: &SecretBinding<'_>| {
        EnvSecretResolver::resolve_with_env(b, |k| env.get(k).cloned())
            .map(|s| String::from_utf8(s.expose().clone()).unwrap())
    };
    assert_eq!(resolve(&b).as_deref(), Some("right"));
    // A reference naming a server secret does not reach it.
    for name in ["DB_PASSWORD", "WEBHOOK_SECRET"] {
        assert_eq!(resolve(&SecretBinding { name, ..b }), None, "{name}");
    }
    // The same name for another purpose reads that purpose's namespace only.
    assert_eq!(
        resolve(&SecretBinding {
            purpose: SecretPurpose::SamlSpKey,
            ..b
        })
        .as_deref(),
        Some("saml-key")
    );
    assert_eq!(
        resolve(&SecretBinding {
            purpose: SecretPurpose::OidcClientKey,
            ..b
        }),
        None
    );
    // Malformed tenant IDs or names never build a lookup.
    for bad_tenant in ["", "t/1", "a_b"] {
        assert!(
            SecretBinding {
                tenant_id: bad_tenant,
                ..b
            }
            .server_secret_name()
            .is_none()
        );
    }
    assert!(
        SecretBinding { name: "lower", ..b }
            .server_secret_name()
            .is_none()
    );
}

#[test]
fn connection_scoped_rules_need_matching_provenance() {
    let mut scoped = rule(
        MappingSource::ScimGroup,
        None,
        MatchOp::Equals,
        "Approvers",
        &["Auditor"],
        false,
    );
    scoped.connection_id = Some("scim-a".into());
    let mut scoped_claim = rule(
        MappingSource::OidcClaim,
        Some("groups"),
        MatchOp::Equals,
        "admins",
        &["Super Admin"],
        false,
    );
    scoped_claim.connection_id = Some("oidc-a".into());
    let unscoped = rule(
        MappingSource::ScimGroup,
        None,
        MatchOp::Equals,
        "Helpers",
        &["Helpdesk"],
        false,
    );
    let rules = vec![scoped, scoped_claim, unscoped];

    // No provenance: scoped rules never match; unscoped ones still do.
    let mut input = MappingInput {
        scim_groups: vec!["Approvers".into(), "Helpers".into()],
        ..MappingInput::default()
    };
    input
        .oidc_claims
        .insert("groups".into(), vec!["admins".into()]);
    let roles: Vec<String> = evaluate_rules(&rules, &input)
        .grants
        .into_iter()
        .map(|g| g.role)
        .collect();
    assert_eq!(roles, vec!["Helpdesk"]);

    // Keyed facts: a group from scim-b cannot satisfy a rule scoped to
    // scim-a, but unscoped rules see groups from every connection.
    let input = MappingInput {
        scim_groups_by_connection: [
            ("scim-b".to_owned(), vec!["Approvers".to_owned()]),
            ("scim-a".to_owned(), vec!["Helpers".to_owned()]),
        ]
        .into_iter()
        .collect(),
        ..MappingInput::default()
    };
    let roles: Vec<String> = evaluate_rules(&rules, &input)
        .grants
        .into_iter()
        .map(|g| g.role)
        .collect();
    assert_eq!(roles, vec!["Helpdesk"]);
    let input = MappingInput {
        scim_groups_by_connection: [("scim-a".to_owned(), vec!["Approvers".to_owned()])]
            .into_iter()
            .collect(),
        ..MappingInput::default()
    };
    assert_eq!(evaluate_rules(&rules, &input).grants[0].role, "Auditor");
}

#[test]
fn full_snapshot_without_watermark_clears_the_old_one_but_delta_keeps_it() {
    let store = IdentityStore::default();
    let (st, _) = store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            high_usn: Some(42),
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    assert_eq!(st.high_usn, Some(42));
    let (st, _) = store.apply_directory_snapshot("ad", DirectorySnapshot::default(), NOW);
    assert_eq!(
        st.high_usn,
        Some(42),
        "a delta without a watermark keeps it"
    );
    let (st, _) = store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    assert_eq!(st.high_usn, None, "a full replacement starts fresh");
}

#[test]
fn sync_undo_restores_previous_data_unless_superseded() {
    let store = IdentityStore::default();
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-1", "old", &[])],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    let (_, undo) = store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-2", "new", &[])],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW + 10,
    );
    assert!(store.undo_directory_snapshot(undo));
    let users = store.directory_users("ad");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].sam_account_name, "old");
    assert_eq!(store.sync_status("ad").last_success_secs, Some(NOW));

    // A newer sync after ours is never overwritten by our rollback.
    let (_, undo) = store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-3", "mine", &[])],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW + 20,
    );
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![dir_user("S-1-5-21-9-4", "newer", &[])],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW + 30,
    );
    assert!(!store.undo_directory_snapshot(undo));
    assert_eq!(store.directory_users("ad")[0].sam_account_name, "newer");
}

#[test]
fn privileged_age_checks_saturate_for_extreme_timestamps() {
    let store = IdentityStore::default();
    let mut u = dir_user("S-1-5-21-9-1", "adm", &[]);
    u.admin_count = true;
    u.last_logon_secs = Some(i64::MIN);
    u.pwd_last_set_secs = Some(i64::MIN);
    let mut future = dir_user("S-1-5-21-9-2", "adm2", &[]);
    future.admin_count = true;
    future.last_logon_secs = Some(i64::MAX);
    future.pwd_last_set_secs = Some(i64::MAX);
    // Boundary: exactly 45 and 365 days still count (inclusive).
    let mut edge = dir_user("S-1-5-21-9-3", "adm3", &[]);
    edge.admin_count = true;
    edge.last_logon_secs = Some(NOW - 45 * 86_400);
    edge.pwd_last_set_secs = Some(NOW - 365 * 86_400);
    store.apply_directory_snapshot(
        "ad",
        DirectorySnapshot {
            users: vec![u, future, edge],
            full: true,
            ..DirectorySnapshot::default()
        },
        NOW,
    );
    let f = store.privileged_findings("ad", NOW);
    let by: BTreeMap<&str, &Vec<String>> = f
        .iter()
        .map(|x| (x.sam_account_name.as_str(), &x.reasons))
        .collect();
    assert_eq!(by["adm"], &vec!["inactive_45d", "not_revalidated_12m"]);
    assert!(!by.contains_key("adm2"));
    assert_eq!(by["adm3"], &vec!["inactive_45d", "not_revalidated_12m"]);
}

#[test]
fn issuer_change_drops_links_and_rename_keeps_them() {
    let store = IdentityStore::default();
    store
        .create_connection("c1".into(), "t1", oidc_spec(), NOW)
        .unwrap();
    store.link("c1", "sub-1", "user-1");
    // Display-name change: links stay.
    let mut spec = oidc_spec();
    spec.name = "Corp IdP renamed".into();
    store
        .update_connection("t1", "c1", spec, false, NOW)
        .unwrap();
    assert_eq!(store.linked_user("c1", "sub-1").as_deref(), Some("user-1"));
    // Issuer change: the old provider's subjects no longer resolve.
    let mut spec = oidc_spec();
    if let ConnectionKind::Oidc(o) = &mut spec.kind {
        o.issuer = "https://other-idp.example.test/realms/x".into();
    }
    let u = store
        .update_connection("t1", "c1", spec, false, NOW)
        .unwrap();
    assert_eq!(store.linked_user("c1", "sub-1"), None);
    // Reverting (audit failure) restores the settings and the links.
    assert!(store.revert_connection_update(u));
    assert_eq!(store.linked_user("c1", "sub-1").as_deref(), Some("user-1"));
    match store.get_connection("t1", "c1").unwrap().kind {
        ConnectionKind::Oidc(o) => assert_eq!(o.issuer, "https://idp.example.test/realms/palisade"),
        _ => unreachable!(),
    }
}

#[test]
fn rename_cannot_take_another_connections_name() {
    let store = IdentityStore::default();
    store
        .create_connection("c1".into(), "t1", oidc_spec(), NOW)
        .unwrap();
    let mut spec = oidc_spec();
    spec.name = "Second".into();
    store
        .create_connection("c2".into(), "t1", spec.clone(), NOW)
        .unwrap();
    spec.name = "  corp idp ".into();
    assert!(matches!(
        store.update_connection("t1", "c2", spec.clone(), false, NOW),
        Err(IdentityError::Conflict(_))
    ));
    // Keeping its own name (in another case) is fine.
    spec.name = "SECOND".into();
    store
        .update_connection("t1", "c2", spec, false, NOW)
        .unwrap();
}

#[test]
fn last_sign_in_connection_cannot_be_disabled_or_deleted_while_sso_is_required() {
    let store = IdentityStore::default();
    store
        .create_connection("c1".into(), "t1", oidc_spec(), NOW)
        .unwrap();
    let mut off = oidc_spec();
    off.enabled = false;
    assert!(matches!(
        store.update_connection("t1", "c1", off.clone(), true, NOW),
        Err(IdentityError::Conflict(_))
    ));
    assert!(matches!(
        store.delete_connection("t1", "c1", true),
        Err(IdentityError::Conflict(_))
    ));
    // With a second enabled sign-in connection, either is allowed.
    let mut second = oidc_spec();
    second.name = "Backup".into();
    store
        .create_connection("c2".into(), "t1", second, NOW)
        .unwrap();
    store.update_connection("t1", "c1", off, true, NOW).unwrap();
    assert!(matches!(
        store.delete_connection("t1", "c2", true),
        Err(IdentityError::Conflict(_))
    ));
    // Without sso_required nothing is blocked; a delete can be restored.
    let removed = store.delete_connection("t1", "c2", false).unwrap();
    assert!(store.get_connection("t1", "c2").is_none());
    store.restore_connection(removed);
    assert!(store.get_connection("t1", "c2").is_some());
}

#[test]
fn oidc_cache_is_bound_to_the_connection_revision() {
    let store = IdentityStore::default();
    store
        .create_connection("c1".into(), "t1", oidc_spec(), NOW)
        .unwrap();
    let meta: oidc::ProviderMetadata = serde_json::from_value(serde_json::json!({
        "issuer": "https://idp.example.test/realms/palisade",
        "authorization_endpoint": "https://idp.example.test/auth",
        "token_endpoint": "https://idp.example.test/token",
        "jwks_uri": "https://idp.example.test/certs"
    }))
    .unwrap();
    let jwks: oidc::Jwks = serde_json::from_value(serde_json::json!({ "keys": [] })).unwrap();
    // A fetch started under revision 1 finishes after an update (rev 2):
    // its result is discarded, and revision-1 data is never served.
    store
        .update_connection("t1", "c1", oidc_spec(), false, NOW)
        .unwrap();
    assert!(!store.cache_oidc("c1", 1, NOW, meta.clone(), jwks.clone()));
    assert!(store.cached_oidc("c1", 2, NOW).is_none());
    assert!(store.cache_oidc("c1", 2, NOW, meta, jwks));
    assert!(store.cached_oidc("c1", 2, NOW).is_some());
    assert!(store.cached_oidc("c1", 1, NOW).is_none());
}

#[test]
fn scim_group_writes_detect_concurrent_changes() {
    let store = IdentityStore::default();
    let g = ScimGroup {
        id: "g1".into(),
        tenant_id: "t1".into(),
        connection_id: "c1".into(),
        display_name: "Ops".into(),
        external_id: None,
        members: BTreeSet::new(),
        version: 1,
    };
    store.put_scim_group(g.clone());
    // Two writers read version 1; the first wins, the second conflicts.
    let mut a = g.clone();
    a.members.insert("u1".into());
    a.version = 2;
    let mut b = g;
    b.members.insert("u2".into());
    b.version = 2;
    store.put_scim_group_if_version(a, 1).unwrap();
    assert!(matches!(
        store.put_scim_group_if_version(b, 1),
        Err(IdentityError::Conflict(_))
    ));
    let stored = store.scim_group("c1", "g1").unwrap();
    assert!(stored.members.contains("u1") && !stored.members.contains("u2"));
}

#[test]
fn scim_group_grants_are_owned_by_scim_bindings_only() {
    assert!(rule_owned_by(BindingSource::Scim, MappingSource::ScimGroup));
    assert!(!rule_owned_by(BindingSource::Idp, MappingSource::ScimGroup));
    for s in [
        MappingSource::LdapGroup,
        MappingSource::OidcClaim,
        MappingSource::SamlAttribute,
    ] {
        assert!(rule_owned_by(BindingSource::Idp, s));
        assert!(!rule_owned_by(BindingSource::Scim, s));
    }
}
