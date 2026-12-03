use super::*;
use crate::recommend::guard::{GuardId, SettingsError, Severity};

#[tokio::test]
async fn group_profile_rejects_every_below_floor_setting_and_keeps_saved_profile() {
    use GuardId as G;
    use Severity::{Block, Hold, Warn};

    let tenant = TenantId(uuid(1));
    let group = uuid(2);
    let state = dev_state(tenant, Arc::default());
    let tokens = Arc::new(MemoryTokenStore::default());
    let writer = tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "dev".into(),
                description: "profile writer".into(),
                scopes: vec!["recommend:write".into()],
                expires_at: None,
                created_by: "reviewer".into(),
            },
            ts(),
        )
        .unwrap();
    let app = state.clone().admin_routes(tokens);
    let put = |profile: &GroupProfile| {
        app.clone().oneshot(
            Request::put(format!("/api/v1/recommendations/groups/{group}/profile"))
                .header("authorization", format!("Bearer {}", writer.token.expose()))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(profile).unwrap()))
                .unwrap(),
        )
    };

    // Pin the contract independently of GuardId::floor, which the reader and store share.
    let mut saved = GroupProfile::default();
    for id in G::ALL {
        let floor = match id {
            G::UserWritablePath
            | G::ShellOrInterpreterParent
            | G::NameOnly
            | G::RestrictedPublisher
            | G::BlocklistConflict
            | G::WeakHash
            | G::KernelPath
            | G::SimulationRelaxes
            | G::KnownMalicious => Block,
            G::BroadPath
            | G::BarePublisher
            | G::ReputationRisk
            | G::RevokedOrExpiredSigner
            | G::SimulationUnavailable
            | G::CatalogueRisk
            | G::ImportedOnlyEvidence
            | G::UnverifiedBaseline => Hold,
            G::OverMatch
            | G::ExcessiveScope
            | G::LowEvidence
            | G::DeveloperArtifacts
            | G::Custom => Warn,
        };
        saved.guardrails.severities.insert(id, floor);
    }
    assert_eq!(put(&saved).await.unwrap().status(), StatusCode::OK);
    for (&id, &floor) in &saved.guardrails.severities {
        for severity in [Warn, Hold].into_iter().filter(|s| *s < floor) {
            let mut invalid = saved.clone();
            invalid.guardrails.severities.insert(id, severity);
            let response = put(&invalid).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{id:?}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            let message = std::str::from_utf8(&bytes).unwrap();
            let expected = SettingsError::BelowFloor { id, floor }.to_string();
            assert!(message.contains(&expected), "{message}");
        }
    }
    assert_eq!(
        state.store.group_profile(tenant, group).await.unwrap(),
        Some(saved)
    );
}
