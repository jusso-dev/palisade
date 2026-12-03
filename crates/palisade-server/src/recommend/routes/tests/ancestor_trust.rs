use super::*;
use every_recommendation::post;

#[tokio::test]
async fn g003_checks_current_destination_on_approval_and_scheduled_intake() {
    for (identity, blocked_name, implicit) in [
        (Identity::ParentContext, "fleet-updater.exe", false),
        (Identity::GrandparentContext, "suite-updater.exe", false),
        (Identity::ParentContext, "fleet-updater.exe", true),
    ] {
        let tenant = TenantId(uuid(1));
        let host = HostId(uuid(2));
        let group = uuid(3);
        let moved_group = uuid(4);
        let mut state = dev_state(tenant, Arc::default());
        state.default_group = Some(group);
        let app = state.clone().routes();
        let mut event = make_exec(
            tenant,
            host,
            0,
            uuid(10),
            &"ab".repeat(32),
            r"C:\\Acme\\worker.exe",
        );
        event.process = Some(
            serde_json::from_value(json!({
                "parent": {"image_path": r"C:\Acme\fleet-updater.exe", "hashes": {"sha256": "cd".repeat(32)}},
                "grandparent": {"image_path": r"C:\Acme\suite-updater.exe"}
            }))
            .unwrap(),
        );
        state.events.store(tenant, host, &event).unwrap();

        let mut profile = GroupProfile::default();
        profile.config.allowed = [identity].into();
        profile.config.min_executions = 1;
        profile.config.min_devices = 1;
        state
            .store
            .save_group_profile(tenant, group, profile.clone())
            .await
            .unwrap();
        profile
            .guardrails
            .blocked_parents
            .insert(blocked_name.into());
        // A tenant sharing the same group ID already blocks this image.
        state
            .store
            .save_group_profile(TenantId(uuid(9)), group, profile.clone())
            .await
            .unwrap();
        let run = post(&app, "run", json!({"target_group": group})).await;
        assert_eq!(run["generated"], 1, "{run}");
        let mut item: Item = serde_json::from_value(run["stored_items"][0].clone()).unwrap();
        if implicit {
            let destination = Destination {
                group: None,
                ..item.destination.clone()
            };
            let edited = post(
                &app,
                &format!("{}/edit", item.id),
                json!({"destination": destination}),
            )
            .await;
            item = serde_json::from_value(edited["item"].clone()).unwrap();
        }
        assert_eq!(item.identity, identity);
        assert!(
            item.guardrails
                .iter()
                .all(|g| g.id != guard::GuardId::ShellOrInterpreterParent)
        );

        state
            .store
            .save_group_profile(tenant, moved_group, profile.clone())
            .await
            .unwrap();
        let destination = Destination {
            group: Some(moved_group),
            ..item.destination.clone()
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/recommendations/{}/act", item.id))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "destination": destination}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(
            response
                .extensions()
                .get::<Problem>()
                .unwrap()
                .detail
                .contains("G003")
        );
        assert_eq!(
            state.store.item(tenant, item.id).await.unwrap(),
            Some(item.clone())
        );

        profile.schedule.cadence = ScheduleCadence::Daily;
        profile.schedule.hour_utc = 0;
        profile.auto_apply.mode = review::Mode::AutoApply;
        profile.auto_apply.destinations = [group].into();
        state
            .store
            .save_group_profile(tenant, group, profile)
            .await
            .unwrap();
        let bulk = post(
            &app,
            "bulk/act",
            json!({"items": [item.id], "action": "approve"}),
        )
        .await;
        assert_eq!(bulk["results"][0]["status"], 409);
        assert!(
            bulk["results"][0]["error"]
                .as_str()
                .unwrap()
                .contains("G003")
        );

        if implicit {
            // The default destination's policy and guardrails apply. The unscoped
            // investigation still uses its original hash-first recommendation settings.
            let investigated = post(
                &app,
                "investigate",
                json!({"target": {
                    "kind": "file", "sha256": "ab".repeat(32)
                }}),
            )
            .await;
            assert_eq!(
                investigated["result"]["recommendations"][0]["chosen"]["identity"],
                "hash"
            );
            continue;
        }
        let outcome = state.run_scheduled_if_due(group).await.unwrap().unwrap();
        assert_eq!(outcome.auto_applied, 0);
        let pending = state.store.item(tenant, item.id).await.unwrap().unwrap();
        assert!(
            pending
                .guardrails
                .iter()
                .any(|g| g.id == guard::GuardId::ShellOrInterpreterParent
                    && g.severity == Severity::Block)
        );
        assert!(pending.approvals.is_empty());
        assert!(pending.change.is_none());
    }
}
