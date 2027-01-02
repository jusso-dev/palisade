# Palisade REST API Resource Coverage Matrix (#186)

<!-- Generated deterministically by `palisade_server::api_catalogue::inventory::render_coverage_markdown()`. Do not hand-edit. -->

This document maps every live management-plane REST endpoint in `ROUTE_SPECS` across all 12 canonical resource families, verifies every route's RBAC permission against the permission catalogue, and maps web console page actions to OpenAPI 3.1 `operationId`s.

## Coverage Summary

| Metric | Value |
| --- | ---: |
| Live REST endpoints | 475 |
| Covered resource families | 12 / 12 |
| Mapped console actions | 46 / 46 (100.0%) |
| RBAC permission catalogue validation | 100% valid |
| Sensitive & destructive endpoint policies | 10 |

## Resource Families (12)

| # | Family | Slug | Live Endpoints | Mapped Console Actions |
| ---: | --- | --- | ---: | ---: |
| 1 | Tenants | `tenants` | 9 | 1 |
| 2 | Computers | `computers` | 32 | 3 |
| 3 | Groups | `groups` | 9 | 2 |
| 4 | Policies, Deployments & Promotions | `policies-deployments-promotions` | 50 | 4 |
| 5 | Rules, Rule Groups & Categories | `rules-rule-groups-categories` | 21 | 3 |
| 6 | Blocklists & Baselines | `blocklists-baselines` | 23 | 2 |
| 7 | Files, Hashes, Certificates & Inventory | `files-hashes-certificates-inventory` | 40 | 5 |
| 8 | Events, Audit & Policy Changes | `events-audit-policy-changes` | 48 | 5 |
| 9 | Approvals, Exceptions, Overrides & Maintenance | `approvals-exceptions-overrides-maintenance` | 91 | 5 |
| 10 | Self-Service, Messages & Branding | `self-service-messages-branding` | 30 | 3 |
| 11 | Users, Roles, Clients, Webhooks & SCIM | `users-roles-clients-webhooks-scim` | 87 | 7 |
| 12 | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `tasks-settings-health-imports-exports-jobs` | 35 | 6 |

## Console Page Action to OpenAPI `operationId` Mapping

| Console Page | Action | Family | Method | Path | OpenAPI `operationId` |
| --- | --- | --- | --- | --- | --- |
| `/login` | Sign in with credentials and optional MFA | Users, Roles, Clients, Webhooks & SCIM | `POST` | `/api/v1/auth/login` | `post_auth_login` |
| `/logout` | Sign out and revoke current session | Users, Roles, Clients, Webhooks & SCIM | `POST` | `/api/v1/auth/logout` | `post_auth_logout` |
| `/dashboard` | View server health indicators | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `GET` | `/api/v1/health/server` | `get_health_server` |
| `/dashboard` | Subscribe to live console updates stream | Events, Audit & Policy Changes | `GET` | `/api/v1/stream` | `get_stream` |
| `/dashboard` | View tenant hierarchy and context switcher | Tenants | `GET` | `/api/v1/tenants` | `get_tenants` |
| `/computers` | List computer groups and enforcement modes | Groups | `GET` | `/api/v1/groups` | `get_groups` |
| `/computers` | Preview dynamic group assignment rules | Groups | `POST` | `/api/v1/assignment-rules/preview` | `post_assignment_rules_preview` |
| `/computers` | Inspect computer effective policy (RSoP) | Computers | `GET` | `/api/v1/computers/{id}/effective-policy` | `get_computers_by_id_effective_policy` |
| `/policies` | List managed policies and draft status | Policies, Deployments & Promotions | `GET` | `/api/v1/policies` | `get_policies` |
| `/policies` | Publish reviewed policy revision | Policies, Deployments & Promotions | `POST` | `/api/v1/policies/{id}/publish` | `post_policies_by_id_publish` |
| `/policies` | Start staged ring deployment | Policies, Deployments & Promotions | `POST` | `/api/v1/deployments` | `post_deployments` |
| `/policies` | Manage reusable rule groups | Rules, Rule Groups & Categories | `GET` | `/api/v1/rule-groups` | `get_rule_groups` |
| `/policies` | List and organise rule categories | Rules, Rule Groups & Categories | `GET` | `/api/v1/categories` | `get_categories` |
| `/policies` | Delete category with destructive confirmation | Rules, Rule Groups & Categories | `DELETE` | `/api/v1/categories/{id}` | `delete_categories_by_id` |
| `/policies` | Import multi-format policy bundle with fidelity report | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `POST` | `/api/v1/imports` | `post_imports` |
| `/policies` | Export signed tenant policy bundle | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `POST` | `/api/v1/exports/bundles` | `post_exports_bundles` |
| `/files` | Search fleet file inventory by name, hash, or path | Files, Hashes, Certificates & Inventory | `GET` | `/api/v1/inventory/search` | `get_inventory_search` |
| `/files` | Batch query SHA-256 hashes across allow and block lists | Files, Hashes, Certificates & Inventory | `POST` | `/api/v1/hashes/query` | `post_hashes_query` |
| `/files` | Batch add or remove allow/block hashes | Files, Hashes, Certificates & Inventory | `POST` | `/api/v1/hashes/batch` | `post_hashes_batch` |
| `/files` | List and update observed signing certificate trust state | Files, Hashes, Certificates & Inventory | `PATCH` | `/api/v1/certificates/{id}` | `patch_certificates_by_id` |
| `/files` | List and update observed software publisher trust state | Files, Hashes, Certificates & Inventory | `PATCH` | `/api/v1/publishers/{id}` | `patch_publishers_by_id` |
| `/osquery` | List enrolled osquery companion nodes | Computers | `GET` | `/api/v1/osquery/nodes` | `get_osquery_nodes` |
| `/osquery/run` | Run ad-hoc osquery live query | Computers | `POST` | `/api/v1/osquery/queries` | `post_osquery_queries` |
| `/events` | Search execution events with PQL | Events, Audit & Policy Changes | `POST` | `/api/v1/events/search` | `post_events_search` |
| `/events` | Manage saved PQL event searches | Events, Audit & Policy Changes | `GET` | `/api/v1/saved-searches` | `get_saved_searches` |
| `/events` | Inspect and verify hash-chained admin audit log | Events, Audit & Policy Changes | `GET` | `/api/v1/audit/verify` | `get_audit_verify` |
| `/approvals` | View pending approval request queue | Approvals, Exceptions, Overrides & Maintenance | `GET` | `/api/v1/approvals` | `get_approvals` |
| `/approvals` | Approve a pending user execution request | Approvals, Exceptions, Overrides & Maintenance | `POST` | `/api/v1/approvals/{id}/approve` | `post_approvals_by_id_approve` |
| `/approvals` | Issue scoped offline override code | Approvals, Exceptions, Overrides & Maintenance | `POST` | `/api/v1/override-codes` | `post_override_codes` |
| `/approvals` | Manage maintenance windows | Approvals, Exceptions, Overrides & Maintenance | `GET` | `/api/v1/windows` | `get_windows` |
| `/approvals` | Manage policy exceptions | Approvals, Exceptions, Overrides & Maintenance | `GET` | `/api/v1/exceptions` | `get_exceptions` |
| `/messages` | View and customise end-user block/prompt message templates | Self-Service, Messages & Branding | `GET` | `/api/v1/messages` | `get_messages` |
| `/branding` | Update console and tray branding configuration | Self-Service, Messages & Branding | `PUT` | `/api/v1/branding` | `put_branding` |
| `/branding` | Manage self-service application catalogue items | Self-Service, Messages & Branding | `GET` | `/api/v1/self-service/items` | `get_self_service_items` |
| `/reports` | List assessor compliance evidence packs | Blocklists & Baselines | `GET` | `/api/v1/compliance/evidence-packs` | `get_compliance_evidence_packs` |
| `/reports/executive` | Review privilege discovery and baseline applications | Blocklists & Baselines | `GET` | `/api/v1/privilege-discovery/applications` | `get_privilege_discovery_applications` |
| `/reports/readiness` | Review ruleset governance register and readiness | Policies, Deployments & Promotions | `GET` | `/api/v1/governance/register` | `get_governance_register` |
| `/reports/agents` | Schedule and trigger fleet operational tasks | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `POST` | `/api/v1/scheduled-tasks/{id}/actions/run-now` | `post_scheduled_tasks_by_id_actions_run_now` |
| `/reports/e8` | Generate Essential Eight elevation evidence pack | Events, Audit & Policy Changes | `GET` | `/api/v1/elevation/audit/evidence/e17` | `get_elevation_audit_evidence_e17` |
| `/settings` | List console user accounts | Users, Roles, Clients, Webhooks & SCIM | `GET` | `/api/v1/users` | `get_users` |
| `/settings` | List RBAC roles and permission catalogue | Users, Roles, Clients, Webhooks & SCIM | `GET` | `/api/v1/rbac/roles` | `get_rbac_roles` |
| `/settings` | Manage API clients and personal access tokens | Users, Roles, Clients, Webhooks & SCIM | `GET` | `/api/v1/api-clients` | `get_api_clients` |
| `/settings` | Manage outbound webhook subscriptions | Users, Roles, Clients, Webhooks & SCIM | `GET` | `/api/v1/webhooks` | `get_webhooks` |
| `/settings` | List SCIM 2.0 users and groups | Users, Roles, Clients, Webhooks & SCIM | `GET` | `/api/v1/scim/v2/Users` | `get_scim_v2_users` |
| `/settings` | View and update typed server settings sections | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `PUT` | `/api/v1/settings/{section}` | `put_settings_by_section` |
| `/settings` | Inspect REST API resource coverage matrix | Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs | `GET` | `/api/v1/catalogue/coverage` | `get_catalogue_coverage` |

## Destructive Confirmation & High-Severity Audit Controls

Destructive operations marked **Yes** below enforce RFC 7240 `Prefer: confirm` (or `?confirm=true`) and return `428 Precondition Required` (RFC 9457 Problem Details) when absent.

| Method | Path | Classification | Confirm Required | Min Audit Severity | Rationale |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/override-codes` | `override_code` | No | `critical` | Issuing offline override codes bypasses normal enforcement controls |
| `POST` | `/api/v1/override-codes/{id}/revoke` | `override_code` | No | `critical` | Revoking offline override codes alters break-glass posture |
| `POST` | `/api/v1/osquery/enroll-secrets` | `enrolment_key` | No | `critical` | Issuing enrolment secrets allows new endpoints to join the fleet |
| `GET` | `/api/v1/compliance/evidence-packs/{id}/download` | `file_download` | No | `warning` | Downloading evidence archives exports sensitive compliance telemetry |
| `GET` | `/api/v1/siem/exports/{id}/download` | `file_download` | No | `warning` | Downloading SIEM export bundles exposes bulk execution history |
| `POST` | `/api/v1/webhooks/{id}/rotate-secret` | `webhook_secret` | No | `critical` | Rotating outbound webhook HMAC secrets exposes fresh signing material once |
| `POST` | `/api/v1/hashes/batch` | `bulk_hash_mutation` | Yes | `warning` | Bulk hash removal requires Prefer: confirm or ?confirm=true and warning audit |
| `DELETE` | `/api/v1/categories/{id}` | `destructive_delete` | Yes | `warning` | Deleting a category requires Prefer: confirm or ?confirm=true and warning audit |
| `PUT` | `/api/v1/settings/{section}` | `settings_mutation` | No | `warning` | Mutating global or tenant server settings changes security posture |
| `POST` | `/api/v1/exports/bundles` | `bundle_export` | No | `warning` | Exporting signed policy bundles extracts full tenant policy state |

## Endpoint Catalogue by Resource Family

### 1. Tenants (9 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/tenants` | `get_tenants` | `tenant.view` | - | List tenants in scope |
| `POST` | `/api/v1/tenants` | `post_tenants` | `tenant.create` | - | Create a child organisation or template tenant |
| `GET` | `/api/v1/tenants/{id}` | `get_tenants_by_id` | `tenant.view` | - | Get a tenant by ID or slug |
| `PATCH` | `/api/v1/tenants/{id}` | `patch_tenants_by_id` | `tenant.update` | - | Update tenant metadata or settings (If-Match ETag) |
| `POST` | `/api/v1/tenants/{id}/suspend` | `post_tenants_by_id_suspend` | `tenant.suspend` | - | Suspend a tenant |
| `POST` | `/api/v1/tenants/{id}/resume` | `post_tenants_by_id_resume` | `tenant.suspend` | - | Resume a suspended tenant |
| `DELETE` | `/api/v1/tenants/{id}` | `delete_tenants_by_id` | `tenant.delete` (step-up) | - | Soft-delete a tenant with slug confirmation |
| `POST` | `/api/v1/tenants/{id}/clone-from-template` | `post_tenants_by_id_clone_from_template` | `tenant.create` | - | Clone groups and settings from a template tenant |
| `PUT` | `/api/v1/tenants/{id}/support-access` | `put_tenants_by_id_support_access` | `tenant.support_access_manage` (step-up) | - | Configure hosting operator support access dial |

### 2. Computers (32 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/computers` | `get_computers` | `computer.view` | - | List computers, optionally filtered with a PQL query |
| `POST` | `/api/v1/computers/move` | `post_computers_move` | `computer.move_group` | - | Move computers to another group |
| `GET` | `/api/v1/computers/{id}` | `get_computers_by_id` | `computer.view_details` | - | Get one computer with its device status |
| `PATCH` | `/api/v1/computers/{id}` | `patch_computers_by_id` | `computer.update` | - | Update a computer's directory metadata (OU and tags) |
| `POST` | `/api/v1/computers/{id}/check-in` | `post_computers_by_id_check_in` | `computer.force_checkin` | - | Ask a computer to check in now |
| `POST` | `/api/v1/computers/{id}/quarantine` | `post_computers_by_id_quarantine` | `computer.set_mode` | - | Put a computer into quarantine, or release it |
| `POST` | `/api/v1/computers/{id}/retire` | `post_computers_by_id_retire` | `computer.archive` | - | Retire a computer: its certificate is revoked for good |
| `POST` | `/api/v1/computers/{id}/unlock-token` | `post_computers_by_id_unlock_token` | `computer.uninstall_token` | - | Issue a single-use token to stop, upgrade or remove a computer's agent |
| `GET` | `/api/v1/computers/{id}/effective-policy` | `get_computers_by_id_effective_policy` | `computer.view_details` | - | Compute effective policy (RSoP) summary for a computer |
| `GET` | `/api/v1/osquery/nodes` | `get_osquery_nodes` | `osquery.view` | - | List enrolled osquery companion nodes and their mapped computers |
| `POST` | `/api/v1/osquery/nodes/{id}/revoke` | `post_osquery_nodes_by_id_revoke` | `osquery.manage` | - | Revoke an osquery node key |
| `POST` | `/api/v1/osquery/enroll-secrets` | `post_osquery_enroll_secrets` | `osquery.manage` | - | Register a tenant osquery enrolment secret |
| `DELETE` | `/api/v1/osquery/enroll-secrets` | `delete_osquery_enroll_secrets` | `osquery.manage` | - | Revoke a tenant osquery enrolment secret by plaintext value |
| `DELETE` | `/api/v1/osquery/enroll-secrets/{id}` | `delete_osquery_enroll_secrets_by_id` | `osquery.manage` | - | Revoke a tenant osquery enrolment secret by hash ID |
| `GET` | `/api/v1/osquery/saved-queries` | `get_osquery_saved_queries` | `osquery.view` | - | List built-in and saved osquery queries |
| `POST` | `/api/v1/osquery/saved-queries` | `post_osquery_saved_queries` | `osquery.manage` | - | Save a read-only osquery query |
| `DELETE` | `/api/v1/osquery/saved-queries/{id}` | `delete_osquery_saved_queries_by_id` | `osquery.manage` | - | Delete a saved osquery query |
| `GET` | `/api/v1/osquery/queries` | `get_osquery_queries` | `osquery.view` | - | List live osquery queries |
| `POST` | `/api/v1/osquery/queries` | `post_osquery_queries` | `osquery.query` | - | Queue a read-only live osquery query against nodes, computers or groups |
| `GET` | `/api/v1/osquery/queries/{id}` | `get_osquery_queries_by_id` | `osquery.view` | - | Get one live osquery query with its results |
| `POST` | `/api/v1/osquery/queries/{id}/cancel` | `post_osquery_queries_by_id_cancel` | `osquery.query` | - | Cancel a live osquery query |
| `GET` | `/api/v1/dev-mode/profiles` | `get_dev_mode_profiles` | `policy.view` | - | List tenant developer device profiles |
| `PUT` | `/api/v1/dev-mode/profiles/{id}` | `put_dev_mode_profiles_by_id` | `elevation.manage_policy` | - | Lint and upsert a tenant developer device profile |
| `GET` | `/api/v1/dev-mode/status` | `get_dev_mode_status` | `elevation.view` | - | List active, pending, and suspended developer mode sessions |
| `POST` | `/api/v1/dev-mode/request` | `post_dev_mode_request` | `elevation.approve` | - | Request or activate a session-scoped developer mode window |
| `POST` | `/api/v1/dev-mode/sessions/{id}/approve` | `post_dev_mode_sessions_by_id_approve` | `elevation.approve` | - | Approve a pending developer mode session request |
| `POST` | `/api/v1/dev-mode/sessions/{id}/renew` | `post_dev_mode_sessions_by_id_renew` | `elevation.approve` | - | Renew an active developer mode session with fresh justification |
| `POST` | `/api/v1/dev-mode/sessions/{id}/end` | `post_dev_mode_sessions_by_id_end` | `elevation.approve` | - | End a developer mode session and record final match count |
| `POST` | `/api/v1/dev-mode/sessions/{id}/suspend` | `post_dev_mode_sessions_by_id_suspend` | `elevation.manage_policy` | - | Suspend a developer mode session due to high device risk |
| `GET` | `/api/v1/dev-mode/history` | `get_dev_mode_history` | `elevation.view` | - | List per-user and per-device developer mode session history |
| `GET` | `/api/v1/dev-mode/top-binaries` | `get_dev_mode_top_binaries` | `elevation.view` | - | List top binaries allowed by developer allowances for rule promotion |
| `POST` | `/api/v1/dev-mode/allow-events` | `post_dev_mode_allow_events` | `elevation.manage_policy` | - | Record an unsampled developer-allowance execution event |

### 3. Groups (9 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/groups` | `get_groups` | `group.view` | - | List computer groups (cursor paginated) |
| `POST` | `/api/v1/groups` | `post_groups` | `group.create` | - | Create a computer group (supports Idempotency-Key) |
| `POST` | `/api/v1/groups/batch` | `post_groups_batch` | `group.create` | - | Batch create computer groups (207 Multi-Status) |
| `GET` | `/api/v1/groups/{group}` | `get_groups_by_group` | `group.view` | - | Get a computer group with ETag |
| `PATCH` | `/api/v1/groups/{group}` | `patch_groups_by_group` | `group.update` | - | Update a computer group (If-Match ETag) |
| `DELETE` | `/api/v1/groups/{group}` | `delete_groups_by_group` | `group.delete` | - | Delete a computer group |
| `GET` | `/api/v1/assignment-rules` | `get_assignment_rules` | `assignment_rule.view` | - | List ordered dynamic assignment rules |
| `PUT` | `/api/v1/assignment-rules` | `put_assignment_rules` | `assignment_rule.manage` | - | Replace dynamic assignment rules (preserves catch-all) |
| `POST` | `/api/v1/assignment-rules/preview` | `post_assignment_rules_preview` | `assignment_rule.view` | - | Preview computer moves for proposed assignment rules |

### 4. Policies, Deployments & Promotions (50 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/policies` | `get_policies` | `policy.view` | - | List managed policies |
| `POST` | `/api/v1/policies` | `post_policies` | `policy.create` | - | Create a managed policy |
| `GET` | `/api/v1/policies/{id}` | `get_policies_by_id` | `policy.view` | - | Get a managed policy |
| `DELETE` | `/api/v1/policies/{id}` | `delete_policies_by_id` | `policy.delete` | - | Soft-delete a policy into the recycle bin |
| `POST` | `/api/v1/policies/{id}/restore` | `post_policies_by_id_restore` | `policy.restore` | - | Restore a policy from the recycle bin (inactive) |
| `POST` | `/api/v1/policies/{id}/lock` | `post_policies_by_id_lock` | `policy.edit_draft` | - | Acquire or heartbeat a policy check-out lock |
| `DELETE` | `/api/v1/policies/{id}/lock` | `delete_policies_by_id_lock` | `policy.edit_draft` | - | Release or override a policy check-out lock |
| `PUT` | `/api/v1/policies/{id}/draft` | `put_policies_by_id_draft` | `policy.edit_draft` | - | Save a policy draft |
| `POST` | `/api/v1/policies/{id}/draft/submit` | `post_policies_by_id_draft_submit` | `policy.submit_for_review` | - | Submit a policy draft for two-person review |
| `POST` | `/api/v1/policies/{id}/draft/review` | `post_policies_by_id_draft_review` | `policy.approve_change` | - | Approve, request changes, or reject a submitted draft |
| `POST` | `/api/v1/policies/{id}/publish` | `post_policies_by_id_publish` | `policy.publish` | - | Publish a draft to an immutable content-addressed revision |
| `GET` | `/api/v1/policies/{id}/revisions` | `get_policies_by_id_revisions` | `policy.view_history` | - | List immutable policy revisions |
| `GET` | `/api/v1/policies/{id}/diff` | `get_policies_by_id_diff` | `policy.view_history` | - | Semantic rule-ID diff between two revisions (JSON or Markdown) |
| `POST` | `/api/v1/policies/{id}/rollback` | `post_policies_by_id_rollback` | `policy.rollback` | - | Forward-only rollback to a previous revision |
| `GET` | `/api/v1/deployments/queue` | `get_deployments_queue` | `deploy.view` | - | List published revisions pending deployment |
| `GET` | `/api/v1/deployments` | `get_deployments` | `deploy.view` | - | List policy deployments |
| `POST` | `/api/v1/deployments` | `post_deployments` | `deploy.execute` | - | Start an immediate, ring, or canary deployment |
| `GET` | `/api/v1/deployments/{id}` | `get_deployments_by_id` | `deploy.view` | - | Get deployment status and ring states |
| `POST` | `/api/v1/deployments/{id}/evaluate` | `post_deployments_by_id_evaluate` | `deploy.pause_resume` | - | Evaluate active ring gates against metrics |
| `POST` | `/api/v1/deployments/{id}/pause` | `post_deployments_by_id_pause` | `deploy.pause_resume` | - | Pause an active deployment |
| `POST` | `/api/v1/deployments/{id}/resume` | `post_deployments_by_id_resume` | `deploy.pause_resume` | - | Resume a paused deployment |
| `POST` | `/api/v1/deployments/{id}/abort` | `post_deployments_by_id_abort` | `deploy.pause_resume` | - | Abort a deployment |
| `POST` | `/api/v1/deployments/{id}/advance` | `post_deployments_by_id_advance` | `deploy.pause_resume` | - | Advance active ring immediately |
| `GET` | `/api/v1/emergency-lockdown` | `get_emergency_lockdown` | `deploy.view` | - | Get current emergency lockdown status |
| `POST` | `/api/v1/emergency-lockdown` | `post_emergency_lockdown` | `deploy.emergency_lockdown` (step-up) | - | Trigger tenant-wide emergency lockdown (step-up MFA) |
| `POST` | `/api/v1/emergency-lockdown/restore` | `post_emergency_lockdown_restore` | `deploy.restore_from_lockdown` (step-up) | - | Restore exact pre-lockdown modes from snapshot |
| `GET` | `/api/v1/governance/settings` | `get_governance_settings` | `governance.view` | - | Get tenant ruleset governance settings |
| `PUT` | `/api/v1/governance/settings` | `put_governance_settings` | `governance.manage` | - | Update tenant ruleset governance settings |
| `POST` | `/api/v1/governance/signals` | `post_governance_signals` | `governance.manage` | - | Merge rule-hit, certificate and reputation risk signals |
| `GET` | `/api/v1/governance/campaigns` | `get_governance_campaigns` | `governance.view` | - | List ruleset review campaigns |
| `POST` | `/api/v1/governance/campaigns` | `post_governance_campaigns` | `governance.manage` | - | Start an on-demand ruleset review campaign |
| `GET` | `/api/v1/governance/campaigns/{id}` | `get_governance_campaigns_by_id` | `governance.view` | - | Get a review campaign with its items and risk signals |
| `POST` | `/api/v1/governance/campaigns/{id}/decisions` | `post_governance_campaigns_by_id_decisions` | `governance.review` | - | Record an attest, renew, modify or retire decision |
| `POST` | `/api/v1/governance/campaigns/{id}/complete` | `post_governance_campaigns_by_id_complete` | `governance.manage` | - | Complete a campaign and sign its attestation record |
| `GET` | `/api/v1/governance/campaigns/{id}/notifications` | `get_governance_campaigns_by_id_notifications` | `governance.view` | - | Campaign notification schedule and sent notifications |
| `GET` | `/api/v1/governance/prompts` | `get_governance_prompts` | `governance.view` | - | Review prompts and overdue banner for the caller |
| `GET` | `/api/v1/governance/controls` | `get_governance_controls` | `governance.view` | - | ISM-1582, ISM-1676 and ISM-1647 control status |
| `GET` | `/api/v1/governance/stale` | `get_governance_stale` | `governance.view` | - | Stale-rule report |
| `POST` | `/api/v1/governance/queue` | `post_governance_queue` | `governance.manage` | - | Add stale items to the next campaign or propose retirement |
| `GET` | `/api/v1/governance/rules` | `get_governance_rules` | `governance.view` | - | Per-rule ownership and review metadata |
| `GET` | `/api/v1/governance/register` | `get_governance_register` | `exception.view` | - | Exception register view and CSV/PDF export |
| `GET` | `/api/v1/governance/attestations/{id}` | `get_governance_attestations_by_id` | `governance.view` | - | Get or export a signed attestation record |
| `GET` | `/api/v1/governance/attestations/{id}/verify` | `get_governance_attestations_by_id_verify` | `governance.view` | - | Verify an attestation's signature and audit chaining |
| `POST` | `/api/v1/governance/publish-check/{id}` | `post_governance_publish_check_by_id` | `policy.publish` | - | Check a policy draft against the governance publish gates |
| `GET` | `/api/v1/ci-signing/releases` | `get_ci_signing_releases` | `policy.view` | - | List tracked CI signed releases |
| `POST` | `/api/v1/ci-signing/releases/promote` | `post_ci_signing_releases_promote` | `deploy.execute` | - | Promote a signed release to a deployment ring |
| `POST` | `/api/v1/ci-signing/releases/revoke` | `post_ci_signing_releases_revoke` | `policy.approve_change` | - | Issue an emergency deny-wins revocation for a build artefact or version |
| `GET` | `/api/v1/policies/{id}/lint-summary` | `get_policies_by_id_lint_summary` | `policy.view` | - | Get the latest stored static lint summary and revision history for a policy |
| `POST` | `/api/v1/policies/{id}/lint-override` | `post_policies_by_id_lint_override` | `policy.approve_change` | - | Record an audited override acknowledging lint errors on a policy |
| `POST` | `/api/v1/policies/{id}/actions/test` | `post_policies_by_id_actions_test` | `policy.view` | - | Synchronously test a single event against a policy and return decision + full rule trace |

### 5. Rules, Rule Groups & Categories (21 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/rule-groups` | `get_rule_groups` | `rule_group.view` | - | List reusable rule groups |
| `POST` | `/api/v1/rule-groups` | `post_rule_groups` | `rule_group.manage_own` | - | Create a reusable rule group with cycle detection |
| `PUT` | `/api/v1/rule-groups/{id}` | `put_rule_groups_by_id` | `rule_group.manage_own` | - | Update a reusable rule group |
| `DELETE` | `/api/v1/rule-groups/{id}` | `delete_rule_groups_by_id` | `rule_group.manage_own` | - | Delete an unreferenced reusable rule group |
| `GET` | `/api/v1/updaters` | `get_updaters` | `catalogue.view` | - | List approved updater catalogue definitions |
| `POST` | `/api/v1/updaters` | `post_updaters` | `catalogue.manage` | - | Create a signer-anchored updater catalogue entry |
| `GET` | `/api/v1/updaters/{id}` | `get_updaters_by_id` | `catalogue.view` | - | Get one updater catalogue entry |
| `PUT` | `/api/v1/updaters/{id}` | `put_updaters_by_id` | `catalogue.manage` | - | Update an updater catalogue entry |
| `DELETE` | `/api/v1/updaters/{id}` | `delete_updaters_by_id` | `catalogue.manage` | - | Delete an updater catalogue entry |
| `GET` | `/api/v1/alert-rules` | `get_alert_rules` | `alert.view` | - | List alert rules |
| `POST` | `/api/v1/alert-rules` | `post_alert_rules` | `alert_rule.manage` | - | Create an alert rule |
| `GET` | `/api/v1/alert-rules/export` | `get_alert_rules_export` | `alert.view` | - | Export alert rules as YAML |
| `POST` | `/api/v1/alert-rules/import` | `post_alert_rules_import` | `alert_rule.manage` | - | Import alert rules from YAML |
| `POST` | `/api/v1/alert-rules/backtest` | `post_alert_rules_backtest` | `alert_rule.manage` | - | Back-test alert rules against historic events |
| `GET` | `/api/v1/alert-rules/{id}` | `get_alert_rules_by_id` | `alert.view` | - | Get an alert rule |
| `PUT` | `/api/v1/alert-rules/{id}` | `put_alert_rules_by_id` | `alert_rule.manage` | - | Replace an alert rule |
| `DELETE` | `/api/v1/alert-rules/{id}` | `delete_alert_rules_by_id` | `alert_rule.manage` | - | Delete an alert rule |
| `GET` | `/api/v1/categories` | `get_categories` | `policy.view` | - | List policy and rule categories in the acting tenant |
| `POST` | `/api/v1/categories` | `post_categories` | `policy.edit_draft` | - | Create a policy and rule category |
| `PATCH` | `/api/v1/categories/{id}` | `patch_categories_by_id` | `policy.edit_draft` | - | Update a policy and rule category |
| `DELETE` | `/api/v1/categories/{id}` | `delete_categories_by_id` | `policy.edit_draft` | Yes | Delete a policy and rule category (requires Prefer: confirm or ?confirm=true) |

### 6. Blocklists & Baselines (23 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/compliance/evidence-packs` | `post_compliance_evidence_packs` | `compliance.export_evidence` | - | Generate a signed assessor evidence pack (background job, #216) |
| `GET` | `/api/v1/compliance/evidence-packs` | `get_compliance_evidence_packs` | `compliance.export_evidence` | - | List stored assessor evidence packs with their hashes |
| `GET` | `/api/v1/compliance/evidence-packs/{id}/download` | `get_compliance_evidence_packs_by_id_download` | `compliance.export_evidence` | - | Download an assessor evidence pack ZIP |
| `POST` | `/api/v1/compliance/attestations` | `post_compliance_attestations` | `compliance.export_evidence` | - | Record a manual attestation for a process control |
| `GET` | `/api/v1/compliance/attestations` | `get_compliance_attestations` | `compliance.export_evidence` | - | List manual attestations for process controls |
| `GET` | `/api/v1/privilege-discovery/config` | `get_privilege_discovery_config` | `elevation.view` | - | Get tenant privilege discovery and monitoring configuration |
| `PUT` | `/api/v1/privilege-discovery/config` | `put_privilege_discovery_config` | `elevation.manage_policy` | - | Update privilege discovery window, targets, exclusions, and monitoring settings |
| `POST` | `/api/v1/privilege-discovery/ingest` | `post_privilege_discovery_ingest` | `elevation.manage_policy` | - | Ingest an endpoint privilege discovery batch (admin tokens, standard apps, UAC prompts) |
| `POST` | `/api/v1/privilege-discovery/monitoring/ingest` | `post_privilege_discovery_monitoring_ingest` | `elevation.manage_policy` | - | Ingest endpoint privilege monitoring reports for minimum-rights analysis |
| `POST` | `/api/v1/privilege-discovery/inventory/ingest` | `post_privilege_discovery_inventory_ingest` | `elevation.manage_policy` | - | Ingest endpoint local-admin and privileged-group inventory snapshot and group changes |
| `GET` | `/api/v1/privilege-discovery/applications` | `get_privilege_discovery_applications` | `elevation.view` | - | List discovered applications requiring administrative rights |
| `GET` | `/api/v1/privilege-discovery/applications/{id}` | `get_privilege_discovery_applications_by_id` | `elevation.view` | - | Get application privilege discovery drill-down and minimum-rights analysis |
| `POST` | `/api/v1/privilege-discovery/applications/{id}/hide` | `post_privilege_discovery_applications_by_id_hide` | `elevation.manage_policy` | - | Suppress an application from privilege discovery views and recommendations |
| `POST` | `/api/v1/privilege-discovery/applications/{id}/unhide` | `post_privilege_discovery_applications_by_id_unhide` | `elevation.manage_policy` | - | Restore a previously hidden application to privilege discovery views |
| `GET` | `/api/v1/privilege-discovery/endpoints` | `get_privilege_discovery_endpoints` | `elevation.view` | - | List endpoints with elevated launch metrics and local-admin counts |
| `GET` | `/api/v1/privilege-discovery/endpoints/{id}` | `get_privilege_discovery_endpoints_by_id` | `elevation.view` | - | Get endpoint privilege discovery and local-admin inventory drill-down |
| `GET` | `/api/v1/privilege-discovery/users` | `get_privilege_discovery_users` | `elevation.view` | - | List users with elevated application activity and local-admin footprint |
| `GET` | `/api/v1/privilege-discovery/users/{id}` | `get_privilege_discovery_users_by_id` | `elevation.view` | - | Get user privilege discovery and privileged-group membership drill-down |
| `GET` | `/api/v1/privilege-discovery/dashboard/new-apps` | `get_privilege_discovery_dashboard_new_apps` | `elevation.view` | - | Dashboard of new applications first seen in period, split by admin-rights vs standard |
| `GET` | `/api/v1/privilege-discovery/inventory/admins` | `get_privilege_discovery_inventory_admins` | `elevation.view` | - | Local-admin counts per host and users who hold local-admin rights anywhere |
| `GET` | `/api/v1/privilege-discovery/inventory/backup` | `get_privilege_discovery_inventory_backup` | `elevation.view` | - | Export a pre-removal local-admin backup snapshot report |
| `GET` | `/api/v1/privilege-discovery/recommendations` | `get_privilege_discovery_recommendations` | `recommendation.view` | - | Generate automatic draft elevation rule proposals with reasoning and impact |
| `POST` | `/api/v1/privilege-discovery/recommendations/{id}/draft-rule` | `post_privilege_discovery_recommendations_by_id_draft_rule` | `recommendation.apply` | - | Create a draft elevation rule from a recommendation or application |

### 7. Files, Hashes, Certificates & Inventory (40 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/signing/ca` | `get_signing_ca` | `policy.view` | - | Get code-signing CA hierarchy status, warnings, and renewal reminders |
| `POST` | `/api/v1/signing/ca` | `post_signing_ca` | `integration.manage` | - | Create a Palisade-managed code-signing CA hierarchy with encrypted offline root export |
| `POST` | `/api/v1/signing/ca/import` | `post_signing_ca_import` | `integration.manage` | - | Import an external code-signing CA chain or generate a PKCS#10 CSR |
| `POST` | `/api/v1/signing/ca/csrs/{id}/complete` | `post_signing_ca_csrs_by_id_complete` | `integration.manage` | - | Complete a pending external-PKI CSR with a signed certificate |
| `GET` | `/api/v1/signing/certs` | `get_signing_certs` | `policy.view` | - | List code-signing certificates and renewal reminders |
| `POST` | `/api/v1/signing/certs` | `post_signing_certs` | `integration.manage` | - | Issue a code-signing, policy-signing, catalog-signing, or TSA certificate |
| `POST` | `/api/v1/signing/certs/{id}/renew` | `post_signing_certs_by_id_renew` | `integration.manage` | - | Re-key renew a signing certificate while preserving stable subject CN and O |
| `POST` | `/api/v1/signing/certs/{id}/revoke` | `post_signing_certs_by_id_revoke` | `integration.manage` | - | Revoke a signing certificate with optional revoked_after cutoff semantics |
| `GET` | `/api/v1/signing/crl` | `get_signing_crl` | `policy.view` | - | Fetch the signed X.509v2 CRL and offline policy-bundle revocations |
| `POST` | `/api/v1/signing/tsa/timestamp` | `post_signing_tsa_timestamp` | `policy.edit_draft` | - | Issue a verifiable RFC 3161-style signed timestamp token |
| `GET` | `/api/v1/signing/jobs` | `get_signing_jobs` | `policy.view` | - | List signing jobs |
| `POST` | `/api/v1/signing/jobs` | `post_signing_jobs` | `policy.edit_draft` | - | Submit a signing job (full artefact, digest-only, or catalog hash list) |
| `GET` | `/api/v1/signing/jobs/{id}` | `get_signing_jobs_by_id` | `policy.view` | - | Get details of a signing job |
| `POST` | `/api/v1/signing/jobs/{id}/approve` | `post_signing_jobs_by_id_approve` | `policy.approve_change` | - | Second-person approve a pending release-tier signing job |
| `POST` | `/api/v1/signing/jobs/{id}/reject` | `post_signing_jobs_by_id_reject` | `policy.approve_change` | - | Reject a pending release-tier signing job |
| `GET` | `/api/v1/signing/artefacts/{id}` | `get_signing_artefacts_by_id` | `audit.view` | - | Look up signed artefacts in inventory by pre-sign or post-sign SHA-256 hash |
| `GET` | `/api/v1/signing/audit` | `get_signing_audit` | `audit.view` | - | Query the append-only hash-chained signing audit log and chain verification |
| `POST` | `/api/v1/signing/trust-rules/preview` | `post_signing_trust_rules_preview` | `policy.view` | - | Preview publisher+product Palisade and OS-native RSA-only trust rules |
| `GET` | `/api/v1/ci-signing/oidc-providers` | `get_ci_signing_oidc_providers` | `integration.view` | - | List CI OIDC workload identity providers |
| `POST` | `/api/v1/ci-signing/oidc-providers` | `post_ci_signing_oidc_providers` | `integration.manage` | - | Create or update a CI OIDC workload identity provider |
| `DELETE` | `/api/v1/ci-signing/oidc-providers/{id}` | `delete_ci_signing_oidc_providers_by_id` | `integration.manage` | - | Delete a CI OIDC workload identity provider |
| `GET` | `/api/v1/ci-signing/claim-mappings` | `get_ci_signing_claim_mappings` | `integration.view` | - | List CI OIDC claim mapping rules |
| `POST` | `/api/v1/ci-signing/claim-mappings` | `post_ci_signing_claim_mappings` | `integration.manage` | - | Create or update a CI OIDC claim mapping rule |
| `DELETE` | `/api/v1/ci-signing/claim-mappings/{id}` | `delete_ci_signing_claim_mappings_by_id` | `integration.manage` | - | Delete a CI OIDC claim mapping rule |
| `GET` | `/api/v1/ci-signing/certs` | `get_ci_signing_certs` | `policy.view` | - | List registered build-signing certificates |
| `POST` | `/api/v1/ci-signing/certs` | `post_ci_signing_certs` | `integration.manage` | - | Register or update a build-signing certificate |
| `GET` | `/api/v1/ci-signing/sources` | `get_ci_signing_sources` | `policy.view` | - | List trusted_build_source policy objects |
| `POST` | `/api/v1/ci-signing/sources` | `post_ci_signing_sources` | `policy.edit_draft` | - | Create or update a trusted_build_source policy object |
| `DELETE` | `/api/v1/ci-signing/sources/{id}` | `delete_ci_signing_sources_by_id` | `policy.edit_draft` | - | Delete a trusted_build_source policy object |
| `POST` | `/api/v1/ci-signing/submit` | `post_ci_signing_submit` | `policy.edit_draft` | - | Submit a CI build signing job and provenance statement |
| `POST` | `/api/v1/ci-signing/verify` | `post_ci_signing_verify` | `policy.view` | - | Verify artefact signature, revocation status, provenance, and ring trust |
| `GET` | `/api/v1/ci-signing/summary` | `get_ci_signing_summary` | `policy.view` | - | Get the Build trust observability summary |
| `GET` | `/api/v1/ci-signing/alerts` | `get_ci_signing_alerts` | `policy.view` | - | List CI build-signing anomaly alerts |
| `POST` | `/api/v1/hashes/query` | `post_hashes_query` | `file.view` | - | Batch lookup up to 1000 SHA-256 hashes across tenant allow and block lists |
| `POST` | `/api/v1/hashes/batch` | `post_hashes_batch` | `rule.manage_hash` | Yes | Batch add or remove SHA-256 hashes in tenant allow or block lists (confirm required on remove) |
| `GET` | `/api/v1/inventory/search` | `get_inventory_search` | `file.view` | - | Search observed fleet file inventory by name, hash, path, or publisher |
| `GET` | `/api/v1/certificates` | `get_certificates` | `certificate.view` | - | List observed code-signing certificates in the acting tenant |
| `PATCH` | `/api/v1/certificates/{id}` | `patch_certificates_by_id` | `certificate.manage` | - | Update trust state for an observed code-signing certificate |
| `GET` | `/api/v1/publishers` | `get_publishers` | `rule.view` | - | List observed software publishers in the acting tenant |
| `PATCH` | `/api/v1/publishers/{id}` | `patch_publishers_by_id` | `rule.manage_publisher` | - | Update trust state for an observed software publisher |

### 8. Events, Audit & Policy Changes (48 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/audit` | `get_audit` | `audit.view` | - | Query or checkpoint-pull the admin audit log |
| `GET` | `/api/v1/audit/verify` | `get_audit_verify` | `audit.verify_chain` | - | Verify the tenant admin audit SHA-256 hash chain |
| `POST` | `/api/v1/events/search` | `post_events_search` | `event.view` | - | Search tamper-evident execution events with PQL |
| `GET` | `/api/v1/saved-searches` | `get_saved_searches` | `event.view` | - | List saved PQL searches |
| `POST` | `/api/v1/saved-searches` | `post_saved_searches` | `event.saved_search_manage` | - | Create a saved PQL search |
| `DELETE` | `/api/v1/saved-searches/{id}` | `delete_saved_searches_by_id` | `event.saved_search_manage` | - | Delete a saved PQL search |
| `POST` | `/api/v1/privacy/export` | `post_privacy_export` | `privacy.manage` (step-up) | - | Export data-subject records (audited) |
| `POST` | `/api/v1/privacy/delete` | `post_privacy_delete` | `privacy.manage` (step-up) | - | Delete data-subject records honoring legal holds |
| `GET` | `/api/v1/privacy/legal-holds` | `get_privacy_legal_holds` | `privacy.manage` | - | List legal holds |
| `POST` | `/api/v1/privacy/legal-holds` | `post_privacy_legal_holds` | `privacy.manage` | - | Create a legal hold |
| `DELETE` | `/api/v1/privacy/legal-holds/{id}` | `delete_privacy_legal_holds_by_id` | `privacy.manage` | - | Release a legal hold |
| `GET` | `/api/v1/siem/pull/events` | `get_siem_pull_events` | `event.view` | - | Pull execution events after an opaque checkpoint (limit <= 10000) |
| `GET` | `/api/v1/siem/pull/admin-audit` | `get_siem_pull_admin_audit` | `audit.view` | - | Pull admin audit records after an opaque checkpoint |
| `GET` | `/api/v1/siem/pull/policy-changes` | `get_siem_pull_policy_changes` | `policy.view` | - | Pull policy and rule changes with typed diffs after an opaque checkpoint |
| `GET` | `/api/v1/siem/destinations` | `get_siem_destinations` | `integration.view` | - | List SIEM push destinations with sent, failed, latency and backlog metrics |
| `GET` | `/api/v1/siem/exports` | `get_siem_exports` | `event.export` | - | List bulk export jobs |
| `POST` | `/api/v1/siem/exports` | `post_siem_exports` | `event.export` | - | Queue a bulk CSV, NDJSON or XML export job |
| `GET` | `/api/v1/siem/exports/{id}` | `get_siem_exports_by_id` | `event.export` | - | Get a bulk export job with its progress |
| `POST` | `/api/v1/siem/exports/{id}/cancel` | `post_siem_exports_by_id_cancel` | `event.export` | - | Cancel a queued or running bulk export job |
| `POST` | `/api/v1/siem/exports/{id}/download-url` | `post_siem_exports_by_id_download_url` | `event.export` | - | Issue a time-limited signed download link for a finished export |
| `GET` | `/api/v1/siem/exports/{id}/download` | `get_siem_exports_by_id_download` | `event.export` | - | Download a finished export with its signed token |
| `GET` | `/api/v1/alerts` | `get_alerts` | `alert.view` | - | List alerts with status, severity, rule and host filters |
| `POST` | `/api/v1/alerts/evaluate` | `post_alerts_evaluate` | `alert_rule.manage` | - | Evaluate canonical events against the tenant's alert rules |
| `GET` | `/api/v1/alerts/threat-scores` | `get_alerts_threat_scores` | `alert.view` | - | List hosts with a decaying threat score |
| `GET` | `/api/v1/alerts/{id}` | `get_alerts_by_id` | `alert.view` | - | Get an alert with evidence and action log |
| `PATCH` | `/api/v1/alerts/{id}` | `patch_alerts_by_id` | `alert.triage` | - | Acknowledge, resolve, suppress or assign an alert |
| `POST` | `/api/v1/alerts/{id}/confirm-action` | `post_alerts_by_id_confirm_action` | `alert.confirm_action` | - | Confirm or decline an automated action awaiting confirmation |
| `GET` | `/api/v1/incidents` | `get_incidents` | `alert.view` | - | List incidents |
| `POST` | `/api/v1/incidents` | `post_incidents` | `incident.manage` | - | Create an incident from alerts |
| `GET` | `/api/v1/incidents/{id}` | `get_incidents_by_id` | `alert.view` | - | Get an incident with notes and timeline |
| `PATCH` | `/api/v1/incidents/{id}` | `patch_incidents_by_id` | `incident.manage` | - | Update an incident's status or assignee, or add a note |
| `POST` | `/api/v1/incidents/{id}/alerts` | `post_incidents_by_id_alerts` | `incident.manage` | - | Add alerts to an incident |
| `GET` | `/api/v1/incidents/{id}/export` | `get_incidents_by_id_export` | `alert.view` | - | Export an incident as JSON for incident reporting |
| `GET` | `/api/v1/stream` | `get_stream` | `tenant.view` | - | Tenant-scoped Server-Sent Events live update stream |
| `GET` | `/api/v1/elevation/audit/events` | `get_elevation_audit_events` | `elevation.view` | - | List hash-chained elevation and privilege events |
| `GET` | `/api/v1/elevation/audit/events/export` | `get_elevation_audit_events_export` | `event.export` | - | Export elevation events as CSV |
| `GET` | `/api/v1/elevation/audit/verify` | `get_elevation_audit_verify` | `audit.verify_chain` | - | Verify the tenant's elevation event hash chain |
| `GET` | `/api/v1/elevation/audit/analytics` | `get_elevation_audit_analytics` | `elevation.view` | - | Elevation console analytics with child-inheritance filter |
| `POST` | `/api/v1/elevation/audit/draft-rules` | `post_elevation_audit_draft_rules` | `rule.manage_elevation` | - | Pre-fill draft elevation rules from selected events |
| `GET` | `/api/v1/elevation/audit/reports/privileged-access-summary` | `get_elevation_audit_reports_privileged_access_summary` | `report.view` | - | Weekly privileged access summary report |
| `GET` | `/api/v1/elevation/audit/reports/local-admin-inventory` | `get_elevation_audit_reports_local_admin_inventory` | `report.view` | - | Local admin inventory report |
| `GET` | `/api/v1/elevation/audit/reports/non-compliant-usage` | `get_elevation_audit_reports_non_compliant_usage` | `report.view` | - | Non-compliant (session admin) elevation usage report |
| `POST` | `/api/v1/elevation/audit/reports/unused-rules` | `post_elevation_audit_reports_unused_rules` | `report.view` | - | Unused elevation rules report (ISM-1582) |
| `GET` | `/api/v1/elevation/audit/evidence/e17` | `get_elevation_audit_evidence_e17` | `compliance.view` | - | Restrict administrative privileges evidence dataset |
| `GET` | `/api/v1/elevation/audit/retention` | `get_elevation_audit_retention` | `elevation.view` | - | Get elevation event retention, partitions and drop log |
| `PUT` | `/api/v1/elevation/audit/retention` | `put_elevation_audit_retention` | `event.retention_manage` (step-up) | - | Set elevation event retention (minimum 365 days) |
| `POST` | `/api/v1/elevation/audit/retention/run` | `post_elevation_audit_retention_run` | `event.retention_manage` (step-up) | - | Run the audited elevation event retention job |
| `PUT` | `/api/v1/elevation/audit/preserve-list` | `put_elevation_audit_preserve_list` | `elevation.manage_policy` | - | Replace the local admin preserve list |

### 9. Approvals, Exceptions, Overrides & Maintenance (91 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/approvals` | `get_approvals` | `approval.view` | - | List tenant approval requests with SLA status |
| `POST` | `/api/v1/approvals` | `post_approvals` | `approval.view` | - | Submit an approval request to the tenant queue |
| `GET` | `/api/v1/approvals/{id}` | `get_approvals_by_id` | `approval.view` | - | Get one approval request and its immutable event history |
| `POST` | `/api/v1/approvals/{id}/approve` | `post_approvals_by_id_approve` | `approval.approve_computer` | - | Approve an approval request with separation-of-duties enforcement |
| `POST` | `/api/v1/approvals/{id}/deny` | `post_approvals_by_id_deny` | `approval.reject` | - | Deny an approval request |
| `POST` | `/api/v1/approvals/{id}/escalate` | `post_approvals_by_id_escalate` | `approval.escalation_optional` | - | Escalate an approval request with mandatory reason |
| `POST` | `/api/v1/approvals/{id}/expire` | `post_approvals_by_id_expire` | `approval.reject` | - | Expire an approval request |
| `POST` | `/api/v1/approvals/{id}/preview-rule` | `post_approvals_by_id_preview_rule` | `approval.view` | - | Preview a workbench policy rule draft for an approval request |
| `POST` | `/api/v1/challenge-response/respond` | `post_challenge_response_respond` | `override.generate` | - | Compute an offline 8-digit Challenge/Response answer |
| `GET` | `/api/v1/challenge-response/log` | `get_challenge_response_log` | `override.view_usage` | - | List offline Challenge/Response issuance log |
| `GET` | `/api/v1/armed-installs` | `get_armed_installs` | `approval.view` | - | List armed install sessions |
| `POST` | `/api/v1/armed-installs` | `post_armed_installs` | `approval.approve_computer` | - | Arm a single-endpoint installer session with mandatory reason and TTL cap |
| `POST` | `/api/v1/armed-installs/{id}/revoke` | `post_armed_installs_by_id_revoke` | `approval.reject` | - | Revoke an armed install session |
| `GET` | `/api/v1/override-codes` | `get_override_codes` | `override.view_usage` | - | List offline override code grants |
| `POST` | `/api/v1/override-codes` | `post_override_codes` | `override.generate` | - | Derive a 10-digit HKDF+HOTP offline override code |
| `POST` | `/api/v1/override-codes/{id}/revoke` | `post_override_codes_by_id_revoke` | `override.revoke` | - | Revoke an offline override code |
| `GET` | `/api/v1/windows` | `get_windows` | `maintenance.start_end` | - | List maintenance, update and learning windows with active evaluation |
| `POST` | `/api/v1/windows` | `post_windows` | `maintenance.start_end` | - | Create a time-boxed or RRULE recurring maintenance window |
| `GET` | `/api/v1/windows/{id}` | `get_windows_by_id` | `maintenance.start_end` | - | Get one maintenance window |
| `PATCH` | `/api/v1/windows/{id}` | `patch_windows_by_id` | `maintenance.start_end` | - | Update a maintenance window |
| `POST` | `/api/v1/windows/{id}/end` | `post_windows_by_id_end` | `maintenance.start_end` | - | End a maintenance window early |
| `GET` | `/api/v1/windows/{id}/active` | `get_windows_by_id_active` | `maintenance.start_end` | - | Evaluate whether a maintenance window is active at a timestamp |
| `GET` | `/api/v1/exceptions` | `get_exceptions` | `exception.view` | - | List governed exception register entries |
| `POST` | `/api/v1/exceptions` | `post_exceptions` | `exception.manage` | - | Create a policy exception (enforcing blocklist-always-wins) |
| `GET` | `/api/v1/exceptions/{id}` | `get_exceptions_by_id` | `exception.view` | - | Get one policy exception |
| `PATCH` | `/api/v1/exceptions/{id}` | `patch_exceptions_by_id` | `exception.manage` | - | Update a policy exception |
| `DELETE` | `/api/v1/exceptions/{id}` | `delete_exceptions_by_id` | `exception.manage` | - | Revoke a policy exception |
| `POST` | `/api/v1/exceptions/{id}/accept-risk` | `post_exceptions_by_id_accept_risk` | `risk.accept` | - | Accept residual risk on a pending high-risk exception |
| `GET` | `/api/v1/elevation/grants` | `get_elevation_grants` | `elevation.view` | - | List per-process JIT elevation grants |
| `POST` | `/api/v1/elevation/grants` | `post_elevation_grants` | `elevation.approve` | - | Create a per-process JIT elevation grant (request, proactive, bulk, or self-elevation) |
| `GET` | `/api/v1/elevation/grants/auto-approval` | `get_elevation_grants_auto_approval` | `elevation.view` | - | Get tenant threshold auto-approval policy and distinct approver evidence |
| `PUT` | `/api/v1/elevation/grants/auto-approval` | `put_elevation_grants_auto_approval` | `elevation.manage_policy` | - | Update tenant threshold auto-approval policy |
| `POST` | `/api/v1/elevation/grants/device-risk` | `post_elevation_grants_device_risk` | `elevation.approve` | - | Report device risk escalation to revoke active grants on high risk |
| `GET` | `/api/v1/elevation/grants/{id}` | `get_elevation_grants_by_id` | `elevation.view` | - | Get one per-process JIT elevation grant |
| `POST` | `/api/v1/elevation/grants/{id}/approve` | `post_elevation_grants_by_id_approve` | `elevation.approve` | - | Approve a pending per-process JIT elevation grant |
| `POST` | `/api/v1/elevation/grants/{id}/reject` | `post_elevation_grants_by_id_reject` | `elevation.approve` | - | Reject a pending per-process JIT elevation grant |
| `POST` | `/api/v1/elevation/grants/{id}/arm` | `post_elevation_grants_by_id_arm` | `elevation.approve` | - | Arm a per-process JIT grant for hash-pinned arm-and-trigger mode |
| `POST` | `/api/v1/elevation/grants/{id}/trigger` | `post_elevation_grants_by_id_trigger` | `elevation.approve` | - | Trigger an armed grant when the hash-pinned target launches |
| `POST` | `/api/v1/elevation/grants/{id}/start-now` | `post_elevation_grants_by_id_start_now` | `elevation.approve` | - | Start a delayed-start approved grant immediately |
| `POST` | `/api/v1/elevation/grants/{id}/revoke` | `post_elevation_grants_by_id_revoke` | `elevation.approve` | - | Revoke a per-process JIT elevation grant |
| `GET` | `/api/v1/elevation/session-admin` | `get_elevation_session_admin` | `elevation.view` | - | List opt-in session-wide temporary admin grants (e8_compliant=false) |
| `POST` | `/api/v1/elevation/session-admin` | `post_elevation_session_admin` | `jit_admin.approve` | - | Request or activate an opt-in session-wide temporary admin grant |
| `GET` | `/api/v1/elevation/session-admin/policy` | `get_elevation_session_admin_policy` | `elevation.view` | - | Get tenant opt-in session-admin and ephemeral-admin compatibility policies |
| `PUT` | `/api/v1/elevation/session-admin/policy` | `put_elevation_session_admin_policy` | `elevation.manage_policy` | - | Update tenant opt-in session-admin and ephemeral-admin compatibility policies |
| `GET` | `/api/v1/elevation/session-admin/ephemeral` | `get_elevation_session_admin_ephemeral` | `elevation.view` | - | List opt-in one-time ephemeral local admin account grants (e8_compliant=false) |
| `POST` | `/api/v1/elevation/session-admin/ephemeral` | `post_elevation_session_admin_ephemeral` | `jit_admin.approve` | - | Provision an opt-in one-time ephemeral local admin account for a per-file target |
| `POST` | `/api/v1/elevation/session-admin/ephemeral/{id}/revoke` | `post_elevation_session_admin_ephemeral_by_id_revoke` | `jit_admin.approve` | - | Revoke an active one-time ephemeral local admin account grant |
| `GET` | `/api/v1/elevation/session-admin/{id}` | `get_elevation_session_admin_by_id` | `elevation.view` | - | Get one session-wide temporary admin grant |
| `POST` | `/api/v1/elevation/session-admin/{id}/approve` | `post_elevation_session_admin_by_id_approve` | `jit_admin.approve` | - | Approve a pending session-wide temporary admin grant |
| `POST` | `/api/v1/elevation/session-admin/{id}/extend` | `post_elevation_session_admin_by_id_extend` | `jit_admin.approve` | - | Extend an active session-wide temporary admin grant within limits |
| `POST` | `/api/v1/elevation/session-admin/{id}/end` | `post_elevation_session_admin_by_id_end` | `jit_admin.approve` | - | End an active session-wide temporary admin grant early |
| `POST` | `/api/v1/elevation/session-admin/{id}/revoke` | `post_elevation_session_admin_by_id_revoke` | `jit_admin.approve` | - | Force-revoke a session-wide temporary admin grant |
| `POST` | `/api/v1/elevation/challenge-responses` | `post_elevation_challenge_responses` | `elevation.challenge.generate` | - | Generate an offline elevation challenge/response or proactive authorisation code |
| `POST` | `/api/v1/elevation/challenge-responses/reconcile` | `post_elevation_challenge_responses_reconcile` | `elevation.approve` | - | Reconcile offline elevation uses uploaded by reconnected devices |
| `GET` | `/api/v1/elevation/challenge-responses/grants` | `get_elevation_challenge_responses_grants` | `elevation.view` | - | List reconciled offline elevation grants and issuance records |
| `GET` | `/api/v1/approvals/channels/config` | `get_approvals_channels_config` | `integration.view` | - | Get the tenant's approval-channel configuration |
| `PUT` | `/api/v1/approvals/channels/config` | `put_approvals_channels_config` | `integration.manage` | - | Replace the tenant's approval-channel configuration |
| `GET` | `/api/v1/approvals/channels/integrations` | `get_approvals_channels_integrations` | `integration.view` | - | List team-chat and inbound approval integrations (secrets redacted) |
| `POST` | `/api/v1/approvals/channels/integrations` | `post_approvals_channels_integrations` | `integration.manage` | - | Create an approval integration; returns the signing secret once |
| `DELETE` | `/api/v1/approvals/channels/integrations/{id}` | `delete_approvals_channels_integrations_by_id` | `integration.manage` | - | Delete an approval integration and its chat account links |
| `POST` | `/api/v1/approvals/channels/integrations/{id}/card` | `post_approvals_channels_integrations_by_id_card` | `integration.view` | - | Render a team-chat approval card for a request |
| `GET` | `/api/v1/approvals/channels/decisions` | `get_approvals_channels_decisions` | `approval.view` | - | List decisions made through approval channels |
| `GET` | `/api/v1/approvals/channels/offer/{id}` | `get_approvals_channels_offer_by_id` | `approval.view` | - | Get the caller's quick-decision offer for a request |
| `POST` | `/api/v1/approvals/channels/email/{id}/links` | `post_approvals_channels_email_by_id_links` | `integration.manage` | - | Issue signed single-use email approval links for one approver |
| `POST` | `/api/v1/approvals/channels/email/inspect` | `post_approvals_channels_email_inspect` | `authenticated_self` | - | Read an email approval link for the confirmation page without changing state |
| `POST` | `/api/v1/approvals/channels/email/redeem` | `post_approvals_channels_email_redeem` | `authenticated_self` | - | Redeem an email approval link as the signed-in bound approver |
| `POST` | `/api/v1/approvals/channels/chat/{id}/callback` | `post_approvals_channels_chat_by_id_callback` | `public` | - | HMAC-signed team-chat card callback (button press or account link) |
| `POST` | `/api/v1/approvals/channels/chat/{id}/link/confirm` | `post_approvals_channels_chat_by_id_link_confirm` | `authenticated_self` | - | Confirm a team-chat account link code from a console session |
| `GET` | `/api/v1/approvals/channels/mobile/queue` | `get_approvals_channels_mobile_queue` | `approval.view` | - | Mobile approval queue with quick-decision offers |
| `POST` | `/api/v1/approvals/channels/mobile/{id}/decide` | `post_approvals_channels_mobile_by_id_decide` | `approval.view` | - | Quick decision from the mobile web app |
| `GET` | `/api/v1/approvals/channels/push/subscriptions` | `get_approvals_channels_push_subscriptions` | `approval.view` | - | List the caller's web push subscriptions |
| `POST` | `/api/v1/approvals/channels/push/subscriptions` | `post_approvals_channels_push_subscriptions` | `approval.view` | - | Register a web push subscription |
| `DELETE` | `/api/v1/approvals/channels/push/subscriptions/{id}` | `delete_approvals_channels_push_subscriptions_by_id` | `approval.view` | - | Remove a web push subscription |
| `POST` | `/api/v1/approvals/channels/inbound/{id}` | `post_approvals_channels_inbound_by_id` | `public` | - | HMAC-signed inbound approval webhook with idempotency key |
| `GET` | `/api/v1/dev-exceptions/risk-table` | `get_dev_exceptions_risk_table` | `policy.view` | - | Get the machine-readable developer risk trade-off table |
| `GET` | `/api/v1/dev-exceptions` | `get_dev_exceptions` | `policy.view` | - | List tenant developer workstation exceptions |
| `POST` | `/api/v1/dev-exceptions` | `post_dev_exceptions` | `policy.edit_draft` | - | Create or auto-draft a developer workstation exception |
| `GET` | `/api/v1/dev-exceptions/{id}` | `get_dev_exceptions_by_id` | `policy.view` | - | Get a single developer workstation exception |
| `PATCH` | `/api/v1/dev-exceptions/{id}` | `patch_dev_exceptions_by_id` | `policy.edit_draft` | - | Update a draft or pending developer workstation exception |
| `POST` | `/api/v1/dev-exceptions/{id}/submit` | `post_dev_exceptions_by_id_submit` | `policy.edit_draft` | - | Submit a draft developer exception for authority approval |
| `POST` | `/api/v1/dev-exceptions/{id}/approve` | `post_dev_exceptions_by_id_approve` | `policy.approve_change` | - | Approve a developer exception and accept residual risk (review_by <= 365 days) |
| `POST` | `/api/v1/dev-exceptions/{id}/retire` | `post_dev_exceptions_by_id_retire` | `policy.edit_draft` | - | Permanently retire a developer workstation exception |
| `POST` | `/api/v1/dev-exceptions/expiry-sweep` | `post_dev_exceptions_expiry_sweep` | `policy.approve_change` | - | Run pre-expiry (30/7/1-day) alerting and automatic expiry sweep |
| `GET` | `/api/v1/dev-exceptions/alerts` | `get_dev_exceptions_alerts` | `audit.view` | - | List pre-expiry and expiry alerts and events for developer exceptions |
| `POST` | `/api/v1/dev-exceptions/unused-scan` | `post_dev_exceptions_unused_scan` | `compliance.view` | - | Flag active developer exceptions with zero hits in N days (default 60) for retirement |
| `GET` | `/api/v1/dev-exceptions/campaigns` | `get_dev_exceptions_campaigns` | `compliance.view` | - | List annual ISM-1582 developer-exception review campaigns |
| `POST` | `/api/v1/dev-exceptions/campaigns` | `post_dev_exceptions_campaigns` | `policy.approve_change` | - | Create an annual ISM-1582 developer-exception review campaign with 90-day usage stats |
| `GET` | `/api/v1/dev-exceptions/campaigns/{id}` | `get_dev_exceptions_campaigns_by_id` | `compliance.view` | - | Get one ISM-1582 developer-exception review campaign |
| `POST` | `/api/v1/dev-exceptions/campaigns/{id}/decide` | `post_dev_exceptions_campaigns_by_id_decide` | `policy.approve_change` | - | Record an attest, renew, or retire decision on a campaign item |
| `GET` | `/api/v1/dev-exceptions/evidence/e17` | `get_dev_exceptions_evidence_e17` | `compliance.view` | - | Generate the E17 Developer workstations evidence pack section from live state |
| `POST` | `/api/v1/dev-exceptions/evidence/e17` | `post_dev_exceptions_evidence_e17` | `compliance.view` | - | Generate the E17 Developer workstations evidence pack section from a supplied snapshot |

### 10. Self-Service, Messages & Branding (30 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/branding` | `get_branding` | `tenant.view` | - | Get effective tenant branding configuration |
| `PUT` | `/api/v1/branding` | `put_branding` | `branding.manage` | - | Update tenant branding configuration with WCAG AA contrast validation |
| `GET` | `/api/v1/messages` | `get_messages` | `message.view` | - | List tenant custom dialog and block message templates |
| `POST` | `/api/v1/messages` | `post_messages` | `message.manage` | - | Create a custom dialog or block message template |
| `GET` | `/api/v1/messages/{id}` | `get_messages_by_id` | `message.view` | - | Get one message template |
| `PUT` | `/api/v1/messages/{id}` | `put_messages_by_id` | `message.manage` | - | Update a message template |
| `DELETE` | `/api/v1/messages/{id}` | `delete_messages_by_id` | `message.manage` | - | Delete a message template |
| `GET` | `/api/v1/self-service/items` | `get_self_service_items` | `catalogue.view` | - | List self-service catalogue items and versions |
| `POST` | `/api/v1/self-service/items` | `post_self_service_items` | `catalogue.manage` | - | Publish a self-service catalogue item version |
| `GET` | `/api/v1/self-service/items/{id}` | `get_self_service_items_by_id` | `catalogue.view` | - | Get every version of a self-service catalogue item |
| `POST` | `/api/v1/self-service/items/{id}/enabled` | `post_self_service_items_by_id_enabled` | `catalogue.manage` | - | Enable or disable a self-service catalogue item |
| `POST` | `/api/v1/self-service/items/{id}/retire` | `post_self_service_items_by_id_retire` | `catalogue.manage` | - | Retire one version of a self-service catalogue item |
| `GET` | `/api/v1/self-service/items/{id}/seats` | `get_self_service_items_by_id_seats` | `catalogue.view` | - | Seat report for a self-service catalogue item |
| `POST` | `/api/v1/self-service/items/{id}/seats/reclaim` | `post_self_service_items_by_id_seats_reclaim` | `catalogue.manage` | - | Reclaim unused licence seats |
| `GET` | `/api/v1/self-service/items/{id}/licence-key` | `get_self_service_items_by_id_licence_key` | `catalogue.licence.view_key` (step-up) | - | View an item's licence key (step-up MFA) |
| `GET` | `/api/v1/self-service/settings` | `get_self_service_settings` | `catalogue.view` | - | Get the catalogue taxonomy, blocklist mirror and category mappings |
| `PUT` | `/api/v1/self-service/settings` | `put_self_service_settings` | `catalogue.manage` | - | Replace the catalogue taxonomy, blocklist mirror and category mappings |
| `POST` | `/api/v1/self-service/preview` | `post_self_service_preview` | `catalogue.view` | - | Preview the catalogue as a given device and user |
| `GET` | `/api/v1/self-service/export` | `get_self_service_export` | `catalogue.view` | - | Export the self-service catalogue as JSON |
| `POST` | `/api/v1/self-service/import` | `post_self_service_import` | `catalogue.manage` | - | Import self-service catalogue items from JSON |
| `GET` | `/api/v1/self-service/requests` | `get_self_service_requests` | `catalogue.view` | - | List catalogue install requests |
| `POST` | `/api/v1/self-service/requests` | `post_self_service_requests` | `catalogue.install` | - | Request an item, or an app not in the catalogue |
| `POST` | `/api/v1/self-service/requests/{id}/resolve` | `post_self_service_requests_by_id_resolve` | `catalogue.manage` | - | Approve or decline a catalogue install request |
| `GET` | `/api/v1/self-service/logs` | `get_self_service_logs` | `catalogue.view_logs` | - | Browse the catalogue install, uninstall and licence log |
| `POST` | `/api/v1/self-service/browse` | `post_self_service_browse` | `catalogue.install` | - | List the catalogue items visible to a device and user |
| `POST` | `/api/v1/self-service/alternatives` | `post_self_service_alternatives` | `catalogue.install` | - | Approved catalogue alternatives for a block dialog |
| `POST` | `/api/v1/self-service/install` | `post_self_service_install` | `catalogue.install` | - | Broker a catalogue install: visibility, approval and seats |
| `POST` | `/api/v1/self-service/install/result` | `post_self_service_install_result` | `catalogue.install` | - | Report a catalogue install result |
| `POST` | `/api/v1/self-service/uninstall` | `post_self_service_uninstall` | `catalogue.install` | - | Report a catalogue uninstall and release the seat |
| `POST` | `/api/v1/self-service/entitlements` | `post_self_service_entitlements` | `catalogue.install` | - | Offline catalogue entitlements for a device |

### 11. Users, Roles, Clients, Webhooks & SCIM (87 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/auth/login` | `post_auth_login` | `public` | - | Authenticate with local credentials and optional TOTP/recovery code |
| `POST` | `/api/v1/auth/logout` | `post_auth_logout` | `authenticated_self` | - | Terminate the current session |
| `POST` | `/api/v1/auth/logout-all` | `post_auth_logout_all` | `authenticated_self` | - | Revoke all active sessions for the current user |
| `POST` | `/api/v1/auth/step-up` | `post_auth_step_up` | `authenticated_self` | - | Re-authenticate to refresh step-up auth_time |
| `POST` | `/api/v1/auth/password` | `post_auth_password` | `authenticated_self` | - | Rotate the current user's password and revoke other active sessions |
| `GET` | `/api/v1/auth/sessions` | `get_auth_sessions` | `authenticated_self` | - | List active sessions for the current user |
| `DELETE` | `/api/v1/auth/sessions/{id}` | `delete_auth_sessions_by_id` | `authenticated_self` | - | Revoke one active session |
| `POST` | `/api/v1/auth/mfa/enrol` | `post_auth_mfa_enrol` | `authenticated_self` | - | Start TOTP MFA enrolment (QR + 10 recovery codes) |
| `POST` | `/api/v1/auth/mfa/verify` | `post_auth_mfa_verify` | `authenticated_self` | - | Verify a live TOTP code to activate MFA |
| `GET` | `/api/v1/users` | `get_users` | `user.view` | - | List user accounts in tenant |
| `POST` | `/api/v1/users` | `post_users` | `user.invite` | - | Create a local user account |
| `PATCH` | `/api/v1/users/{id}` | `patch_users_by_id` | `user.update` | - | Update a user's profile or enable, disable, or lock the account |
| `DELETE` | `/api/v1/users/{id}` | `delete_users_by_id` | `user.delete` (step-up) | - | Delete a local user account and revoke its credentials |
| `POST` | `/api/v1/users/{id}/reset-password` | `post_users_by_id_reset_password` | `user.update` (step-up) | - | Administratively reset a user's password and revoke active sessions |
| `POST` | `/api/v1/users/{id}/mfa/reset` | `post_users_by_id_mfa_reset` | `user.reset_mfa` (step-up) | - | Reset a user's enrolled MFA factors and revoke active sessions |
| `GET` | `/api/v1/rbac/permissions` | `get_rbac_permissions` | `role.view` | - | List the published granular permission catalogue |
| `GET` | `/api/v1/rbac/roles` | `get_rbac_roles` | `role.view` | - | List built-in and custom roles |
| `POST` | `/api/v1/rbac/roles` | `post_rbac_roles` | `role.manage` | - | Create a custom or shared role |
| `PUT` | `/api/v1/rbac/roles/{id}` | `put_rbac_roles_by_id` | `role.manage` | - | Update a custom role |
| `DELETE` | `/api/v1/rbac/roles/{id}` | `delete_rbac_roles_by_id` | `role.manage` | - | Delete a custom role |
| `GET` | `/api/v1/rbac/bindings` | `get_rbac_bindings` | `role_binding.view` | - | List scoped RBAC role bindings |
| `POST` | `/api/v1/rbac/bindings` | `post_rbac_bindings` | `role_binding.manage` | - | Grant a scoped RBAC role binding |
| `DELETE` | `/api/v1/rbac/bindings/{id}` | `delete_rbac_bindings_by_id` | `role_binding.manage` | - | Revoke a scoped RBAC role binding |
| `GET` | `/api/v1/rbac/explain` | `get_rbac_explain` | `role.view` | - | Explain why a principal can or cannot perform an action |
| `GET` | `/api/v1/identity/connections` | `get_identity_connections` | `idp.view` | - | List OIDC, SAML, LDAP and SCIM identity connections (secrets redacted) |
| `POST` | `/api/v1/identity/connections` | `post_identity_connections` | `idp.manage` (step-up) | - | Create an identity connection |
| `GET` | `/api/v1/identity/connections/{id}` | `get_identity_connections_by_id` | `idp.view` | - | Get one identity connection (secrets redacted) |
| `PUT` | `/api/v1/identity/connections/{id}` | `put_identity_connections_by_id` | `idp.manage` (step-up) | - | Replace an identity connection's settings |
| `DELETE` | `/api/v1/identity/connections/{id}` | `delete_identity_connections_by_id` | `idp.manage` (step-up) | - | Delete an identity connection |
| `POST` | `/api/v1/identity/connections/{id}/scim-token` | `post_identity_connections_by_id_scim_token` | `scim.manage` (step-up) | - | Issue or rotate a SCIM bearer token (shown once) |
| `GET` | `/api/v1/identity/connections/{id}/directory-sync` | `get_identity_connections_by_id_directory_sync` | `idp.view` | - | Directory sync status and synced groups |
| `POST` | `/api/v1/identity/connections/{id}/directory-sync` | `post_identity_connections_by_id_directory_sync` | `directory_connector.manage` (step-up) | - | Ingest an LDAP / Active Directory sync batch (full or delta) |
| `GET` | `/api/v1/identity/connections/{id}/privileged-accounts` | `get_identity_connections_by_id_privileged_accounts` | `idp.view` | - | Privileged directory account findings (ISM-1647/1648 evidence) |
| `GET` | `/api/v1/identity/role-mappings` | `get_identity_role_mappings` | `idp.view` | - | List ordered group-to-role mapping rules |
| `PUT` | `/api/v1/identity/role-mappings` | `put_identity_role_mappings` | `role_binding.manage` (step-up) | - | Replace ordered group-to-role mapping rules |
| `POST` | `/api/v1/identity/role-mappings/preview` | `post_identity_role_mappings_preview` | `idp.view` | - | Preview which roles a user or claim set would receive |
| `GET` | `/api/v1/identity/sso-policy` | `get_identity_sso_policy` | `idp.view` | - | Get the tenant console SSO policy |
| `PUT` | `/api/v1/identity/sso-policy` | `put_identity_sso_policy` | `idp.manage` (step-up) | - | Update the tenant console SSO policy |
| `GET` | `/api/v1/integrations/syslog` | `get_integrations_syslog` | `integration.view` | - | List syslog output destinations with queue and delivery status |
| `POST` | `/api/v1/integrations/syslog/{id}/test` | `post_integrations_syslog_by_id_test` | `integration.manage` | - | Send a synthetic event to a syslog destination and report the transport result |
| `GET` | `/.well-known/jwks.json` | `get_well_known_jwks_json` | `public` | - | JSON Web Key Set for verifying OAuth access tokens |
| `POST` | `/api/v1/oauth/token` | `post_oauth_token` | `public` | - | OAuth2 client-credentials grant returning an Ed25519 JWT access token |
| `POST` | `/api/v1/oauth/revoke` | `post_oauth_revoke` | `api_client.manage_any` (step-up) | - | Revoke an OAuth access token by adding its jti to the revocation list |
| `GET` | `/api/v1/me` | `get_me` | `authenticated_self` | - | Introspect the caller: principal, permissions, tenants, expiry and rate tier |
| `GET` | `/api/v1/api-clients` | `get_api_clients` | `api_client.view` | - | List API clients (service accounts) with usage and expiry |
| `POST` | `/api/v1/api-clients` | `post_api_clients` | `api_client.manage_own` (step-up) | - | Create an API client; the secret is shown once |
| `GET` | `/api/v1/api-clients/{id}` | `get_api_clients_by_id` | `api_client.view` | - | Get an API client |
| `DELETE` | `/api/v1/api-clients/{id}` | `delete_api_clients_by_id` | `api_client.manage_own` (step-up) | - | Delete an API client and its secrets |
| `POST` | `/api/v1/api-clients/{id}/actions/rotate` | `post_api_clients_by_id_actions_rotate` | `api_client.manage_own` (step-up) | - | Issue a new API client secret with an overlap window for the old one |
| `POST` | `/api/v1/api-clients/{id}/actions/disable` | `post_api_clients_by_id_actions_disable` | `api_client.manage_own` | - | Disable an API client without deleting it |
| `POST` | `/api/v1/api-clients/{id}/actions/enable` | `post_api_clients_by_id_actions_enable` | `api_client.manage_own` | - | Re-enable a disabled API client |
| `GET` | `/api/v1/tokens` | `get_tokens` | `api.use` | - | List the caller's personal access tokens |
| `POST` | `/api/v1/tokens` | `post_tokens` | `api_client.manage_own` (step-up) | - | Create a personal access token; the token is shown once |
| `DELETE` | `/api/v1/tokens/{id}` | `delete_tokens_by_id` | `api.use` | - | Revoke one of the caller's personal access tokens |
| `GET` | `/api/v1/webhooks` | `get_webhooks` | `webhook.view` | - | List webhook subscriptions (secrets redacted) |
| `POST` | `/api/v1/webhooks` | `post_webhooks` | `webhook.manage` | - | Create a webhook subscription; returns the signing secret once |
| `GET` | `/api/v1/webhooks/{id}` | `get_webhooks_by_id` | `webhook.view` | - | Get a webhook subscription (secrets redacted) |
| `PUT` | `/api/v1/webhooks/{id}` | `put_webhooks_by_id` | `webhook.manage` | - | Replace a webhook subscription; omitted secrets are kept |
| `DELETE` | `/api/v1/webhooks/{id}` | `delete_webhooks_by_id` | `webhook.manage` | - | Delete a webhook subscription |
| `POST` | `/api/v1/webhooks/{id}/test` | `post_webhooks_by_id_test` | `webhook.manage` | - | Send a signed ping event synchronously and return the attempt |
| `GET` | `/api/v1/webhooks/{id}/deliveries` | `get_webhooks_by_id_deliveries` | `webhook.view` | - | List a webhook's deliveries and attempt history (credentials redacted) |
| `POST` | `/api/v1/webhooks/{id}/deliveries/{delivery_id}/replay` | `post_webhooks_by_id_deliveries_by_delivery_id_replay` | `webhook.manage` | - | Queue a dead-lettered or finished delivery again |
| `POST` | `/api/v1/webhooks/{id}/rotate-secret` | `post_webhooks_by_id_rotate_secret` | `webhook.manage` | - | Rotate the signing secret, keeping the old one valid for an overlap window |
| `GET` | `/api/v1/integrations/itsm/connectors` | `get_integrations_itsm_connectors` | `integration.view` | - | List ITSM connector definitions |
| `POST` | `/api/v1/integrations/itsm/connectors` | `post_integrations_itsm_connectors` | `integration.manage` | - | Create an ITSM connector from a JSON or YAML definition |
| `GET` | `/api/v1/integrations/itsm/connectors/{id}` | `get_integrations_itsm_connectors_by_id` | `integration.view` | - | Get an ITSM connector definition |
| `PUT` | `/api/v1/integrations/itsm/connectors/{id}` | `put_integrations_itsm_connectors_by_id` | `integration.manage` | - | Replace an ITSM connector definition |
| `DELETE` | `/api/v1/integrations/itsm/connectors/{id}` | `delete_integrations_itsm_connectors_by_id` | `integration.manage` | - | Delete an ITSM connector; ticket links are kept |
| `GET` | `/api/v1/integrations/itsm/examples` | `get_integrations_itsm_examples` | `integration.view` | - | List the shipped example ITSM connector definitions |
| `POST` | `/api/v1/integrations/itsm/validate` | `post_integrations_itsm_validate` | `integration.manage` | - | Validate an ITSM connector definition without saving it |
| `POST` | `/api/v1/integrations/itsm/connectors/{id}/test` | `post_integrations_itsm_connectors_by_id_test` | `integration.manage` | - | Dry-run an ITSM connector: render every request without sending |
| `POST` | `/api/v1/integrations/itsm/connectors/{id}/tickets` | `post_integrations_itsm_connectors_by_id_tickets` | `integration.manage` | - | Create or update the ticket for a Palisade object (idempotent) |
| `POST` | `/api/v1/integrations/itsm/connectors/{id}/poll` | `post_integrations_itsm_connectors_by_id_poll` | `integration.manage` | - | Poll open tickets now and apply ticket-driven approval decisions |
| `POST` | `/api/v1/integrations/itsm/connectors/{id}/inbound` | `post_integrations_itsm_connectors_by_id_inbound` | `public` | - | Receive an HMAC-signed ticket state callback from the ITSM |
| `GET` | `/api/v1/integrations/itsm/links` | `get_integrations_itsm_links` | `integration.view` | - | List ticket links with their sync state and errors |
| `GET` | `/api/v1/integrations/itsm/settings` | `get_integrations_itsm_settings` | `integration.view` | - | Get the tenant's ticket reference and post-request URL settings |
| `PUT` | `/api/v1/integrations/itsm/settings` | `put_integrations_itsm_settings` | `integration.manage` | - | Replace the tenant's ticket reference and post-request URL settings |
| `POST` | `/api/v1/integrations/itsm/references/validate` | `post_integrations_itsm_references_validate` | `integration.view` | - | Check a ticket reference against the ITSM for a change that may require one |
| `POST` | `/api/v1/integrations/itsm/post-request-url` | `post_integrations_itsm_post_request_url` | `integration.view` | - | Render the tray's post-request URL and record the request |
| `GET` | `/api/v1/scim/v2/Users` | `get_scim_v2_users` | `user.view` | - | List tenant user accounts as a SCIM 2.0 ListResponse |
| `GET` | `/api/v1/scim/v2/Groups` | `get_scim_v2_groups` | `user.view` | - | List tenant RBAC groups as a SCIM 2.0 ListResponse |
| `GET` | `/api/v1/integrations/otlp/config` | `get_integrations_otlp_config` | `integration.view` | - | Read the tenant OTLP/OpenTelemetry exporter configuration (secret references only) |
| `PUT` | `/api/v1/integrations/otlp/config` | `put_integrations_otlp_config` | `integration.manage` | - | Update and validate the tenant OTLP/OpenTelemetry exporter configuration |
| `POST` | `/api/v1/integrations/otlp/test` | `post_integrations_otlp_test` | `integration.manage` | - | Send a synthetic OTLP log probe to the configured collector |
| `POST` | `/api/v1/integrations/otlp/flush` | `post_integrations_otlp_flush` | `integration.manage` | - | Flush queued OTLP logs, metrics snapshots, and trace spans for the tenant |
| `GET` | `/api/v1/integrations/otlp/metrics` | `get_integrations_otlp_metrics` | `integration.view` | - | Inspect the current tenant server OTLP metrics snapshot |
| `GET` | `/api/v1/integrations/otlp/status` | `get_integrations_otlp_status` | `integration.view` | - | Inspect tenant OTLP exporter queue depth, counters, and last error |

### 12. Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs (35 endpoints)

| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/.well-known/security.txt` | `get_well_known_security_txt` | `public` | - | RFC 9116 vulnerability disclosure metadata |
| `GET` | `/api/v1/about` | `get_about` | `public` | - | Server version, API version, schema version, and features |
| `GET` | `/api/v1/openapi.json` | `get_openapi_json` | `public` | - | Generated OpenAPI 3.1 specification |
| `GET` | `/api/v1/enrolment-codes` | `get_enrolment_codes` | `group.manage_enrolment_key` | - | List enrolment codes, without the codes themselves |
| `POST` | `/api/v1/enrolment-codes` | `post_enrolment_codes` | `group.manage_enrolment_key` | - | Create an enrolment code for a group; the code is shown once |
| `DELETE` | `/api/v1/enrolment-codes/{hash}` | `delete_enrolment_codes_by_hash` | `group.manage_enrolment_key` | - | Revoke an enrolment code |
| `GET` | `/api/v1/jobs` | `get_jobs` | `instance.health_view` | - | List background jobs |
| `POST` | `/api/v1/jobs` | `post_jobs` | `api.use` | - | Enqueue an async background job (202 Accepted) |
| `GET` | `/api/v1/jobs/{id}` | `get_jobs_by_id` | `api.use` | - | Poll status of an async background job |
| `DELETE` | `/api/v1/jobs/{id}` | `delete_jobs_by_id` | `api.use` | - | Cancel a queued or running background job |
| `GET` | `/api/v1/health/server` | `get_health_server` | `instance.health_view` | - | Structured server health indicators |
| `POST` | `/api/v1/health/server/{id}/mute` | `post_health_server_by_id_mute` | `instance.settings_manage` | - | Mute a server health indicator with reason |
| `GET` | `/api/v1/catalogue/coverage` | `get_catalogue_coverage` | `api.use` | - | Inspect the live REST API resource coverage matrix (JSON or Markdown) |
| `GET` | `/api/v1/scheduled-tasks` | `get_scheduled_tasks` | `deploy.view` | - | List scheduled operational tasks for the acting tenant |
| `POST` | `/api/v1/scheduled-tasks` | `post_scheduled_tasks` | `deploy.execute` | - | Create a scheduled operational task |
| `POST` | `/api/v1/scheduled-tasks/{id}/actions/abort` | `post_scheduled_tasks_by_id_actions_abort` | `deploy.pause_resume` | - | Abort a scheduled operational task |
| `POST` | `/api/v1/scheduled-tasks/{id}/actions/run-now` | `post_scheduled_tasks_by_id_actions_run_now` | `deploy.execute` | - | Trigger immediate execution of a scheduled operational task |
| `GET` | `/api/v1/settings/{section}` | `get_settings_by_section` | `instance.settings_view` | - | Read a typed server settings section (smtp, auth, password_policy, retention, proxy) |
| `PUT` | `/api/v1/settings/{section}` | `put_settings_by_section` | `instance.settings_manage` | - | Update a typed server settings section (smtp, auth, password_policy, retention, proxy) |
| `POST` | `/api/v1/imports` | `post_imports` | `policy.import` | - | Run a multi-format policy or hash import (dry_run, merge, or replace) with fidelity report |
| `GET` | `/api/v1/imports/{id}` | `get_imports_by_id` | `policy.view` | - | Retrieve a recorded import job and its conversion fidelity report |
| `POST` | `/api/v1/exports/bundles` | `post_exports_bundles` | `policy.export` | - | Export a signed tenant and policy bundle |
| `POST` | `/api/v1/lint` | `post_lint` | `policy.view` | - | Run static analysis and Essential Eight compliance linting on a policy bundle or stored policy |
| `POST` | `/api/v1/simulations` | `post_simulations` | `policy.edit_draft` | - | Run a policy simulation against an event corpus with optional impact thresholds |
| `GET` | `/api/v1/simulations/{id}` | `get_simulations_by_id` | `policy.view` | - | Get policy simulation progress, result, and rollout-gate verification (7-day retention) |
| `GET` | `/api/v1/gitops-sources` | `get_gitops_sources` | `policy.view` | - | List GitOps pull-mode repository sources |
| `POST` | `/api/v1/gitops-sources` | `post_gitops_sources` | `integration.manage` | - | Create a GitOps pull-mode repository source |
| `GET` | `/api/v1/gitops-sources/{id}` | `get_gitops_sources_by_id` | `policy.view` | - | Get one GitOps pull-mode repository source |
| `PATCH` | `/api/v1/gitops-sources/{id}` | `patch_gitops_sources_by_id` | `integration.manage` | - | Update a GitOps pull-mode repository source |
| `DELETE` | `/api/v1/gitops-sources/{id}` | `delete_gitops_sources_by_id` | `integration.manage` | - | Delete a GitOps pull-mode repository source |
| `POST` | `/api/v1/gitops-sources/{id}/sync` | `post_gitops_sources_by_id_sync` | `policy.approve_change` | - | Run an immediate pull-mode GitOps reconciliation sync |
| `GET` | `/api/v1/gitops-sources/{id}/drift` | `get_gitops_sources_by_id_drift` | `policy.view` | - | Detect drift against Git HEAD and export a canonical YAML patch |
| `POST` | `/api/v1/gitops-sources/{id}/break-glass` | `post_gitops_sources_by_id_break_glass` | `policy.approve_change` | - | Perform an audited break-glass edit on a Git-managed object |
| `GET` | `/api/v1/gitops-sources/{id}/suggested-patches` | `get_gitops_sources_by_id_suggested_patches` | `policy.view` | - | List and export queued console-approved rules as YAML patches |
| `POST` | `/api/v1/gitops-sources/{id}/hooks` | `post_gitops_sources_by_id_hooks` | `public` | - | Inbound HMAC-verified Git push webhook triggering pull-mode sync |

