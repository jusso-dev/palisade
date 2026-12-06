-- M3 Approvals, Challenge/Response, Armed Installs, Branding, Message Templates,
-- M2 Server Controls (Override Codes, Maintenance Windows, Policy Exceptions,
-- Updater Catalogue), and optional Osquery Companion tables
-- (#119, #120, #121, #122, #123, #124, #139-#142, #147, #148, #370; ADR 0016).
--
-- Every tenant-owned table has `tenant_id uuid NOT NULL`, composite foreign keys
-- including `tenant_id`, ENABLE + FORCE ROW LEVEL SECURITY keyed on
-- `palisade.current_tenant_ids()`, and appropriate triggers and grants for
-- `palisade_runtime`. `approval_events` is strictly append-only at the DB layer.

-- ============================================================================
-- 1. Approval Requests & Append-Only Lifecycle Events (#139-#142)
-- ============================================================================

CREATE TABLE palisade.approval_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    request_number text NOT NULL,
    request_type smallint NOT NULL,
    status smallint NOT NULL,
    priority text NOT NULL DEFAULT 'normal',
    aggregation_key text NOT NULL,
    computer_id uuid,
    computer_group_id uuid,
    requester_sid text NOT NULL,
    requester_upn text NOT NULL,
    requester_display_name text NOT NULL,
    hostname text NOT NULL,
    file_sha256 text,
    file_name text NOT NULL,
    file_path text NOT NULL,
    publisher text,
    reason text NOT NULL,
    ticket_ref text,
    claimed_by text,
    claimed_until timestamptz,
    first_approver_id text,
    decided_by text,
    decided_via text,
    resolution text,
    resolution_note text,
    escalation_reason text,
    sla_due_at timestamptz,
    expires_at timestamptz,
    resolved_at timestamptz,
    submit_count integer NOT NULL DEFAULT 1,
    resubmitted_from uuid,
    legal_hold boolean NOT NULL DEFAULT false,
    exception_meta jsonb NOT NULL DEFAULT '{}',
    evidence jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT approval_requests_pkey PRIMARY KEY (id),
    CONSTRAINT approval_requests_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT approval_requests_tenant_number_key UNIQUE (tenant_id, request_number),
    CONSTRAINT approval_requests_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT approval_requests_priority_check
        CHECK (priority IN ('low', 'normal', 'high', 'critical')),
    CONSTRAINT approval_requests_type_check CHECK (request_type BETWEEN 1 AND 14),
    CONSTRAINT approval_requests_status_check CHECK (status BETWEEN 1 AND 17),
    CONSTRAINT approval_requests_submit_count_check CHECK (submit_count >= 1),
    CONSTRAINT approval_requests_exception_meta_object CHECK (jsonb_typeof(exception_meta) = 'object'),
    CONSTRAINT approval_requests_evidence_object CHECK (jsonb_typeof(evidence) = 'object')
);

CREATE INDEX approval_requests_tenant_status_idx
    ON palisade.approval_requests (tenant_id, status, created_at DESC);
CREATE INDEX approval_requests_tenant_agg_idx
    ON palisade.approval_requests (tenant_id, aggregation_key);
CREATE INDEX approval_requests_tenant_expires_idx
    ON palisade.approval_requests (tenant_id, expires_at);

CREATE TRIGGER approval_requests_touch BEFORE INSERT OR UPDATE ON palisade.approval_requests
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER approval_requests_keep_tenant BEFORE UPDATE ON palisade.approval_requests
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.approval_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.approval_requests
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.approval_requests TO palisade_runtime;

CREATE TABLE palisade.approval_events (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL,
    actor_type text NOT NULL,
    actor_id text NOT NULL,
    channel text NOT NULL,
    from_status smallint,
    to_status smallint NOT NULL,
    comment text,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT approval_events_pkey PRIMARY KEY (id),
    CONSTRAINT approval_events_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT approval_events_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT approval_events_request_fkey FOREIGN KEY (tenant_id, request_id)
        REFERENCES palisade.approval_requests (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT approval_events_actor_type_check
        CHECK (actor_type IN ('user', 'api_token', 'system', 'triage_rule', 'channel')),
    CONSTRAINT approval_events_to_status_check CHECK (to_status BETWEEN 1 AND 17)
);

CREATE INDEX approval_events_tenant_request_idx
    ON palisade.approval_events (tenant_id, request_id, occurred_at ASC);

CREATE TRIGGER approval_events_block_mutate BEFORE UPDATE OR DELETE ON palisade.approval_events
    FOR EACH ROW EXECUTE FUNCTION palisade.admin_audit_immutable();

ALTER TABLE palisade.approval_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.approval_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.approval_events
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.approval_events TO palisade_runtime;

-- ============================================================================
-- 2. Offline Challenge/Response Log (#121) & Armed Install Sessions (#123)
-- ============================================================================

CREATE TABLE palisade.challenge_response_log (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    endpoint_short_id text NOT NULL,
    challenge_code text NOT NULL,
    response_code_hash text NOT NULL,
    action text NOT NULL,
    children_policy text NOT NULL,
    grant_period text NOT NULL,
    issuer_id text NOT NULL,
    reason text NOT NULL,
    ticket_ref text,
    issued_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT challenge_response_log_pkey PRIMARY KEY (id),
    CONSTRAINT challenge_response_log_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT challenge_response_log_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT challenge_response_log_reason_len CHECK (char_length(reason) BETWEEN 1 AND 1024)
);

CREATE INDEX challenge_response_log_tenant_issued_idx
    ON palisade.challenge_response_log (tenant_id, issued_at DESC);

CREATE TRIGGER challenge_response_log_block_mutate BEFORE UPDATE OR DELETE ON palisade.challenge_response_log
    FOR EACH ROW EXECUTE FUNCTION palisade.admin_audit_immutable();

ALTER TABLE palisade.challenge_response_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.challenge_response_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.challenge_response_log
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.challenge_response_log TO palisade_runtime;

CREATE TABLE palisade.armed_install_sessions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    computer_id uuid NOT NULL,
    trigger_sha256 text,
    trigger_path text,
    trigger_publisher text,
    arm_expires_at timestamptz NOT NULL,
    fire_duration_minutes smallint NOT NULL,
    status text NOT NULL DEFAULT 'armed',
    issued_by text NOT NULL,
    reason text NOT NULL,
    ticket_ref text,
    fired_at timestamptz,
    ended_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT armed_install_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT armed_install_sessions_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT armed_install_sessions_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT armed_install_sessions_duration_check CHECK (fire_duration_minutes BETWEEN 5 AND 240),
    CONSTRAINT armed_install_sessions_status_check
        CHECK (status IN ('armed', 'active', 'ended', 'expired', 'revoked')),
    CONSTRAINT armed_install_sessions_reason_len CHECK (char_length(reason) BETWEEN 1 AND 1024)
);

CREATE INDEX armed_install_sessions_tenant_status_idx
    ON palisade.armed_install_sessions (tenant_id, status, arm_expires_at);

CREATE TRIGGER armed_install_sessions_touch BEFORE INSERT OR UPDATE ON palisade.armed_install_sessions
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER armed_install_sessions_keep_tenant BEFORE UPDATE ON palisade.armed_install_sessions
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.armed_install_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.armed_install_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.armed_install_sessions
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.armed_install_sessions TO palisade_runtime;

-- ============================================================================
-- 3. Tenant Branding (#148) & Message / Dialog Templates (#147)
-- ============================================================================

CREATE TABLE palisade.tenant_branding (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    group_id uuid,
    product_name text NOT NULL DEFAULT 'Palisade',
    organisation_name text NOT NULL DEFAULT '',
    config jsonb NOT NULL DEFAULT '{}',
    updated_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT tenant_branding_pkey PRIMARY KEY (id),
    CONSTRAINT tenant_branding_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tenant_branding_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT tenant_branding_product_len CHECK (char_length(product_name) BETWEEN 1 AND 40),
    CONSTRAINT tenant_branding_config_object CHECK (jsonb_typeof(config) = 'object')
);

CREATE UNIQUE INDEX tenant_branding_tenant_default_idx
    ON palisade.tenant_branding (tenant_id)
    WHERE group_id IS NULL;
CREATE UNIQUE INDEX tenant_branding_tenant_group_idx
    ON palisade.tenant_branding (tenant_id, group_id)
    WHERE group_id IS NOT NULL;

CREATE TRIGGER tenant_branding_touch BEFORE INSERT OR UPDATE ON palisade.tenant_branding
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER tenant_branding_keep_tenant BEFORE UPDATE ON palisade.tenant_branding
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.tenant_branding ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.tenant_branding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.tenant_branding
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.tenant_branding TO palisade_runtime;

CREATE TABLE palisade.message_templates (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    message_type text NOT NULL,
    style text NOT NULL DEFAULT 'modal',
    template jsonb NOT NULL DEFAULT '{}',
    updated_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT message_templates_pkey PRIMARY KEY (id),
    CONSTRAINT message_templates_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT message_templates_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT message_templates_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT message_templates_style_check CHECK (style IN ('toast', 'modal', 'none')),
    CONSTRAINT message_templates_template_object CHECK (jsonb_typeof(template) = 'object')
);

CREATE INDEX message_templates_tenant_type_idx
    ON palisade.message_templates (tenant_id, message_type);

CREATE TRIGGER message_templates_touch BEFORE INSERT OR UPDATE ON palisade.message_templates
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER message_templates_keep_tenant BEFORE UPDATE ON palisade.message_templates
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.message_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.message_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.message_templates
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.message_templates TO palisade_runtime;

-- ============================================================================
-- 4. M2 Server Controls: Override Codes (#120), Maintenance Windows (#122),
--    Policy Exceptions (#124), and Updater Catalogue (#119)
-- ============================================================================

CREATE TABLE palisade.override_code_grants (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    endpoint_id text NOT NULL,
    counter bigint NOT NULL,
    mode text NOT NULL,
    duration_minutes integer NOT NULL,
    purpose text NOT NULL,
    ticket_ref text,
    issuer_id text NOT NULL,
    status text NOT NULL DEFAULT 'awaiting_use',
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    ended_at timestamptz,
    revoked_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT override_code_grants_pkey PRIMARY KEY (id),
    CONSTRAINT override_code_grants_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT override_code_grants_endpoint_counter_key UNIQUE (tenant_id, endpoint_id, counter),
    CONSTRAINT override_code_grants_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT override_code_grants_mode_check CHECK (mode IN ('audit', 'learning', 'install')),
    CONSTRAINT override_code_grants_duration_check CHECK (duration_minutes BETWEEN 1 AND 10080),
    CONSTRAINT override_code_grants_status_check
        CHECK (status IN ('awaiting_use', 'active', 'ended', 'expired_unused', 'revoked_pending_checkin', 'revoked')),
    CONSTRAINT override_code_grants_purpose_len CHECK (char_length(purpose) BETWEEN 1 AND 1024)
);

CREATE INDEX override_code_grants_tenant_endpoint_idx
    ON palisade.override_code_grants (tenant_id, endpoint_id, created_at DESC);

CREATE TRIGGER override_code_grants_touch BEFORE INSERT OR UPDATE ON palisade.override_code_grants
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER override_code_grants_keep_tenant BEFORE UPDATE ON palisade.override_code_grants
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.override_code_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.override_code_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.override_code_grants
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.override_code_grants TO palisade_runtime;

CREATE TABLE palisade.maintenance_windows (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    window_kind text NOT NULL,
    status text NOT NULL DEFAULT 'scheduled',
    duration_minutes integer NOT NULL,
    schedule jsonb NOT NULL DEFAULT '{}',
    targets jsonb NOT NULL DEFAULT '[]',
    ticket_ref text,
    notes text,
    requested_by text NOT NULL,
    approved_by text,
    ended_by text,
    end_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT maintenance_windows_pkey PRIMARY KEY (id),
    CONSTRAINT maintenance_windows_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT maintenance_windows_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT maintenance_windows_kind_check
        CHECK (window_kind IN ('monitor', 'learning', 'update', 'install', 'elevation', 'tamper_off')),
    CONSTRAINT maintenance_windows_status_check
        CHECK (status IN ('scheduled', 'armed', 'active', 'ended', 'expired', 'cancelled')),
    CONSTRAINT maintenance_windows_duration_check CHECK (duration_minutes BETWEEN 1 AND 43200),
    CONSTRAINT maintenance_windows_schedule_object CHECK (jsonb_typeof(schedule) = 'object'),
    CONSTRAINT maintenance_windows_targets_array CHECK (jsonb_typeof(targets) = 'array')
);

CREATE INDEX maintenance_windows_tenant_status_idx
    ON palisade.maintenance_windows (tenant_id, status, created_at DESC);

CREATE TRIGGER maintenance_windows_touch BEFORE INSERT OR UPDATE ON palisade.maintenance_windows
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER maintenance_windows_keep_tenant BEFORE UPDATE ON palisade.maintenance_windows
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.maintenance_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.maintenance_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.maintenance_windows
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.maintenance_windows TO palisade_runtime;

CREATE TABLE palisade.policy_exceptions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    kind text NOT NULL,
    object_ref text NOT NULL,
    scope jsonb NOT NULL DEFAULT '{}',
    justification text NOT NULL,
    compensating_controls jsonb NOT NULL DEFAULT '[]',
    risk_before text NOT NULL,
    risk_after text NOT NULL,
    caveats text,
    owner_id text NOT NULL,
    approved_by text,
    approved_at timestamptz,
    expires_at timestamptz,
    next_review_at timestamptz NOT NULL,
    ticket_ref text,
    status text NOT NULL DEFAULT 'active',
    bypasses_blocklist boolean NOT NULL DEFAULT false,
    definition jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_exceptions_pkey PRIMARY KEY (id),
    CONSTRAINT policy_exceptions_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_exceptions_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_exceptions_risk_before_check
        CHECK (risk_before IN ('low', 'medium', 'high', 'extreme')),
    CONSTRAINT policy_exceptions_risk_after_check
        CHECK (risk_after IN ('low', 'medium', 'high', 'extreme')),
    CONSTRAINT policy_exceptions_status_check
        CHECK (status IN ('active', 'expiring', 'expired', 'revoked', 'pending_approval')),
    CONSTRAINT policy_exceptions_no_blocklist_bypass CHECK (NOT bypasses_blocklist),
    CONSTRAINT policy_exceptions_scope_object CHECK (jsonb_typeof(scope) = 'object'),
    CONSTRAINT policy_exceptions_definition_object CHECK (jsonb_typeof(definition) = 'object')
);

CREATE INDEX policy_exceptions_tenant_status_idx
    ON palisade.policy_exceptions (tenant_id, status, next_review_at ASC);

CREATE TRIGGER policy_exceptions_touch BEFORE INSERT OR UPDATE ON palisade.policy_exceptions
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_exceptions_keep_tenant BEFORE UPDATE ON palisade.policy_exceptions
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.policy_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_exceptions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_exceptions
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.policy_exceptions TO palisade_runtime;

CREATE TABLE palisade.updater_catalogue_entries (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    slug text NOT NULL,
    display_name text NOT NULL,
    vendor_display text NOT NULL,
    category text NOT NULL,
    version text NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    custom_clone boolean NOT NULL DEFAULT false,
    signer_anchor text NOT NULL,
    risk_note text,
    components jsonb NOT NULL DEFAULT '[]',
    parameters jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT updater_catalogue_entries_pkey PRIMARY KEY (id),
    CONSTRAINT updater_catalogue_entries_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT updater_catalogue_entries_tenant_slug_key UNIQUE (tenant_id, slug),
    CONSTRAINT updater_catalogue_entries_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT updater_catalogue_entries_category_check
        CHECK (category IN ('os', 'runtime', 'browser', 'office', 'security', 'driver_hardware', 'collaboration', 'dev_tools', 'other')),
    CONSTRAINT updater_catalogue_entries_signer_nonempty CHECK (char_length(signer_anchor) >= 1),
    CONSTRAINT updater_catalogue_entries_components_array CHECK (jsonb_typeof(components) = 'array'),
    CONSTRAINT updater_catalogue_entries_parameters_object CHECK (jsonb_typeof(parameters) = 'object')
);

CREATE INDEX updater_catalogue_entries_tenant_enabled_idx
    ON palisade.updater_catalogue_entries (tenant_id, enabled, category);

CREATE TRIGGER updater_catalogue_entries_touch BEFORE INSERT OR UPDATE ON palisade.updater_catalogue_entries
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER updater_catalogue_entries_keep_tenant BEFORE UPDATE ON palisade.updater_catalogue_entries
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.updater_catalogue_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.updater_catalogue_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.updater_catalogue_entries
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.updater_catalogue_entries TO palisade_runtime;

-- ============================================================================
-- 5. Optional Osquery Companion API (#370 — Server-Side Only, Never in Agent)
-- ============================================================================

CREATE TABLE palisade.osquery_nodes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    node_key_hash text NOT NULL,
    hardware_uuid text NOT NULL,
    hardware_serial text,
    hostname text NOT NULL,
    osquery_version text,
    mapped_computer_id uuid,
    config_json jsonb NOT NULL DEFAULT '{}',
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT osquery_nodes_pkey PRIMARY KEY (id),
    CONSTRAINT osquery_nodes_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT osquery_nodes_key_hash_key UNIQUE (node_key_hash),
    CONSTRAINT osquery_nodes_tenant_hw_key UNIQUE (tenant_id, hardware_uuid),
    CONSTRAINT osquery_nodes_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT osquery_nodes_config_object CHECK (jsonb_typeof(config_json) = 'object')
);

CREATE INDEX osquery_nodes_tenant_seen_idx
    ON palisade.osquery_nodes (tenant_id, last_seen_at DESC);

CREATE TRIGGER osquery_nodes_touch BEFORE INSERT OR UPDATE ON palisade.osquery_nodes
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER osquery_nodes_keep_tenant BEFORE UPDATE ON palisade.osquery_nodes
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.osquery_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.osquery_nodes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.osquery_nodes
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.osquery_nodes TO palisade_runtime;

CREATE TABLE palisade.osquery_distributed_queries (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    target_node_id uuid,
    name text NOT NULL,
    sql_query text NOT NULL,
    created_by text NOT NULL,
    status text NOT NULL DEFAULT 'queued',
    results jsonb NOT NULL DEFAULT '[]',
    statuses jsonb NOT NULL DEFAULT '{}',
    dispatched_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT osquery_distributed_queries_pkey PRIMARY KEY (id),
    CONSTRAINT osquery_distributed_queries_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT osquery_distributed_queries_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT osquery_distributed_queries_node_fkey FOREIGN KEY (tenant_id, target_node_id)
        REFERENCES palisade.osquery_nodes (tenant_id, id) ON DELETE SET NULL,
    CONSTRAINT osquery_distributed_queries_status_check
        CHECK (status IN ('queued', 'dispatched', 'completed', 'failed', 'cancelled')),
    CONSTRAINT osquery_distributed_queries_results_array CHECK (jsonb_typeof(results) = 'array'),
    CONSTRAINT osquery_distributed_queries_statuses_object CHECK (jsonb_typeof(statuses) = 'object')
);

CREATE INDEX osquery_distributed_queries_tenant_status_idx
    ON palisade.osquery_distributed_queries (tenant_id, status, created_at ASC);

CREATE TRIGGER osquery_distributed_queries_touch BEFORE INSERT OR UPDATE ON palisade.osquery_distributed_queries
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER osquery_distributed_queries_keep_tenant BEFORE UPDATE ON palisade.osquery_distributed_queries
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.osquery_distributed_queries ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.osquery_distributed_queries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.osquery_distributed_queries
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.osquery_distributed_queries TO palisade_runtime;
