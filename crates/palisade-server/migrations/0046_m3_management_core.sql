-- M3 Management Core schema (#126-#135, #138, #185, #202, #228, #229; ADR 0016).
--
-- Every tenant-owned table has `tenant_id uuid NOT NULL`, composite foreign keys
-- including `tenant_id`, ENABLE + FORCE ROW LEVEL SECURITY keyed on
-- `palisade.current_tenant_ids()`, and appropriate triggers and grants for
-- `palisade_runtime`. `admin_audit` is strictly append-only at the database layer.

-- ============================================================================
-- 1. Authentication, MFA, Sessions & API Tokens (#130, #229)
-- ============================================================================

CREATE TABLE palisade.user_account (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    username text NOT NULL,
    username_norm text NOT NULL,
    email text NOT NULL,
    display_name text NOT NULL,
    password_hash text NOT NULL,
    status text NOT NULL DEFAULT 'active',
    is_break_glass boolean NOT NULL DEFAULT false,
    is_instance_operator boolean NOT NULL DEFAULT false,
    force_password_change boolean NOT NULL DEFAULT false,
    password_history jsonb NOT NULL DEFAULT '[]',
    password_changed_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz,
    disabled_at timestamptz,
    expires_at timestamptz,
    preferences jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT user_account_pkey PRIMARY KEY (id),
    CONSTRAINT user_account_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT user_account_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT user_account_username_norm_key UNIQUE (tenant_id, username_norm),
    CONSTRAINT user_account_status_check CHECK (status IN ('active', 'disabled', 'locked')),
    CONSTRAINT user_account_username_len CHECK (char_length(username) BETWEEN 1 AND 128),
    CONSTRAINT user_account_email_len CHECK (char_length(email) BETWEEN 3 AND 254),
    CONSTRAINT user_account_prefs_object CHECK (jsonb_typeof(preferences) = 'object')
);

CREATE INDEX user_account_tenant_status_idx ON palisade.user_account (tenant_id, status);

CREATE TRIGGER user_account_touch BEFORE INSERT OR UPDATE ON palisade.user_account
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER user_account_keep_tenant BEFORE UPDATE ON palisade.user_account
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.user_account ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.user_account FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.user_account
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.user_account TO palisade_runtime;

CREATE TABLE palisade.mfa_factor (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    kind text NOT NULL DEFAULT 'totp',
    label text NOT NULL DEFAULT 'Authenticator',
    algorithm text NOT NULL DEFAULT 'sha1',
    secret_encoded text NOT NULL,
    recovery_code_hashes jsonb NOT NULL DEFAULT '[]',
    verified boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    last_used_step bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT mfa_factor_pkey PRIMARY KEY (id),
    CONSTRAINT mfa_factor_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT mfa_factor_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT mfa_factor_user_fkey FOREIGN KEY (tenant_id, user_id)
        REFERENCES palisade.user_account (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT mfa_factor_kind_check CHECK (kind IN ('totp', 'webauthn')),
    CONSTRAINT mfa_factor_alg_check CHECK (algorithm IN ('sha1', 'sha256'))
);

CREATE INDEX mfa_factor_tenant_user_idx ON palisade.mfa_factor (tenant_id, user_id);

CREATE TRIGGER mfa_factor_touch BEFORE INSERT OR UPDATE ON palisade.mfa_factor
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER mfa_factor_keep_tenant BEFORE UPDATE ON palisade.mfa_factor
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.mfa_factor ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.mfa_factor FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.mfa_factor
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.mfa_factor TO palisade_runtime;

CREATE TABLE palisade.user_session (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    token_hash text NOT NULL,
    csrf_token_hash text NOT NULL,
    auth_method text NOT NULL,
    auth_time timestamptz NOT NULL DEFAULT now(),
    last_active_at timestamptz NOT NULL DEFAULT now(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    client_ip text NOT NULL,
    user_agent_hash text NOT NULL DEFAULT '',
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT user_session_pkey PRIMARY KEY (id),
    CONSTRAINT user_session_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT user_session_token_hash_key UNIQUE (tenant_id, token_hash),
    CONSTRAINT user_session_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT user_session_user_fkey FOREIGN KEY (tenant_id, user_id)
        REFERENCES palisade.user_account (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX user_session_tenant_user_idx ON palisade.user_session (tenant_id, user_id);
CREATE INDEX user_session_tenant_expiry_idx ON palisade.user_session (tenant_id, absolute_expires_at);

CREATE TRIGGER user_session_touch BEFORE INSERT OR UPDATE ON palisade.user_session
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER user_session_keep_tenant BEFORE UPDATE ON palisade.user_session
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.user_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.user_session FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.user_session
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.user_session TO palisade_runtime;

CREATE TABLE palisade.api_token (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid,
    token_id text NOT NULL,
    prefix text NOT NULL,
    token_hash text NOT NULL,
    scopes jsonb NOT NULL DEFAULT '[]',
    description text NOT NULL DEFAULT '',
    created_by text NOT NULL,
    expires_at timestamptz,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT api_token_pkey PRIMARY KEY (id),
    CONSTRAINT api_token_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT api_token_tenant_token_id_key UNIQUE (tenant_id, token_id),
    CONSTRAINT api_token_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT api_token_user_fkey FOREIGN KEY (tenant_id, user_id)
        REFERENCES palisade.user_account (tenant_id, id) ON DELETE SET NULL (user_id)
);

CREATE INDEX api_token_tenant_prefix_idx ON palisade.api_token (tenant_id, prefix);

CREATE TRIGGER api_token_touch BEFORE INSERT OR UPDATE ON palisade.api_token
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER api_token_keep_tenant BEFORE UPDATE ON palisade.api_token
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.api_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.api_token FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.api_token
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.api_token TO palisade_runtime;

CREATE TABLE palisade.login_attempt (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    username_norm text NOT NULL,
    client_ip text NOT NULL,
    succeeded boolean NOT NULL,
    failure_reason text,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT login_attempt_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT login_attempt_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id)
);

CREATE INDEX login_attempt_tenant_user_time_idx
    ON palisade.login_attempt (tenant_id, username_norm, occurred_at DESC);
CREATE INDEX login_attempt_tenant_ip_time_idx
    ON palisade.login_attempt (tenant_id, client_ip, occurred_at DESC);

ALTER TABLE palisade.login_attempt ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.login_attempt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.login_attempt
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, DELETE ON palisade.login_attempt TO palisade_runtime;

-- ============================================================================
-- 2. Granular RBAC Roles & Scoped Bindings (#131)
-- ============================================================================

CREATE TABLE palisade.rbac_role (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    kind text NOT NULL DEFAULT 'custom',
    permissions jsonb NOT NULL DEFAULT '[]',
    shareable boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    lock_policy_assignment boolean NOT NULL DEFAULT false,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT rbac_role_pkey PRIMARY KEY (id),
    CONSTRAINT rbac_role_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT rbac_role_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT rbac_role_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT rbac_role_kind_check CHECK (kind IN ('builtin', 'custom', 'shared')),
    CONSTRAINT rbac_role_perms_array CHECK (jsonb_typeof(permissions) = 'array')
);

CREATE TRIGGER rbac_role_touch BEFORE INSERT OR UPDATE ON palisade.rbac_role
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER rbac_role_keep_tenant BEFORE UPDATE ON palisade.rbac_role
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.rbac_role ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.rbac_role FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.rbac_role
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.rbac_role TO palisade_runtime;

CREATE TABLE palisade.rbac_role_binding (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    principal_kind text NOT NULL DEFAULT 'user',
    role_id uuid NOT NULL,
    scope_kind text NOT NULL DEFAULT 'tenant_only',
    group_ids jsonb NOT NULL DEFAULT '[]',
    policy_ids jsonb NOT NULL DEFAULT '[]',
    rule_group_ids jsonb NOT NULL DEFAULT '[]',
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    source text NOT NULL DEFAULT 'manual',
    granted_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT rbac_role_binding_pkey PRIMARY KEY (id),
    CONSTRAINT rbac_role_binding_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT rbac_role_binding_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT rbac_role_binding_role_fkey FOREIGN KEY (tenant_id, role_id)
        REFERENCES palisade.rbac_role (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT rbac_role_binding_principal_kind_check
        CHECK (principal_kind IN ('user', 'idp_group', 'api_client', 'service_account')),
    CONSTRAINT rbac_role_binding_scope_kind_check
        CHECK (scope_kind IN ('tenant_only', 'tenant_and_descendants', 'descendants_only')),
    CONSTRAINT rbac_role_binding_source_check CHECK (source IN ('manual', 'idp', 'scim'))
);

CREATE INDEX rbac_role_binding_tenant_principal_idx
    ON palisade.rbac_role_binding (tenant_id, principal_id);

CREATE TRIGGER rbac_role_binding_touch BEFORE INSERT OR UPDATE ON palisade.rbac_role_binding
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER rbac_role_binding_keep_tenant BEFORE UPDATE ON palisade.rbac_role_binding
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.rbac_role_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.rbac_role_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.rbac_role_binding
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.rbac_role_binding TO palisade_runtime;

-- ============================================================================
-- 3. Hash-Chained Append-Only Admin Audit Log (#132, #229)
-- ============================================================================

CREATE FUNCTION palisade.admin_audit_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    RAISE EXCEPTION 'palisade.admin_audit is append-only; % is prohibited', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TABLE palisade.admin_audit (
    tenant_id uuid NOT NULL,
    seq bigint NOT NULL,
    id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    on_behalf_of_tenant uuid,
    actor_id text NOT NULL,
    actor_kind text NOT NULL,
    actor_display text NOT NULL DEFAULT '',
    auth_method text NOT NULL DEFAULT 'token',
    session_id text,
    source_ip text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    channel text NOT NULL DEFAULT 'api',
    action text NOT NULL,
    category text NOT NULL,
    outcome text NOT NULL,
    severity text NOT NULL DEFAULT 'info',
    target_type text NOT NULL DEFAULT '',
    target_id text NOT NULL DEFAULT '',
    target_display text NOT NULL DEFAULT '',
    before_doc jsonb,
    after_doc jsonb,
    diff_doc jsonb,
    reason text,
    ticket_ref text,
    request_id text NOT NULL DEFAULT '',
    correlation_id text,
    prev_hash text NOT NULL,
    entry_hash text NOT NULL,
    CONSTRAINT admin_audit_pkey PRIMARY KEY (tenant_id, seq),
    CONSTRAINT admin_audit_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT admin_audit_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT admin_audit_seq_positive CHECK (seq >= 1),
    CONSTRAINT admin_audit_outcome_check CHECK (outcome IN ('success', 'denied', 'failed')),
    CONSTRAINT admin_audit_severity_check CHECK (severity IN ('info', 'notice', 'warning', 'critical'))
);

CREATE INDEX admin_audit_tenant_time_idx ON palisade.admin_audit (tenant_id, occurred_at DESC);
CREATE INDEX admin_audit_tenant_action_idx ON palisade.admin_audit (tenant_id, action);
CREATE INDEX admin_audit_tenant_actor_idx ON palisade.admin_audit (tenant_id, actor_id);

CREATE TRIGGER admin_audit_block_mutate BEFORE UPDATE OR DELETE ON palisade.admin_audit
    FOR EACH ROW EXECUTE FUNCTION palisade.admin_audit_immutable();

ALTER TABLE palisade.admin_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.admin_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.admin_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Strictly INSERT and SELECT only for palisade_runtime (ADR 0016 / #132 / #229).
GRANT SELECT, INSERT ON palisade.admin_audit TO palisade_runtime;

-- ============================================================================
-- 4. Tenant Extended Settings & Dynamic Assignment Rules (#128, #129)
-- ============================================================================

CREATE TABLE palisade.tenant_setting_ext (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    timezone text NOT NULL DEFAULT 'UTC',
    default_language text NOT NULL DEFAULT 'en',
    domains jsonb NOT NULL DEFAULT '[]',
    idle_timeout_mins integer NOT NULL DEFAULT 30,
    absolute_timeout_mins integer NOT NULL DEFAULT 720,
    session_bind_ip text NOT NULL DEFAULT 'off',
    mfa_required boolean NOT NULL DEFAULT false,
    sso_only boolean NOT NULL DEFAULT false,
    allow_local_login_roles jsonb NOT NULL DEFAULT '["Super Admin"]',
    ip_allowlist jsonb NOT NULL DEFAULT '[]',
    ip_blocklist jsonb NOT NULL DEFAULT '[]',
    support_access text NOT NULL DEFAULT 'none',
    support_pin_hash text,
    support_expires_at timestamptz,
    data_label text NOT NULL DEFAULT '',
    tenant_type text NOT NULL DEFAULT 'standard',
    quotas jsonb NOT NULL DEFAULT '{}',
    require_reason_actions jsonb NOT NULL DEFAULT '[]',
    ticket_regex text,
    retention_days_events integer NOT NULL DEFAULT 400,
    retention_days_audit integer NOT NULL DEFAULT 2555,
    draft_mode text NOT NULL DEFAULT 'shared',
    require_review boolean NOT NULL DEFAULT false,
    required_reviewers integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT tenant_setting_ext_pkey PRIMARY KEY (id),
    CONSTRAINT tenant_setting_ext_tenant_key UNIQUE (tenant_id),
    CONSTRAINT tenant_setting_ext_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT tenant_setting_ext_bind_ip_check CHECK (session_bind_ip IN ('off', 'exact', 'subnet')),
    CONSTRAINT tenant_setting_ext_support_check CHECK (support_access IN ('none', 'read_only', 'full')),
    CONSTRAINT tenant_setting_ext_type_check
        CHECK (tenant_type IN ('standard', 'non_persistent_vdi', 'loosely_connected')),
    CONSTRAINT tenant_setting_ext_draft_mode_check CHECK (draft_mode IN ('shared', 'per_user')),
    CONSTRAINT tenant_setting_ext_reviewers_check CHECK (required_reviewers BETWEEN 1 AND 3),
    CONSTRAINT tenant_setting_ext_idle_check CHECK (idle_timeout_mins BETWEEN 5 AND 480)
);

CREATE TRIGGER tenant_setting_ext_touch BEFORE INSERT OR UPDATE ON palisade.tenant_setting_ext
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER tenant_setting_ext_keep_tenant BEFORE UPDATE ON palisade.tenant_setting_ext
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.tenant_setting_ext ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.tenant_setting_ext FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.tenant_setting_ext
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.tenant_setting_ext TO palisade_runtime;

CREATE TABLE palisade.assignment_rule (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    priority integer NOT NULL,
    name text NOT NULL,
    condition_expr text NOT NULL,
    target_group_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    is_catchall boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT assignment_rule_pkey PRIMARY KEY (id),
    CONSTRAINT assignment_rule_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT assignment_rule_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT assignment_rule_group_fkey FOREIGN KEY (tenant_id, target_group_id)
        REFERENCES palisade.computer_group (tenant_id, id)
);

CREATE INDEX assignment_rule_tenant_priority_idx
    ON palisade.assignment_rule (tenant_id, priority ASC);

CREATE TRIGGER assignment_rule_touch BEFORE INSERT OR UPDATE ON palisade.assignment_rule
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER assignment_rule_keep_tenant BEFORE UPDATE ON palisade.assignment_rule
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.assignment_rule ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.assignment_rule FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.assignment_rule
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.assignment_rule TO palisade_runtime;

-- ============================================================================
-- 5. Policy Lifecycle, Revisions, Locking, Review & Rule Groups (#133, #134)
-- ============================================================================

CREATE TABLE palisade.managed_policy (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    platform text NOT NULL DEFAULT 'windows',
    scope_level text NOT NULL DEFAULT 'group',
    group_name_prefix text,
    overridable text NOT NULL DEFAULT 'none',
    require_review boolean NOT NULL DEFAULT false,
    required_reviewers integer NOT NULL DEFAULT 1,
    active_revision_no bigint,
    deleted_at timestamptz,
    deleted_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT managed_policy_pkey PRIMARY KEY (id),
    CONSTRAINT managed_policy_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT managed_policy_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT managed_policy_platform_check CHECK (platform IN ('windows', 'windows_server', 'any')),
    CONSTRAINT managed_policy_scope_check CHECK (scope_level IN ('global', 'tenant', 'group', 'computer')),
    CONSTRAINT managed_policy_override_check CHECK (overridable IN ('none', 'order_only', 'full')),
    CONSTRAINT managed_policy_reviewers_check CHECK (required_reviewers BETWEEN 1 AND 3)
);

CREATE INDEX managed_policy_tenant_idx ON palisade.managed_policy (tenant_id, deleted_at);

CREATE TRIGGER managed_policy_touch BEFORE INSERT OR UPDATE ON palisade.managed_policy
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER managed_policy_keep_tenant BEFORE UPDATE ON palisade.managed_policy
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.managed_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.managed_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.managed_policy
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.managed_policy TO palisade_runtime;

CREATE TABLE palisade.policy_draft (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    editor_id text NOT NULL,
    base_revision_no bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'editing',
    document jsonb NOT NULL DEFAULT '{}',
    submitted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_draft_pkey PRIMARY KEY (id),
    CONSTRAINT policy_draft_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_draft_tenant_policy_id_key UNIQUE (tenant_id, policy_id, id),
    CONSTRAINT policy_draft_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_draft_policy_fkey FOREIGN KEY (tenant_id, policy_id)
        REFERENCES palisade.managed_policy (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT policy_draft_status_check
        CHECK (status IN ('editing', 'in_review', 'approved', 'changes_requested', 'rejected', 'published'))
);

CREATE INDEX policy_draft_tenant_policy_idx ON palisade.policy_draft (tenant_id, policy_id);

CREATE TRIGGER policy_draft_touch BEFORE INSERT OR UPDATE ON palisade.policy_draft
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_draft_keep_tenant BEFORE UPDATE ON palisade.policy_draft
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.policy_draft ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_draft FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_draft
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.policy_draft TO palisade_runtime;

CREATE TABLE palisade.policy_revision (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    revision_no bigint NOT NULL,
    content_sha256 text NOT NULL,
    parent_revision_no bigint,
    rolled_back_from bigint,
    document jsonb NOT NULL,
    typed_changes jsonb NOT NULL DEFAULT '[]',
    author_id text NOT NULL,
    approvers jsonb NOT NULL DEFAULT '[]',
    published_by text NOT NULL,
    published_at timestamptz NOT NULL DEFAULT now(),
    reason text NOT NULL DEFAULT '',
    ticket_ref text,
    source text NOT NULL DEFAULT 'api',
    state text NOT NULL DEFAULT 'published',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_revision_pkey PRIMARY KEY (id),
    CONSTRAINT policy_revision_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_revision_policy_rev_key UNIQUE (tenant_id, policy_id, revision_no),
    CONSTRAINT policy_revision_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_revision_policy_fkey FOREIGN KEY (tenant_id, policy_id)
        REFERENCES palisade.managed_policy (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT policy_revision_rev_positive CHECK (revision_no >= 1),
    CONSTRAINT policy_revision_state_check
        CHECK (state IN ('published', 'queued', 'deploying', 'active', 'partially_active', 'failed', 'superseded'))
);

CREATE INDEX policy_revision_tenant_policy_idx
    ON palisade.policy_revision (tenant_id, policy_id, revision_no DESC);

CREATE FUNCTION palisade.policy_revision_immutable_content() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.revision_no IS DISTINCT FROM OLD.revision_no
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.parent_revision_no IS DISTINCT FROM OLD.parent_revision_no
       OR NEW.rolled_back_from IS DISTINCT FROM OLD.rolled_back_from
       OR NEW.document IS DISTINCT FROM OLD.document
       OR NEW.typed_changes IS DISTINCT FROM OLD.typed_changes
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.approvers IS DISTINCT FROM OLD.approvers
       OR NEW.published_by IS DISTINCT FROM OLD.published_by
       OR NEW.published_at IS DISTINCT FROM OLD.published_at
       OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.ticket_ref IS DISTINCT FROM OLD.ticket_ref
       OR NEW.source IS DISTINCT FROM OLD.source THEN
        RAISE EXCEPTION 'palisade.policy_revision content is immutable; only rollout state may be updated'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER policy_revision_touch BEFORE INSERT OR UPDATE ON palisade.policy_revision
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_revision_keep_tenant BEFORE UPDATE ON palisade.policy_revision
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
CREATE TRIGGER policy_revision_keep_content BEFORE UPDATE ON palisade.policy_revision
    FOR EACH ROW EXECUTE FUNCTION palisade.policy_revision_immutable_content();

ALTER TABLE palisade.policy_revision ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_revision FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_revision
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Revision content and digest are insert-only; runtime may update rollout state only.
GRANT SELECT, INSERT ON palisade.policy_revision TO palisade_runtime;
GRANT UPDATE (state, updated_at, revision) ON palisade.policy_revision TO palisade_runtime;

CREATE TABLE palisade.policy_lock (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    holder_id text NOT NULL,
    holder_display text NOT NULL DEFAULT '',
    acquired_at timestamptz NOT NULL DEFAULT now(),
    heartbeat_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_lock_pkey PRIMARY KEY (id),
    CONSTRAINT policy_lock_tenant_policy_key UNIQUE (tenant_id, policy_id),
    CONSTRAINT policy_lock_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_lock_policy_fkey FOREIGN KEY (tenant_id, policy_id)
        REFERENCES palisade.managed_policy (tenant_id, id) ON DELETE CASCADE
);

CREATE TRIGGER policy_lock_touch BEFORE INSERT OR UPDATE ON palisade.policy_lock
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_lock_keep_tenant BEFORE UPDATE ON palisade.policy_lock
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.policy_lock ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_lock FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_lock
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.policy_lock TO palisade_runtime;

CREATE TABLE palisade.policy_review (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    draft_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    reviewer_id text NOT NULL,
    decision text NOT NULL,
    comment text NOT NULL DEFAULT '',
    rule_comments jsonb NOT NULL DEFAULT '{}',
    reviewed_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_review_pkey PRIMARY KEY (id),
    CONSTRAINT policy_review_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_review_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_review_draft_fkey FOREIGN KEY (tenant_id, policy_id, draft_id)
        REFERENCES palisade.policy_draft (tenant_id, policy_id, id) ON DELETE CASCADE,
    CONSTRAINT policy_review_policy_fkey FOREIGN KEY (tenant_id, policy_id)
        REFERENCES palisade.managed_policy (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT policy_review_decision_check
        CHECK (decision IN ('approved', 'changes_requested', 'rejected'))
);

CREATE INDEX policy_review_tenant_draft_idx ON palisade.policy_review (tenant_id, draft_id);

CREATE TRIGGER policy_review_touch BEFORE INSERT OR UPDATE ON palisade.policy_review
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_review_keep_tenant BEFORE UPDATE ON palisade.policy_review
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.policy_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_review FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_review
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.policy_review TO palisade_runtime;

CREATE TABLE palisade.rule_group (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    action text NOT NULL DEFAULT 'none',
    platform text NOT NULL DEFAULT 'any',
    owner_id text NOT NULL,
    visibility text NOT NULL DEFAULT 'tenant',
    built_in boolean NOT NULL DEFAULT false,
    hidden boolean NOT NULL DEFAULT false,
    entries jsonb NOT NULL DEFAULT '[]',
    child_group_ids jsonb NOT NULL DEFAULT '[]',
    tags jsonb NOT NULL DEFAULT '[]',
    content_sha256 text NOT NULL DEFAULT '',
    group_revision_no bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT rule_group_pkey PRIMARY KEY (id),
    CONSTRAINT rule_group_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT rule_group_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT rule_group_action_check CHECK (action IN ('none', 'allow', 'deny')),
    CONSTRAINT rule_group_visibility_check CHECK (visibility IN ('private', 'tenant', 'shared_descendants'))
);

CREATE INDEX rule_group_tenant_idx ON palisade.rule_group (tenant_id, deleted_at);

CREATE TRIGGER rule_group_touch BEFORE INSERT OR UPDATE ON palisade.rule_group
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER rule_group_keep_tenant BEFORE UPDATE ON palisade.rule_group
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.rule_group ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.rule_group FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.rule_group
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.rule_group TO palisade_runtime;

-- ============================================================================
-- 6. Staged Rollout, Deployment Rings & Emergency Lockdown (#135)
-- ============================================================================

CREATE TABLE palisade.policy_deployment (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    targets jsonb NOT NULL DEFAULT '{}',
    items jsonb NOT NULL DEFAULT '[]',
    strategy jsonb NOT NULL DEFAULT '{}',
    state text NOT NULL DEFAULT 'queued',
    current_ring integer NOT NULL DEFAULT 0,
    created_by text NOT NULL,
    reason text NOT NULL DEFAULT '',
    ticket_ref text,
    correlation_id text NOT NULL DEFAULT '',
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT policy_deployment_pkey PRIMARY KEY (id),
    CONSTRAINT policy_deployment_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_deployment_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT policy_deployment_state_check
        CHECK (state IN ('queued', 'in_progress', 'paused', 'completed', 'completed_with_errors', 'aborted', 'rolled_back'))
);

CREATE INDEX policy_deployment_tenant_state_idx
    ON palisade.policy_deployment (tenant_id, state, created_at DESC);

CREATE TRIGGER policy_deployment_touch BEFORE INSERT OR UPDATE ON palisade.policy_deployment
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER policy_deployment_keep_tenant BEFORE UPDATE ON palisade.policy_deployment
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.policy_deployment ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.policy_deployment FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.policy_deployment
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.policy_deployment TO palisade_runtime;

CREATE TABLE palisade.deployment_ring (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    ring_index integer NOT NULL,
    name text NOT NULL,
    target_spec jsonb NOT NULL DEFAULT '{}',
    soak_secs integer NOT NULL DEFAULT 0,
    gate_config jsonb NOT NULL DEFAULT '{}',
    state text NOT NULL DEFAULT 'pending',
    metrics jsonb NOT NULL DEFAULT '{}',
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT deployment_ring_pkey PRIMARY KEY (id),
    CONSTRAINT deployment_ring_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT deployment_ring_dep_idx_key UNIQUE (tenant_id, deployment_id, ring_index),
    CONSTRAINT deployment_ring_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT deployment_ring_deployment_fkey FOREIGN KEY (tenant_id, deployment_id)
        REFERENCES palisade.policy_deployment (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT deployment_ring_state_check
        CHECK (state IN ('pending', 'active', 'soaking', 'paused', 'completed', 'rolled_back', 'failed'))
);

CREATE TRIGGER deployment_ring_touch BEFORE INSERT OR UPDATE ON palisade.deployment_ring
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER deployment_ring_keep_tenant BEFORE UPDATE ON palisade.deployment_ring
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.deployment_ring ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.deployment_ring FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.deployment_ring
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.deployment_ring TO palisade_runtime;

CREATE TABLE palisade.emergency_lockdown (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    active boolean NOT NULL DEFAULT true,
    reason text NOT NULL,
    triggered_by text NOT NULL,
    triggered_at timestamptz NOT NULL DEFAULT now(),
    restored_by text,
    restored_at timestamptz,
    snapshot jsonb NOT NULL DEFAULT '{}',
    suspend_windows boolean NOT NULL DEFAULT true,
    disable_self_approval boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT emergency_lockdown_pkey PRIMARY KEY (id),
    CONSTRAINT emergency_lockdown_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT emergency_lockdown_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id)
);

CREATE INDEX emergency_lockdown_tenant_active_idx
    ON palisade.emergency_lockdown (tenant_id, active);

CREATE TRIGGER emergency_lockdown_touch BEFORE INSERT OR UPDATE ON palisade.emergency_lockdown
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER emergency_lockdown_keep_tenant BEFORE UPDATE ON palisade.emergency_lockdown
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.emergency_lockdown ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.emergency_lockdown FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.emergency_lockdown
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.emergency_lockdown TO palisade_runtime;

-- ============================================================================
-- 7. Jobs, API Idempotency, Saved Searches & Legal Holds (#126, #185, #202, #228)
-- ============================================================================

CREATE TABLE palisade.background_job (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    job_type text NOT NULL,
    idempotency_key text,
    status text NOT NULL DEFAULT 'queued',
    progress smallint NOT NULL DEFAULT 0,
    payload jsonb NOT NULL DEFAULT '{}',
    result jsonb,
    error_detail text,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    lease_owner text,
    lease_expires_at timestamptz,
    created_by text NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT background_job_pkey PRIMARY KEY (id),
    CONSTRAINT background_job_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT background_job_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT background_job_status_check
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'dead_letter')),
    CONSTRAINT background_job_progress_check CHECK (progress BETWEEN 0 AND 100)
);

CREATE INDEX background_job_tenant_status_idx
    ON palisade.background_job (tenant_id, status, created_at ASC);

CREATE TRIGGER background_job_touch BEFORE INSERT OR UPDATE ON palisade.background_job
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER background_job_keep_tenant BEFORE UPDATE ON palisade.background_job
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.background_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.background_job FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.background_job
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.background_job TO palisade_runtime;

CREATE TABLE palisade.api_idempotency (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    principal_id text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    response_status smallint NOT NULL,
    response_body jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT api_idempotency_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT api_idempotency_unique_key UNIQUE (tenant_id, principal_id, idempotency_key),
    CONSTRAINT api_idempotency_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id)
);

CREATE INDEX api_idempotency_expires_idx ON palisade.api_idempotency (tenant_id, expires_at);

CREATE TRIGGER api_idempotency_keep_tenant BEFORE UPDATE ON palisade.api_idempotency
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.api_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.api_idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.api_idempotency
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, DELETE ON palisade.api_idempotency TO palisade_runtime;

CREATE TABLE palisade.saved_search (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    domain text NOT NULL,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    query_text text NOT NULL,
    columns jsonb NOT NULL DEFAULT '[]',
    sort_spec text,
    owner_id text NOT NULL,
    shared boolean NOT NULL DEFAULT false,
    pinned boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT saved_search_pkey PRIMARY KEY (id),
    CONSTRAINT saved_search_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT saved_search_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT saved_search_domain_check
        CHECK (domain IN ('audit', 'event', 'computer', 'file', 'rule', 'approval'))
);

CREATE INDEX saved_search_tenant_domain_idx ON palisade.saved_search (tenant_id, domain);

CREATE TRIGGER saved_search_touch BEFORE INSERT OR UPDATE ON palisade.saved_search
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER saved_search_keep_tenant BEFORE UPDATE ON palisade.saved_search
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.saved_search ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.saved_search FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.saved_search
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.saved_search TO palisade_runtime;

CREATE TABLE palisade.legal_hold (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    target_kind text NOT NULL,
    target_id text NOT NULL,
    reason text NOT NULL,
    created_by text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    released_by text,
    released_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT legal_hold_pkey PRIMARY KEY (id),
    CONSTRAINT legal_hold_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT legal_hold_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT legal_hold_target_kind_check CHECK (target_kind IN ('tenant', 'group', 'device', 'user'))
);

CREATE INDEX legal_hold_tenant_active_idx
    ON palisade.legal_hold (tenant_id, active, target_kind, target_id);

CREATE TRIGGER legal_hold_touch BEFORE INSERT OR UPDATE ON palisade.legal_hold
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER legal_hold_keep_tenant BEFORE UPDATE ON palisade.legal_hold
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.legal_hold ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.legal_hold FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.legal_hold
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.legal_hold TO palisade_runtime;
