-- Ruleset governance (#211, ISM-1582): annual review campaigns, review
-- items, signed attestations, and the exception register view over E09
-- policy exceptions.
--
-- Every tenant-owned table has `tenant_id uuid NOT NULL`, composite foreign
-- keys including `tenant_id`, ENABLE + FORCE ROW LEVEL SECURITY keyed on
-- `palisade.current_tenant_ids()`, and grants for `palisade_runtime`.
-- `governance_attestations` is append-only at the DB layer.

-- ============================================================================
-- 1. Exception register fields (E8 exceptions process)
-- ============================================================================

ALTER TABLE palisade.policy_exceptions
    ADD COLUMN compensating_control_details jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN accepted_by text,
    ADD COLUMN accepted_at timestamptz,
    ADD CONSTRAINT policy_exceptions_controls_array
        CHECK (jsonb_typeof(compensating_control_details) = 'array'),
    -- NOT VALID: enforced for every new or updated row without failing the
    -- migration on rows written before the one-year limit existed.
    ADD CONSTRAINT policy_exceptions_expiry_within_year
        CHECK (expires_at IS NULL OR expires_at <= created_at + interval '365 days') NOT VALID,
    ADD CONSTRAINT policy_exceptions_review_within_year
        CHECK (next_review_at <= COALESCE(accepted_at, approved_at, created_at) + interval '365 days') NOT VALID,
    ADD CONSTRAINT policy_exceptions_acceptance_pair
        CHECK ((accepted_by IS NULL) = (accepted_at IS NULL));

-- The register view for evidence packs (#216). `security_invoker` keeps the
-- caller's row-level security in force.
CREATE VIEW palisade.exceptions_register
    WITH (security_invoker = true) AS
SELECT
    e.tenant_id,
    e.id,
    e.kind,
    e.object_ref,
    e.scope,
    e.justification,
    e.compensating_controls,
    e.compensating_control_details,
    e.risk_before AS risk_rating_before,
    e.risk_after AS risk_rating_after,
    e.caveats,
    e.owner_id AS owner,
    e.accepted_by,
    e.accepted_at,
    e.expires_at,
    e.next_review_at AS next_review,
    e.ticket_ref,
    CASE
        WHEN e.status IN ('active', 'expiring') AND e.expires_at IS NOT NULL AND e.expires_at <= now()
            THEN 'expired'
        ELSE e.status
    END AS status
FROM palisade.policy_exceptions e;

GRANT SELECT ON palisade.exceptions_register TO palisade_runtime;

-- ============================================================================
-- 2. Review campaigns and items
-- ============================================================================

CREATE TABLE palisade.review_campaigns (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    scope jsonb NOT NULL DEFAULT '{}',
    include text[] NOT NULL,
    due_at timestamptz NOT NULL,
    fallback_group text,
    status text NOT NULL DEFAULT 'open',
    origin text NOT NULL,
    created_by text NOT NULL,
    policy_versions_before jsonb NOT NULL DEFAULT '{}',
    completed_at timestamptz,
    attestation_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT review_campaigns_pkey PRIMARY KEY (id),
    CONSTRAINT review_campaigns_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT review_campaigns_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT review_campaigns_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT review_campaigns_status_check CHECK (status IN ('open', 'completed')),
    CONSTRAINT review_campaigns_origin_check CHECK (origin IN ('scheduled', 'on_demand')),
    CONSTRAINT review_campaigns_include_check CHECK (
        cardinality(include) >= 1
        AND include <@ ARRAY['rules', 'exceptions', 'trusted_publishers', 'trusted_installers',
                             'macro_trusted_publishers', 'privileged_accounts']::text[]
    ),
    CONSTRAINT review_campaigns_due_within_year
        CHECK (due_at > created_at AND due_at <= created_at + interval '365 days'),
    CONSTRAINT review_campaigns_completion
        CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
    CONSTRAINT review_campaigns_scope_object CHECK (jsonb_typeof(scope) = 'object')
);

-- At most one open campaign per tenant.
CREATE UNIQUE INDEX review_campaigns_one_open_idx
    ON palisade.review_campaigns (tenant_id) WHERE status = 'open';
CREATE INDEX review_campaigns_tenant_due_idx
    ON palisade.review_campaigns (tenant_id, status, due_at);

CREATE TRIGGER review_campaigns_touch BEFORE INSERT OR UPDATE ON palisade.review_campaigns
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER review_campaigns_keep_tenant BEFORE UPDATE ON palisade.review_campaigns
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.review_campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.review_campaigns FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.review_campaigns
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE ON palisade.review_campaigns TO palisade_runtime;

CREATE TABLE palisade.review_items (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    kind text NOT NULL,
    object_ref text NOT NULL,
    policy_id uuid,
    display text NOT NULL,
    owner text NOT NULL,
    reviewer text NOT NULL,
    signals jsonb NOT NULL DEFAULT '{}',
    high_risk boolean NOT NULL DEFAULT false,
    decision text,
    reviewer_id text,
    decided_at timestamptz,
    comment text,
    new_review_by timestamptz,
    change_ref text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT review_items_pkey PRIMARY KEY (id),
    CONSTRAINT review_items_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT review_items_campaign_object_key UNIQUE (tenant_id, campaign_id, object_ref),
    CONSTRAINT review_items_campaign_fkey FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES palisade.review_campaigns (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT review_items_kind_check CHECK (kind IN (
        'rules', 'exceptions', 'trusted_publishers', 'trusted_installers',
        'macro_trusted_publishers', 'privileged_accounts')),
    CONSTRAINT review_items_decision_check
        CHECK (decision IS NULL OR decision IN ('attest', 'renew', 'modify', 'retire')),
    CONSTRAINT review_items_decision_complete
        CHECK ((decision IS NULL) = (reviewer_id IS NULL) AND (decision IS NULL) = (decided_at IS NULL)),
    -- A comment is required to attest or renew a high-risk item.
    CONSTRAINT review_items_high_risk_comment CHECK (
        NOT high_risk OR decision IS NULL OR decision NOT IN ('attest', 'renew')
        OR char_length(btrim(coalesce(comment, ''))) > 0
    ),
    CONSTRAINT review_items_renew_date CHECK (
        (decision = 'renew') = (new_review_by IS NOT NULL)
        AND (new_review_by IS NULL OR new_review_by <= decided_at + interval '365 days')
    ),
    CONSTRAINT review_items_signals_object CHECK (jsonb_typeof(signals) = 'object')
);

CREATE INDEX review_items_reviewer_pending_idx
    ON palisade.review_items (tenant_id, reviewer) WHERE decision IS NULL;

CREATE TRIGGER review_items_touch BEFORE INSERT OR UPDATE ON palisade.review_items
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER review_items_keep_tenant BEFORE UPDATE ON palisade.review_items
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.review_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.review_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.review_items
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE ON palisade.review_items TO palisade_runtime;

-- ============================================================================
-- 3. Signed attestations (append-only evidence)
-- ============================================================================

CREATE TABLE palisade.governance_attestations (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    body jsonb NOT NULL,
    digest text NOT NULL,
    kid text NOT NULL,
    algorithm text NOT NULL,
    signature text NOT NULL,
    audit_seq bigint,
    audit_entry_hash text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT governance_attestations_pkey PRIMARY KEY (id),
    CONSTRAINT governance_attestations_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT governance_attestations_campaign_key UNIQUE (tenant_id, campaign_id),
    CONSTRAINT governance_attestations_campaign_fkey FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES palisade.review_campaigns (tenant_id, id),
    CONSTRAINT governance_attestations_digest_hex CHECK (digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT governance_attestations_body_object CHECK (jsonb_typeof(body) = 'object')
);

CREATE TRIGGER governance_attestations_block_mutate
    BEFORE UPDATE OR DELETE ON palisade.governance_attestations
    FOR EACH ROW EXECUTE FUNCTION palisade.admin_audit_immutable();

ALTER TABLE palisade.governance_attestations ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.governance_attestations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.governance_attestations
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.governance_attestations TO palisade_runtime;
