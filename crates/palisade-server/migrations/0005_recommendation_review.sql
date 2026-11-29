-- Recommendation review (#75): items in review, their history, and the policy changes made from
-- them. Tenant-owned, with row-level security like every tenant table (0002, ADR 0016).

CREATE TYPE palisade.review_status AS ENUM
    ('proposed', 'held', 'approved', 'rejected', 'dismissed', 'applied', 'reverted');

-- A policy change made from approved items: the draft for the normal publish path, never a
-- published policy. Written once; the only update records the change that reverted it.
CREATE TABLE palisade.recommendation_change (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    actor text NOT NULL,
    auto boolean NOT NULL,
    record jsonb NOT NULL,
    reverted_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT recommendation_change_pkey PRIMARY KEY (id),
    CONSTRAINT recommendation_change_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT recommendation_change_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT recommendation_change_reverted_fkey FOREIGN KEY (tenant_id, reverted_by)
        REFERENCES palisade.recommendation_change (tenant_id, id),
    CONSTRAINT recommendation_change_actor_length CHECK (char_length(actor) BETWEEN 1 AND 128),
    CONSTRAINT recommendation_change_record_object CHECK (jsonb_typeof(record) = 'object')
);

CREATE INDEX recommendation_change_auto_idx ON palisade.recommendation_change (tenant_id, created_at)
    WHERE auto;

CREATE TRIGGER recommendation_change_touch BEFORE INSERT OR UPDATE ON palisade.recommendation_change
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER recommendation_change_keep_tenant BEFORE UPDATE ON palisade.recommendation_change
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.recommendation_change ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.recommendation_change FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.recommendation_change
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.recommendation_change TO palisade_runtime;
GRANT UPDATE (reverted_by) ON palisade.recommendation_change TO palisade_runtime;

-- One recommendation in review, by its stable key.
CREATE TABLE palisade.recommendation_item (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    key text NOT NULL,
    status palisade.review_status NOT NULL,
    change_id uuid,
    item jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT recommendation_item_pkey PRIMARY KEY (id),
    CONSTRAINT recommendation_item_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT recommendation_item_tenant_key_key UNIQUE (tenant_id, key),
    CONSTRAINT recommendation_item_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT recommendation_item_change_fkey FOREIGN KEY (tenant_id, change_id)
        REFERENCES palisade.recommendation_change (tenant_id, id),
    CONSTRAINT recommendation_item_key_length CHECK (char_length(key) BETWEEN 1 AND 1000),
    CONSTRAINT recommendation_item_object CHECK (jsonb_typeof(item) = 'object')
);

CREATE INDEX recommendation_item_status_idx ON palisade.recommendation_item (tenant_id, status);

CREATE TRIGGER recommendation_item_touch BEFORE INSERT OR UPDATE ON palisade.recommendation_item
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER recommendation_item_keep_tenant BEFORE UPDATE ON palisade.recommendation_item
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.recommendation_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.recommendation_item FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.recommendation_item
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Items are kept for their history: no DELETE.
GRANT SELECT, INSERT, UPDATE ON palisade.recommendation_item TO palisade_runtime;

-- Every action on an item: append-only.
CREATE TABLE palisade.recommendation_audit (
    id bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL,
    item_id uuid NOT NULL,
    at timestamptz NOT NULL,
    actor text NOT NULL,
    entry jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT recommendation_audit_pkey PRIMARY KEY (id),
    CONSTRAINT recommendation_audit_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT recommendation_audit_item_fkey FOREIGN KEY (tenant_id, item_id)
        REFERENCES palisade.recommendation_item (tenant_id, id),
    CONSTRAINT recommendation_audit_actor_length CHECK (char_length(actor) BETWEEN 1 AND 128),
    CONSTRAINT recommendation_audit_object CHECK (jsonb_typeof(entry) = 'object')
);

CREATE INDEX recommendation_audit_item_idx ON palisade.recommendation_audit (tenant_id, item_id, id);

ALTER TABLE palisade.recommendation_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.recommendation_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.recommendation_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.recommendation_audit TO palisade_runtime;
