-- The application inbox (#79): applications no rule handles yet, and every triage action on them.
-- Tenant-owned, with row-level security like every tenant table (0002, ADR 0016).

CREATE TYPE palisade.inbox_status AS ENUM
    ('open', 'awaiting_policy', 'snoozed', 'ignored', 'resolved');

-- One subject (an application, a publisher and product, or a file) per group, by its stable key.
CREATE TABLE palisade.inbox_item (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    group_id uuid,
    key text NOT NULL,
    status palisade.inbox_status NOT NULL,
    score bigint NOT NULL,
    opened_at timestamptz NOT NULL,
    escalated_at timestamptz,
    assignee text,
    item jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT inbox_item_pkey PRIMARY KEY (id),
    CONSTRAINT inbox_item_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT inbox_item_tenant_group_key_key UNIQUE NULLS NOT DISTINCT (tenant_id, group_id, key),
    CONSTRAINT inbox_item_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT inbox_item_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id),
    CONSTRAINT inbox_item_key_length CHECK (char_length(key) BETWEEN 1 AND 1000),
    CONSTRAINT inbox_item_score_range CHECK (score >= 0),
    CONSTRAINT inbox_item_assignee_length CHECK (char_length(assignee) BETWEEN 1 AND 128),
    CONSTRAINT inbox_item_object CHECK (jsonb_typeof(item) = 'object')
);

CREATE INDEX inbox_item_status_idx ON palisade.inbox_item (tenant_id, status, score DESC);
CREATE INDEX inbox_item_open_idx ON palisade.inbox_item (tenant_id, opened_at)
    WHERE status = 'open';

CREATE TRIGGER inbox_item_touch BEFORE INSERT OR UPDATE ON palisade.inbox_item
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER inbox_item_keep_tenant BEFORE UPDATE ON palisade.inbox_item
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.inbox_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.inbox_item FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.inbox_item
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Items are kept for their history: no DELETE, and the group and key never change.
GRANT SELECT, INSERT ON palisade.inbox_item TO palisade_runtime;
GRANT UPDATE (status, score, opened_at, escalated_at, assignee, item) ON palisade.inbox_item
    TO palisade_runtime;

-- Every action on an item, by a person or the engine: append-only.
CREATE TABLE palisade.inbox_audit (
    id bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL,
    item_id uuid NOT NULL,
    at timestamptz NOT NULL,
    actor text NOT NULL,
    entry jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT inbox_audit_pkey PRIMARY KEY (id),
    CONSTRAINT inbox_audit_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT inbox_audit_item_fkey FOREIGN KEY (tenant_id, item_id)
        REFERENCES palisade.inbox_item (tenant_id, id),
    CONSTRAINT inbox_audit_actor_length CHECK (char_length(actor) BETWEEN 1 AND 128),
    CONSTRAINT inbox_audit_object CHECK (jsonb_typeof(entry) = 'object')
);

CREATE INDEX inbox_audit_item_idx ON palisade.inbox_audit (tenant_id, item_id, id);

ALTER TABLE palisade.inbox_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.inbox_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.inbox_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.inbox_audit TO palisade_runtime;
