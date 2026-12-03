-- Existing and newly created groups require readiness until explicitly changed.
ALTER TABLE palisade.computer_group
    ADD COLUMN require_readiness_for_enforce boolean NOT NULL DEFAULT true,
    ADD COLUMN readiness_gate_revision bigint CHECK (readiness_gate_revision > 0),
    ADD CHECK (require_readiness_for_enforce OR readiness_gate_revision IS NOT NULL);

CREATE TABLE palisade.group_readiness_change (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    old_required boolean NOT NULL,
    new_required boolean NOT NULL CHECK (old_required <> new_required),
    actor text NOT NULL,
    token_id text NOT NULL,
    reason text NOT NULL,
    ticket text,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, group_id, revision),
    UNIQUE (tenant_id, group_id, revision, new_required),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);
ALTER TABLE palisade.group_readiness_change ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_readiness_change FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_readiness_change
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.group_readiness_change TO palisade_runtime;

-- A configured group must reference the change that established its value.
-- Untouched groups have no change row and expose revision zero through the API.
ALTER TABLE palisade.computer_group ADD FOREIGN KEY
    (tenant_id, id, readiness_gate_revision, require_readiness_for_enforce)
    REFERENCES palisade.group_readiness_change (tenant_id, group_id, revision, new_required)
    DEFERRABLE INITIALLY DEFERRED;

-- Retain the original report FK and retry key. Report-free promotions instead
-- consume one signed base and reference the authorized setting change.
ALTER TABLE palisade.group_enforcement
    ALTER COLUMN report_id DROP NOT NULL,
    ALTER COLUMN report_created_at DROP NOT NULL,
    ADD COLUMN ungated_base_hash bytea CHECK (octet_length(ungated_base_hash) = 32),
    ADD COLUMN disabled_gate_revision bigint,
    ADD FOREIGN KEY (tenant_id, group_id, disabled_gate_revision)
        REFERENCES palisade.group_readiness_change (tenant_id, group_id, revision),
    ADD CHECK (
        (report_id IS NOT NULL AND report_created_at IS NOT NULL AND
         ungated_base_hash IS NULL AND disabled_gate_revision IS NULL)
        OR
        (report_id IS NULL AND report_created_at IS NULL AND
         ungated_base_hash IS NOT NULL AND disabled_gate_revision IS NOT NULL)
    );
CREATE UNIQUE INDEX group_enforcement_ungated_base
    ON palisade.group_enforcement (tenant_id, group_id, ungated_base_hash)
    WHERE ungated_base_hash IS NOT NULL;
