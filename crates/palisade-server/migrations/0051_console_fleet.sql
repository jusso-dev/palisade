-- Connects the console to enrolled devices (docs/architecture/console-fleet.md).
--
-- Console groups are mirrored into palisade.computer_group, which enrolment, devices and
-- published policy reference. A group deleted in the console keeps its row, because history
-- refers to it; `retired_at` marks it and its name is freed.
ALTER TABLE palisade.computer_group ADD COLUMN retired_at timestamptz;

-- An agent accepts only bundles for the group it enrolled into. When a device moves, that group
-- stays in `enrolled_group_id`. NULL means it never moved.
ALTER TABLE palisade.device
    ADD COLUMN enrolled_group_id uuid,
    ADD COLUMN placement text NOT NULL DEFAULT 'registration code'
        CHECK (char_length(placement) BETWEEN 1 AND 200),
    ADD COLUMN placement_locked boolean NOT NULL DEFAULT false,
    ADD COLUMN agent_version text CHECK (char_length(agent_version) BETWEEN 1 AND 64),
    ADD COLUMN os_build text CHECK (char_length(os_build) BETWEEN 1 AND 64),
    ADD COLUMN reported_policy_version bigint CHECK (reported_policy_version >= 0),
    ADD COLUMN reported_bundle_hash bytea CHECK (octet_length(reported_bundle_hash) = 32),
    ADD CONSTRAINT device_enrolled_group_fkey FOREIGN KEY (tenant_id, enrolled_group_id)
        REFERENCES palisade.computer_group (tenant_id, id);

CREATE FUNCTION palisade.keep_enrolled_group() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.enrolled_group_id := COALESCE(OLD.enrolled_group_id, OLD.group_id);
    RETURN NEW;
END
$$;
CREATE TRIGGER device_keep_enrolled_group BEFORE UPDATE OF group_id ON palisade.device
    FOR EACH ROW WHEN (NEW.group_id IS DISTINCT FROM OLD.group_id)
    EXECUTE FUNCTION palisade.keep_enrolled_group();

-- The bundle of a device that must run something other than its enrolled group's bundle: it moved,
-- it is a canary, or it is quarantined. Versions only grow, and stay above the group's.
CREATE TABLE palisade.device_policy (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    version bigint NOT NULL CHECK (version >= 1),
    bundle_hash bytea NOT NULL CHECK (octet_length(bundle_hash) = 32),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    envelope bytea NOT NULL CHECK (octet_length(envelope) >= 1),
    published_at timestamptz NOT NULL,
    CONSTRAINT device_policy_pkey PRIMARY KEY (tenant_id, device_id),
    CONSTRAINT device_policy_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE
);
CREATE TRIGGER device_policy_keep_tenant BEFORE UPDATE ON palisade.device_policy
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.device_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_policy
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_policy TO palisade_runtime;

-- What each bundle published from the console was made of, so that the bundle a device reports
-- says which policy revisions it runs.
CREATE TABLE palisade.console_publication (
    tenant_id uuid NOT NULL,
    bundle_hash bytea NOT NULL CHECK (octet_length(bundle_hash) = 32),
    -- The group whose policy this is.
    group_id uuid NOT NULL,
    -- Set for the bundle of one device.
    device_id uuid,
    version bigint NOT NULL CHECK (version >= 1),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    mode text NOT NULL CHECK (mode IN ('pass_through', 'audit', 'enforce')),
    -- {policy ID: revision number}
    revisions jsonb NOT NULL CHECK (jsonb_typeof(revisions) = 'object'),
    published_at timestamptz NOT NULL,
    CONSTRAINT console_publication_pkey PRIMARY KEY (tenant_id, bundle_hash),
    CONSTRAINT console_publication_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id),
    CONSTRAINT console_publication_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX console_publication_group_idx
    ON palisade.console_publication (tenant_id, group_id, version DESC) WHERE device_id IS NULL;
CREATE INDEX console_publication_device_idx
    ON palisade.console_publication (tenant_id, device_id) WHERE device_id IS NOT NULL;
CREATE TRIGGER console_publication_keep_tenant BEFORE UPDATE ON palisade.console_publication
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.console_publication ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.console_publication FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.console_publication
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.console_publication TO palisade_runtime;

-- The console searches events by time across groups.
CREATE INDEX agent_event_time_idx ON palisade.agent_event (tenant_id, event_micros DESC);

-- The console lists the files agents identified, newest first, and where each is.
CREATE INDEX file_identity_first_stored_idx
    ON palisade.file_identity (tenant_id, first_stored_micros DESC);
CREATE INDEX device_inventory_file_live_content_idx
    ON palisade.device_inventory_file (tenant_id, sha256) WHERE removed_at IS NULL;
