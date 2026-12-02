-- Registration-code limits on the wire are unsigned 32-bit values.
ALTER TABLE palisade.registration_code
    ALTER COLUMN uses TYPE bigint,
    ALTER COLUMN max_uses TYPE bigint,
    ADD CHECK (uses <= 4294967295),
    ADD CHECK (max_uses <= 4294967295);

-- Opaque registration codes and expired-device proofs carry no tenant ID.
-- Resolve only the tenant of an exact credential. Clear each transaction-local
-- lookup value before returning. Runtime itself has only
-- the normal tenant policy, even if it sets one of these lookup variables.
CREATE POLICY code_issuer_lookup ON palisade.registration_code FOR SELECT TO CURRENT_USER
    USING (code_hash = decode(current_setting('palisade.lookup_code', true), 'hex'));
CREATE POLICY device_issuer_lookup ON palisade.device_certificate FOR SELECT TO CURRENT_USER
    USING (device_id = nullif(current_setting('palisade.lookup_device', true), '')::uuid
       AND serial = decode(current_setting('palisade.lookup_serial', true), 'hex')
       AND key_sha256 = decode(current_setting('palisade.lookup_key', true), 'hex'));
CREATE INDEX registration_code_lookup ON palisade.registration_code (code_hash);
CREATE INDEX device_certificate_lookup ON palisade.device_certificate (device_id, serial, key_sha256);
CREATE INDEX revoked_certificate_by_tenant ON palisade.device_certificate (tenant_id) WHERE revoked_at IS NOT NULL;

CREATE FUNCTION palisade.code_issuer(bytea) RETURNS uuid
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE issuer uuid;
BEGIN
    PERFORM set_config('palisade.lookup_code', encode($1, 'hex'), true);
    issuer := (SELECT tenant_id FROM palisade.registration_code WHERE code_hash = $1);
    PERFORM set_config('palisade.lookup_code', '', true);
    RETURN issuer;
END;
$$;
CREATE FUNCTION palisade.device_issuer(uuid, bytea, bytea) RETURNS uuid
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE issuer uuid;
BEGIN
    PERFORM set_config('palisade.lookup_device', $1::text, true),
            set_config('palisade.lookup_serial', encode($2, 'hex'), true),
            set_config('palisade.lookup_key', encode($3, 'hex'), true);
    issuer := (SELECT tenant_id FROM palisade.device_certificate
               WHERE device_id = $1 AND serial = $2 AND key_sha256 = $3);
    PERFORM set_config('palisade.lookup_device', '', true),
            set_config('palisade.lookup_serial', '', true),
            set_config('palisade.lookup_key', '', true);
    RETURN issuer;
END;
$$;
REVOKE ALL ON FUNCTION palisade.code_issuer(bytea), palisade.device_issuer(uuid, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION palisade.code_issuer(bytea), palisade.device_issuer(uuid, bytea, bytea) TO palisade_runtime;

-- Only the immediate predecessor may recover its original renewal response.
ALTER TABLE palisade.device_certificate
    ADD COLUMN recovery_until timestamptz,
    ADD COLUMN renewal_response jsonb;
ALTER TABLE palisade.device_certificate DROP CONSTRAINT device_certificate_device_fkey,
    ADD CONSTRAINT device_certificate_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE;
CREATE INDEX device_group_active ON palisade.device (tenant_id, group_id, id) WHERE NOT revoked;

-- Promotion holds the group row FOR UPDATE while checking its evidence.
-- Inserts already take a foreign-key lock. Removals and moves must also
-- participate for the old group's observed membership to stay valid.
CREATE FUNCTION palisade.lock_old_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT OLD.revoked AND (TG_OP = 'DELETE' OR NEW.revoked OR NEW.group_id <> OLD.group_id) THEN
        PERFORM id FROM palisade.computer_group
            WHERE tenant_id = OLD.tenant_id AND id = OLD.group_id FOR KEY SHARE;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF OLD.revoked AND NOT NEW.revoked THEN
        PERFORM id FROM palisade.computer_group
            WHERE tenant_id = NEW.tenant_id AND id = NEW.group_id FOR KEY SHARE;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER device_old_membership BEFORE UPDATE OF group_id, revoked OR DELETE ON palisade.device
    FOR EACH ROW EXECUTE FUNCTION palisade.lock_old_membership();
