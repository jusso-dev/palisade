-- Writers share a tenant transaction lock. Human approval takes the exclusive
-- counterpart before reading. This covers phantom inserts as well as updates.
-- Batch ingestion acquires the lock once per tenant and statement.
CREATE FUNCTION palisade.fence_authored_review_batch() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    tenant uuid;
BEGIN
    FOR tenant IN SELECT DISTINCT tenant_id FROM changed ORDER BY tenant_id LOOP
        PERFORM pg_advisory_xact_lock_shared(hashtextextended(tenant::text, 7501));
    END LOOP;
    RETURN NULL;
END
$$;

DO $$
DECLARE
    src text;
    op text;
    transition text;
BEGIN
    FOREACH src IN ARRAY ARRAY['published_policy', 'agent_event',
        'device_inventory_state', 'device_inventory_file', 'file_identity',
        'discovery_import', 'discovery_item', 'application', 'application_member', 'catalogue']
    LOOP
        FOREACH op IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE'] LOOP
            -- Tenant keys on these tables are immutable to the runtime role.
            transition := CASE WHEN op = 'DELETE' THEN 'OLD' ELSE 'NEW' END;
            EXECUTE format('CREATE TRIGGER %I AFTER %s ON palisade.%I
                REFERENCING %s TABLE AS changed FOR EACH STATEMENT
                EXECUTE FUNCTION palisade.fence_authored_review_batch()',
                'authored_review_' || lower(op), op, src, transition);
        END LOOP;
    END LOOP;
END
$$;

-- Routine device check-ins and unrelated tenant metadata do not change replay.
CREATE FUNCTION palisade.fence_authored_review_row() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    tenant uuid;
BEGIN
    IF TG_TABLE_NAME = 'tenant' THEN
        tenant := NEW.id;
    ELSIF TG_OP = 'DELETE' THEN
        tenant := OLD.tenant_id;
    ELSE
        tenant := NEW.tenant_id;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(hashtextextended(tenant::text, 7501));
    RETURN NULL;
END
$$;

CREATE TRIGGER authored_review_settings AFTER UPDATE OF settings ON palisade.tenant
    FOR EACH ROW WHEN (OLD.settings IS DISTINCT FROM NEW.settings)
    EXECUTE FUNCTION palisade.fence_authored_review_row();
CREATE TRIGGER authored_review_members AFTER INSERT OR DELETE ON palisade.device
    FOR EACH ROW EXECUTE FUNCTION palisade.fence_authored_review_row();
CREATE TRIGGER authored_review_membership AFTER UPDATE OF group_id, revoked ON palisade.device
    FOR EACH ROW WHEN ((OLD.group_id, OLD.revoked) IS DISTINCT FROM (NEW.group_id, NEW.revoked))
    EXECUTE FUNCTION palisade.fence_authored_review_row();
