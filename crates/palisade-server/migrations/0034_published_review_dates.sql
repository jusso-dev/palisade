-- Nullable for publications whose authored review dates were never retained.
ALTER TABLE palisade.published_policy
    ADD COLUMN review_dates jsonb,
    ADD COLUMN review_dates_hash bytea,
    ADD CHECK ((review_dates IS NULL AND review_dates_hash IS NULL)
            OR (review_dates IS NOT NULL AND jsonb_typeof(review_dates) = 'object'
                AND review_dates_hash IS NOT NULL AND review_dates_hash = bundle_hash));

-- An envelope-only writer replaces the bundle without supplying new dates.
-- Drop the previous projection on replacement, but preserve it on an exact retry.
CREATE FUNCTION palisade.clear_replaced_review_dates() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    NEW.review_dates := NULL;
    NEW.review_dates_hash := NULL;
    RETURN NEW;
END;
$$;

CREATE TRIGGER published_policy_clear_replaced_review_dates BEFORE UPDATE OF bundle_hash
    ON palisade.published_policy FOR EACH ROW
    WHEN (NEW.bundle_hash <> OLD.bundle_hash AND NEW.review_dates_hash = OLD.bundle_hash)
    EXECUTE FUNCTION palisade.clear_replaced_review_dates();
