-- Authored signoff reads the pinned reference under the existing tenant
-- evidence lock. Schedule cursor updates do not change G013.
CREATE TRIGGER authored_review_reference AFTER INSERT OR DELETE ON palisade.group_baseline
    FOR EACH ROW EXECUTE FUNCTION palisade.fence_authored_review_row();
CREATE TRIGGER authored_review_reference_change AFTER UPDATE OF group_id, baseline_id, mode, target_arch ON palisade.group_baseline
    FOR EACH ROW WHEN ((OLD.group_id, OLD.baseline_id, OLD.mode, OLD.target_arch) IS DISTINCT FROM
                       (NEW.group_id, NEW.baseline_id, NEW.mode, NEW.target_arch))
    EXECUTE FUNCTION palisade.fence_authored_review_row();
CREATE TRIGGER authored_review_device_arch AFTER UPDATE OF arch ON palisade.device
    FOR EACH ROW WHEN (OLD.arch IS DISTINCT FROM NEW.arch)
    EXECUTE FUNCTION palisade.fence_authored_review_row();
