-- The first three columns of `device_inventory_file_live_hash_idx`, with the same condition. Without
-- statistics the planner preferred this one for looking up a file by its hash, and read every file of the
-- device each time.
--
-- An upload holds the table for up to 30 seconds, and others queue behind this statement meanwhile.
SET LOCAL lock_timeout = '60s';
DROP INDEX palisade.device_inventory_file_live_idx;
