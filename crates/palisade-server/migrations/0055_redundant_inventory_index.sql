-- The first three columns of `device_inventory_file_live_hash_idx`, with the same condition. Without
-- statistics the planner preferred this one for looking up a file by its hash, and read every file of the
-- device each time.
DROP INDEX palisade.device_inventory_file_live_idx;
