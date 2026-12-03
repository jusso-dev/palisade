-- Server-side promotion policy. Existing groups keep the seven-observed-day
-- minimum used by live readiness. Historical reports and receipts stay immutable.
ALTER TABLE palisade.computer_group
    ADD COLUMN enforce_period_days integer NOT NULL DEFAULT 7
        CHECK (enforce_period_days BETWEEN 7 AND 90),
    ADD COLUMN enforce_max_would_blocks_per_device_per_day integer NOT NULL DEFAULT 2
        CHECK (enforce_max_would_blocks_per_device_per_day >= 0);
