ALTER TABLE reconciliation_state ADD COLUMN desired_elements INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reconciliation_state ADD COLUMN observed_elements INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reconciliation_state ADD COLUMN missing_elements INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reconciliation_state ADD COLUMN unknown_elements INTEGER NOT NULL DEFAULT 0;