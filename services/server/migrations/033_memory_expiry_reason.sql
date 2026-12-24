-- Diagnostic only while end_epoch is NULL. All outcomes remain eligible for refresh.
ALTER TABLE vector_entries ADD COLUMN IF NOT EXISTS expiry_reason TEXT;
