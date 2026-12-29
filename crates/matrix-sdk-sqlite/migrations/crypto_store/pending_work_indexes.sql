-- Indexes of the work that is still pending, which the SDK looks for again and
-- again: the sessions to back up, and the secret requests to send. Without them,
-- each look reads all the completed rows, even if nothing is pending.
--
-- This isn't a numbered migration. It runs whenever the store is opened and must
-- stay idempotent, see `create_pending_work_indexes`.
--
-- Only the pending rows are in the indexes. The flag is their only column, which
-- keeps the rows in the order of the table.
CREATE INDEX IF NOT EXISTS "inbound_group_session_not_backed_up_idx"
    ON "inbound_group_session" ("backed_up")
    WHERE "backed_up" = FALSE;

CREATE INDEX IF NOT EXISTS "key_requests_unsent_idx"
    ON "key_requests" ("sent_out")
    WHERE "sent_out" = FALSE;
