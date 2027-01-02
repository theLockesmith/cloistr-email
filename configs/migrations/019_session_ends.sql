-- When the signer ended somebody's sign-ins (migration 019): signed out
-- everywhere, password changed, account recovered or deleted. Times are unix
-- seconds, 0 for never. Rows are removed after 31 days (SessionEnds.Purge),
-- when no session from before can be left.
--
-- A new, empty table: nothing existing changes, and an older server simply
-- does not use it.

CREATE TABLE IF NOT EXISTS email.session_ends (
    pubkey       TEXT PRIMARY KEY,
    ended_before BIGINT NOT NULL,
    deleted_at   BIGINT NOT NULL
);
