-- Down for 019_session_ends. NOT run by the migrator (it only reads
-- migrations/*.sql); apply by hand, then delete the schema_migrations row of
-- 019_session_ends. The signer is asked again. Rolling back only the code does
-- not need this.

DROP TABLE IF EXISTS email.session_ends;
