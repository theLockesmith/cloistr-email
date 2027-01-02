package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"git.aegis-hq.xyz/coldforge/cloistr-common/sessionsended"
	"go.uber.org/zap"
)

// SessionEnds keeps what the signer said about ended sign-ins, so that a
// restart while the signer is down brings nobody back.
type SessionEnds struct {
	db     *sql.DB
	logger *zap.Logger
}

// SessionEnds returns the store for the sessionsended client.
func (db *PostgreSQL) SessionEnds() *SessionEnds {
	return &SessionEnds{db: db.db, logger: db.logger}
}

// Load implements sessionsended.Store.
func (s *SessionEnds) Load(ctx context.Context, pubkey string) (r sessionsended.Record, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT ended_before, deleted_at FROM session_ends WHERE pubkey = $1`, pubkey).Scan(&r.EndedBefore, &r.DeletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return sessionsended.Record{}, nil
	}
	if err != nil {
		s.logger.Warn("Cannot read whether a sign-in is over", zap.Error(err))
	}
	return r, err
}

// Save implements sessionsended.Store. Another server may know more: no time
// ever goes back.
func (s *SessionEnds) Save(ctx context.Context, pubkey string, r sessionsended.Record) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO session_ends (pubkey, ended_before, deleted_at) VALUES ($1, $2, $3)
		ON CONFLICT (pubkey) DO UPDATE SET
			ended_before = GREATEST(session_ends.ended_before, EXCLUDED.ended_before),
			deleted_at = GREATEST(session_ends.deleted_at, EXCLUDED.deleted_at)`,
		pubkey, r.EndedBefore, r.DeletedAt)
	if err != nil {
		s.logger.Warn("Cannot keep that a sign-in is over", zap.Error(err))
	}
	return err
}

// Purge removes what no session can be older than: one lives for 30 days.
func (s *SessionEnds) Purge(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM session_ends WHERE GREATEST(ended_before, deleted_at) < extract(epoch FROM now()) - 31 * 86400`)
	if err != nil {
		return fmt.Errorf("purge ended sign-ins: %w", err)
	}
	return nil
}
