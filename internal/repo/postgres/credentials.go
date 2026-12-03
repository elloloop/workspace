package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/workspace/internal/service"
)

const credentialColumns = `id, project_id, name, digest, created_at, expires_at` //nolint:gosec // column names, not a credential

func scanCredential(row pgx.Row) (*service.ProjectCredential, error) {
	var c service.ProjectCredential
	var expires *time.Time
	err := row.Scan(&c.ID, &c.ProjectID, &c.Name, &c.Digest, &c.CreatedAt, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, service.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if expires != nil {
		c.ExpiresAt = *expires
	}
	return &c, nil
}

// nullableTime stores the zero time as NULL (no expiry).
func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// execer is the part of a pool or a transaction a credential insert uses.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func insertCredential(ctx context.Context, db execer, c *service.ProjectCredential) error {
	_, err := db.Exec(ctx,
		`INSERT INTO project_credentials (`+credentialColumns+`) VALUES ($1,$2,$3,$4,$5,$6)`,
		c.ID, c.ProjectID, c.Name, c.Digest, c.CreatedAt, nullableTime(c.ExpiresAt))
	if isUniqueViolation(err) {
		return service.ErrAlreadyExists
	}
	return err
}

// CreateProjectCredential implements service.Repository.
func (s *Store) CreateProjectCredential(ctx context.Context, c *service.ProjectCredential) error {
	return insertCredential(ctx, s.pool, c)
}

// GetProjectCredentialByDigest implements service.Repository.
func (s *Store) GetProjectCredentialByDigest(ctx context.Context, digest string) (*service.ProjectCredential, error) {
	return scanCredential(s.pool.QueryRow(ctx,
		`SELECT `+credentialColumns+` FROM project_credentials WHERE digest = $1`, digest))
}

// ListProjectCredentials implements service.Repository.
func (s *Store) ListProjectCredentials(ctx context.Context, projectID string) ([]*service.ProjectCredential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+credentialColumns+` FROM project_credentials WHERE project_id = $1 ORDER BY created_at, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*service.ProjectCredential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RotateProjectCredential implements service.Repository.
func (s *Store) RotateProjectCredential(ctx context.Context, projectID, id string, expiresAt time.Time, next *service.ProjectCredential) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE project_credentials SET expires_at = $3 WHERE project_id = $1 AND id = $2`,
			projectID, id, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return service.ErrNotFound
		}
		return insertCredential(ctx, tx, next)
	})
}

// ExpireProjectCredential implements service.Repository.
func (s *Store) ExpireProjectCredential(ctx context.Context, projectID, id string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE project_credentials SET expires_at = LEAST(COALESCE(expires_at, $3), $3) WHERE project_id = $1 AND id = $2`,
		projectID, id, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return service.ErrNotFound
	}
	return nil
}

// ImportProjectCredentials implements service.Repository.
func (s *Store) ImportProjectCredentials(ctx context.Context, marker string, creds []*service.ProjectCredential, now time.Time) ([]*service.ProjectCredential, bool, error) {
	imported := []*service.ProjectCredential{}
	ran := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// A concurrent booting replica blocks on this row until the winner
		// commits, then sees the conflict and does nothing.
		tag, err := tx.Exec(ctx,
			`INSERT INTO upgrade_markers (name, applied_at) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`,
			marker, now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		ran = true
		for _, c := range creds {
			tag, err := tx.Exec(ctx,
				`INSERT INTO project_credentials (`+credentialColumns+`) VALUES ($1,$2,$3,$4,$5,$6)
				 ON CONFLICT (digest) DO NOTHING`,
				c.ID, c.ProjectID, c.Name, c.Digest, c.CreatedAt, nullableTime(c.ExpiresAt))
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				imported = append(imported, c)
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return imported, ran, nil
}
