package postgres

import (
	"context"
	"errors"
	"fmt"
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
	return credentialWriteError(err)
}

// checkViolation is Postgres's SQLSTATE for a failed CHECK constraint.
const checkViolation = "23514"

// credentialWriteError maps a credential insert's constraint failures to the
// repository's errors: a row with no project (the CHECK) is invalid, and a
// digest or id already stored already exists.
func credentialWriteError(err error) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == checkViolation:
		return fmt.Errorf("%w: a project credential needs a project", service.ErrInvalidArgument)
	case isUniqueViolation(err):
		return service.ErrAlreadyExists
	}
	return err
}

// querier is the part of a pool or a transaction a credential update uses.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// endActiveCredential sets the end of the project's credential id to
// LEAST(its end, end), only while it is still active at now, and returns it
// as it now is. A credential the project does not have is ErrNotFound; one
// that has ended by now is ErrFailedPrecondition, and is left unchanged. The
// condition and the update are one statement, so a concurrent revocation,
// rotation or expiry can never be undone.
func endActiveCredential(ctx context.Context, q querier, projectID, id string, now, end time.Time) (*service.ProjectCredential, error) {
	c, err := scanCredential(q.QueryRow(ctx,
		`UPDATE project_credentials SET expires_at = LEAST(COALESCE(expires_at, $3), $3)
		 WHERE project_id = $1 AND id = $2 AND (expires_at IS NULL OR expires_at > $4)
		 RETURNING `+credentialColumns,
		projectID, id, end, now))
	if !errors.Is(err, service.ErrNotFound) {
		return c, err
	}
	var exists bool
	if err := q.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM project_credentials WHERE project_id = $1 AND id = $2)`,
		projectID, id).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("%w: credential %s has ended", service.ErrFailedPrecondition, id)
	}
	return nil, service.ErrNotFound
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
func (s *Store) RotateProjectCredential(ctx context.Context, projectID, id string, now, expiresAt time.Time, next *service.ProjectCredential) (*service.ProjectCredential, error) {
	var previous *service.ProjectCredential
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if previous, err = endActiveCredential(ctx, tx, projectID, id, now, expiresAt); err != nil {
			return err
		}
		return insertCredential(ctx, tx, next)
	})
	if err != nil {
		return nil, err
	}
	return previous, nil
}

// ExpireProjectCredential implements service.Repository.
func (s *Store) ExpireProjectCredential(ctx context.Context, projectID, id string, at time.Time) (*service.ProjectCredential, error) {
	return endActiveCredential(ctx, s.pool, projectID, id, at, at)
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
				// A failure rolls back the whole import, marker included.
				return credentialWriteError(err)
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
