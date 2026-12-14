// Store, New, Close and Ping over a pgx pool.
// Opened with a read-only role; the service never writes to Postgres (Connect does).
// Every query takes a context, so callers bound how long the database may block them.

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is a read-only view of the triage database.
type Store struct {
	pool *pgxpool.Pool
}

// New opens a connection pool and checks the database answers.
func New(ctx context.Context, dsn string) (*Store, error) {
	// Bounded, so a database that accepts connections but never answers
	// fails startup instead of hanging it. shortcut: not measured; revisit
	// if startup fails against a slow but working database.
	const openTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		// pgx can echo parts of the DSN; the caller logs only this message.
		return nil, fmt.Errorf("open database pool: invalid DATABASE_URL")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Pool is the connection pool, for packages with queries of their own (the graph).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Close releases every connection.
func (s *Store) Close() { s.pool.Close() }

// Ping reports whether the database answers within queryTimeout; used by
// readiness checks and the worker's hold.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return s.pool.Ping(ctx)
}
