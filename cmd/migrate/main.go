// Applies the versioned schema migrations in db/migrations with goose, as a one-shot before the services start.
// `migrate` or `migrate up` applies what is pending (a no-op when there is nothing); `migrate status` lists versions; `migrate down` rolls back one.
// Connects with MIGRATE_DSN, the one role allowed to change the schema; the services' own roles cannot.

package main

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"cvetriage/db"
)

func main() {
	cmd := "up"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if err := run(context.Background(), cmd, os.Getenv("MIGRATE_DSN")); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd, dsn string) error {
	if dsn == "" {
		return fmt.Errorf("MIGRATE_DSN is not set")
	}
	// Bounded, so a database that never answers fails the start instead of
	// hanging it. shortcut: not measured, revisit if a large migration needs longer.
	const migrateTimeout = 2 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, migrateTimeout)
	defer cancel()
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		// The driver can echo parts of the DSN, which holds a password.
		return fmt.Errorf("invalid MIGRATE_DSN")
	}
	defer func() { _ = conn.Close() }() // runs after the migrations have committed or failed: a close error changes neither
	if err := conn.PingContext(ctx); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	files, err := fs.Sub(db.Migrations, "migrations")
	if err != nil {
		return err
	}
	// A Postgres advisory lock, so `make migrate` during a start cannot
	// run the same file twice.
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, conn, files, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	switch cmd {
	case "up":
		res, err := p.Up(ctx)
		for _, r := range res {
			fmt.Println(r)
		}
		if err != nil {
			return err
		}
		v, err := p.GetDBVersion(ctx)
		fmt.Printf("schema at version %d, %d applied now\n", v, len(res))
		return err
	case "status":
		st, err := p.Status(ctx)
		for _, s := range st {
			fmt.Printf("%-8s %s\n", s.State, s.Source.Path)
		}
		return err
	case "down":
		r, err := p.Down(ctx)
		if r != nil {
			fmt.Println(r)
		}
		return err
	}
	return fmt.Errorf("unknown command %q: use up, status or down", cmd)
}
