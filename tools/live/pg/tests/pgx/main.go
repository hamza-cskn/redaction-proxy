// pgxcheck: pgx connects, writes and reads.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Println("PGX ERR", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	c, err := pgx.Connect(ctx, os.Getenv("PGURL"))
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, "create table if not exists live_pgx (id serial primary key, note text)"); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, "insert into live_pgx (note) values ($1)", "from pgx"); err != nil {
		return err
	}
	var rows int
	var note string
	var tls bool
	if err := c.QueryRow(ctx, "select count(*), max(note) from live_pgx").Scan(&rows, &note); err != nil {
		return err
	}
	if err := c.QueryRow(ctx, "select ssl from pg_stat_ssl where pid = pg_backend_pid()").Scan(&tls); err != nil {
		return err
	}
	fmt.Printf("PGX OK rows=%d note='%s' server_tls=%v\n", rows, note, tls)
	return nil
}
