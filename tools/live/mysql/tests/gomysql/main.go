// gomysqlcheck: go-sql-driver connects, writes and reads.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/go-sql-driver/mysql"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Println("GOMYSQL ERR", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	u, err := url.Parse(os.Getenv("MYURL"))
	if err != nil {
		return err
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName, cfg.User, cfg.Timeout = "tcp", u.Host, u.Path[1:], u.User.Username(), 20*time.Second
	cfg.Passwd, _ = u.User.Password()
	if u.Query().Has("tls") {
		cfg.TLSConfig = "true" // the system's roots, and the host's name
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "create table if not exists live_gomysql (id int auto_increment primary key, note text)"); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "insert into live_gomysql (note) values (?)", "from go-sql-driver"); err != nil {
		return err
	}
	var rows int
	var note, name, cipher string
	if err := db.QueryRowContext(ctx, "select count(*), max(note) from live_gomysql").Scan(&rows, &note); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "show session status like 'Ssl_cipher'").Scan(&name, &cipher); err != nil {
		return err
	}
	fmt.Printf("GOMYSQL OK rows=%d note='%s' server_tls=%v\n", rows, note, cipher != "")
	return nil
}
