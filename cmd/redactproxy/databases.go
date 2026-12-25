package main

import (
	"context"
	"flag"
	"net"
	"os/signal"
	"syscall"

	"redactproxy/internal/database"
)

// databasesCmd has the databases on the user's computer on this one's loopback, in the
// sandbox (database.Listen), until it is stopped.
func databasesCmd(args []string) error {
	if err := parseFlags(flag.NewFlagSet("databases", flag.ContinueOnError), args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	database.Listen(ctx, (&net.Dialer{}).DialContext, net.Listen)
	return nil
}
