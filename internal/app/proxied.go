package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

// RunProxied serves proxied mode: the vendor face on ls.LLM and the console on
// ls.Host, for an agent that runs on the user's computer. There is no sandbox, and
// so no other face. Of cfg.Files, Real and Git say what the values are learned
// from; nothing of it is written, and scratch, a directory, is gone at the end.
func RunProxied(ctx context.Context, cfg Config, face vendor.Proxied, scratch string, ls Listeners) error {
	defer ls.LLM.Close()
	defer ls.Host.Close()
	st, err := store.Open(cfg.StorePath, cfg.StoreKey, cfg.ContainerID)
	if err != nil {
		return err
	}
	if err := standin.Check(st); err != nil {
		return err
	}
	eng := detect.New(st, detect.Config{DeclaredDomains: cfg.DeclaredDomains, ProjectNames: cfg.ProjectNames})
	if err := learn(ctx, *cfg.Files, scratch, eng, st, cfg.Log); err != nil {
		return err
	}
	bus := alarm.New(alarm.Config{Log: cfg.Log})
	h, err := vendor.New(vendor.Config{Upstreams: cfg.VendorUpstreams, Engine: eng, Store: st, Alarms: bus, Client: cfg.Client,
		Log: cfg.Log, Proxied: &face})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(console.Prefix, &console.Handler{Token: cfg.ConsoleToken, Alarms: bus, Approvals: st, Declared: cfg.Declared,
		Find: func(s string) []marker.Match { return standin.FindAll(st, s) }, File: workspaceFile(cfg.Files.Real)})
	model := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	host := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- model.Serve(ls.LLM) }()
	go func() { errc <- host.Serve(ls.Host) }()
	if cfg.Ready != nil {
		cfg.Ready()
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	// An answer that is on its way ends with the program: the user stopped it.
	model.Close()
	host.Close()
	return errors.Join(err, st.Flush())
}

// learn puts into st what the workspace shows, as the start of a sandbox does: by a
// projection of it, which nobody gets.
func learn(ctx context.Context, fc fsproj.Config, scratch string, eng *detect.Engine, st *store.Store, log *slog.Logger) error {
	if err := os.RemoveAll(scratch); err != nil { // of a start that was killed
		return err
	}
	defer os.RemoveAll(scratch)
	fc.Proj, fc.State = filepath.Join(scratch, "projection"), filepath.Join(scratch, "state")
	for _, dir := range []string{fc.Proj, fc.State} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// What it says is about the files that a sandbox doesn't get.
	quiet := alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	fc.Engine, fc.Store, fc.Alarms, fc.Log = eng, st, quiet, log
	p, err := fsproj.New(fc)
	if err != nil {
		return err
	}
	defer p.Close()
	return p.Initial(ctx)
}
