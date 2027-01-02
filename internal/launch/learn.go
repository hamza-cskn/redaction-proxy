package launch

import (
	"context"
	"io"
	"maps"
	"slices"

	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/store"
)

// Learn puts into st what a launch for the folder workspace knows before the proxy reads
// its files: the secrets in its settings files. It returns the project's names for itself
// (app.Config.ProjectNames). log gets what the launch says about it.
func Learn(ctx context.Context, st *store.Store, workspace string, paranoid bool, log io.Writer) (names []string, err error) {
	cfg := Config{Workspace: workspace, Paranoid: paranoid}
	if cfg.discovered, err = cfg.discover(ctx, Deps{Log: log}); err != nil {
		return nil, err
	}
	return cfg.ownNames(), cfg.registerFound(st)
}

// ownNames are what the project calls itself.
func (cfg Config) ownNames() []string {
	return slices.Sorted(maps.Keys(detect.NewOwnNames(discover.OwnNames(cfg.Workspace))))
}
