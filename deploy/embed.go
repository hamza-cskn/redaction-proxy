// Package deploy is the files the images are built from, for a launcher that
// was installed as one program, without a checkout beside it.
package deploy

import "embed"

//go:embed proxy.Dockerfile proxy-entrypoint.sh opencode.Dockerfile claude.Dockerfile claude/package.json claude/package-lock.json
var Files embed.FS
