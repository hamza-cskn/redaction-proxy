// Package deploy is the files the images are built from, for a launcher that
// was installed as one program, without a checkout beside it.
//
// network-ca.pem is empty here. The launcher puts the CAs into it that the
// network has of its own, where a proxy opens the encrypted connections and
// signs them anew: what downloads in a build trusts them, the images don't.
package deploy

import "embed"

//go:embed network-ca.pem proxy.Dockerfile proxy-entrypoint.sh opencode.Dockerfile claude.Dockerfile claude/package.json claude/package-lock.json
var Files embed.FS

// DefaultPolicy is the policy of a launch without -policy-file: the public
// package registries, hosts of fonts and libraries for downloads, and GitHub
// for downloads without a login.
//
//go:embed default-policy.json
var DefaultPolicy string
