//go:build !linux

package fsproj

import "context"

// watch: no inotify here; the caller polls.
func watch(context.Context, []string, chan<- struct{}) bool { return false }
