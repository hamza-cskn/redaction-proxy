//go:build linux

package fsproj

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// watch sends on changed whenever something under one of roots changes,
// through inotify. It returns false if inotify isn't available; the caller
// then polls.
func watch(ctx context.Context, roots []string, changed chan<- struct{}) bool {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return false
	}
	const mask = unix.IN_CREATE | unix.IN_DELETE | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_MOVED_FROM |
		unix.IN_MOVED_TO | unix.IN_ATTRIB | unix.IN_DELETE_SELF
	var mu sync.Mutex
	dirs := map[int]string{}
	add := func(root string) {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if skipDirs[d.Name()] && p != root {
				return fs.SkipDir
			}
			if gitName(d.Name()) && p != root {
				// The real repository changes on commits: its index and
				// HEAD matter (tracked files), its objects don't.
				if wd, err := unix.InotifyAddWatch(fd, p, unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO); err == nil {
					mu.Lock()
					dirs[wd] = p
					mu.Unlock()
				}
				return fs.SkipDir
			}
			if wd, err := unix.InotifyAddWatch(fd, p, mask); err == nil {
				mu.Lock()
				dirs[wd] = p
				mu.Unlock()
			}
			return nil
		})
	}
	for _, r := range roots {
		add(r)
	}
	f := os.NewFile(uintptr(fd), "inotify")
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			theirs := false
			for off := 0; off+unix.SizeofInotifyEvent <= n; {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
				name := strings.TrimRight(string(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+int(ev.Len)]), "\x00")
				if ev.Mask&unix.IN_ISDIR != 0 && ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 && !skipDirs[name] {
					mu.Lock()
					dir := dirs[int(ev.Wd)]
					mu.Unlock()
					add(filepath.Join(dir, name))
				}
				// What isn't written yet, or can't be, is no reason to look again.
				theirs = theirs || !strings.HasPrefix(name, tmpPrefix)
				off += unix.SizeofInotifyEvent + int(ev.Len)
			}
			if !theirs {
				continue
			}
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}()
	return true
}
