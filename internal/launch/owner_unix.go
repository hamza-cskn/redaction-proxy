//go:build unix

package launch

import "syscall"

// owner is the user that p belongs to, by number.
func owner(p string) (uid int, ok bool) {
	var st syscall.Stat_t
	err := syscall.Lstat(p, &st)
	return int(st.Uid), err == nil
}
