//go:build !linux && !darwin

package launch

func freeSpace(string) (int64, bool) { return 0, false }
