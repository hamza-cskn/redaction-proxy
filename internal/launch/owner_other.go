//go:build !unix

package launch

func owner(string) (int, bool) { return 0, false }
