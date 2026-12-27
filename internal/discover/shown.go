package discover

import (
	"io/fs"

	"redactproxy/internal/detect"
)

// CountShown returns how many files under root each of paths names, in their order
// (detect.ShownBy): what a yes to a path would show the agent as it is. A file counts
// for every path that names it. The folders that are never searched are not counted, and
// what can't be listed isn't either.
func CountShown(root string, paths []string) ([]int, error) {
	counts := make([]int, len(paths))
	err := walk(root, func(_, rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		for i, p := range paths {
			if detect.ShownBy(p, rel) {
				counts[i]++
			}
		}
		return nil
	})
	return counts, err
}
