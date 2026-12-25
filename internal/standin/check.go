package standin

import (
	"errors"

	"redactproxy/internal/store"
)

// Check returns an error if st has a stand-in that FindAll doesn't find in a
// text: a version with other kinds of them made it. The projector would take
// it for text of the sandbox's, and write it over the user's value. A program
// from before the kinds of today can't open the store at all (store.Open);
// this is for one that a single change was taken back from.
func Check(st *store.Store) error {
	for _, e := range st.Entries() {
		a, ok := st.Alias(e.ID)
		if !ok {
			continue
		}
		if ms := FindAll(st, a); len(ms) != 1 || ms[0].ID != e.ID || ms[0].Start != 0 || ms[0].End != len(a) {
			return errors.New("standin: the store has stand-ins that this version of redactproxy doesn't know: " +
				"go on with the one that made them, or run redactproxy reset first")
		}
	}
	return nil
}
