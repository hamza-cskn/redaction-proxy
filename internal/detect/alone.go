package detect

// RulesAlone returns the engine that knows no value. It is e in all else, and what it
// finds in a file some rule finds there: with it one can tell that from what is hidden
// because it is known from another place.
func (e *Engine) RulesAlone() *Engine {
	n := e.like()
	n.blind = true
	return n
}
