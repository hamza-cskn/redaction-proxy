package netutil

import "net/http"

// Live writes a response whose every piece goes out at once, where the server can.
type Live struct{ w http.ResponseWriter }

// NewLive returns w as a Live.
func NewLive(w http.ResponseWriter) Live { return Live{w} }

func (l Live) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if err == nil {
		l.Flush()
	}
	return n, err
}

// Flush sends what there is, the headers at least.
func (l Live) Flush() {
	if f, ok := l.w.(http.Flusher); ok {
		f.Flush()
	}
}
