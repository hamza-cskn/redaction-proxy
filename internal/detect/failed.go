package detect

import (
	"errors"
	"fmt"
	"path"
	"runtime"
	"strings"
)

// Failed is why a text could not be searched for secrets: a reader panicked on it, or found
// what the store doesn't take. Nobody may be shown such a text, but it is one text: nothing
// else has to stop for it. What it says holds nothing of the text, so the user and the sandbox
// can be told.
type Failed struct{ error }

func (f *Failed) Unwrap() error { return f.error }

// Caught makes a panic under way a Failed in err. Only what is deferred itself can
// do that: defer detect.Caught(&err).
func Caught(err *error) {
	if v := recover(); v != nil {
		*err = panicked(v)
	}
}

// caught is Caught for the ways into the detector: any error there is why the text
// could not be searched.
func caught(err *error) {
	var f *Failed
	if v := recover(); v != nil {
		*err = panicked(v)
	} else if *err != nil && !errors.As(*err, &f) {
		*err = &Failed{*err}
	}
}

// panicked says of a panic with v where it began. The v of the runtime says what
// happened; another one can hold some of the text, as the message of a regexp that
// doesn't compile.
func panicked(v any) *Failed {
	if err, ok := v.(runtime.Error); ok {
		return &Failed{fmt.Errorf("a reader failed at %s: %w", failedAt(), err)}
	}
	return &Failed{fmt.Errorf("a reader failed at %s: a %T", failedAt(), v)}
}

// failedAt returns where in this program the panic under way began.
func failedAt() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	for began := false; ; {
		f, more := frames.Next()
		if began && strings.HasPrefix(f.Function, "redactproxy/") {
			return fmt.Sprintf("%s:%d", path.Join(path.Base(path.Dir(f.File)), path.Base(f.File)), f.Line)
		}
		if began = began || f.Function == "runtime.gopanic"; !more {
			return "an unknown place"
		}
	}
}
