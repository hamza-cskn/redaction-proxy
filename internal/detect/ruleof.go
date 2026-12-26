package detect

import (
	"slices"
	"sync"
)

// RuleOf is the rule that knows value by its own shape, whatever stands
// around it: stripe-key. "" if none does.
func RuleOf(value string) string {
	for _, r := range byShape() {
		m := r.re.FindStringSubmatchIndex(value)
		if m != nil && m[2*r.group] == 0 && m[2*r.group+1] == len(value) && (r.check == nil || r.check(value, 0, len(value))) {
			return r.name
		}
	}
	return ""
}

// byShape are the rules for the credentials of one provider each, the
// strongest first.
var byShape = sync.OnceValue(func() []rule {
	rs := slices.DeleteFunc(builtinRules(), func(r rule) bool { return r.re == nil || r.prio < 90 || r.find != nil })
	slices.SortStableFunc(rs, func(a, b rule) int { return b.prio - a.prio })
	return rs
})
