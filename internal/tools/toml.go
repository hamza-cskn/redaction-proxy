package tools

import (
	"regexp"
	"strings"
)

// entry is one key of a TOML file: its table ([tool.poetry]), its name, and
// the value as it is written.
type entry struct{ table, key, value string }

var (
	tableRE  = regexp.MustCompile(`^\[\[?\s*([^\]]+?)\s*\]\]?`)
	keyRE    = regexp.MustCompile(`^("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*(.*)$`)
	stringRE = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
)

// maxValue is the longest line, and the longest value, that is read: a file
// made to take long is no use.
const maxValue = 1 << 13

// toml reads as much of TOML as the files of the tools need: tables, keys, and
// arrays over several lines. It is no parser: what else there is gets lost,
// and that takes nothing but a version from a project.
func toml(text string) []entry {
	var es []entry
	table, open := "", 0
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		switch {
		case len(line) > maxValue:
			open = 0
		case open > 0:
			last := &es[len(es)-1]
			line = uncomment(line)
			last.value += " " + line
			if open += opened(line); len(last.value) > maxValue {
				open = 0
			}
		case strings.HasPrefix(line, "#"):
		case tableRE.MatchString(line):
			table = strings.NewReplacer(`"`, "", `'`, "").Replace(tableRE.FindStringSubmatch(line)[1])
		default:
			if m := keyRE.FindStringSubmatch(line); m != nil {
				value := uncomment(m[2])
				es = append(es, entry{table, strings.Trim(m[1], `"'`), value})
				open = opened(value)
			}
		}
	}
	return es
}

// opened is how many brackets a line opens and leaves open: an array goes on
// until it has them all.
func opened(line string) int {
	bare := stringRE.ReplaceAllString(line, "")
	return strings.Count(bare, "[") + strings.Count(bare, "{") - strings.Count(bare, "]") - strings.Count(bare, "}")
}

// uncomment is a value without the comment behind it.
func uncomment(value string) string {
	in := stringRE.FindAllStringIndex(value, -1)
	for i, c := range value {
		if c != '#' {
			continue
		}
		inside := false
		for _, at := range in {
			inside = inside || at[0] < i && i < at[1]
		}
		if !inside {
			return strings.TrimSpace(value[:i])
		}
	}
	return value
}

// firstString is the first string of a value: of "1.2", ["1.2", "1.1"] and
// { version = "1.2" } it is 1.2.
func firstString(value string) string {
	if all := stringsOf(value); len(all) > 0 {
		return all[0]
	}
	return ""
}

func stringsOf(value string) (all []string) {
	for _, m := range stringRE.FindAllStringSubmatch(value, -1) {
		all = append(all, m[1]+m[2])
	}
	return all
}

// tomlValue is the first string of a key of a table; "" if there is none.
func tomlValue(text, table, key string) string {
	for _, e := range toml(text) {
		if e.table == table && e.key == key {
			return firstString(e.value)
		}
	}
	return ""
}
