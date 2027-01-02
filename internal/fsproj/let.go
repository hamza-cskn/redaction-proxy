package fsproj

import (
	"regexp"
	"slices"
)

// A project keeps its settings in a file that git ignores, and without it the
// program doesn't start. The sandbox gets none of what git ignores, but for
// secret files by name. So the user can let it have such a file (Config.Let):
// the launcher asks at the start, and never because a file says so.
//
// The file is read by the rules for secret files, as a .env is. Settings that
// are code (netbox's configuration.py, mikro-orm.config.ts) would turn into
// markers by those and no longer run: they are read as the project's other
// code is, and by the rules for secret files in paranoid mode only. That is a
// loosening of default mode: a password in such a file under a name that says
// nothing can show.

// codeRE are the names of settings that are code.
var codeRE = regexp.MustCompile(`(?i)\.(?:py|ts|tsx|js|jsx|mjs|cjs|rb|php|go|java|kt|cs|rs|exs?)$`)

// LetAsCode reports whether a file that the user lets the sandbox have is
// read as code in default mode, by its name.
func LetAsCode(file string) bool { return codeRE.MatchString(file) }

// let reports whether the user let the sandbox have the real file, which git
// ignores.
func (p *Projector) let(real string) bool { return slices.Contains(p.cfg.Let, real) }

// letAsSecret reports whether such a file is read by the rules for secret
// files.
func (p *Projector) letAsSecret(real string) bool {
	return p.let(real) && (!LetAsCode(real) || p.cfg.Engine.Paranoid())
}
