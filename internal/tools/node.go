package tools

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

var nodeImageRE = regexp.MustCompile(`^(?:node|javascript-node|typescript-node):(?:\d+-)?(\d+)`)

var (
	nodeBase = ver(24, 22, 3)
	// nodeKnown is the order in which one is looked for that a project
	// allows: the lines with long term support first.
	nodeKnown = []version{ver(24), ver(26), ver(22), ver(20), ver(18), ver(16), ver(14), ver(12), ver(25), ver(23), ver(21), ver(19), ver(17)}
	// nodeNames are the names of those lines in .nvmrc: lts/jod.
	nodeNames = map[string]version{"argon": ver(4), "boron": ver(6), "carbon": ver(8), "dubnium": ver(10), "erbium": ver(12), "fermium": ver(14),
		"gallium": ver(16), "hydrogen": ver(18), "iron": ver(20), "jod": ver(22), "krypton": ver(24)}
)

// packageJSON is what a package.json says of the tools it is used with.
type packageJSON struct {
	dir            string
	depth          int
	PackageManager string            `json:"packageManager"`
	Engines        map[string]string `json:"engines"`
	Volta          map[string]string `json:"volta"`
	DevEngines     struct {
		PackageManager json.RawMessage `json:"packageManager"`
	} `json:"devEngines"`
}

// packages are the project's package.json files, the nearest to the root first.
func (p *project) packages() []packageJSON {
	if p.pkgs == nil {
		for _, f := range p.all("package.json") {
			pkg := packageJSON{dir: f.dir, depth: f.depth}
			json.Unmarshal([]byte(f.text), &pkg) // what has another form is left out
			p.pkgs = append(p.pkgs, pkg)
		}
	}
	return p.pkgs
}

// acpAdapter is what speaks for Claude Code in its base (docs/acp.md).
const acpAdapter = "/usr/local/bin/claude-agent-acp"

// node is a Node.js that the project needs in place of the base's: one that it
// pins, unless it allows the base's as well. It gets a directory of its own,
// as the base's stays for the sandbox's agent.
func node(p *project) []Need {
	want := p.node()
	if want == nil {
		return nil
	}
	n := Need{MB: 85, of: "node"}
	for _, v := range want {
		n.try("Node "+v.short(1).String(),
			"COPY --from=node:"+v.String()+"-slim /usr/local /opt/node",
			"ENV PATH=/opt/node/bin:$PATH",
			// Its links to a yarn that isn't copied, and its older Corepack. An
			// agent that is a script for Node goes on with the base's.
			"RUN cd /opt/node/bin && rm -f yarn yarnpkg corepack && node --version && npm --version"+
				" && if [ -e "+acpAdapter+" ]; then sed -i --follow-symlinks '1s|/usr/bin/env node|/usr/local/bin/node|' "+acpAdapter+"; fi")
	}
	return []Need{n}
}

// node are the versions to try; none: the base's own does.
func (p *project) node() []version {
	pkgs := p.packages()
	var all, near []limits
	depth := -1
	for _, pkg := range pkgs {
		if ls := parseLimits(pkg.Engines["node"], npm); ls != nil {
			all = append(all, ls)
			if depth < 0 {
				depth = pkg.depth
			}
			if pkg.depth == depth {
				near = append(near, ls)
			}
		}
	}
	base := allows(near, nodeBase)
	pins := append(p.nodeFiles(), p.pinned("nodejs", "node")...)
	for _, pkg := range pkgs {
		pins = appendPin(pins, pkg.Volta["node"], pkg.depth)
	}
	for _, at := range byDepth(pins) {
		line := at.v.short(1)
		if len(all) > 0 && !slices.ContainsFunc(all, func(ls limits) bool { return ls.allow(line.newest()) }) {
			continue // older than what the project asks for by now
		}
		// A project that says that it runs on the base's needs no other. An
		// old one says so of all that would come (>=12).
		if line == nodeBase.short(1) && base || len(near) > 0 && base && line.part[0] >= 20 {
			return nil
		}
		return []version{line}
	}
	if len(near) > 0 {
		if base {
			return nil
		}
		for _, ls := range near {
			for _, v := range ls.exact() {
				return []version{v, v.short(1)}
			}
		}
		if i := slices.IndexFunc(nodeKnown, func(v version) bool { return allAllow(near, v) }); i >= 0 {
			return []version{nodeKnown[i]}
		}
		return nil
	}
	// The base's runs what 20 and 22 did; what an older one ran often not.
	if in := p.inBase(nodeImageRE); len(in) > 0 && in[0].depth <= 1 {
		if line := in[0].v.short(1); line.part[0] <= 18 || line.part[0] > nodeBase.part[0] {
			return []version{line}
		}
	}
	return nil
}

// nodeFiles are the pins of .nvmrc and .node-version.
func (p *project) nodeFiles() []pin {
	pins := p.versionFiles(".nvmrc", ".node-version")
	for _, f := range p.all(".nvmrc", ".node-version") {
		if v, ok := nodeNames[strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f.text)), "lts/")]; ok {
			pins = append(pins, pin{v: v, depth: f.depth})
		}
	}
	return byDepth(pins)
}

// The last version of each line of the package managers.
var (
	pnpms = []version{ver(10, 34, 10), ver(12, 30, 1), ver(11, 29, 1), ver(9, 15, 9), ver(8, 15, 9), ver(7, 33, 7)}
	bun   = ver(1, 5, 0)
)

var pnpmLockRE = regexp.MustCompile(`(?m)^lockfileVersion: ['"]?(\d+)`)

// nodeTools are the package managers that the base's Corepack can't bring by
// itself at their first use. It can where package.json names the version, and
// knows of a yarn for the others; it needs Node 22.
func nodeTools(p *project) []Need {
	old := false
	if want := p.node(); want != nil {
		old = want[0].part[0] < 22
	}
	managers := map[string]version{}
	for _, dir := range p.packageDirs() {
		name, v := p.manager(dir)
		if name == "" || managers[name].named > 0 || name != "bun" && !old && v.named > 0 {
			continue
		}
		switch name {
		case "pnpm":
			if v.named == 0 {
				v = p.pnpmFor(dir)
			}
		case "yarn":
			lock, _ := p.at(dir, "yarn.lock")
			settings, _ := p.above(dir, ".yarnrc.yml")
			switch berry := strings.Contains(lock, "\n__metadata:"); {
			case strings.Contains(settings, "yarnPath:") || !berry && v.part[0] < 2:
				if !old {
					continue
				}
				v = ver(1, 22, 22) // hands over to the one in the project
			case v.named == 0:
				v = ver(4, 19, 0)
			}
		case "bun":
			if v.named < 3 {
				v = bun
			}
		default:
			continue
		}
		managers[name] = v
	}
	var ns []Need
	for _, name := range []string{"pnpm", "yarn", "bun"} {
		v, ok := managers[name]
		if !ok {
			continue
		}
		of := name
		if name == "yarn" && v.part[0] > 1 {
			of = "@yarnpkg/cli-dist"
		}
		n := Need{MB: 5}
		if name == "bun" {
			n.MB = 35
		}
		n.try(name+" "+v.short(1).String(), "RUN npm install -g --force "+of+"@"+v.String()+" && "+name+" --version")
		ns = append(ns, n)
	}
	return ns
}

// packageDirs are the directories with a package.json or a lock file.
func (p *project) packageDirs() []string {
	var dirs []string
	for _, f := range p.all("package.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb") {
		if !slices.Contains(dirs, f.dir) {
			dirs = append(dirs, f.dir)
		}
	}
	return dirs
}

var managerRE = regexp.MustCompile(`^(npm|pnpm|yarn|bun)@(\d+\.\d+\.\d+)`)

// manager is the package manager of a directory and the version it is to have:
// what package.json names, there or above, or the one whose lock file lies
// there. npm's comes first where there are several: the base has it.
func (p *project) manager(dir string) (string, version) {
	for at := dir; ; at = path.Dir(at) {
		for _, pkg := range p.packages() {
			if pkg.dir != at {
				continue
			}
			if m := managerRE.FindStringSubmatch(pkg.PackageManager); m != nil {
				v, _ := parseVersion(m[2])
				return m[1], v
			}
			var one struct{ Name, Version string }
			if json.Unmarshal(pkg.DevEngines.PackageManager, &one) == nil && one.Name != "" {
				if m := managerRE.FindStringSubmatch(one.Name + "@" + one.Version); m != nil {
					v, _ := parseVersion(m[2])
					return m[1], v
				}
			}
		}
		if at == "." {
			break
		}
	}
	for _, lock := range []struct{ file, name string }{{"package-lock.json", "npm"}, {"npm-shrinkwrap.json", "npm"},
		{"pnpm-lock.yaml", "pnpm"}, {"yarn.lock", "yarn"}, {"bun.lock", "bun"}, {"bun.lockb", "bun"}} {
		if _, ok := p.at(dir, lock.file); ok {
			return lock.name, version{}
		}
	}
	return "", version{}
}

// pnpmFor is a pnpm that reads a directory's lock file as it is: the newest
// ones refuse what older ones wrote, or did.
func (p *project) pnpmFor(dir string) version {
	for _, pkg := range p.packages() {
		if ls := parseLimits(pkg.Engines["pnpm"], npm); pkg.dir == dir && ls != nil {
			for _, v := range pnpms {
				if ls.allow(v) {
					return v
				}
			}
		}
	}
	lock, _ := p.at(dir, "pnpm-lock.yaml")
	if m := pnpmLockRE.FindStringSubmatch(lock[:min(len(lock), 1000)]); m != nil {
		switch v, _ := parseVersion(m[1]); {
		case v.part[0] == 5:
			return ver(7, 33, 7)
		case v.part[0] == 6:
			return ver(8, 15, 9)
		}
	}
	return pnpms[0]
}
