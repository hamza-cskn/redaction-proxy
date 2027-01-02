package fsproj

import "redactproxy/internal/detect"

// File is what the sandbox has of a file of the workspace.
type File struct {
	Real string // its path there
	Why  string // why the sandbox doesn't have it; "": it does, by what follows
	Proj string // its path in the projection
	// Was is what the file holds, as a text, and Is what the sandbox reads in its place,
	// but for a key or certificate that it has a stand-in of: that is its marker here. Of a
	// link they say where it leads, and of a binary file they are its bytes.
	Was, Is      []byte
	Link, Binary bool
	Profile      detect.Profile // how it was searched
}

// Files returns the files that the projector looked at, by their path. Those that git
// ignores, and those in a directory of packages or of a cache, aren't among them. What is
// in them is the projector's own, and nobody may change it.
func (p *Projector) Files() []File {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := map[string]File{}
	for f, why := range p.undoneBefore {
		all[f] = File{Real: f, Why: why[0] + ": " + why[1]}
	}
	for f, why := range p.Withheld {
		all[f] = File{Real: f, Why: why}
	}
	for f, e := range p.byReal {
		all[f] = File{Real: f, Proj: e.proj, Was: e.r0, Is: e.p0, Link: e.kind == kindLink, Binary: e.kind == kindBinary, Profile: p.profile(f)}
	}
	files := make([]File, 0, len(all))
	for _, f := range sortedKeys(all) {
		files = append(files, all[f])
	}
	return files
}
