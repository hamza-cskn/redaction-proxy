package tools

import "regexp"

var (
	goLineRE  = regexp.MustCompile(`(?m)^(?:go\s+|toolchain\s+go)(\d+\.\d+(?:\.\d+)?)`)
	goImageRE = regexp.MustCompile(`^(?:golang|go):(?:\d+(?:\.\d+)*-)?(\d+\.\d+(?:\.\d+)?)`)
)

// The version in a go.mod from before 1.21 is that of the language, not of the
// Go to use, and a dependency may ask for more than it. Images of those hold
// programs that need Alpine, too.
var goFirst, goUsual, goNewest = ver(1, 21), ver(1, 26), ver(1, 27)

// golang is the Go of go.mod: the highest that one names, or a pin or the
// project's Dockerfile. What asks for a newer patch gets it itself, by
// GOTOOLCHAIN, from Go's own proxy.
func golang(p *project) *Need {
	if !p.has("go.mod", "go.work") && !p.codeAlone(".go") && len(p.pinned("golang", "go")) == 0 {
		return nil
	}
	all := versionsOf(append(append(p.pinned("golang", "go"), p.versionFiles(".go-version")...), p.inBase(goImageRE)...))
	for _, f := range p.all("go.mod", "go.work") {
		for _, m := range goLineRE.FindAllStringSubmatch(f.text, -1) {
			if v, ok := parseVersion(m[1]); ok {
				all = append(all, v)
			}
		}
	}
	named := highest(all).short(2)
	if named.named < 2 || named.compare(goFirst) < 0 {
		named = goUsual
	}
	n := &Need{MB: 80, of: "go"}
	for _, v := range nearestTo(named, goNewest) {
		// The image is for Alpine, and Go in it for any Linux: it needs no
		// library. It is a quarter of the one for Debian.
		image := "golang:" + v.String() + "-alpine"
		n.try("Go "+v.String(),
			"COPY --from="+image+" /usr/local/go /usr/local/go",
			"ENV PATH=/usr/local/go/bin:$PATH:"+home+"/go/bin",
			"RUN go version")
	}
	return n
}
