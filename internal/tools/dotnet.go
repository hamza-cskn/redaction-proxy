package tools

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	frameworkRE   = regexp.MustCompile(`<\w*TargetFramework\w*[^>]*>([^<]+)<`)
	netRE         = regexp.MustCompile(`\bnet(?:coreapp)?(\d{1,2}\.\d)\b`)
	dotnetImageRE = regexp.MustCompile(`^(?:sdk|aspnet|runtime|dotnet):(?:\d+-)?(\d+\.\d)`)
)

var dotnetNewest = ver(11, 0)

// dotnet is the SDK that global.json asks for, or the one for the newest
// framework that a project of it is built for: an SDK builds for older ones.
func dotnet(p *project) []Need {
	sdk, exact, any := p.globalJSON()
	if !p.has("*.csproj") && sdk.named == 0 && len(p.pinned("dotnet", "dotnet-core")) == 0 {
		return nil
	}
	var built []version
	for _, f := range p.all("*.csproj", "Directory.Build.props") {
		for _, m := range frameworkRE.FindAllStringSubmatch(f.text, -1) {
			for _, n := range netRE.FindAllStringSubmatch(m[1], -1) {
				if v, ok := parseVersion(n[1]); ok {
					built = append(built, v)
				}
			}
		}
	}
	if len(built) == 0 {
		built = versionsOf(append(p.pinned("dotnet", "dotnet-core"), p.inBase(dotnetImageRE)...))
	}
	want := highest(built).short(2)
	if sdk.named > 0 && (!any || sdk.short(2).compare(want) > 0) {
		want = sdk.short(2)
	}
	if want.named < 2 {
		want = ver(10, 0) // the latest with long term support
	}
	var tags []version
	if exact && sdk.named == 3 {
		tags = append(tags, sdk)
	}
	n := Need{MB: 360, of: "dotnet"}
	for _, v := range append(tags, nearestTo(want, dotnetNewest)...) {
		n.try(".NET "+v.short(2).String(),
			"COPY --from=mcr.microsoft.com/dotnet/sdk:"+v.String()+" /usr/share/dotnet /usr/share/dotnet",
			// Tests and tools built for an older .NET run on this one.
			"ENV DOTNET_ROOT=/usr/share/dotnet DOTNET_ROLL_FORWARD=Major DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 PATH=/usr/share/dotnet:$PATH:"+home+"/.dotnet/tools",
			"RUN "+apt("libicu72")+" && dotnet --version")
	}
	return []Need{n}
}

// globalJSON is the SDK's version in the global.json nearest to the root,
// whether only that one's own patches do for it, and whether any newer one
// does.
func (p *project) globalJSON() (sdk version, exact, any bool) {
	for _, f := range p.all("global.json") {
		var g struct {
			SDK struct{ Version, RollForward string }
		}
		// Visual Studio puts a byte order mark in front.
		if json.Unmarshal([]byte(strings.TrimPrefix(f.text, "\ufeff")), &g) != nil {
			continue
		}
		v, ok := parseVersion(g.SDK.Version)
		if !ok || v.named < 2 {
			continue
		}
		switch strings.ToLower(g.SDK.RollForward) {
		case "major", "latestmajor":
			return v, false, true
		case "feature", "minor", "latestfeature", "latestminor":
			return v, false, false
		}
		return v, true, false
	}
	return version{}, false, true
}
