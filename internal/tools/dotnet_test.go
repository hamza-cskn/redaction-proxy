package tools

import "testing"

func TestDotnet(t *testing.T) {
	const sdk = "mcr.microsoft.com/dotnet/sdk:"
	proj := func(framework string) string {
		return "\ufeff<Project Sdk=\"Microsoft.NET.Sdk.Web\">\n    <TargetFramework>" + framework + "</TargetFramework>\n</Project>\n"
	}
	check(t, []found{
		{"dotnet/eShop", tree{"global.json": `{"sdk": {"version": "11.0.100", "rollForward": "latestFeature", "allowPrerelease": false}}`, "src/Web/Web.csproj": proj("net11.0")}, sdk + "11.0"},
		{"jellyfin/jellyfin", tree{"global.json": `{"sdk": {"version": "10.0.0", "rollForward": "latestMinor"}}`, "Jellyfin.Server/Jellyfin.Server.csproj": proj("net10.0")}, sdk + "10.0 | " + sdk + "11.0"},
		{"davidfowl/TodoApi", tree{"Todo.Api/Todo.Api.csproj": proj("net9.0"), ".devcontainer/devcontainer.json": `{"image": "mcr.microsoft.com/dotnet/sdk:8.0"}`}, sdk + "9.0 | " + sdk + "11.0"},
		{"kgrzybek/modular-monolith-with-ddd", tree{"src/Directory.Build.props": proj("net8.0"), "src/API/API.csproj": "<Project/>"}, sdk + "8.0 | " + sdk + "11.0"},
		{"an SDK of its own patches", tree{"global.json": `{"sdk": {"version": "9.0.304"}}`, "a.csproj": proj("net9.0")}, sdk + "9.0.304 | " + sdk + "9.0 | " + sdk + "11.0"},
		{"several frameworks", tree{"a.csproj": "<TargetFrameworks>net8.0;net10.0;netstandard2.0</TargetFrameworks>"}, sdk + "10.0 | " + sdk + "11.0"},
		{"none", tree{"a.csproj": "<Project/>"}, sdk + "10.0 | " + sdk + "11.0"},
		// jhipster: a page's texts, in a language's directory.
		{"another global.json", tree{"package.json": "{}", "i18n/en/global.json": `{"global": {"title": "Sample"}}`}, ""},
	})
}
