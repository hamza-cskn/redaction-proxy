package launch

import "testing"

// The settings of a project's tests are no secrets that the launcher declares; a .env is,
// wherever it stands.
func TestSettingsOfTests(t *testing.T) {
	for source, want := range map[string]bool{
		"Shop.Tests/appsettings.json": true, "tests/Web/appsettings.Development.json": true, "src/test/resources/appsettings.json": true,
		"appsettings.json": false, "src/Shop/appsettings.Test.json": false, "tests/.env": false, "tests/secrets.json": false, "tests/data/.env.test": false,
		"deploy/test/appsettings.json": false,
	} {
		if got := testSettings(source); got != want {
			t.Errorf("testSettings(%s) = %v", source, got)
		}
	}
}
