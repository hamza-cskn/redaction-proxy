package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"redactproxy/internal/detect"
)

func TestOwnNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "elixir-boilerplate")
	for name, text := range map[string]string{
		"go.mod":              "module github.com/acme/orders-api/v2 // the API\n\ngo 1.24\n",
		"package.json":        `{"author": {"name": "Jane"}, "name": "@acme/order-front", "version": "1.0.0"}`,
		"composer.json":       "{broken",
		"pyproject.toml":      "[build-system]\nname = \"other\"\n\n[project]\nversion = \"1\"\nname = \"order-worker\"\n",
		"Cargo.toml":          "[workspace]\n\n[package]\nname = \"order_core\"\n\n[dependencies]\nname = \"serde\"\n",
		"mix.exs":             "  def project do\n    [\n      app: :elixir_boilerplate,\n",
		"settings.gradle.kts": "rootProject.name = \"order-batch\"\n",
		"Order.Web.csproj":    "<Project/>",
		"README.md":           "name = \"readme\"\n",
		".env":                "SESSION_KEY=elixir_boilerplate\nDB_PASSWORD=orders-api\nADMIN_PASSWORD=Kx7mPq2vLs9d\n",
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := OwnNames(dir)
	slices.Sort(got)
	want := []string{"Order.Web", "elixir-boilerplate", "elixir_boilerplate", "order-batch", "order-front", "order-worker", "order_core", "orders-api"}
	if !slices.Equal(got, want) {
		t.Errorf("names %q\n want %q", got, want)
	}
	// The project's name is declared under no name, or it was a marker wherever it stands.
	found, err := Dir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Key != "ADMIN_PASSWORD" {
		t.Errorf("%d values found: %+v", len(found), found)
	}
	if own := detect.NewOwnNames(append(got, "x", "app", "secrets", "Kx7mPq2vLs9d")); len(own) != 7 {
		t.Errorf("counted as names: %v", own)
	}
}
