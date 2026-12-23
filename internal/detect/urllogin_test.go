package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// The password goes, and the URL stays one that a program can read: its host and its
// path, also where the same password stands beside it as it is, without the escapes of a
// URL, and where a bracket in it made an e-mail address of its end and the host.
func TestURLStaysAURL(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{".env", "DB_PASSWORD=\"kx%jj5/gW8\"\nDATABASE_URL=mysql://root:kx%25jj5%2FgW8@127.0.0.1:33060/test\n",
			"DB_PASSWORD=\"<password>\"\nDATABASE_URL=mysql://root:<password>@127.0.0.1:33060/test\n"},
		{"docker-compose.yml", "      POSTGRES_PASSWORD: Zq7/kP2m@Wv9x\n      DATABASE_URL: postgres://app:Zq7%2FkP2m%40Wv9x@db:5432/shop?sslmode=disable\n",
			"      POSTGRES_PASSWORD: <password>\n      DATABASE_URL: postgres://app:<password>@db:5432/shop?sslmode=disable\n"},
		{".env", "SMTP_PASSWORD=Zq7/kP2m@Wv9x\nMAILER_DSN=smtp://app:Zq7%2FkP2m%40Wv9x@smtp.acme-corp.com:587?encryption=tls\n",
			"SMTP_PASSWORD=<password>\nMAILER_DSN=smtp://app:<password>@smtp.acme-corp.com:587?encryption=tls\n"},
		{"a_test.go", "u, err := url.Parse(\"mysql://bob%2Balice:Zq7%5E%5B%2A%28%29@host:123/foo\")\nwant := \"bob+alice:Zq7^[*()@tcp(host:123)/foo\"\n",
			"u, err := url.Parse(\"mysql://bob%2Balice:<password>@host:123/foo\")\nwant := \"bob+alice:<password>@tcp(host:123)/foo\"\n"},
		{"web_spec.rb", "path = \"/upstream/http%253A%252F%252Fclient%253AZq7kP2mWv9%2540gems.acme-corp.com/names\"\nexpect(x).to eq(\"https://gems.acme-corp.com/names\")\n",
			"path = \"/upstream/http%253A%252F%252Fclient%253A<password>%2540gems.acme-corp.com/names\"\nexpect(x).to eq(\"https://gems.acme-corp.com/names\")\n"},
		{".env", "DATABASE_URL=postgres://app:Kx[9zQ7pR@db.acme-corp.com:5432/shop\n", "DATABASE_URL=postgres://app:<password>@db.acme-corp.com:5432/shop\n"},
		{".env", "DATABASE_URL=postgres://app:Kx(9z,Q7p)R@db.acme-corp.com:5432/shop\n", "DATABASE_URL=postgres://app:<password>@db.acme-corp.com:5432/shop\n"},
		{"settings.py", "DATABASE_URL = \"postgres://app:Kx]9zQ7{pR@db.acme-corp.com:5432/shop\"\n", "DATABASE_URL = \"postgres://app:<password>@db.acme-corp.com:5432/shop\"\n"},
		{"a.txt", "https://acme-corp.com/login?next=https%3A%2F%2Fapp%3AZq7kP2mWv9x%40gems.acme-corp.com%2F&x=1\n", "https://acme-corp.com/login?next=https%3A%2F%2Fapp%3A<password>%40gems.acme-corp.com%2F&x=1\n"},
		{".env", "REDIS_URL=redis://:Kx[9zQ7pR@cache.acme-corp.com:6379/0\n", "REDIS_URL=redis://:<password>@cache.acme-corp.com:6379/0\n"},
		// The host is a secret as well.
		{"docker-compose.yml", "      DATABASE_URL: postgres://app:Zq7%2FkP2m%21x@db1.internal:5432/app\n", "      DATABASE_URL: postgres://app:<password>@<hostname>:5432/app\n"},
		{"config.json", "{\"url\": \"redis://:Zq7%2FkP2m%21x@cache.internal:6379/0\"}\n", "{\"url\": \"redis://:<password>@<hostname>:6379/0\"}\n"},
		{"a.py", "url = 'mongodb://app:Zq7%2FkP2m%21x@db1.internal:27017,db2.internal:27017/app?replicaSet=rs0'\n", "url = 'mongodb://app:<password>@<hostname>:27017,<hostname>:27017/app?replicaSet=rs0'\n"},
		{"a.sh", "git clone https://bot:Zq7%2FkP2m%21x@git.internal/shop.git\n", "git clone https://bot:<password>@<hostname>/shop.git\n"},
	} {
		if got := shownFile(t, c.name, c.text); got != c.want {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
	// An address in brackets behind a URL is still one.
	for _, text := range []string{"[us](https://acme-corp.com)[jo@acme-corp.com]", "(https://acme-corp.com:8080)(jo@acme-corp.com)", "see https://acme-corp.com/a (jo@acme-corp.com)"} {
		if got := redactNamed(t, "a.md", text); strings.Contains(got, "jo@") {
			t.Errorf("%q is shown as %q", text, got)
		}
	}
}

// Left open: a password with escapes in the query of an address takes its whole line, the
// setting's name too, and one in an address that is itself in a query takes both.
func TestURLLeftOpen(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"application.properties", "spring.datasource.url=jdbc:postgresql://db1.internal/app?user=app&password=Zq7%2FkP2m%21x\n",
			"spring.datasource.url=jdbc:postgresql://<hostname>/app?user=app&password=<password>\n"},
		{"a.py", "get('https://acme-corp.com/login?next=postgres%3A%2F%2Fapp%3AZq7kP2mRw9x%40db1.internal%2Fapp')\n",
			"get('https://acme-corp.com/login?next=postgres%3A%2F%2Fapp%3A<password>%40<hostname>%2Fapp')\n"},
	} {
		got := shownFile(t, c.name, c.text)
		testkit.Check(t, testkit.Wrong, got == c.want, "%s: %q is shown as %q", c.name, c.text, got)
	}
	// One password has two markers when a URL has it in escapes: a database in the sandbox
	// that got the first doesn't let in who comes with the second.
	got := redactNamed(t, "docker-compose.yml", "      POSTGRES_PASSWORD: Zq7/kP2m@Wv9x\n      DATABASE_URL: postgres://app:Zq7%2FkP2m%40Wv9x@db:5432/shop\n")
	ms := marker.FindAll(got)
	testkit.Check(t, testkit.Wrong, len(ms) == 2 && ms[0].ID == ms[1].ID, "%q", got)
}
