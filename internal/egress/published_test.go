package egress

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// stored makes a module's zip with a file that is in it uncompressed, as
// the go command's tools leave the small ones.
func stored(t *testing.T, name, content string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, content)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A file that a public registry serves to everyone goes to the sandbox byte
// for byte, a value of the user's in it or not: pip and go check its hash,
// and a mask or a cut there would tell the sandbox which public text is the
// secret. Everything else from a registry is masked or cut as before.
func TestPublishedFiles(t *testing.T) {
	example := strings.Join([]string{"correct", "horse", "battery", "staple"}, " ") // healthchecks/healthchecks: a test's password, and argon2-cffi's README
	author, project := "u@"+"gogs.io", "foundation@"+"djangoproject.com"            // go-gitea/gitea: .mailmap; django/djangoproject.com: a template
	token, version := testkit.GitHub(81), "8.1.4.1"
	metadata := "Metadata-Version: 2.4\nName: argon2-cffi\n\n>>> ph.hash(\"" + example + "\")\n"
	zipped := stored(t, "gopkg.in/ini.v1@v1.67.0/README.md", "Maintainer: "+author+"\n")
	for _, c := range []struct {
		name, host, path string
		status           int
		typ, body        string
		header           map[string]string
		same             bool // else masked or cut
	}{
		{name: "PyPI: a package's metadata", host: "files.pythonhosted.org", path: "/packages/4f/d3/argon2_cffi-25.1.0-py3-none-any.whl.metadata",
			typ: "binary/octet-stream", body: metadata, same: true},
		{name: "PyPI: an author's address", host: "files.pythonhosted.org", path: "/packages/aa/bb/Django-5.2.tar.gz.metadata",
			typ: "binary/octet-stream", body: "Metadata-Version: 2.4\nAuthor-email: Django Software Foundation <" + project + ">\n", same: true},
		{name: "Go: a module", host: "proxy.golang.org", path: "/gopkg.in/ini.v1/@v/v1.67.0.zip", typ: "application/zip", body: zipped, same: true},
		{name: "Go: a part of a module", host: "proxy.golang.org", path: "/gopkg.in/ini.v1/@v/v1.67.0.zip", status: http.StatusPartialContent,
			typ: "application/zip", body: zipped[30:], header: map[string]string{"Range": "bytes=30-"}, same: true},
		{name: "Go: a module's go.mod", host: "proxy.golang.org", path: "/gopkg.in/ini.v1/@v/v1.67.0.mod", typ: "text/plain; charset=UTF-8",
			body: "module gopkg.in/ini.v1 // " + author + "\n", same: true},
		// codetriage/codetriage: a version of Rails was a known address, and Bundler checks the list's Repr-Digest.
		{name: "RubyGems: the list of versions", host: "index.rubygems.org", path: "/versions", typ: "text/plain; charset=utf-8",
			body: "---\nrails 8.1.4.0," + version + " 419d8a97f5fa53e83192b142e0fd648b\n", same: true},
		{name: "Maven: a pom", host: "repo.maven.apache.org", path: "/maven2/org/x/x/1.0/x-1.0.pom", typ: "text/xml", body: "<project><email>" + author + "</email></project>", same: true},
		// A secret that got into a published file is out: the sandbox's own
		// download of it shows no more than anybody's.
		{name: "a token somebody published", host: "files.pythonhosted.org", path: "/packages/aa/cc/x-1.0.tar", typ: "application/x-tar", body: "TOKEN=" + token + "\n", same: true},

		// Documents a registry writes for the request: npm and pip read them without a hash.
		{name: "PyPI: the index", host: "pypi.org", path: "/pypi/argon2-cffi/json", typ: "application/json", body: `{"description":"` + example + `"}`},
		{name: "npm: a packument", host: "registry.npmjs.org", path: "/x", typ: "application/json", body: `{"maintainers":[{"email":"` + author + `"}]}`},
		// A registry of the user's own may hold their packages.
		{name: "the company's registry: an archive", host: "artifacts.corp.example", path: "/x/@v/v1.0.0.zip", typ: "application/zip", body: zipped},
		{name: "the company's registry: text", host: "artifacts.corp.example", path: "/x-1.0.whl.metadata", typ: "binary/octet-stream", body: metadata},
		{name: "a look-alike", host: "files.pythonhosted.org.test", path: "/packages/x.whl.metadata", typ: "text/plain", body: metadata},
		// Not what everyone gets.
		{name: "with credentials", host: "files.pythonhosted.org", path: "/packages/x.whl.metadata", typ: "binary/octet-stream", body: metadata,
			header: map[string]string{"Authorization": "Basic " + testkit.Entropy(24, 82)}},
		{name: "with a cookie", host: "proxy.golang.org", path: "/x/@v/v1.0.0.zip", typ: "application/zip", body: zipped, header: map[string]string{"Cookie": "s=" + testkit.Entropy(24, 83)}},
		{name: "with a query", host: "files.pythonhosted.org", path: "/packages/x.whl.metadata?for=me", typ: "binary/octet-stream", body: metadata},
		{name: "an error page", host: "files.pythonhosted.org", path: "/packages/nothing", status: http.StatusNotFound, typ: "text/plain", body: "no such file, " + example + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "files.pythonhosted.org:*", "pypi.org:*", "proxy.golang.org:*", "repo.maven.apache.org:*", "index.rubygems.org:*",
				"registry.npmjs.org:*", "artifacts.corp.example:*"}, Registries: []string{"artifacts.corp.example"}}, nil)
			for v, typ := range map[string]marker.Type{example: marker.Password, author: marker.Email, project: marker.Email, token: marker.Token, version: marker.IP} {
				if _, err := w.store.Register(v, typ, store.Origin{Source: store.SourceFile, Ref: "a file of the repository"}); err != nil {
					t.Fatal(err)
				}
			}
			up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
				rw.Header().Set("Content-Type", c.typ)
				if c.status != 0 {
					rw.WriteHeader(c.status)
				}
				io.WriteString(rw, c.body)
			})
			resp, body, err := w.get(endpoint("https", c.host, up, c.path), c.header)
			if c.same {
				if err != nil || body != c.body {
					t.Errorf("the file isn't the one that was published: %v, %q", err, body)
				}
				return
			}
			for _, v := range []string{example, author} {
				if strings.Contains(body, v) {
					t.Errorf("a known value reached the sandbox in clear (%v, %v): %q", resp, err, body)
				}
			}
		})
	}
}
