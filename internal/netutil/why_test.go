package netutil

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// What programs say when a host is not reached, each as it was printed. The
// host is named and the reason is in plain words.
func TestUnreached(t *testing.T) {
	// The end of what Docker printed of deploy/opencode.Dockerfile, built
	// with --network none, shortened.
	const noNetwork = `#6 9.067 W: Failed to fetch http://deb.debian.org/debian-security/dists/bookworm-security/InRelease  Temporary failure resolving 'deb.debian.org'
#6 9.070 W: Some index files failed to download. They have been ignored, or old ones used instead.
#6 9.198 E: Package 'ca-certificates' has no installation candidate
#6 9.198 E: Unable to locate package curl
#6 ERROR: process "/bin/sh -c apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl     && cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt" did not complete successfully: exit code: 100
------
 > [fetch  2/11] RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem     apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl     && cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt:
9.198 E: Package 'ca-certificates' has no installation candidate
9.198 E: Unable to locate package curl
------
opencode.Dockerfile:14
--------------------
  14 | >>> RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem \
  15 | >>>     apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl \
  16 | >>>     && cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt
  18 |     WORKDIR /fetch
--------------------
ERROR: failed to build: failed to solve: process "/bin/sh -c apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl     && cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt" did not complete successfully: exit code: 100`
	const name, silent, refused, certificate, stopped, cut = "isn't found", "doesn't answer", "connection is refused", "certificate", "something on the way refuses", "was cut"
	for said, want := range map[string][2]string{
		// apt and apk, in a container with no way out.
		"#5 9.795 W: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease  Could not resolve 'deb.debian.org'\n#5 9.809 Reading package lists...\n#5 9.825 E: Unable to locate package tree": {"deb.debian.org", name},
		"0.185 WARNING: fetching https://dl-cdn.alpinelinux.org/alpine/v3.22/community: DNS lookup error\n0.185 ERROR: unable to select packages:\n0.185   git (no such package):":                            {"dl-cdn.alpinelinux.org", name},
		"Could not resolve 'deb.debian.org'":                                                                                                                                              {"deb.debian.org", name},
		"curl: (6) Could not resolve host: nodejs.org":                                                                                                                                    {"nodejs.org", name},
		"curl: (7) Failed to connect to get.helm.sh port 443 after 12 ms: Couldn't connect to server":                                                                                     {"get.helm.sh", refused},
		"curl: (28) Failed to connect to dl.k8s.io port 443 after 130000 ms: Connection timed out":                                                                                        {"dl.k8s.io", silent},
		"curl: (22) The requested URL returned error: 403":                                                                                                                                {"", stopped},
		"curl: (60) SSL certificate problem: self-signed certificate in certificate chain":                                                                                                {"", certificate},
		"npm error code ENOTFOUND\nnpm error network request to https://registry.npmjs.org/x failed, reason: getaddrinfo ENOTFOUND registry.npmjs.org":                                    {"registry.npmjs.org", name},
		`ERROR: failed to do request: Head "https://registry-1.docker.io/v2/library/alpine/manifests/3.22": dial tcp: lookup registry-1.docker.io on 10.0.2.3:53: no such host`:           {"registry-1.docker.io", name},
		`failed to do request: Head "https://registry-1.docker.io/v2/": net/http: TLS handshake timeout`:                                                                                  {"registry-1.docker.io", silent},
		"unexpected status from HEAD request to https://registry-1.docker.io/v2/library/debian/manifests/bookworm-slim: 403 Forbidden":                                                    {"registry-1.docker.io", stopped},
		"dial tcp: lookup pypi.org on 127.0.0.11:53: server misbehaving":                                                                                                                  {"pypi.org", name},
		"read tcp 172.18.0.2:41234->151.101.0.223:443: read: connection reset by peer":                                                                                                    {"", cut},
		"fatal: unable to access 'https://github.com/a/b/': server certificate verification failed. CAfile: /etc/ssl/certs/ca-certificates.crt CRLfile: none":                             {"github.com", certificate},
		"  Certificate verification failed: The certificate is NOT trusted. The certificate issuer is unknown.  Could not handshake: Error in the certificate verification.":              {"", certificate},
		"SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in certificate chain')":                                {"", certificate},
		"#6 9.1 Err:7 http://deb.debian.org/debian bookworm/main amd64 ca-certificates all 20230311\n#6 9.1   Connection timed out [IP: 192.0.2.1 80]\n#6 9.2 Setting up ca-certificates": {"", silent},
		"npm error code UNABLE_TO_VERIFY_LEAF_SIGNATURE\nnpm error request to https://registry.npmjs.org/x failed, reason: unable to verify the first certificate":                        {"registry.npmjs.org", certificate},
		"#6 9.1 curl: (28) Connection timed out\n#6 9.2 Updating certificates in /etc/ssl/certs...\n#6 9.3 0 added, 0 removed; done.":                                                     {"", silent},
		noNetwork: {"deb.debian.org", name},
		// What went wrong was something else.
		"E: Unable to locate package tree":             {"", ""},
		noNetwork[strings.Index(noNetwork, "------"):]: {"", ""},
		`#9 0.331 curl: (22) The requested URL returned error: 500
#9 ERROR: process "/bin/sh -c curl -f --connect-timeout 5 https://example.org/tls:%20x509" did not complete successfully: exit code: 22
 > [2/4] RUN curl -f --connect-timeout 5 https://example.org/tls:%20x509:
   9 | >>> RUN curl -f --connect-timeout 5 https://example.org/tls:%20x509
ERROR: failed to build: failed to solve: process "/bin/sh -c curl -f --connect-timeout 5 https://example.org/tls:%20x509" did not complete successfully: exit code: 22`: {"", ""},
		"integrity mismatch": {"", ""},
		"npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/x": {"", ""},
	} {
		if host, why := Unreached(said); host != want[0] || !strings.Contains(why, want[1]) || (why == "") != (want[1] == "") {
			t.Errorf("%s\n  host %q, %q; want %q, %q", said, host, why, want[0], want[1])
		}
	}
}

// The errors of Go's own connections, made for real where that needs no
// network.
func TestWhyGoErrors(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := closed.Addr().String()
	closed.Close()
	_, err = net.DialTimeout("tcp", addr, time.Second)
	if got := Why(err.Error()); !strings.Contains(got, "connection is refused") {
		t.Errorf("%v: %q", err, got)
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, err = tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{ServerName: "example.com"})
	if got := Why(err.Error()); !strings.Contains(got, "certificate") {
		t.Errorf("%v: %q", err, got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	if got := Why(ctx.Err().Error()); !strings.Contains(got, "doesn't answer") {
		t.Errorf("%v: %q", ctx.Err(), got)
	}
	if got := Why((&net.DNSError{Err: "no such host", Name: "pypi.org", IsNotFound: true}).Error()); !strings.Contains(got, "isn't found") {
		t.Errorf("no such host: %q", got)
	}
}
