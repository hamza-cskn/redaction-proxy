package egress

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The signatures AWS publishes: the first three from its Signature Version
// 4 test suite (get-vanilla, post-vanilla, get-vanilla-query-order-key-case),
// then the examples of the IAM and S3 documentation, the last a presigned
// URL.
func TestSigV4PublishedSignatures(t *testing.T) {
	const suite, docs = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	empty := sha256Hex(nil)
	for _, c := range []struct {
		name, secret, method, path, query string
		sc                                sigV4Scope
		time                              string
		headers                           map[string]string
		payload, want                     string
	}{
		{"get-vanilla", suite, "GET", "/", "", sigV4Scope{"20150830", "us-east-1", "service"}, "20150830T123600Z",
			map[string]string{"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, empty,
			"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"post-vanilla", suite, "POST", "/", "", sigV4Scope{"20150830", "us-east-1", "service"}, "20150830T123600Z",
			map[string]string{"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, empty,
			"5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{"get-vanilla-query-order-key-case", suite, "GET", "/", "Param2=value2&Param1=value1", sigV4Scope{"20150830", "us-east-1", "service"}, "20150830T123600Z",
			map[string]string{"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, empty,
			"b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"iam ListUsers", suite, "GET", "/", "Action=ListUsers&Version=2010-05-08", sigV4Scope{"20150830", "us-east-1", "iam"}, "20150830T123600Z",
			map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8", "host": "iam.amazonaws.com", "x-amz-date": "20150830T123600Z"}, empty,
			"5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"},
		{"s3 GET object", docs, "GET", "/test.txt", "", sigV4Scope{"20130524", "us-east-1", "s3"}, "20130524T000000Z",
			map[string]string{"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"}, empty,
			"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"s3 presigned", docs, "GET", "/test.txt",
			"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host",
			sigV4Scope{"20130524", "us-east-1", "s3"}, "20130524T000000Z",
			map[string]string{"host": "examplebucket.s3.amazonaws.com"}, sigV4Unsigned,
			"aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"},
		// A name that begins another's sorts first, whatever follows it.
		{"query names, one the start of another", suite, "GET", "/", "Tag.1=b&Tag=a&Tag-2=c", sigV4Scope{"20150830", "us-east-1", "service"}, "20150830T123600Z",
			map[string]string{"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, empty,
			refSignature(suite, "20150830/us-east-1/service", "20150830T123600Z",
				"GET\n/\nTag=a&Tag-2=c&Tag.1=b\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n"+empty)},
	} {
		var signed []string
		for k := range c.headers {
			signed = append(signed, k)
		}
		sort.Strings(signed)
		canonical, ok := sigV4Canonical(c.method, c.path, sigV4Params(c.query), signed, func(n string) (string, bool) { v, ok := c.headers[n]; return v, ok }, c.payload)
		if got := sigV4Sign(c.secret, c.sc, c.time, canonical); !ok || got != c.want {
			t.Errorf("%s: signature %s, want %s\n%s", c.name, got, c.want, canonical)
		}
	}
}

// What follows signs and checks with an implementation of its own, kept
// apart from the proxy's: the sandbox's client and the fake AWS.

func refHMAC(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	io.WriteString(m, s)
	return m.Sum(nil)
}

func refHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// refSign signs a request whose path and query are in canonical encoding
// already. scope is day/region/service.
func refSign(secret, scope, time, method, path, query string, headers map[string]string, payload string) (sig, signed string) {
	var names []string
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var qs []string
	for _, p := range strings.Split(query, "&") {
		if p != "" && !strings.HasPrefix(p, "X-Amz-Signature=") {
			qs = append(qs, p)
		}
	}
	sort.Strings(qs)
	c := method + "\n" + path + "\n" + strings.Join(qs, "&") + "\n"
	for _, n := range names {
		c += n + ":" + headers[n] + "\n"
	}
	signed = strings.Join(names, ";")
	c += "\n" + signed + "\n" + payload
	return refSignature(secret, scope, time, c), signed
}

// refSignature signs a canonical request.
func refSignature(secret, scope, time, canonical string) string {
	k := []byte("AWS4" + secret)
	for _, part := range append(strings.Split(scope, "/"), "aws4_request") {
		k = refHMAC(k, part)
	}
	return hex.EncodeToString(refHMAC(k, "AWS4-HMAC-SHA256\n"+time+"\n"+scope+"/aws4_request\n"+refHash(canonical)))
}

const awsTime = "20261129T101500Z"

// awsCall sends a request signed as an AWS client signs it, with whatever
// the sandbox has for a key: the headers given, the host, the date, and
// the token if there is one.
func awsCall(w *world, method, rawURL, body, keyID, secret, token, scope string, headers map[string]string) (*http.Response, string) {
	w.t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		w.t.Fatal(err)
	}
	signed := map[string]string{"host": u.Host, "x-amz-date": awsTime}
	send := map[string]string{"X-Amz-Date": awsTime}
	if token != "" {
		signed["x-amz-security-token"], send["X-Amz-Security-Token"] = token, token
	}
	for k, v := range headers {
		signed[strings.ToLower(k)], send[k] = v, v
	}
	payload := refHash(body)
	if v := headers["X-Amz-Content-Sha256"]; v != "" {
		payload = v
	}
	sig, names := refSign(secret, scope, awsTime, method, u.EscapedPath(), u.RawQuery, signed, payload)
	send["Authorization"] = "AWS4-HMAC-SHA256 Credential=" + keyID + "/" + scope + "/aws4_request, SignedHeaders=" + names + ", Signature=" + sig
	resp, text, err := w.do(method, rawURL, send, body)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp, text
}

// fakeAWS answers a request signed by keyID with secret (and token, if the
// key has one) as AWS's STS would, and any other with 403. The path must
// be in canonical encoding.
func fakeAWS(keyID, secret, token, answer string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		deny := func(why string) {
			rw.Header().Set("Content-Type", "text/xml")
			rw.WriteHeader(http.StatusForbidden)
			io.WriteString(rw, "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>"+why+"</Message></Error></ErrorResponse>")
		}
		q := r.URL.Query()
		credential, names, sig := q.Get("X-Amz-Credential"), q.Get("X-Amz-SignedHeaders"), q.Get("X-Amz-Signature")
		time, gotToken, payload := q.Get("X-Amz-Date"), q.Get("X-Amz-Security-Token"), "UNSIGNED-PAYLOAD"
		if auth := r.Header.Get("Authorization"); auth != "" {
			for _, f := range strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ", ") {
				k, v, _ := strings.Cut(f, "=")
				switch k {
				case "Credential":
					credential = v
				case "SignedHeaders":
					names = v
				case "Signature":
					sig = v
				}
			}
			time, gotToken, payload = r.Header.Get("X-Amz-Date"), r.Header.Get("X-Amz-Security-Token"), refHash(string(body))
			if v := r.Header.Get("X-Amz-Content-Sha256"); v != "" && v != payload {
				deny("the payload hash is not the body's")
				return
			}
		}
		id, scope, _ := strings.Cut(strings.TrimSuffix(credential, "/aws4_request"), "/")
		if id != keyID || gotToken != token {
			deny("key " + id + " token " + gotToken)
			return
		}
		headers := map[string]string{}
		for _, n := range strings.Split(names, ";") {
			switch n {
			case "host":
				headers[n] = r.Host
			case "content-length":
				headers[n] = strconv.FormatInt(r.ContentLength, 10)
			default:
				headers[n] = r.Header.Get(n)
			}
		}
		if want, _ := refSign(secret, scope, time, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, headers, payload); want != sig {
			deny("signature")
			return
		}
		rw.Header().Set("Content-Type", "text/xml")
		io.WriteString(rw, answer)
	}
}

const callerIdentity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>` +
	`<Arn>arn:aws:iam::123456789012:user/dev</Arn><UserId>AIDAQ7XPLMNB4TR2WZ5K</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`

var awsPolicy = gateway.PolicyConfig{Allow: []string{"*.amazonaws.com:*", "*.test:*"}}

// awsKey registers a signing key as scrubbing a credential file does and
// pairs its parts. It returns the markers the sandbox holds.
type awsKey struct{ id, secret, token, idMk, secretMk, tokenMk, secretID string }

func newAWSKey(w *world, seed uint64, session, mounted bool) awsKey {
	k := awsKey{id: "AKIAQ7XPLMNB4T" + testkit.Entropy(6, seed), secret: testkit.Entropy(40, seed+1)}
	k.id = strings.ToUpper(k.id)
	o := store.Origin{Source: store.SourceFile, Ref: "/home/sandbox/.aws/credentials"}
	k.idMk, _ = w.store.Register(k.id, marker.APIKey, store.Origin{Source: o.Source, Ref: o.Ref, Rule: "aws-access-key-id"})
	k.secretMk, _ = w.store.Register(k.secret, marker.APIKey, o)
	p := store.KeyPair{KeyID: marker.FindAll(k.idMk)[0].ID, Secret: marker.FindAll(k.secretMk)[0].ID, Ref: o.Ref, Mounted: mounted}
	if session {
		k.token = testkit.Entropy(200, seed+2)
		k.tokenMk, _ = w.store.Register(k.token, marker.Token, o)
		p.Token = marker.FindAll(k.tokenMk)[0].ID
	}
	k.secretID = p.Secret
	w.store.AddKeyPair(p)
	return k
}

const stsScope = "20261129/us-east-1/sts"

// A request the sandbox signs with the markers of a mounted key reaches
// AWS signed with the key itself: the key ID and the session token put
// back, the signature made again. Nobody is asked.
func TestSigV4SignedAgain(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 10, true, true)
	up := w.serve(true, fakeAWS(k.id, k.secret, k.token, callerIdentity))
	sts := endpoint("https", "sts.us-east-1.amazonaws.com", up, "/")
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
	resp, body := awsCall(w, "POST", sts, "Action=GetCallerIdentity&Version=2011-06-15", k.idMk, k.secretMk, k.tokenMk, stsScope, form)
	if resp.StatusCode != 200 || !strings.Contains(body, "arn:aws:iam::123456789012:user/dev") {
		t.Fatalf("status %d: %s\n%s", resp.StatusCode, body, w.logs)
	}
	if len(w.store.Pending()) != 0 {
		t.Fatalf("the user was asked: %+v", w.store.Pending())
	}
	// A path and a query, as a REST service takes them.
	resp, body = awsCall(w, "GET", endpoint("https", "eks.us-east-1.amazonaws.com", w.serve(true, fakeAWS(k.id, k.secret, k.token, "{}")), "/clusters/prod?a=b%20c&A=1"), "",
		k.idMk, k.secretMk, k.tokenMk, "20261129/us-east-1/eks", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("path and query: status %d: %s", resp.StatusCode, body)
	}
	testkit.AssertNoLeak(t, w.logs.String(), "log", k.secret, k.token)

	// A signature that wasn't made with the secret's marker is nobody's to
	// sign again: who knows a key's ID alone gets nothing signed.
	before := up.count()
	for _, forged := range []string{"guess", k.idMk, testkit.Entropy(40, 99)} {
		if resp, body := awsCall(w, "POST", sts, "Action=GetCallerIdentity&Version=2011-06-15", k.idMk, forged, k.tokenMk, stsScope, form); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("forged signature: status %d: %s", resp.StatusCode, body)
		}
	}
	if up.count() != before || len(w.store.Pending()) != 0 {
		t.Fatalf("a forged request went on or was queued: %d requests, %+v", up.count()-before, w.store.Pending())
	}
}

// D4: a mounted key signs unasked toward AWS's hosts only, and a key that
// no mounted file holds signs nowhere unasked. The user's approval of the
// secret for the host allows either.
func TestSigV4AsksOutsideItsProvider(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	mounted, loose := newAWSKey(w, 20, false, true), newAWSKey(w, 30, false, false)
	for _, c := range []struct {
		name, host string
		k          awsKey
	}{{"mounted key, another host", "aws.corp.test", mounted}, {"workspace key, AWS", "sts.us-east-1.amazonaws.com", loose}} {
		up := w.serve(true, fakeAWS(c.k.id, c.k.secret, "", callerIdentity))
		call := func() int {
			resp, _ := awsCall(w, "POST", endpoint("https", c.host, up, "/"), "Action=GetCallerIdentity", c.k.idMk, c.k.secretMk, "", stsScope, nil)
			return resp.StatusCode
		}
		if code := call(); code != http.StatusForbidden || up.count() != 0 {
			t.Fatalf("%s: status %d, %d requests went on", c.name, code, up.count())
		}
		p := w.store.Pending()
		if len(p) != 1 || p[0].ID != c.k.secretID || p[0].Host != c.host || p[0].Position != PosSigV4 {
			t.Fatalf("%s: queue %+v", c.name, p)
		}
		if err := w.store.Decide(0, true); err != nil {
			t.Fatal(err)
		}
		if code := call(); code != 200 {
			t.Fatalf("%s: approved, status %d\n%s", c.name, code, w.logs)
		}
		// The approval is to sign: the secret itself still goes nowhere.
		if resp, _, _ := w.get(endpoint("https", c.host, up, "/"), map[string]string{"Authorization": "Bearer " + c.k.secretMk}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: the secret's marker in a header after the approval to sign: status %d", c.name, resp.StatusCode)
		}
		if err := w.store.Decide(0, false); err != nil {
			t.Fatal(err)
		}
	}
}

// A marker in the body is put back by the rules for bodies, and the
// signature is made over the body that leaves: its hash, where the request
// names it, and its length.
func TestSigV4CoversBodyAsSent(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 40, false, true)
	pw := testkit.Entropy(24, 44)
	pwMk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	up := w.serve(true, fakeAWS(k.id, k.secret, "", `{"ARN":"arn:aws:secretsmanager:eu-west-1:123456789012:secret:db","Name":"db"}`))
	host := "secretsmanager.eu-west-1.amazonaws.com"
	body := `{"SecretId":"db","SecretString":"` + pwMk + `"}`
	call := func() (*http.Response, string) {
		return awsCall(w, "POST", endpoint("https", host, up, "/"), body, k.idMk, k.secretMk, "", "20261129/eu-west-1/secretsmanager", map[string]string{
			"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "secretsmanager.PutSecretValue", "X-Amz-Content-Sha256": refHash(body),
			"Content-Length": strconv.Itoa(len(body))})
	}
	if resp, _ := call(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a marker in a body went on unasked: %d", resp.StatusCode)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if resp, text := call(); resp.StatusCode != 200 {
		t.Fatalf("status %d: %s\n%s", resp.StatusCode, text, w.logs)
	}
	if _, got := up.last(t); got != `{"SecretId":"db","SecretString":"`+pw+`"}` {
		t.Fatalf("AWS got the body %q", got)
	}
}

// A presigned URL made in the sandbox carries the key ID's marker and a
// signature by the secret's: it leaves with the real ones.
func TestSigV4PresignedURL(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 50, true, true)
	up := w.serve(true, fakeAWS(k.id, k.secret, k.token, "hello"))
	host := "bucket.s3.eu-west-1.amazonaws.com:" + strconv.Itoa(up.port)
	presign := func(secret string) string {
		q := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + k.idMk + "%2F20261129%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=" + awsTime +
			"&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Security-Token=" + k.tokenMk
		sig, _ := refSign(secret, "20261129/eu-west-1/s3", awsTime, "GET", "/dir/file%20name.txt", q, map[string]string{"host": host}, "UNSIGNED-PAYLOAD")
		return "https://" + host + "/dir/file%20name.txt?" + q + "&X-Amz-Signature=" + sig
	}
	resp, body, err := w.get(presign(k.secretMk), nil)
	if err != nil || resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("status %v %v: %s\n%s", resp, err, body, w.logs)
	}
	if r, _ := up.last(t); strings.Contains(r.URL.RawQuery, "__redacted_") {
		t.Fatalf("a marker went on: %s", r.URL.RawQuery)
	}
	if resp, _, _ := w.get(presign("guess"), nil); resp.StatusCode != http.StatusForbidden || up.count() != 1 {
		t.Fatalf("forged presigned URL: status %d, %d requests", resp.StatusCode, up.count())
	}
}

// An EKS token is a presigned STS request the cluster makes in the
// client's name. It is signed again toward the cluster a mounted
// kubeconfig names, for that cluster's name, and toward no other host.
func TestSigV4EKSToken(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 60, true, true)
	const cluster, sts = "prod-cluster", "sts.eu-west-1.amazonaws.com"
	api := "abcd1234.gr7.eu-west-1.eks.amazonaws.com"
	w.store.SetSignedName(api, cluster)
	token := func(keyID, secret, sessionToken, forCluster string) string {
		q := "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + keyID +
			"%2F20261129%2Feu-west-1%2Fsts%2Faws4_request&X-Amz-Date=" + awsTime + "&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id&X-Amz-Security-Token=" + sessionToken
		sig, _ := refSign(secret, "20261129/eu-west-1/sts", awsTime, "GET", "/", q, map[string]string{"host": sts, "x-k8s-aws-id": forCluster}, refHash(""))
		return "k8s-aws-v1." + base64.RawURLEncoding.EncodeToString([]byte("https://"+sts+"/?"+q+"&X-Amz-Signature="+sig))
	}
	// The cluster's side: the token it got is the one the real key makes.
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token(k.id, k.secret, k.token, cluster) {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"kind":"PodList","items":[]}`)
	})
	hdr := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	sent := token(k.idMk, k.secretMk, k.tokenMk, cluster)
	resp, body, err := w.get(endpoint("https", api, up, "/api/v1/pods"), hdr(sent))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %v %v: %s\n%s", resp, err, body, w.logs)
	}
	for name, c := range map[string]struct{ host, token string }{
		"another host":         {"other.gr7.eu-west-1.eks.amazonaws.com", sent},
		"another cluster":      {api, token(k.idMk, k.secretMk, k.tokenMk, "staging")},
		"forged":               {api, token(k.idMk, "guess", k.tokenMk, cluster)},
		"another URL":          {api, "k8s-aws-v1." + base64.RawURLEncoding.EncodeToString([]byte("https://sts.evil.test/?X-Amz-Credential="+k.idMk+"%2F20261129%2Feu-west-1%2Fsts%2Faws4_request"))},
		"another token's mark": {api, token(k.idMk, k.secretMk, k.secretMk, cluster)},
	} {
		if resp, _, _ := w.get(endpoint("https", c.host, up, "/api/v1/pods"), hdr(c.token)); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	if up.count() != 1 || len(w.store.Pending()) != 0 {
		t.Fatalf("%d requests went on, queue %+v", up.count(), w.store.Pending())
	}
}

// A key AWS issues in a response (STS, as XML or JSON) reaches the sandbox
// as markers, and the proxy pairs its parts. Issued in answer to a request
// a mounted key signed, it signs unasked as that key does, and so does a
// key issued under it. Issued any other way (to a key that had to be
// approved, by a host that isn't AWS's) it signs once the user approved it.
func TestSigV4IssuedKey(t *testing.T) {
	type issue struct{ id, secret, token string }
	answer := func(format string, k issue) string {
		if format == "json" {
			return `{"roleCredentials":{"accessKeyId":"` + k.id + `","secretAccessKey":"` + k.secret + `","sessionToken":"` + k.token + `","expiration":1795953600000}}`
		}
		return `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>` + k.id + `</AccessKeyId><SecretAccessKey>` + k.secret +
			`</SecretAccessKey><SessionToken>` + k.token + `</SessionToken><Expiration>2026-11-29T12:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`
	}
	for _, c := range []struct {
		name, format, host string
		mounted, asks      bool
	}{
		{"under a mounted key, XML", "xml", "sts.us-east-1.amazonaws.com", true, false},
		{"under a mounted key, JSON", "json", "sts.us-east-1.amazonaws.com", true, false},
		{"under a key that was approved", "xml", "sts.us-east-1.amazonaws.com", false, true},
		{"by a host that isn't AWS's", "xml", "sts.corp.test", true, true},
	} {
		w, _ := strictWorld(t, awsPolicy)
		k := newAWSKey(w, 70, false, c.mounted)
		first, second := issue{"ASIAQ7XPLMNB4TR2WZ6M", testkit.Entropy(40, 75), testkit.Entropy(300, 76)}, issue{"ASIAQ7XPLMNB4TR2WZ7N", testkit.Entropy(40, 77), testkit.Entropy(300, 78)}
		up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			if c.format == "json" {
				rw.Header().Set("Content-Type", "application/x-amz-json-1.1")
			}
			switch {
			case strings.Contains(auth, k.id):
				fakeAWS(k.id, k.secret, "", answer(c.format, first))(rw, r)
			case strings.Contains(auth, first.id) && string(body) == "Action=AssumeRole":
				fakeAWS(first.id, first.secret, first.token, answer(c.format, second))(rw, r)
			case strings.Contains(auth, first.id):
				fakeAWS(first.id, first.secret, first.token, callerIdentity)(rw, r)
			default:
				fakeAWS(second.id, second.secret, second.token, callerIdentity)(rw, r)
			}
		})
		sts := endpoint("https", c.host, up, "/")
		// issued asks for a key with the markers given and returns the
		// markers of the key it got.
		issued := func(idMk, secretMk, tokenMk string, k issue) [3]string {
			resp, body := awsCall(w, "POST", sts, "Action=AssumeRole", idMk, secretMk, tokenMk, stsScope, nil)
			if resp.StatusCode == http.StatusForbidden && len(w.store.Pending()) == 1 {
				if err := w.store.Decide(0, true); err != nil {
					t.Fatal(err)
				}
				resp, body = awsCall(w, "POST", sts, "Action=AssumeRole", idMk, secretMk, tokenMk, stsScope, nil)
			}
			testkit.AssertNoLeak(t, body, "the sandbox's view", k.id, k.secret, k.token)
			ms := standin.FindAll(w.store, body)
			if resp.StatusCode != 200 || len(ms) != 3 {
				t.Fatalf("%s: status %d, %d markers: %s\n%s", c.name, resp.StatusCode, len(ms), body, w.logs)
			}
			return [3]string{body[ms[0].Start:ms[0].End], body[ms[1].Start:ms[1].End], body[ms[2].Start:ms[2].End]}
		}
		m1 := issued(k.idMk, k.secretMk, "", first)
		call := func(m [3]string) int {
			resp, _ := awsCall(w, "POST", sts, "Action=GetCallerIdentity", m[0], m[1], m[2], stsScope, nil)
			return resp.StatusCode
		}
		if c.asks {
			if code := call(m1); code != http.StatusForbidden || len(w.store.Pending()) != 1 {
				t.Fatalf("%s: the issued key signed unasked: status %d, queue %+v\n%s", c.name, code, w.store.Pending(), w.logs)
			}
			if err := w.store.Decide(0, true); err != nil {
				t.Fatal(err)
			}
			if code := call(m1); code != 200 {
				t.Fatalf("%s: approved, status %d\n%s", c.name, code, w.logs)
			}
			continue
		}
		if code := call(m1); code != 200 || len(w.store.Pending()) != 0 {
			t.Fatalf("%s: status %d, queue %+v\n%s", c.name, code, w.store.Pending(), w.logs)
		}
		// A role taken with the role's key: one more step on the chain.
		if code := call(issued(m1[0], m1[1], m1[2], second)); code != 200 || len(w.store.Pending()) != 0 {
			t.Fatalf("%s: a key issued under an issued key: status %d, queue %+v", c.name, code, w.store.Pending())
		}
		// At the next launch the file is mounted no more: the chain is gone.
		w.store.ResetMounted()
		if code := call(m1); code != http.StatusForbidden {
			t.Fatalf("%s: after a launch without the mounted file: status %d", c.name, code)
		}
	}
}

// AWS's JSON protocols answer as application/x-amz-json-1.x: text, redacted
// as JSON, where a strict proxy refuses what it can't read.
func TestAmzJSONResponseRedacted(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	pw := testkit.Entropy(24, 80)
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/x-amz-json-1.1")
		io.WriteString(rw, `{"Name":"prod/db","SecretString":"{\"username\":\"admin\",\"password\":\"`+pw+`\"}","VersionStages":["AWSCURRENT"]}`)
	})
	resp, body, err := w.do("POST", endpoint("https", "secretsmanager.eu-west-1.amazonaws.com", up, "/"), map[string]string{"Content-Type": "application/x-amz-json-1.1"}, `{"SecretId":"prod/db"}`)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(body, `\"password\":\"__redacted_`) {
		t.Fatalf("status %v %v: %s", resp, err, body)
	}
	testkit.AssertNoLeak(t, body, "the sandbox's view", pw)
}

// The answer to a HEAD has no body to redact: its length is the header's,
// which a client reads an object's size from (aws s3 cp).
func TestHeadKeepsContentLength(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		rw.Header().Set("Content-Length", "22")
		if r.Method != http.MethodHead {
			io.WriteString(rw, "hello from the bucket\n")
		}
	})
	resp, _, err := w.do(http.MethodHead, endpoint("https", "bucket.s3.eu-west-1.amazonaws.com", up, "/hello.txt"), nil, "")
	if err != nil || resp.StatusCode != 200 || resp.ContentLength != 22 {
		t.Fatalf("HEAD: %v, length %d, %v", resp.Status, resp.ContentLength, err)
	}
}

// An upload the AWS CLI frames in chunks with a checksum trailer
// (aws-chunked) leaves as a plain body, signed with its hash: the frame is
// S3's own, nothing a body is scanned or rewritten through.
func TestSigV4ChunkedUpload(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 90, false, true)
	up := w.serve(true, fakeAWS(k.id, k.secret, "", ""))
	const part1, part2 = "built at noon\n", "and again at one\n"
	framed := "e\r\n" + part1 + "\r\n11\r\n" + part2 + "\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n"
	put := func(body string) (*http.Response, string) {
		return awsCall(w, "PUT", endpoint("https", "bucket.s3.eu-west-1.amazonaws.com", up, "/build.txt"), body, k.idMk, k.secretMk, "", "20261129/eu-west-1/s3", map[string]string{
			"Content-Encoding": "aws-chunked", "X-Amz-Content-Sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER", "X-Amz-Trailer": "x-amz-checksum-crc32",
			"X-Amz-Decoded-Content-Length": strconv.Itoa(len(part1 + part2)), "X-Amz-Sdk-Checksum-Algorithm": "CRC32", "Content-Type": "text/plain"})
	}
	if resp, text := put(framed); resp.StatusCode != 200 {
		t.Fatalf("status %d: %s\n%s", resp.StatusCode, text, w.logs)
	}
	r, got := up.last(t)
	if got != part1+part2 || r.Header.Get("X-Amz-Content-Sha256") != refHash(part1+part2) || r.Header.Get("X-Amz-Trailer") != "" || r.Header.Get("Content-Encoding") != "" {
		t.Fatalf("S3 got the body %q with %v", got, r.Header)
	}
	if resp, _ := put("e\r\n" + part1); resp.StatusCode != http.StatusForbidden || up.count() != 1 {
		t.Fatalf("a broken frame: status %d, %d requests", resp.StatusCode, up.count())
	}
}
