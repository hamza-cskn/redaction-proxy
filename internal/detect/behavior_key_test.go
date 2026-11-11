package detect

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// Behaviour of the detector on keys: PEM labels, PGP, PuTTY, age, WireGuard,
// OpenVPN, SSH public keys and JWK. The shared runner (certCase, certRun) and
// the certificate cases are in behavior_cert_test.go.

// keyFixture holds real key material, generated once per test run. Nothing
// of it is written in the source.
type keyFixture struct {
	ed  ed25519.PrivateKey
	ec  *ecdsa.PrivateKey
	rsa *rsa.PrivateKey

	// DER structures.
	cert, ca, csr, crl, p7                                       []byte
	edPKCS8, ecSEC1, ecPKIX, rsaPKCS1, rsaPKCS8, rsaPub, rsaPKIX []byte
	dsa, encPKCS8, dh, ecParams                                  []byte // DER-shaped, made of fixed bytes
	openssh                                                      []byte // body of an OPENSSH PRIVATE KEY block

	sshEd, sshRSA, sshEC string // "type blob", as in authorized_keys
}

// keyBytes returns n fixed bytes for seed.
func keyBytes(seed string, n int) []byte {
	var out []byte
	h := sha256.Sum256([]byte(seed))
	for len(out) < n {
		out = append(out, h[:]...)
		h = sha256.Sum256(h[:])
	}
	return out[:n]
}

var keyFix = sync.OnceValue(func() *keyFixture {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	f := &keyFixture{}
	var err error
	_, f.ed, err = ed25519.GenerateKey(rand.Reader)
	must(err)
	f.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	f.rsa, err = rsa.GenerateKey(rand.Reader, 1024)
	must(err)

	from, to := time.Unix(1700000000, 0), time.Unix(1900000000, 0)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"Test Org"}},
		NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: keyBytes("ski", 20)}
	f.ca, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, f.ed.Public(), f.ed)
	must(err)
	caCert, err := x509.ParseCertificate(f.ca)
	must(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.test"},
		NotBefore: from, NotAfter: to, DNSNames: []string{"leaf.test", "alt.leaf.test"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	f.cert, err = x509.CreateCertificate(rand.Reader, leaf, caCert, &f.rsa.PublicKey, f.ed)
	must(err)
	f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf.test"}, DNSNames: []string{"leaf.test"}}, f.ec)
	must(err)
	f.crl, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: from, NextUpdate: to,
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(42), RevocationTime: from}}}, caCert, f.ed)
	must(err)

	// A degenerate PKCS#7 SignedData that only carries the certificate, as
	// `openssl crl2pkcs7 -nocrl -certfile` writes it.
	ctx := func(b []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: b}
	}
	signed, err := asn1.Marshal(struct {
		Version int
		Digests []asn1.RawValue `asn1:"set"`
		Content struct{ Type asn1.ObjectIdentifier }
		Certs   asn1.RawValue
		Signers []asn1.RawValue `asn1:"set"`
	}{Version: 1, Content: struct{ Type asn1.ObjectIdentifier }{oidPKCS7Data}, Certs: ctx(f.cert)})
	must(err)
	f.p7, err = asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidPKCS7SignedData, ctx(signed)})
	must(err)

	f.edPKCS8, err = x509.MarshalPKCS8PrivateKey(f.ed)
	must(err)
	f.ecSEC1, err = x509.MarshalECPrivateKey(f.ec)
	must(err)
	f.ecPKIX, err = x509.MarshalPKIXPublicKey(&f.ec.PublicKey)
	must(err)
	f.rsaPKCS1 = x509.MarshalPKCS1PrivateKey(f.rsa)
	f.rsaPKCS8, err = x509.MarshalPKCS8PrivateKey(f.rsa)
	must(err)
	f.rsaPub = x509.MarshalPKCS1PublicKey(&f.rsa.PublicKey)
	f.rsaPKIX, err = x509.MarshalPKIXPublicKey(&f.rsa.PublicKey)
	must(err)

	n := func(seed string, size int) *big.Int { return new(big.Int).SetBytes(keyBytes(seed, size)) }
	f.dsa, err = asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, n("dsa-p", 128), n("dsa-q", 20), n("dsa-g", 128), n("dsa-y", 128), n("dsa-x", 20)})
	must(err)
	f.dh, err = asn1.Marshal(struct {
		P *big.Int
		G int
	}{n("dh-p", 256), 2})
	must(err)
	f.encPKCS8, err = asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, keyBytes("pbes2", 400)})
	must(err)
	f.ecParams, err = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	must(err)

	blk, err := ssh.MarshalPrivateKey(f.ed, "deploy")
	must(err)
	f.openssh = blk.Bytes

	line := func(pub any) string {
		k, err := ssh.NewPublicKey(pub)
		must(err)
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	f.sshEd, f.sshRSA, f.sshEC = line(f.ed.Public()), line(&f.rsa.PublicKey), line(&f.ec.PublicKey)
	return f
})

// keySSHBlob builds the base64 blob of an SSH public key of any type name:
// a length-prefixed type, then key bytes.
func keySSHBlob(typ string, size int) string {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(typ)))
	b = append(b, typ...)
	b = binary.BigEndian.AppendUint32(b, uint32(size))
	b = append(b, keyBytes(typ, size)...)
	return base64.StdEncoding.EncodeToString(b)
}

// keyPGP builds an ASCII-armored PGP block with a header, a blank line, the
// data and a CRC line, and returns it with its body lines.
func keyPGP(label string, size int) (block string, body []string) {
	body = certLines(keyBytes("pgp "+label, size))
	crc := "=" + base64.StdEncoding.EncodeToString(keyBytes("crc "+label, 3))
	block = testkit.PEM("BEGIN "+label) + "\nComment: test block\n\n" + strings.Join(body, "\n") + "\n" + crc + "\n" + testkit.PEM("END "+label)
	return block, body
}

func keyB64(seed string, size int) string {
	return base64.StdEncoding.EncodeToString(keyBytes(seed, size))
}

// keyBech returns n characters of the bech32 alphabet for seed.
func keyBech(seed string, n int) string {
	const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	b := keyBytes(seed, n)
	for i := range b {
		b[i] = alphabet[b[i]%32]
	}
	return string(b)
}

func TestBehaviorKeyPEMLabels(t *testing.T) {
	f := keyFix()
	priv, pub := marker.PrivateKey, marker.PublicKey
	cases := []certCase{
		certWhole("PRIVATE KEY (PKCS#8, Ed25519)", "PRIVATE KEY", f.edPKCS8, priv),
		certWhole("PRIVATE KEY (PKCS#8, RSA)", "PRIVATE KEY", f.rsaPKCS8, priv),
		certWhole("RSA PRIVATE KEY", "RSA PRIVATE KEY", f.rsaPKCS1, priv),
		certWhole("EC PRIVATE KEY", "EC PRIVATE KEY", f.ecSEC1, priv),
		certWhole("DSA PRIVATE KEY", "DSA PRIVATE KEY", f.dsa, priv),
		certWhole("OPENSSH PRIVATE KEY", "OPENSSH PRIVATE KEY", f.openssh, priv),
		certWhole("ENCRYPTED PRIVATE KEY", "ENCRYPTED PRIVATE KEY", f.encPKCS8, priv),
		// Labels with one other word before PRIVATE KEY.
		certWhole("ED25519 PRIVATE KEY", "ED25519 PRIVATE KEY", f.edPKCS8, priv),
		certWhole("TSS2 PRIVATE KEY", "TSS2 PRIVATE KEY", f.encPKCS8, priv),
		// Labels with two words, or a word with a dash, before PRIVATE KEY.
		certGap(certWhole("SSH2 ENCRYPTED PRIVATE KEY (ssh.com)", "SSH2 ENCRYPTED PRIVATE KEY", f.encPKCS8, priv), testkit.Leak, "", ""),
		certGap(certWhole("ML-DSA-65 PRIVATE KEY (label with dashes)", "ML-DSA-65 PRIVATE KEY", f.encPKCS8, priv), testkit.Leak, "", ""),

		certWhole("PUBLIC KEY (PKIX, RSA)", "PUBLIC KEY", f.rsaPKIX, pub),
		certWhole("PUBLIC KEY (PKIX, EC)", "PUBLIC KEY", f.ecPKIX, pub),
		certWhole("RSA PUBLIC KEY (PKCS#1)", "RSA PUBLIC KEY", f.rsaPub, pub),
	}

	// PGP armor: a header line, a blank line and a CRC line inside the block.
	for _, p := range []struct {
		label string
		typ   marker.Type
	}{{"PGP PRIVATE KEY BLOCK", priv}, {"PGP PUBLIC KEY BLOCK", pub}} {
		block, body := keyPGP(p.label, 700)
		cases = append(cases, certCase{name: p.label,
			text: certBefore + "\n" + block + "\n" + certAfter + "\n", secrets: body, keep: certAround,
			want: certBefore + "\n[" + string(p.typ) + "]\n" + certAfter + "\n"})
	}
	// Debatable: a PGP message is ciphertext and a signature proves
	// authorship; neither is key material, and both are made to be shown.
	// Wanted here: kept. (They do carry the key ID of the recipient or signer.)
	for _, label := range []string{"PGP MESSAGE", "PGP SIGNATURE"} {
		block, _ := keyPGP(label, 300)
		cases = append(cases, certCase{name: label + " is kept", text: certBefore + "\n" + block + "\n" + certAfter + "\n", same: true})
	}
	// An age-encrypted file is ciphertext too.
	cases = append(cases, certCase{name: "AGE ENCRYPTED FILE is kept",
		text: certBefore + "\n" + certBlock("AGE ENCRYPTED FILE", keyBytes("age file", 300)) + "\n" + certAfter + "\n", same: true})

	// Parameters are public group constants, not keys: kept. Debatable for
	// DH parameters generated by the owner, but they identify nothing. Today
	// the body is redacted as a public key: DH parameters (a prime and a
	// generator) have the same DER shape as a PKCS#1 RSA public key.
	dhText := certBefore + "\n" + certBlock("DH PARAMETERS", f.dh) + "\n" + certAfter + "\n"
	cases = append(cases, certCase{name: "DH PARAMETERS are kept", text: dhText, same: true, fp: testkit.FalsePositive})
	ecp := certBlock("EC PARAMETERS", f.ecParams)
	cases = append(cases,
		certCase{name: "EC PARAMETERS alone are kept", text: certBefore + "\n" + ecp + "\n" + certAfter + "\n", same: true},
		certCase{name: "EC PARAMETERS before an EC key (openssl ecparam -genkey)",
			text:    ecp + "\n" + certBlock("EC PRIVATE KEY", f.ecSEC1) + "\n",
			secrets: certLines(f.ecSEC1), want: ecp + "\n[privatekey]\n"},
	)

	// Legacy encrypted key: RFC 1421 headers and a blank line after BEGIN.
	encBody := certLines(keyBytes("legacy encrypted", 600))
	cases = append(cases, certCase{name: "RSA PRIVATE KEY with Proc-Type and DEK-Info headers",
		text: certBefore + "\n" + testkit.PEM("BEGIN RSA PRIVATE KEY") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC," +
			strings.ToUpper(hex.EncodeToString(keyBytes("iv", 16))) + "\n\n" + strings.Join(encBody, "\n") + "\n" +
			testkit.PEM("END RSA PRIVATE KEY") + "\n" + certAfter + "\n",
		secrets: encBody, keep: certAround, want: certBefore + "\n[privatekey]\n" + certAfter + "\n"})

	// RFC 4716 public key: four dashes and spaces in the armor, a header,
	// and a blob without the key type in front.
	blob := strings.Fields(f.sshRSA)[1]
	d4 := strings.Repeat("-", 4)
	ssh2 := d4 + " BEGIN SSH2 PUBLIC KEY " + d4 + "\nComment: \"1024-bit RSA, deploy\"\n" + strings.Join(certWrap(blob, 70), "\n") + "\n" + d4 + " END SSH2 PUBLIC KEY " + d4
	cases = append(cases, certCase{name: "SSH2 PUBLIC KEY (RFC 4716)",
		text: certBefore + "\n" + ssh2 + "\n" + certAfter + "\n", secrets: certWrap(blob, 70), keep: certAround,
		want: certBefore + "\n[publickey]\n" + certAfter + "\n", leak: testkit.Leak})

	certRun(t, cases)
}

func TestBehaviorKeyFileFormats(t *testing.T) {
	f := keyFix()

	// PuTTY .ppk: no footer; the file ends after the Private-MAC line.
	ppk := func(version string) (file string, secrets []string) {
		pubL, privL := certLines(keyBytes("ppk pub", 80)), certLines(keyBytes("ppk priv", 60))
		mac := hex.EncodeToString(keyBytes("ppk mac", 32))
		file = "PuTTY-User-Key-File-" + version + ": ssh-ed25519\nEncryption: none\nComment: deploy\nPublic-Lines: 2\n" +
			strings.Join(pubL, "\n") + "\nPrivate-Lines: 1\n" + strings.Join(privL, "\n") + "\nPrivate-MAC: " + mac
		return file, append(append(pubL, privL...), mac)
	}
	ppk3, ppk3Secrets := ppk("3")
	ppk2, ppk2Secrets := ppk("2")

	ageKey := "AGE-SECRET-KEY-1" + strings.ToUpper(keyBech("age", 58))
	wgPriv, wgPub, wgPSK := keyB64("wg priv", 32), keyB64("wg pub", 32), keyB64("wg psk", 32)

	staticKey := certWrap(hex.EncodeToString(keyBytes("ovpn static", 256)), 32)
	certB, keyB := certBlock("CERTIFICATE", f.cert), certBlock("PRIVATE KEY", f.rsaPKCS8)
	static := testkit.PEM("BEGIN OpenVPN Static key V1") + "\n" + strings.Join(staticKey, "\n") + "\n" + testkit.PEM("END OpenVPN Static key V1")
	ovpn := func(cert, key, ta string) string {
		return "client\ndev tun\nproto udp\n<cert>\n" + cert + "\n</cert>\n<key>\n" + key + "\n</key>\nkey-direction 1\n<tls-auth>\n" + ta + "\n</tls-auth>\n"
	}

	certRun(t, []certCase{
		{name: "PuTTY ppk v3, whole file", text: ppk3 + "\n", secrets: ppk3Secrets, want: "[privatekey]"},
		{name: "PuTTY ppk v2, text before is kept", text: certBefore + "\n" + ppk2 + "\n", secrets: ppk2Secrets, keep: []string{certBefore},
			want: certBefore + "\n[privatekey]"},
		// The format has no footer, but it has a known last line.
		{name: "PuTTY ppk, text after the Private-MAC line is kept", text: certBefore + "\n" + ppk3 + "\n\n" + certAfter + "\n",
			secrets: ppk3Secrets, keep: certAround, want: certBefore + "\n[privatekey]\n\n" + certAfter + "\n", fp: testkit.FalsePositive},
		{name: "PuTTY header named in prose", text: "A .ppk file starts with PuTTY-User-Key-File-3: and the key type. " + certAfter,
			keep: []string{certAfter}, fp: testkit.FalsePositive},

		{name: "age secret key alone on a line", text: certBefore + "\n" + ageKey + "\n" + certAfter + "\n", secrets: []string{ageKey},
			keep: certAround, want: certBefore + "\n[privatekey]\n" + certAfter + "\n"},
		{name: "age secret key in an env var", text: "export SOPS_AGE_KEY=" + ageKey + "\n", secrets: []string{ageKey},
			want: "export SOPS_AGE_KEY=[privatekey]\n"},
		{name: "age secret key in a JSON field", text: `{"identity":"` + ageKey + `","note":"` + certAfter + `"}`, secrets: []string{ageKey},
			want: `{"identity":"[privatekey]","note":"` + certAfter + `"}`},
		{name: "age secret key cut short (50 of 58 characters)", text: "identity: " + ageKey[:66] + "\n", secrets: []string{ageKey[16:66]},
			leak: testkit.Leak},
		// bech32 allows an all-lower-case form; age itself only writes upper case.
		{name: "age secret key in lower case", text: "identity: " + strings.ToLower(ageKey) + "\n", secrets: []string{strings.ToLower(ageKey)[16:]},
			leak: testkit.Leak},
		{name: "age secret key prefix in prose is kept", text: "An identity file holds a line that starts with AGE-SECRET-KEY-1 and 58 more characters.", same: true},

		{name: "WireGuard config as wg-quick writes it (PrivateKey = ...)",
			text:    "[Interface]\nPrivateKey = " + wgPriv + "\nListenPort = 51820\n\n[Peer]\nPublicKey = " + wgPub + "\nPresharedKey = " + wgPSK + "\nPersistentKeepalive = 25\n",
			secrets: []string{wgPriv, wgPub, wgPSK},
			want:    "[Interface]\nPrivateKey = [privatekey]\nListenPort = 51820\n\n[Peer]\nPublicKey = [publickey]\nPresharedKey = [privatekey]\nPersistentKeepalive = 25\n"},
		{name: "WireGuard config without spaces", text: "[Interface]\nPrivateKey=" + wgPriv + "\nAddress=192.0.2.7/24\n[Peer]\nPublicKey=" + wgPub + "\nPresharedKey=" + wgPSK + "\n",
			secrets: []string{wgPriv, wgPub, wgPSK}, keep: []string{"[Interface]", "[Peer]", "PrivateKey=", "PublicKey=", "PresharedKey="}},
		{name: "WireGuard NetworkManager keyfile (private-key=)", text: "[wireguard]\nprivate-key=" + wgPriv + "\nlisten-port=51820\n",
			secrets: []string{wgPriv}, want: "[wireguard]\nprivate-key=[privatekey]\nlisten-port=51820\n"},
		// `wg show` prints "public key:" with a space and "peer:" with no key word.
		{name: "wg show: public key and peer", text: "interface: wg0\n  public key: " + wgPub + "\n  private key: (hidden)\n  listening port: 51820\n\npeer: " + wgPSK + "\n  preshared key: (hidden)\n  allowed ips: 0.0.0.0/0\n",
			secrets: []string{wgPub, wgPSK}, keep: []string{"interface: wg0", "private key: (hidden)", "preshared key: (hidden)", "listening port: 51820"},
			leak: testkit.Leak},
		// Accepted leak: 44 base64 characters with no context look like any hash.
		{name: "wg genkey output, a bare key", text: wgPriv + "\n", secrets: []string{wgPriv}, leak: testkit.Leak},
		{name: "wg command with a key file path is kept", text: "wg set wg0 private-key /etc/wireguard/private.key peer-count 2", same: true},

		{name: "OpenVPN inline cert and key", text: ovpn(certB, keyB, "#"),
			secrets: append(certLines(f.cert), certLines(f.rsaPKCS8)...), want: ovpn("[certificate]", "[privatekey]", "#")},
		// The label has lower-case letters and the body is hex.
		{name: "OpenVPN static key (tls-auth)", text: ovpn("#", "#", static), secrets: staticKey,
			want: ovpn("#", "#", "[privatekey]"), leak: testkit.Leak},
	})
}

func TestBehaviorKeySSH(t *testing.T) {
	f := keyFix()
	blobOf := func(line string) string { return strings.Fields(line)[1] }
	ed, rs, ec := blobOf(f.sshEd), blobOf(f.sshRSA), blobOf(f.sshEC)
	other := func(typ string) string { return typ + " " + keySSHBlob(typ, 64) }
	salt, hash := keyB64("kh salt", 20), keyB64("kh hash", 20)

	cases := []certCase{
		// The comment (user@host) is kept: without a domain it is no email.
		// Debatable: it names a user and a machine.
		{name: "ssh-ed25519 with a comment", text: f.sshEd + " deploy@ci-runner\n", secrets: []string{ed}, want: "[publickey] deploy@ci-runner\n"},
		{name: "ssh-rsa", text: f.sshRSA + "\n", secrets: []string{rs}, want: "[publickey]\n"},
		{name: "ecdsa-sha2-nistp256", text: f.sshEC + " ops\n", secrets: []string{ec}, want: "[publickey] ops\n"},
		{name: "authorized_keys with options", text: `command="/usr/local/bin/backup",no-port-forwarding,no-pty ` + f.sshEd + " backup\n",
			secrets: []string{ed}, want: `command="/usr/local/bin/backup",no-port-forwarding,no-pty [publickey] backup` + "\n"},
		{name: "authorized_keys with a from= address", text: `from="10.20.30.40",no-agent-forwarding ` + f.sshRSA + "\n",
			secrets: []string{rs, "10.20.30.40"}, want: `from="[ip]",no-agent-forwarding [publickey]` + "\n"},
		{name: "authorized_keys with several keys and a comment line", text: "# managed by ansible\n" + f.sshEd + " a\n" + f.sshRSA + " b\n" + f.sshEC + " c\n",
			secrets: []string{ed, rs, ec}, want: "# managed by ansible\n[publickey] a\n[publickey] b\n[publickey] c\n"},
		{name: "known_hosts, host name and address", text: "git.build.internal,10.1.2.3 " + f.sshEd + "\n",
			secrets: []string{ed, "git.build.internal", "10.1.2.3"}, want: "[hostname],[ip] [publickey]\n"},
		{name: "known_hosts, bracketed host and port", text: "[bastion.corp]:2222 " + f.sshEC + "\n",
			secrets: []string{ec, "bastion.corp"}, want: "[[hostname]]:2222 [publickey]\n"},
		// The hashed host field hides the name by design; it is kept.
		{name: "known_hosts, hashed host", text: "|1|" + salt + "|" + hash + " " + f.sshEd + "\n",
			secrets: []string{ed}, want: "|1|" + salt + "|" + hash + " [publickey]\n"},
		{name: "known_hosts, @cert-authority line", text: "@cert-authority *.build.internal " + f.sshRSA + " ca\n",
			secrets: []string{rs}, keep: []string{"@cert-authority "}},
		{name: "public key as a JSON field (deploy key API)", text: `{"title":"ci","key":"` + f.sshEd + `","read_only":true}`,
			secrets: []string{ed}, want: `{"title":"ci","key":"[publickey]","read_only":true}`},
		{name: "ssh-add -L style list, key then path", text: f.sshEd + " /home/dev/.ssh/id_ed25519\n", secrets: []string{ed},
			want: "[publickey] /home/dev/.ssh/id_ed25519\n"},

		// Whitespace other than one space between type and blob.
		{name: "tab between type and blob", text: "ssh-ed25519\t" + ed + " x\n", secrets: []string{ed}, leak: testkit.Leak},
		{name: "two spaces between type and blob", text: "ssh-ed25519  " + ed + " x\n", secrets: []string{ed}, leak: testkit.Leak},
		// A blob without its type, as in an Ansible or cloud-init `key:` value
		// split in two fields.
		{name: "blob without the key type", text: "blob: " + rs + "\n", secrets: []string{rs}, leak: testkit.Leak},
		{name: "public key wrapped over lines", text: "ssh-rsa " + strings.Join(certWrap(rs, 70), "\n") + " deploy\n",
			secrets: certWrap(rs, 70), want: "[publickey] deploy\n", leak: testkit.Leak},
		{name: "public key with backslash line continuations", text: "ssh-rsa " + strings.Join(certWrap(rs, 70), "\\\n") + "\n",
			secrets: certWrap(rs, 70), leak: testkit.Leak},
		// A cut key, as terminals and UIs show it: still most of the key.
		{name: "key cut with an ellipsis", text: "ssh-rsa " + rs[:60] + "... deploy\n", secrets: []string{rs[:60]},
			want: "[publickey]... deploy\n"},
		{name: "key body shorter than the rule's minimum is kept", text: "ssh-rsa AAAAB3Nza... (truncated)\n", same: true},
		// The first 24 characters of every ed25519 blob are the same constant
		// (the encoded type name): documentation shows them. Wanted: kept.
		{name: "constant ed25519 blob prefix in documentation", text: "An ed25519 key line starts with " + f.sshEd[:len("ssh-ed25519 ")+24] + " and continues with the key.",
			same: true, fp: testkit.FalsePositive},
		{name: "key type names in prose are kept", text: "Use ssh-ed25519 keys; ssh-rsa and ecdsa-sha2-nistp256 are still accepted.", same: true},
		{name: "sshd_config algorithm list is kept", text: "HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512\n", same: true},
		// The email rule takes an algorithm name for an address.
		{name: "sshd_config algorithm names with @openssh.com are kept", text: "PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com\nKexAlgorithms curve25519-sha256@libssh.org\n",
			same: true, fp: testkit.FalsePositive},
		{name: "ssh-keygen command is kept", text: `ssh-keygen -t ed25519 -C "deploy" -f ./id_ed25519 -N ""`, same: true},
	}

	// Key types: the ones the rule lists, and the ones it doesn't.
	//
	// The types named something@openssh.com are caught today, but by
	// accident and as the wrong type: the email rule takes the type name for
	// an address (sk-ssh-ed25519-cert-v01 reads as an OpenAI key instead),
	// and the blob holds the same name in base64, so it goes as a known
	// value. Wanted is one publickey marker; when the email rule stops
	// matching algorithm names, these become leaks.
	for _, k := range []struct {
		typ        string
		leak, span testkit.Gap
	}{
		{typ: "ssh-dss"}, {typ: "ecdsa-sha2-nistp384"}, {typ: "ecdsa-sha2-nistp521"},
		{typ: "sk-ssh-ed25519@openssh.com"}, {typ: "sk-ecdsa-sha2-nistp256@openssh.com"},
		// Certificates and newer types.
		{typ: "ssh-ed25519-cert-v01@openssh.com", span: testkit.Wrong}, {typ: "ssh-rsa-cert-v01@openssh.com", span: testkit.Wrong},
		{typ: "ecdsa-sha2-nistp256-cert-v01@openssh.com", span: testkit.Wrong}, {typ: "sk-ssh-ed25519-cert-v01@openssh.com", span: testkit.Wrong},
		{typ: "ssh-xmss@openssh.com", span: testkit.Wrong},
		// Not listed in the rule, but its name ends with a listed type
		// (sk-ecdsa-...@openssh.com): the output is the one wanted marker.
		{typ: "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"},
		{typ: "ssh-ed448", leak: testkit.Leak},
	} {
		line := other(k.typ)
		cases = append(cases, certCase{name: "key type " + k.typ, text: line + " host-key\n", secrets: []string{blobOf(line)},
			want: "[publickey] host-key\n", leak: k.leak, span: k.span})
	}
	certRun(t, cases)
}

// keyJWK writes a JWK with the given members in order: name, value pairs.
func keyJWK(members ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < len(members); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + members[i] + `":"` + members[i+1] + `"`)
	}
	b.WriteByte('}')
	return b.String()
}

func TestBehaviorKeyJWK(t *testing.T) {
	f := keyFix()
	u := base64.RawURLEncoding.EncodeToString
	one := big.NewInt(1)
	p, q := f.rsa.Primes[0], f.rsa.Primes[1]
	rsaV := map[string]string{
		"n": u(f.rsa.N.Bytes()), "d": u(f.rsa.D.Bytes()), "p": u(p.Bytes()), "q": u(q.Bytes()),
		"dp": u(new(big.Int).Mod(f.rsa.D, new(big.Int).Sub(p, one)).Bytes()),
		"dq": u(new(big.Int).Mod(f.rsa.D, new(big.Int).Sub(q, one)).Bytes()),
		"qi": u(new(big.Int).ModInverse(q, p).Bytes()),
	}
	rsaPrivSecrets := []string{rsaV["n"], rsaV["d"], rsaV["p"], rsaV["q"], rsaV["dp"], rsaV["dq"], rsaV["qi"]}
	ecdhKey, err := f.ec.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	point := ecdhKey.PublicKey().Bytes() // 0x04, X, Y
	x, y, d := u(point[1:33]), u(point[33:]), u(ecdhKey.Bytes())
	okpX, okpD := u(f.ed.Public().(ed25519.PublicKey)), u(f.ed.Seed())
	k := u(keyBytes("oct", 32))
	const pub, priv = "[publickey]", "[privatekey]"

	rsaPriv := func(v map[string]string) string {
		return keyJWK("kty", "RSA", "kid", "sig-2024", "use", "sig", "alg", "RS256", "n", v["n"], "e", "AQAB",
			"d", v["d"], "p", v["p"], "q", v["q"], "dp", v["dp"], "dq", v["dq"], "qi", v["qi"])
	}
	rsaMarks := map[string]string{"n": pub, "d": priv, "p": priv, "q": priv, "dp": priv, "dq": priv, "qi": priv}
	ecPriv := func(x, y, d string) string {
		return keyJWK("kty", "EC", "crv", "P-256", "kid", "ec-1", "x", x, "y", y, "d", d)
	}
	ecPretty := func(x, y, d, nl, indent string) string {
		return "{" + nl + indent + `"kty": "EC",` + nl + indent + `"crv": "P-256",` + nl + indent + `"x": "` + x + `",` + nl +
			indent + `"y": "` + y + `",` + nl + indent + `"d": "` + d + `"` + nl + "}"
	}
	jwks := func(n, x, y, d, k string) string {
		return `{"keys":[` + keyJWK("kty", "RSA", "kid", "a", "n", n, "e", "AQAB") + "," + ecPriv(x, y, d) + "," + keyJWK("kty", "oct", "kid", "c", "k", k) + `]}`
	}
	cert := base64.StdEncoding.EncodeToString(f.cert)
	ec := ecPriv(x, y, d)
	ecWant := ecPriv(pub, pub, priv)

	certRun(t, []certCase{
		{name: "RSA private key, compact", text: rsaPriv(rsaV), secrets: rsaPrivSecrets, want: rsaPriv(rsaMarks)},
		{name: "RSA public key: n is redacted, e is kept", text: keyJWK("kty", "RSA", "kid", "a", "n", rsaV["n"], "e", "AQAB"),
			secrets: []string{rsaV["n"]}, want: keyJWK("kty", "RSA", "kid", "a", "n", pub, "e", "AQAB")},
		{name: "EC private key, compact", text: ec, secrets: []string{x, y, d}, want: ecWant},
		{name: "EC private key, pretty-printed", text: ecPretty(x, y, d, "\n", "  "), secrets: []string{x, y, d}, want: ecPretty(pub, pub, priv, "\n", "  ")},
		{name: "EC private key, pretty-printed with tabs and CRLF", text: ecPretty(x, y, d, "\r\n", "\t"), secrets: []string{x, y, d},
			want: ecPretty(pub, pub, priv, "\r\n", "\t")},
		{name: "EC public key only", text: keyJWK("kty", "EC", "crv", "P-256", "x", x, "y", y), secrets: []string{x, y},
			want: keyJWK("kty", "EC", "crv", "P-256", "x", pub, "y", pub)},
		{name: "OKP (Ed25519) private key", text: keyJWK("kty", "OKP", "crv", "Ed25519", "x", okpX, "d", okpD), secrets: []string{okpX, okpD},
			want: keyJWK("kty", "OKP", "crv", "Ed25519", "x", pub, "d", priv)},
		{name: "symmetric key (oct)", text: keyJWK("kty", "oct", "alg", "HS256", "k", k), secrets: []string{k},
			want: keyJWK("kty", "oct", "alg", "HS256", "k", priv)},
		{name: "members in odd order: kty last", text: keyJWK("d", d, "y", y, "x", x, "crv", "P-256", "kty", "EC"), secrets: []string{x, y, d},
			want: keyJWK("d", priv, "y", pub, "x", pub, "crv", "P-256", "kty", "EC")},
		{name: "members in odd order: kty in the middle", text: keyJWK("x", x, "d", d, "kty", "EC", "y", y, "crv", "P-256"), secrets: []string{x, y, d},
			want: keyJWK("x", pub, "d", priv, "kty", "EC", "y", pub, "crv", "P-256")},
		{name: "spaces around the colons", text: `{ "kty" : "oct" , "k" : "` + k + `" }`, secrets: []string{k}, want: `{ "kty" : "oct" , "k" : "[privatekey]" }`},
		{name: "JWKS with several keys", text: jwks(rsaV["n"], x, y, d, k), secrets: []string{rsaV["n"], x, y, d, k}, want: jwks(pub, pub, pub, priv, priv)},
		{name: "JWK inside a JSON string", text: testkit.Stringify(jsontree.Obj("jwk", ec, "note", certAfter)), secrets: []string{x, y, d},
			want: testkit.Stringify(jsontree.Obj("jwk", ecWant, "note", certAfter))},
		{name: "JWK inside JSON inside JSON (tool arguments)", text: testkit.NestedArgs(ec), secrets: []string{x, y, d}, want: testkit.NestedArgs(ecWant)},
		{name: "JWK in an env file line", text: "SIGNING_JWK='" + ec + "'\n", secrets: []string{x, y, d}, want: "SIGNING_JWK='" + ecWant + "'\n"},
		{name: "JWK in prose", text: "Here is the key " + ec + ", rotate it.", secrets: []string{x, y, d}, want: "Here is the key " + ecWant + ", rotate it."},
		{name: "x5c certificate chain member", text: `{"kty":"RSA","kid":"a","e":"AQAB","n":"` + rsaV["n"] + `","x5c":["` + cert + `"]}`,
			secrets: []string{rsaV["n"], cert}, want: `{"kty":"RSA","kid":"a","e":"AQAB","n":"[publickey]","x5c":["[certificate]"]}`},

		// Broken JSON.
		{name: "broken JSON: trailing comma", text: strings.TrimSuffix(ec, "}") + ",}", secrets: []string{x, y, d},
			want: strings.TrimSuffix(ecWant, "}") + ",}"},
		{name: "broken JSON: missing comma between members", text: strings.Replace(ec, `,"d"`, ` "d"`, 1), secrets: []string{x, y, d},
			want: strings.Replace(ecWant, `,"d"`, ` "d"`, 1)},
		{name: "broken JSON: cut after the last value (no closing brace)", text: strings.TrimSuffix(ec, "}"), secrets: []string{x, y, d},
			want: strings.TrimSuffix(ecWant, "}"), leak: testkit.Leak},
		{name: "broken JSON: cut in the middle of d", text: ec[:len(ec)-20], secrets: []string{x, y, d[:len(d)-18]}, leak: testkit.Leak},
		{name: "broken JSON: JWKS cut in its last key", text: strings.TrimSuffix(jwks(rsaV["n"], x, y, d, k), `"}]}`),
			secrets: []string{rsaV["n"], x, y, d, k[:len(k)-1]}, leak: testkit.Leak},
		{name: "JWK with a nested object member", text: `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"` + d + `","meta":{"env":"prod"}}`,
			secrets: []string{x, y, d}, want: `{"kty":"EC","crv":"P-256","x":"[publickey]","y":"[publickey]","d":"[privatekey]","meta":{"env":"prod"}}`,
			leak: testkit.Leak},
		{name: "JWK with braces in its kid", text: keyJWK("kty", "oct", "kid", "{3f6c}", "k", k), secrets: []string{k},
			want: keyJWK("kty", "oct", "kid", "{3f6c}", "k", priv), leak: testkit.Leak},

		// Not JSON at all.
		{name: "backslash-escaped quotes in a shell command", text: `curl -d "` + strings.ReplaceAll(ec, `"`, `\"`) + `" https://idp.example.com/keys`,
			secrets: []string{x, y, d}, leak: testkit.Leak},
		{name: "Python dict repr (single quotes)", text: strings.ReplaceAll(ec, `"`, `'`), secrets: []string{x, y, d}, leak: testkit.Leak},
		{name: "JavaScript object literal (bare member names)", text: `const jwk = { kty: "EC", crv: "P-256", x: "` + x + `", y: "` + y + `", d: "` + d + `" };`,
			secrets: []string{x, y, d}, leak: testkit.Leak},
		{name: "YAML form", text: "kty: EC\ncrv: P-256\nx: " + x + "\ny: " + y + "\nd: " + d + "\n", secrets: []string{x, y, d}, leak: testkit.Leak},
		// A key type registered after the rule was written (ML-DSA, RFC draft).
		{name: "unlisted kty (AKP)", text: keyJWK("kty", "AKP", "alg", "ML-DSA-44", "pub", rsaV["n"], "priv", rsaV["d"]),
			secrets: []string{rsaV["n"], rsaV["d"]}, leak: testkit.Leak},

		// Harmless look-alikes.
		{name: "documentation with descriptions as values is kept", text: `{"kty":"RSA","n":"<modulus, base64url>","e":"AQAB","d":"<private exponent>"}`, same: true},
		{name: "member names of a JWK in a type definition are kept", text: `type JWK struct { Kty string ` + "`json:\"kty\"`" + `; D string ` + "`json:\"d\"`" + ` }`, same: true},
		// Debatable and minor: a placeholder with only key characters.
		{name: "placeholder value in a template is kept", text: keyJWK("kty", "oct", "k", "REPLACE_WITH_YOUR_KEY"), same: true, fp: testkit.FalsePositive},
	})
}
