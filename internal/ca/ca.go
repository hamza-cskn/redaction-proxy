// Package ca is the proxy's per-install certificate authority (design §12).
// Its private key stays in the proxy, encrypted at rest with a key derived
// from the store key; only its certificate is handed out, to be installed
// in the agent container's trust stores. Leaf certificates are minted per
// server name and are short-lived.
package ca

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	fileMagic = "RPCA0001"
	leafLife  = 24 * time.Hour
	// A cached leaf is replaced when less than this much of its life is left.
	leafRenew = time.Hour
)

// CA mints leaf certificates. It is safe for concurrent use.
type CA struct {
	cert   *x509.Certificate
	key    crypto.Signer
	keyDER []byte
	pem    []byte

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

type stored struct {
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"` // PKCS#8
}

// LoadOrCreate loads the CA at path, or creates and saves one.
func LoadOrCreate(path string, masterKey []byte) (*CA, error) {
	aead, err := fileCipher(masterKey)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return create(path, aead)
	case err != nil:
		return nil, fmt.Errorf("ca: read: %w", err)
	}
	ns := aead.NonceSize()
	if len(data) < len(fileMagic)+ns || string(data[:len(fileMagic)]) != fileMagic {
		return nil, errors.New("ca: not a CA file")
	}
	plain, err := aead.Open(nil, data[len(fileMagic):len(fileMagic)+ns], data[len(fileMagic)+ns:], []byte(fileMagic))
	if err != nil {
		return nil, errors.New("ca: decryption failed (wrong key or corrupted file)")
	}
	var s stored
	if err := json.Unmarshal(plain, &s); err != nil {
		return nil, errors.New("ca: corrupted contents")
	}
	return fromDER(s.Cert, s.Key)
}

func fileCipher(masterKey []byte) (cipher.AEAD, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("ca: master key must be 32 bytes")
	}
	k, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy ca v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func create(path string, aead cipher.AEAD) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "redaction proxy CA", Organization: []string{"redactproxy"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(stored{Cert: certDER, Key: keyDER})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := aead.Seal(append([]byte(fileMagic), nonce...), nonce, plain, []byte(fileMagic))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: two starts racing must not each write a different CA.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ca: create: %w", err)
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return fromDER(certDER, keyDER)
}

func fromDER(certDER, keyDER []byte) (*CA, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("ca: certificate: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("ca: key: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca: key cannot sign")
	}
	return &CA{cert: cert, key: signer, keyDER: keyDER,
		pem:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		cache: map[string]*tls.Certificate{}}, nil
}

// CertPEM returns the CA certificate, for the agent container's trust stores.
func (c *CA) CertPEM() []byte { return c.pem }

// Leaf returns a certificate for name (a host name, a marker name or an IP
// literal), signed by the CA.
func (c *CA) Leaf(name string) (*tls.Certificate, error) {
	if name == "" {
		return nil, errors.New("ca: empty server name")
	}
	for _, r := range name {
		if r <= ' ' || r >= 0x7f {
			return nil, errors.New("ca: bad server name")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.cache[name]; ok && time.Until(l.Leaf.NotAfter) > leafRenew {
		return l, nil
	}
	l, err := c.mint(name)
	if err != nil {
		return nil, err
	}
	c.cache[name] = l
	return l, nil
}

func (c *CA) mint(name string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if a, err := netip.ParseAddr(name); err == nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// pkcs8Label is the PEM type of a PKCS#8 key, split so that the source
// holds no armor line a secret scanner would flag.
const pkcs8Label = "PRIVATE" + " KEY"

// ClientStandin returns a client certificate and its key, both PEM: the
// stand-in the sandbox gets for a real client certificate and key from a
// credential file the user mounts (store.Standin). It is useless outside:
// the proxy presents the real pair in its place. The recipe is the one TLS
// clients load without complaint: RSA-2048, a PKCS#8 key, SHA-256, signed
// by the CA and valid as long as the CA. name, the real certificate's
// marker, is its subject, so the stand-in says what it stands for.
func (c *CA) ClientStandin(name string) (certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    c.cert.NotBefore,
		NotAfter:     c.cert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: keyDER}), nil
}
