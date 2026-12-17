package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
)

// Other state the proxy keeps beside the store, under keys from the same
// master key: sealed blobs, and a keyed digest of what the store holds.

func sealKeys(masterKey []byte) (cipher.AEAD, []byte, error) {
	encKey, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy sealed state v1", 32)
	if err != nil {
		return nil, nil, err
	}
	digestKey, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy state digest v1", 32)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, digestKey, err
}

// Seal encrypts plain; label names what it is, and Unseal must be given
// the same.
func (s *Store) Seal(label string, plain []byte) ([]byte, error) {
	nonce := make([]byte, s.sealer.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.sealer.Seal(nonce, nonce, plain, []byte(label)), nil
}

// Unseal decrypts what Seal made.
func (s *Store) Unseal(label string, b []byte) ([]byte, error) {
	ns := s.sealer.NonceSize()
	if len(b) < ns {
		return nil, errors.New("store: sealed data too short")
	}
	return s.sealer.Open(nil, b[:ns], b[ns:], []byte(label))
}

// StateDigest is a keyed digest of everything in the store that redaction
// depends on, and of extra: the values (by marker ID), how each is matched,
// whether it is in this container's scope, the values the user exempted,
// the stand-ins and the aliases. Equal digests: the same text redacts the
// same way. It holds no value.
func (s *Store) StateDigest(extra ...string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h := hmac.New(sha256.New, s.digestKey)
	put := func(parts ...string) {
		for _, p := range parts {
			fmt.Fprintf(h, "%d:%s,", len(p), p)
		}
	}
	put("container", s.container)
	ids := make([]string, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := s.byID[id]
		put("entry", id, string(e.Type), fmt.Sprint(e.Unmatched, e.Declared, slices.Contains(e.Containers, s.container)))
	}
	exempt := make([]string, 0, len(s.exempt))
	for x := range s.exempt {
		exempt = append(exempt, hex.EncodeToString(x[:]))
	}
	sort.Strings(exempt)
	put(append([]string{"exempt"}, exempt...)...)
	// The launcher records its stand-ins again at each launch, so their
	// order is not kept.
	standins := make([]string, 0, len(s.standins))
	for _, sd := range s.standins {
		standins = append(standins, fmt.Sprint(sd.Cert, "|", sd.Key, "|", sum(sd.CertPEM), "|", sum(sd.KeyPEM), "|", sd.Data))
	}
	sort.Strings(standins)
	put(append([]string{"standins"}, standins...)...)
	aliases := make([]string, 0, len(s.aliases))
	for id := range s.aliases {
		aliases = append(aliases, id)
	}
	sort.Strings(aliases)
	for _, id := range aliases {
		put("alias", id, s.aliases[id])
	}
	put(append([]string{"extra"}, extra...)...)
	return hex.EncodeToString(h.Sum(nil))
}

func sum(s string) string {
	x := sha256.Sum256([]byte(s))
	return hex.EncodeToString(x[:])
}
