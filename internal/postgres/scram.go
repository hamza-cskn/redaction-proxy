package postgres

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// scram is the client side of one SCRAM-SHA-256 exchange (RFC 5802, RFC
// 7677) without channel binding, as PostgreSQL's SASL authentication
// carries it. The password is used as it is: SASLprep, which changes only
// passwords outside ASCII, is not applied.
type scram struct {
	user   string // PostgreSQL ignores it and libpq leaves it empty
	nonce  string
	server []byte // the signature the server must show
}

// Iteration counts a server may ask for. Under minIterations a guess at
// the password is cheap to check against the proof the client sends, so
// such a count is taken only from a server whose certificate verified.
const (
	minIterations = 4096
	maxIterations = 2_000_000
)

var (
	errScramMessage    = errors.New("the server's SCRAM message is malformed")
	errScramNonce      = errors.New("the server's SCRAM nonce does not extend the proxy's")
	errScramIterations = errors.New("the server asks for a SCRAM iteration count out of bounds")
	errScramWeak       = errors.New("the server asks for fewer than 4096 SCRAM iterations, and its certificate did not verify")
	errScramSignature  = errors.New("the server's SCRAM signature is wrong: it does not know the password")
)

func newScram() (*scram, error) {
	var b [18]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &scram{nonce: base64.StdEncoding.EncodeToString(b[:])}, nil
}

func (s *scram) bare() string { return "n=" + s.user + ",r=" + s.nonce }

// first is the client-first-message: no channel binding, no authzid.
func (s *scram) first() string { return "n,," + s.bare() }

// final answers the server-first-message with the client-final-message,
// the proof that the client knows password. weak lets the server ask for
// fewer than minIterations.
func (s *scram) final(serverFirst, password string, weak bool) (string, error) {
	parts := strings.Split(serverFirst, ",")
	if len(parts) < 3 || !strings.HasPrefix(parts[0], "r=") || !strings.HasPrefix(parts[1], "s=") || !strings.HasPrefix(parts[2], "i=") {
		return "", errScramMessage
	}
	nonce := parts[0][2:]
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return "", errScramNonce
	}
	salt, err := base64.StdEncoding.DecodeString(parts[1][2:])
	if err != nil || len(salt) == 0 {
		return "", errScramMessage
	}
	iter, err := strconv.Atoi(parts[2][2:])
	switch {
	case err != nil:
		return "", errScramMessage
	case iter < 1 || iter > maxIterations:
		return "", errScramIterations
	case iter < minIterations && !weak:
		return "", errScramWeak
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	withoutProof := "c=biws,r=" + nonce // biws: "n,," in base64
	auth := s.bare() + "," + serverFirst + "," + withoutProof
	proof := mac(salted, "Client Key")
	stored := sha256.Sum256(proof)
	for i, b := range mac(stored[:], auth) {
		proof[i] ^= b
	}
	s.server = mac(mac(salted, "Server Key"), auth)
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

// verify checks the server-final-message: the server's signature shows it
// holds the password's verifier.
func (s *scram) verify(serverFinal string) error {
	v, ok := strings.CutPrefix(strings.Split(serverFinal, ",")[0], "v=")
	if !ok {
		return errScramSignature
	}
	sig, err := base64.StdEncoding.DecodeString(v)
	if err != nil || s.server == nil || !hmac.Equal(sig, s.server) {
		return errScramSignature
	}
	return nil
}
