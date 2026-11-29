package launch

import (
	"io"
	"os"
	"testing"
)

func probeScrub(t *testing.T, cfg Config, target string) ([]byte, []byte, error) {
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		return nil, nil, err
	}
	b, _ := os.ReadFile(sc.files[target])
	return b, b, nil
}
